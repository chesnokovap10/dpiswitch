package localdns

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func query(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	n, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 4321, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unpack(t *testing.T, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestLocalIsolation(t *testing.T) {
	calls := 0
	s := &Server{lookup: func(name string, typ dnsmessage.Type) ([]address, error) {
		calls++
		return []address{{net.ParseIP("192.0.2.55"), 120}, {net.ParseIP("2001:db8::55"), 120}}, nil
	}}
	for _, name := range []string{"fileserver.", "printer-2.local.", "PRINTER-2.LOCAL."} {
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			m := unpack(t, s.exchange(query(t, name, typ)))
			if m.ID != 4321 || !m.Response || m.RCode != 0 || len(m.Answers) != 1 || m.Answers[0].Header.Name.String() != name || m.Answers[0].Header.TTL != 30 {
				t.Fatalf("%s: %+v", name, m)
			}
		}
	}
	before := calls
	for _, name := range []string{"example.com.", "local.example.com.", "printer.local.evil.", "example.localhost.", "."} {
		m := unpack(t, s.exchange(query(t, name, dnsmessage.TypeA)))
		if m.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("public/root name accepted: %s", name)
		}
	}
	if calls != before {
		t.Fatal("public name reached multicast resolver")
	}
	// Non-address queries must not be sent to a public upstream, either.
	m := unpack(t, s.exchange(query(t, "printer.local.", dnsmessage.Type(65))))
	if m.RCode != 0 || len(m.Answers) != 0 || calls != before {
		t.Fatal("unexpected non-address lookup")
	}
	s.lookup = func(string, dnsmessage.Type) ([]address, error) { return nil, errors.New("multicast failure") }
	if m := unpack(t, s.exchange(query(t, "printer.local.", dnsmessage.TypeA))); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal(m)
	}
	if s.exchange([]byte{1, 2}) != nil {
		t.Fatal("answered malformed packet")
	}
}

func TestTransport(t *testing.T) {
	s := &Server{lookup: func(string, dnsmessage.Type) ([]address, error) {
		return []address{{net.ParseIP("192.0.2.55"), 5}}, nil
	}}
	if err := s.listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := s.udp.LocalAddr().String()
	for _, protocol := range []string{"udp", "tcp"} {
		c, err := net.DialTimeout(protocol, addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		q := query(t, "printer.local.", dnsmessage.TypeA)
		var b []byte
		if protocol == "tcp" {
			frame := make([]byte, 2+len(q))
			binary.BigEndian.PutUint16(frame, uint16(len(q)))
			copy(frame[2:], q)
			_, err = c.Write(frame)
			if err != nil {
				t.Fatal(err)
			}
			var size [2]byte
			if _, err = io.ReadFull(c, size[:]); err != nil {
				t.Fatal(err)
			}
			b = make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err = io.ReadFull(c, b); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err = c.Write(q); err != nil {
				t.Fatal(err)
			}
			b = make([]byte, 4096)
			n, err := c.Read(b)
			if err != nil {
				t.Fatal(err)
			}
			b = b[:n]
		}
		if m := unpack(t, b); len(m.Answers) != 1 {
			t.Fatal(m)
		}
		c.Close()
	}
	// An idle TCP client must not hold service shutdown for its read timeout.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("shutdown blocked")
	}
}

// Set DPISWITCH_LOCAL_NAME to an advertised .local host for a live test.
// This does not change Windows DNS policy or the installed service.
func TestLiveMulticast(t *testing.T) {
	name := os.Getenv("DPISWITCH_LOCAL_NAME")
	if name == "" {
		t.Skip("DPISWITCH_LOCAL_NAME=<host.local>")
	}
	s := New()
	for _, n := range []string{name, strings.TrimSuffix(name, ".local")} {
		m := unpack(t, s.exchange(query(t, n+".", dnsmessage.TypeA)))
		if m.RCode != 0 || len(m.Answers) == 0 {
			t.Fatalf("%s: %+v", n, m)
		}
		t.Logf("%s -> %+v", n, m.Answers)
	}
}
