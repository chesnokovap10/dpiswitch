package localdns

import (
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestMulticastAnswers(t *testing.T) {
	q := unpack(t, query(t, "printer.local.", dnsmessage.TypeA))
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions, Answers: []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: 0x8001, TTL: 120}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 55}}},
	}}
	check := func(want bool) {
		t.Helper()
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		out := multicastAnswer(b, q)
		if (len(out) > 0) != want {
			t.Fatalf("unexpected answer: %v", out)
		}
	}
	check(true)
	m.ID++
	check(false)
	m.ID = q.ID
	m.Answers[0].Header.Name, _ = dnsmessage.NewName("other.local.")
	check(false)
	m.Answers[0].Header.Name = q.Questions[0].Name
	m.Answers[0].Header.TTL = 0
	check(false)
	m.Answers[0].Header.TTL = 120
	m.Truncated = true
	check(false)
	m.Truncated = false
	m.Answers[0].Body = &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0x0d, 0xb8}}
	check(false)
	if multicastAnswer([]byte{1, 2}, q) != nil {
		t.Fatal("malformed response accepted")
	}
}

func TestMulticastScope(t *testing.T) {
	for _, ip := range []string{"198.18.0.1", "198.19.1.1", "fdfe:dcba:9876::1"} {
		if !isCoreAddress(net.ParseIP(ip)) {
			t.Fatal("TUN source allowed", ip)
		}
	}
	for _, ip := range []string{"192.0.2.55", "192.168.10.3", "fe80::1234"} {
		if isCoreAddress(net.ParseIP(ip)) {
			t.Fatal("LAN source excluded", ip)
		}
	}
	short := multicastQuestions("fileserver")
	if len(short) != 2 || short[0].name != "fileserver.local" || short[0].port != 5353 || short[1].name != "fileserver" || short[1].port != 5355 {
		t.Fatal(short)
	}
	qualified := multicastQuestions("fileserver.local")
	if len(qualified) != 2 || qualified[0].name != "fileserver.local" || qualified[0].port != 5353 || qualified[1].name != "fileserver" || qualified[1].port != 5355 {
		t.Fatal(qualified)
	}
}
