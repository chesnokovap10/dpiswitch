package localdns

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestLiveCore checks the actual core's single-label wildcard and fake-IP
// behavior without TUN, NRPT, external DNS, or changes to the installed service.
func TestLiveCore(t *testing.T) {
	if os.Getenv("DPISWITCH_LIVE_CORE") == "" {
		t.Skip("DPISWITCH_LIVE_CORE=1")
	}
	core, err := filepath.Abs(filepath.Join("..", "..", "dist", "mihomo.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(core); err != nil {
		t.Fatal(err)
	}
	s := &Server{lookup: func(string, dnsmessage.Type) ([]address, error) {
		return []address{{net.ParseIP("192.0.2.55"), 30}, {net.ParseIP("2001:db8::55"), 30}}, nil
	}}
	localNames := []string{"fileserver.", "printer.local."}
	if name := os.Getenv("DPISWITCH_LOCAL_NAME"); name != "" {
		s = New()
		localNames = []string{name + ".", strings.TrimSuffix(name, ".local") + "."}
	}
	if err := s.listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := u.LocalAddr().String()
	u.Close()
	dir := t.TempDir()
	cfg := fmt.Sprintf(`mode: rule
log-level: debug
ipv6: true
dns:
  enable: true
  listen: %s
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - '*'
    - '+.local'
  nameserver:
    - 'udp://127.0.0.1:9'
  nameserver-policy:
    '*,+.local':
      - 'udp://%s'
rules:
  - DOMAIN-REGEX,^[^.]+$,DIRECT
  - DOMAIN-SUFFIX,local,DIRECT
  - MATCH,REJECT
`, listen, s.udp.LocalAddr())
	config := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(config, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(dir, "core.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	cmd := exec.Command(core, "-d", dir, "-f", config)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(logFile.Name())
			t.Log(string(b))
		}
	}()
	lookup := func(name string) (dnsmessage.Message, error) {
		c, err := net.DialTimeout("udp", listen, time.Second)
		if err != nil {
			return dnsmessage.Message{}, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err = c.Write(query(t, name, dnsmessage.TypeA)); err != nil {
			return dnsmessage.Message{}, err
		}
		b := make([]byte, 4096)
		n, err := c.Read(b)
		if err != nil {
			return dnsmessage.Message{}, err
		}
		var m dnsmessage.Message
		err = m.Unpack(b[:n])
		return m, err
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		if _, err := lookup(localNames[0]); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("core DNS did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, name := range append(localNames, "example.com.") {
		m, err := lookup(name)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Answers) != 1 {
			t.Fatalf("%s: %+v", name, m)
		}
		a, ok := m.Answers[0].Body.(*dnsmessage.AResource)
		if !ok {
			t.Fatalf("not A: %+v", m)
		}
		if name == "example.com." {
			if a.A[0] != 198 || a.A[1] != 18 {
				t.Fatal("public name bypassed fake IP", a)
			}
		} else if (os.Getenv("DPISWITCH_LOCAL_NAME") == "" && a.A != [4]byte{192, 0, 2, 55}) || (a.A[0] == 198 && a.A[1] == 18) {
			t.Fatalf("local name got a fake/wrong IP: %s %+v", name, a)
		}
		t.Logf("%s -> %s", name, net.IP(a.A[:]))
	}
}
