package awgconf

import (
	"strings"
	"testing"

	"dpiswitch/internal/ctl"
	"dpiswitch/internal/paths"
)

func TestLocalNamePolicy(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	if err := paths.EnsureDataDir(); err != nil {
		t.Fatal(err)
	}
	c, err := Parse("[Interface]\nPrivateKey = k\nAddress = 10.8.1.3/32\n[Peer]\nPublicKey = p\nEndpoint = 198.51.100.7:51820\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, cache := range []bool{false, true} {
		if _, err := ctl.UpdateSettings(paths.Settings(), func(s *ctl.Settings) error { s.DNSCache = cache; s.NRPT = true; return nil }); err != nil {
			t.Fatal(err)
		}
		out, err := c.Render()
		if err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{"    - '*'\n", "    '*,+.local':\n      - 'udp://127.0.0.1:1055'\n", "  - DOMAIN-REGEX,^[^.]+$,DIRECT\n", "  - DOMAIN-SUFFIX,local,DIRECT\n"} {
			if !strings.Contains(out, expected) {
				t.Fatalf("cache=%v: missing %q", cache, expected)
			}
		}
		for _, p := range localUnicastPatterns(localSuffixes) {
			if p == "*" || p == "+.local" {
				t.Fatalf("multicast name sent to system/DHCP: %s", p)
			}
		}
	}
}

func TestAdapterSuffixPolicy(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	if err := paths.EnsureDataDir(); err != nil {
		t.Fatal(err)
	}
	extra := LocalExtras([]string{"IGD_Rostelecom.", "igd_rostelecom", "com", "example.com", "co.uk", "ru", "local", "a.local", "lan", "a..b", "bad,DIRECT", "foo\nbar", "*", "127.0.0.1", ""})
	if len(extra) != 1 || extra[0] != "igd_rostelecom" {
		t.Fatal(extra)
	}
	out, err := render(nil, extra...)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"    - '+.igd_rostelecom'\n", ",+.igd_rostelecom,", "  - DOMAIN-SUFFIX,igd_rostelecom,DIRECT\n"} {
		if !strings.Contains(out, part) {
			t.Errorf("missing %q", part)
		}
	}
	out, err = render(nil)
	if err != nil || strings.Contains(out, "igd_rostelecom") {
		t.Fatal("suffix persisted", err)
	}
}
