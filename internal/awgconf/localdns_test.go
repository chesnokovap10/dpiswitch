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
		for _, p := range localUnicastPatterns() {
			if p == "*" || p == "+.local" {
				t.Fatalf("multicast name sent to system/DHCP: %s", p)
			}
		}
	}
}
