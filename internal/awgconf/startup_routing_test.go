//go:build routing

package awgconf

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"dpiswitch/internal/ctl"
	"dpiswitch/internal/paths"
)

func TestRegressionStartup(t *testing.T) {
	setupRouting(t, ctl.ModeOn, "both on")
	_, err := ctl.UpdateSettings(paths.Settings(), func(s *ctl.Settings) error { s.SetMode(ctl.ModeTunnel); return nil })
	if err != nil {
		t.Fatal(err)
	}
	stale := []string{paths.VerifiedAddr(), paths.VerifiedSplitNoQUIC(), paths.VerifiedSplitNoTCP(),
		paths.Inherit(), paths.InheritIP(), paths.Hold(), paths.Refuse(), paths.FamilyDirect(), paths.FamilyTunnel(),
		paths.ObserveAll(), paths.ObserveSplit()}
	for _, path := range stale {
		if err := os.WriteFile(path, []byte("stale.example\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	conf, err := ParseFile(paths.SourceConf())
	if err != nil {
		t.Fatal(err)
	}
	out, err := conf.Render()
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureLists(); err != nil {
		t.Fatal(err)
	}
	for _, path := range stale {
		if b, err := os.ReadFile(path); err != nil || strings.Contains(string(b), "stale.example") {
			t.Errorf("provider not cleared: %s (%v)", path, err)
		}
	}
	c := parseSimCore(t, out)
	for host, want := range map[string]string{hostClean: "REJECT", hostSplit: "REJECT", hostDirect: "DIRECT"} {
		if got, why := c.route(host, nil); got != want {
			t.Errorf("tunnel-only startup %s: %s via %s, want %s", host, got, why, want)
		}
	}
}

func TestRegressionV6(t *testing.T) {
	setupRouting(t, ctl.ModeTunnel, "both on")
	_, err := ctl.UpdateSettings(paths.Settings(), func(s *ctl.Settings) error { s.TunnelDNS = []string{"2001:db8:40::1"}; s.Awg1On = false; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(paths.User(paths.BlockList), []byte("2001:db8:40::1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctl.SyncUserFiles()
	conf, err := ParseFile(paths.SourceConf())
	if err != nil {
		t.Fatal(err)
	}
	out, err := conf.Render()
	if err != nil {
		t.Fatal(err)
	}
	c := parseSimCore(t, out)
	_, afterBlock, ok := strings.Cut(out, "RULE-SET,force-block-ip,REJECT,no-resolve")
	members := c.groups[ctl.RouteAwg1Group].members
	if !ok || !strings.Contains(afterBlock, "2001:db8:40::1/128,"+ctl.RouteAwg1Group+",no-resolve") || len(members) == 0 || members[0] != "REJECT" {
		t.Errorf("inside IPv6 rule must follow user block and select REJECT: %v", members)
	}
}

func TestRegressionCoreStartup(t *testing.T) {
	if testing.Short() {
		t.Skip("runs mihomo")
	}
	setupRouting(t, ctl.ModeOn, "none")
	_, err := ctl.UpdateSettings(paths.Settings(), func(s *ctl.Settings) error { s.SetMode(ctl.ModeTunnel); return nil })
	if err != nil {
		t.Fatal(err)
	}
	out, err := RenderNoFirst()
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureLists(); err != nil {
		t.Fatal(err)
	}
	out, _ = localCoreHealth(t, out)
	out += "\nhosts:\n  'c.example': 192.0.2.19\n"
	socks, api := freePort(t), freePort(t)
	ls := fmt.Sprintf("listeners:\n  - name: in-rules\n    type: socks\n    listen: 127.0.0.1\n    port: %d\n", socks)
	ctrl, log := startCore(t, coreBinary(t), coreSafe(t, out, ls, api, freePort(t)), api)
	socksDialHost(t, socks, hostClean, 80)
	rule, target := routedBy(t, log, hostClean)
	got, chain := ctrl.resolve(target)
	if got != "REJECT" {
		t.Errorf("mode=tunnel, before controller starts: %s via %s", rule, chain)
	}
}

func TestTunnelOnlyFailsOnUnwritableList(t *testing.T) {
	setupRouting(t, ctl.ModeTunnel, "none")
	path := paths.InheritIP()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := EnsureLists(); err == nil {
		t.Fatal("unwritable detector list did not prevent startup")
	}
}
