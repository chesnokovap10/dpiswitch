package ctl

import (
	"os"
	"sync/atomic"
	"testing"
	"time"

	"dpiswitch/internal/paths"
	"dpiswitch/internal/probe"
)

func TestRegressionNetworkSwitch(t *testing.T) {
	s := newScenario(t)
	s.st.put("n", "old.example", &entry{Verdict: probe.Clean, ExpiresAt: time.Now().Add(time.Hour)})
	s.st.put("other", "new.example", &entry{Verdict: probe.Clean, ExpiresAt: time.Now().Add(time.Hour)})
	checkProto = func(d, tunnel probe.Dialer, dom string, port, n int, udp bool, was probe.Verdict) probe.Report {
		s.st.setCurrent("other")
		applyList(s.cfg, s.api, s.st, "other")
		if got := listRules(s.cfg.ListPath); len(got) != 1 || got[0] != "new.example" {
			t.Errorf("switch failed: %v", got)
		}
		return clean("192.0.2.1")
	}
	probeBatch(s.cfg, s.api, s.st, "n", s.w, []string{"probe.example"}, nil)
	if got := listRules(s.cfg.ListPath); len(got) != 1 || got[0] != "new.example" {
		t.Errorf("active network=%s, rules=%v", s.st.current(), got)
	}
}

func TestRegressionAWG2(t *testing.T) {
	s := newScenario(t)
	c := via("new.example", 443, "tcp", "awg2", "Match", "")
	c.Chains = append(c.Chains, Tunnel2SoftGroup, DefaultRouteGroup)
	s.see(c)
	s.script("new.example tcp/443", clean("192.0.2.3"))
	s.cycle()
	if !s.wasProbed("new.example tcp/443") {
		t.Error("new host via default awg2 not checked")
	}
}

func TestRegressionAddressPort(t *testing.T) {
	s := newScenario(t)
	s.script("multi.example tcp/443", clean("192.0.2.1"))
	s.script("multi.example tcp/5228", cleanTCP("192.0.2.2"))
	probeBatch(s.cfg, s.api, s.st, "n", s.w, []string{"multi.example"}, map[string][]endpoint{"multi.example": {{port: 443}, {port: 5228}}})
	if got := s.st.verifiedAddrPorts("n"); got["192.0.2.1"][5228] || !got["192.0.2.2"][5228] {
		t.Errorf("untested address/port allowed: %v", got)
	}
}

func TestRegressionPinnedIP(t *testing.T) {
	s := newScenario(t)
	t.Setenv("ProgramData", t.TempDir())
	if err := paths.EnsureDataDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.User(paths.Tunnel1List), []byte("192.0.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	SyncUserFiles()
	s.cfg.PinnedLists = pinnedLists()
	if !loadPinned(s.cfg.PinnedLists).has("@192.0.2.3") {
		t.Fatal("address not excluded from saved rechecks")
	}
	c := via("", 5228, "tcp", "awg1", "RuleSet", "force-tunnel1-ip")
	c.Metadata.DestinationIP = "192.0.2.3"
	s.script("@192.0.2.3 tcp/5228", cleanTCP("192.0.2.3"))
	s.see(c)
	s.cycle()
	s.see(c)
	s.cycle()
	if s.wasProbed("@192.0.2.3 tcp/5228") {
		t.Error("direct probe for explicitly pinned IP")
	}
}

func TestRegressionSplitSnapshot(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	if err := paths.EnsureDataDir(); err != nil {
		t.Fatal(err)
	}
	s := newScenario(t)
	set := DefaultSettings()
	set.SplitHello = true
	set.QUICFake = false
	if err := SaveSettings(paths.Settings(), set); err != nil {
		t.Fatal(err)
	}
	cfg := set.apply(s.cfg)
	s.st.put("n", "quic.example", &entry{Verdict: probe.CleanSplit, NoTCP: true, ExpiresAt: time.Now().Add(time.Hour)})
	if err := s.st.save(); err != nil {
		t.Fatal(err)
	}
	snap := LoadCachedNet(s.cfg.StatePath, "n")
	if len(snap.Direct) != len(splitNames(cfg, s.st, "n")) || snap.Blocked() != 1 {
		t.Errorf("UI direct=%v, split list=%v", snap.Direct, splitNames(cfg, s.st, "n"))
	}

	set.QUICFake = true
	if err := SaveSettings(paths.Settings(), set); err != nil {
		t.Fatal(err)
	}
	snap = LoadCachedNet(s.cfg.StatePath, "n")
	if len(snap.Direct) != 1 || snap.Blocked() != 0 {
		t.Errorf("settings change not reflected: direct=%v, blocked=%d", snap.Direct, snap.Blocked())
	}
}

func TestLegacyPortsRequireRecheck(t *testing.T) {
	s := newScenario(t)
	now := time.Now()
	s.st.put("n", "old.example", &entry{Verdict: probe.Clean, TestedIP: "192.0.2.1", Endpoints: []string{"tcp/443", "tcp/5228"}, DecidedAt: now, ExpiresAt: now.Add(time.Hour)})
	if err := s.st.save(); err != nil {
		t.Fatal(err)
	}
	st := loadState(s.cfg.StatePath)
	if got := st.verifiedAddrPorts("n"); len(got) != 0 {
		t.Fatalf("ambiguous legacy address: %v", got)
	}
	if got := st.expired("n", time.Hour); len(got) != 1 || got[0] != "old.example" {
		t.Fatalf("recheck missing: %v", got)
	}
}

func TestPinnedRanges(t *testing.T) {
	pins := loadPinned(nil)
	pins.add("192.0.2.0/24")
	pins.add("IP-CIDR6,2001:db8:40::/48,no-resolve")
	if !pins.has("@192.0.2.3") || !pins.has("@2001:db8:40::2") || pins.has("@192.0.3.1") {
		t.Fatal("pinned ranges do not match addresses")
	}
}

func TestSplitCombinations(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	if err := paths.EnsureDataDir(); err != nil {
		t.Fatal(err)
	}
	s := newScenario(t)
	for _, noTCP := range []bool{false, true} {
		s.st.put("n", "split.example", &entry{Verdict: probe.CleanSplit, NoTCP: noTCP, ExpiresAt: time.Now().Add(time.Hour)})
		if err := s.st.save(); err != nil {
			t.Fatal(err)
		}
		for _, split := range []bool{false, true} {
			for _, fake := range []bool{false, true} {
				set := DefaultSettings()
				set.SplitHello, set.QUICFake = split, fake
				if err := SaveSettings(paths.Settings(), set); err != nil {
					t.Fatal(err)
				}
				active := split && (!noTCP || fake)
				live := splitNames(set.apply(s.cfg), s.st, "n")
				snap := LoadNet(s.cfg.StatePath, "n")
				if (len(live) == 1) != active || (len(snap.Direct) == 1) != active || snap.Blocked() != 1-len(live) {
					t.Fatalf("split=%t, fake=%t, noTCP=%t: live=%v direct=%v blocked=%d", split, fake, noTCP, live, snap.Direct, snap.Blocked())
				}
			}
		}
	}
}

func TestQuickCheckDropsStaleNetwork(t *testing.T) {
	s := newScenario(t)
	old := quickDead
	t.Cleanup(func() { quickDead = old })
	quickDead = func(_, _, _ probe.Dialer, _ string, _ time.Duration) (string, bool) {
		s.st.setCurrent("other")
		return "192.0.2.1", true
	}
	quickCheck(s.cfg, s.api, s.st, "n", "old.example", probe.Dialer{}, probe.Dialer{}, probe.Dialer{})
	if len(s.st.quick["n"]) != 0 {
		t.Fatal("quick-check wrote a stale refusal")
	}
}

func TestOldSettingsCannotPublish(t *testing.T) {
	s := newScenario(t)
	s.cfg.gen = new(atomic.Int64)
	s.cfg.gen.Add(1)
	s.st.put("n", "old.example", &entry{Verdict: probe.Clean, ExpiresAt: time.Now().Add(time.Hour)})
	applyList(s.cfg, s.api, s.st, "n")
	if got := listRules(s.cfg.ListPath); len(got) != 0 {
		t.Errorf("old generation published %v", got)
	}
}
