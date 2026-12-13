package ctl

import (
	"os"
	"sort"

	"context"
	"dpiswitch/internal/probe"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"dpiswitch/internal/paths"
)

// DirectListener: the core's listener that goes direct, past the rules --
// the detector's direct path, and the DNS cache's to its servers (see
// awgconf)
const DirectListener = "127.0.0.1:7892"

// noFirstTunnel: no first tunnel's config is loaded, see Config.alone
var noFirstTunnel = func() bool {
	_, err := os.Stat(paths.SourceConf())
	return err != nil
}

// aloneNote: why probes run with no tunnel to measure against
const aloneNote = "no first tunnel's config loaded: only the ClientHello cut is checked, direct against direct"

// SplitProvider: the names that go direct with the ClientHello cut -- the
// rule-provider and, in awgconf, its rules
const SplitProvider = "direct-split-verified"

// NoQUICProvider: the cut's names whose QUIC is refused -- the rule-provider
// and, in awgconf, its rule
const NoQUICProvider = "direct-split-noquic"

// QUICOffProvider: matches UDP while the QUIC decoy is switched off. The
// cut's outbound always sends the decoy, and the names the cut's way lends
// -- a family going direct, inheritance -- are no list of names the decoy's
// switch could refuse QUIC to: on 09.10, the decoy off, googlevideo hosts
// went direct over QUIC behind the decoy all the same
const QUICOffProvider = "quic-decoy-off"

// NoTCPProvider: the cut's names going direct over QUIC alone -- the
// rule-provider that refuses their TCP on 443
const NoTCPProvider = "direct-split-notcp"

// SplitOutbound: the core's direct outbound that cuts the ClientHello
const SplitOutbound = "direct-split"

// SavedNetwork: the network the controller last worked in, as its state
// file keeps it; "" for none
func SavedNetwork(statePath string) string { return loadState(statePath).Current }

// Defaults: default settings derived from the data directory.
func Defaults() Config {
	return Config{
		DirectAddr:       DirectListener,
		TunnelAddr:       "127.0.0.1:7891", // listener bound directly to awg1
		Tunnel2Addr:      "127.0.0.1:7893", // bound to awg2: the DNS test of the settings
		APIAddr:          "127.0.0.1:9090",
		CfgPath:          paths.Config(),
		ProxyName:        "awg1",
		Provider:         "direct-verified",
		ListPath:         paths.Verified(),
		AddrProvider:     "direct-verified-addr",
		AddrListPath:     paths.VerifiedAddr(),
		SplitProvider:    SplitProvider,
		SplitListPath:    paths.VerifiedSplit(),
		NoQUICProvider:   NoQUICProvider,
		NoQUICListPath:   paths.VerifiedSplitNoQUIC(),
		QUICOffPath:      paths.QUICDecoyOff(),
		NoTCPProvider:    NoTCPProvider,
		NoTCPListPath:    paths.VerifiedSplitNoTCP(),
		InheritPath:      paths.Inherit(),
		InheritIPPath:    paths.InheritIP(),
		HoldPath:         paths.Hold(),
		RefusePath:       paths.Refuse(),
		FamilyDirectPath: paths.FamilyDirect(),
		FamilyTunnelPath: paths.FamilyTunnel(),
		SplitAddr:        "127.0.0.1:7894", // goes out through direct-split
		StatePath:        paths.State(),
		JSONLPath:        paths.Reports(),
		// a cycle every 10 s, 8 at once: a name not checked yet goes the
		// default way until it is -- in a minute it was not checked at all
		Interval:      10 * time.Second,
		WatchInterval: time.Second,
		TTL:           7 * 24 * time.Hour,
		FailTTL:       time.Hour,
		MaxBackoff:    24 * time.Hour,
		Idle:          idleTerm,
		SettingsPath:  paths.Settings(),
		Families:      true,
		DirectDNS:     DefaultSettings().apply(Config{}).DirectDNS,
		Timeout:       8 * time.Second,
		Attempts:      3,
		Workers:       8,
		PerCycle:      20,
		Apply:         false,
		// cloudflare-ech.com is the outer name of every Cloudflare site a
		// browser reaches with Encrypted Client Hello: the sniffer sees only
		// it. The probe sends a plain ClientHello, so its verdict would be
		// about other traffic than the one it routes -- and while it was
		// CLEAN, every ECH connection to Cloudflare went direct.
		//
		// gvt2.com, gvt3.com: where Chrome reports its network errors to and
		// measures against (beacons.gcp.gvt2.com, e2cNN.gcp.gvt2.com), no
		// page of anyone's. The e2c servers answer one time in two on every
		// path, a new name each time: 10-12.10 they took 334 checks of 931
		// for some 250 connections, and went into the tunnel for an hour and
		// back 13 times. Unchecked they go the default way.
		SkipSuffix:  []string{"in-addr.arpa", "local", "lan", "cloudflare-ech.com", "gvt2.com", "gvt3.com"},
		PinnedLists: pinnedLists(),
		ResetPath:   paths.ResetRequests(),
		ForgetPath:  paths.ForgetRequests(),
	}
}

// pinnedLists: the rule-provider files routing names above the detector --
// the forbidden ones too: a probe would reach them past the rules. The
// presets' file holds the ones switched on only.
func pinnedLists() []string {
	files := []string{paths.EnabledPresets(), paths.Presets()}
	for _, list := range paths.UserLists {
		if list != paths.DirectList {
			files = append(files, paths.Data(list), paths.Data(paths.IPList(list)))
		}
	}
	return files
}

// Run loops until the context is cancelled. It is the single
// implementation of the controller logic.
func Run(ctx context.Context, cfg Config) {
	secret := secretFromConfig(cfg.CfgPath)
	if secret == "" {
		log.Printf("warning: secret not found in %s, calling the API without auth", cfg.CfgPath)
	}
	a := newAPI(cfg.APIAddr, secret)
	// the controller asks for as long as the service runs: a config
	// written anew meanwhile has a secret of its own
	a.cfgPath = cfg.CfgPath
	cfg.autoOff = new(atomic.Bool)
	cfg.mode = new(atomic.Value)
	cfg.cut = new(atomic.Value)
	cfg.gen = new(atomic.Int64)
	cfg.stop = ctx.Done()
	if cfg.InheritPath != "" {
		cfg.book = loadASNBook(paths.ASNBook())
		cfg.cdns = loadCDNBook(paths.CDNBook())
	}
	st := loadState(cfg.StatePath)
	netID := resolveNetwork(cfg, st)
	// No network yet -- a start before Wi-Fi is up. Nothing is filed or
	// applied under it: the first cycle and the list used to go by an empty
	// memory called "unknown", and what it filed there was applied at a
	// later start on whatever network that was. The main loop takes the
	// network up at the first tick that finds one.
	offline := netID == noNetwork
	if offline {
		// The last saved network is not necessarily the one we will join.
		// Do not publish it when processing queued edits or settings.
		st.setCurrent("")
	} else {
		st.setCurrent(netID)
		_ = st.save()
		cfg.network(netID)
	}

	// the user's settings file overrides the service values; if it is missing,
	// whatever was passed at start stays
	set, haveSet := readSettings(cfg)
	if haveSet {
		cfg = set.apply(cfg)
	}

	// a reset asked for while the controller was not running is taken now,
	// before the verdicts it drops are applied: the list used to be written
	// from them first
	takeReset(cfg, a, st)
	takeForget(cfg, a, st)

	mode := "APPLY"
	switch cfg.modeNow() {
	case ModeObserve:
		mode = "OBSERVE (everything direct but the forbidden and the tunnel lists)"
	case ModeTunnel:
		mode = "TUNNEL ONLY (everything goes through the tunnels)"
	}
	if !haveSet && !cfg.Apply {
		mode = "OBSERVE (nothing is changed)"
	}
	log.Printf("network %s | mode: %s | clean TTL %s, blocked TTL %s", netID, mode, cfg.TTL, cfg.FailTTL)
	if n := len(st.verified(netID)); n > 0 {
		log.Printf("memory already holds %d direct domains for this network", n)
	}

	// sync the file with memory RIGHT AWAY, without waiting for a verdict change.
	// otherwise the list and the state diverge after a migration, a manual edit
	// or a panic reset -- and accumulated verdicts are simply not applied
	if cfg.Apply {
		if !offline {
			applyList(cfg, a, st, netID)
		}
	} else if haveSet {
		// disabled by the user: the list from the previous run must not
		// keep sending sites direct
		disableAuto(cfg, a, st, set.Mode() != ModeObserve)
	}

	w := newWatcher(ctx, cfg, a)
	// and the connections the core logs as it makes them, see CoreLogLine
	feed.Store(&logFeed{w: w, cfg: cfg})
	defer feed.Store(nil)
	// the config as the main loop has it now, for the goroutine that takes
	// the requests from the UI: a copy of its own went stale with the first
	// settings changed
	var now atomic.Pointer[Config]
	keep := func(c Config) { now.Store(&c) }
	keep(cfg)
	go watchReset(ctx, func() Config { return *now.Load() }, a, st)

	wake := make(chan struct{}, 1)
	go watchSettings(ctx, cfg, a, st, set, haveSet, wake)
	go watchLocal(ctx)
	settingsChanged := func() {
		ns, ok := readSettings(cfg)
		if !ok || haveSet && ns.Equal(set) {
			return
		}
		if coreChanged(ns, set, haveSet) && cfg.OnCoreChange != nil {
			log.Printf("core settings changed (DNS: direct %v, awg1 %v, awg2 %v; IPv6 %v; DNS cache %v) -- restarting the core",
				ns.DirectDNS, ns.TunnelDNS, ns.TunnelDNS2, ns.IPv6, ns.DNSCache)
			cfg.OnCoreChange()
		}
		cfg = onSettingsChanged(cfg, ns, a, st, netID)
		keep(cfg)
		set, haveSet = ns, true
	}

	t := time.NewTicker(cfg.Interval)
	defer t.Stop()
	g := &gate{interval: cfg.Interval}
	health := func() (bool, string, error) {
		// with no first tunnel there is no path to measure direct against:
		// only the ClientHello cut is checked then, if switched on
		if noFirstTunnel() {
			if cfg.Split {
				return true, aloneNote, nil
			}
			return false, "no first tunnel's config loaded: the detector measures against awg1 only", nil
		}
		return a.tunnelHealth(cfg.ProxyName)
	}
	// whether the gate let the last tick probe: the fast lane probes only
	// then, see fastLane
	var allowed atomic.Bool
	go fastLane(ctx, func() Config { return *now.Load() }, a, st, &allowed, w)
	if !offline && g.allow(time.Now().Round(0), health) {
		allowed.Store(true)
		cfg.alone = noFirstTunnel()
		cycle(cfg, a, st, netID, w)
	}
	// a tick: the settings, the network, then a cycle. The public address
	// seen to change runs it at once (netWake): it was found mid-cycle and
	// the new network waited up to a tick for the loop
	// idle: a tick with no cycle takes what the watcher gathered all the
	// same, see watcher.idle
	idle := func() {
		live, bare := w.idle()
		if netID != noNetwork {
			st.touch(netID, live)
			st.touchIPs(netID, bare)
		}
	}
	tick := func() {
		settingsChanged()
		// the network may have changed -- another network's verdicts do not apply
		id := resolveNetwork(cfg, st)
		if id == noNetwork {
			// no gateway: Wi-Fi reconnecting, sleep, cable out. This is not
			// a new network -- switching to an empty memory used to send every
			// site into the tunnel for the duration of a one-minute Wi-Fi blip.
			// Keep the current memory and skip probing: without a network
			// every probe would fail anyway.
			if !offline {
				log.Printf("no network, keeping memory of %s and pausing probes", netID)
				offline = true
			}
			allowed.Store(false)
			idle()
			return
		}
		if offline {
			log.Printf("network is back")
			offline = false
		}
		if id != netID {
			log.Printf("network changed: %s -> %s, switching memory", netID, id)
			netID = id
			st.setCurrent(id)
			_ = st.save()
			cfg.network(id)
			applyList(cfg, a, st, netID)
			if n := closeOnNetworkChange(cfg, a); n > 0 {
				log.Printf("network changed: %d open connections routed by the detector's lists closed", n)
			}
		}
		if !g.allow(time.Now().Round(0), health) {
			allowed.Store(false)
			idle()
			// the list still follows memory: verdicts expire all the same
			syncList(cfg, a, st, netID, false)
			return
		}
		allowed.Store(true)
		cfg.alone = noFirstTunnel()
		cycle(cfg, a, st, netID, w)
	}
	for {
		select {
		case <-wake:
			// a change the watcher saw: applied now, not at the next tick
			settingsChanged()
		case <-t.C:
			tick()
		case <-netWake:
			tick()
		case <-ctx.Done():
			log.Println("controller stopped")
			_ = st.save()
			return
		}
	}
}

// Snapshot: a summary for the UI, of one network's verdicts.
type Snapshot struct {
	NetworkID string `json:"network_id"` // the network this is of
	// Current: the network the controller works in; Nets: every network
	// memory keeps, the verdicts page shows any of them
	Current  string         `json:"current"`
	Nets     []NetCount     `json:"nets"`
	Counts   map[string]int `json:"counts"`
	Direct   []string       `json:"direct"`
	Details  []DirectEntry  `json:"details"`
	Families []family       `json:"families"`
	// everything that does NOT go direct: blocked, slower, unverified
	Others []DirectEntry `json:"others"`
}

// Blocked: the names the direct path was found tampered with -- cut at any
// stage, a spoofed certificate, a changed answer. The UI's status card and
// its "Blocked" tab, and the tray, all count by this: the card counted
// BLOCKED_TLS alone, the tray three kinds, the tab five -- 31, 35 and 38.
func (s Snapshot) Blocked() int {
	n := 0
	for v, c := range s.Counts {
		if probe.Verdict(v) != probe.CleanSplit && BlockedVerdict(probe.Verdict(v)) {
			n += c
		}
	}
	for _, e := range s.Others {
		if probe.Verdict(e.Verdict) == probe.CleanSplit {
			n++
		}
	}
	return n
}

// BlockedVerdict classifies entries outside the active direct list.
func BlockedVerdict(v probe.Verdict) bool {
	switch v {
	case probe.BlockedTCP, probe.BlockedTLS, probe.BlockedDPI, probe.BlockedQUIC, probe.MITM, probe.ContentDiff, probe.CleanSplit:
		return true
	}
	return false
}

// DirectEntry: a row of the verdict tables in the UI
type DirectEntry struct {
	Domain    string    `json:"domain"`
	DecidedAt time.Time `json:"decided_at"`
	ExpiresAt time.Time `json:"expires_at"`
	TestedIP  string    `json:"tested_ip"`
	Reason    string    `json:"reason"`
	Verdict   string    `json:"verdict,omitempty"`
	// Idle: the term is over and nothing has gone to the name for the idle
	// term -- it is checked again when something does (see state.expired).
	// The UI said "due now" for days.
	Idle bool `json:"idle,omitempty"`
	// NoQUIC: going direct with the cut, its QUIC refused, see entry.NoQUIC
	NoQUIC bool `json:"no_quic,omitempty"`
	// NoTCP: going direct with the cut over QUIC alone, see entry.NoTCP
	NoTCP bool `json:"no_tcp,omitempty"`
}

// idleTerm: Config.Idle as the service runs it
const idleTerm = 24 * time.Hour

func directEntry(dom string, e *entry, now time.Time) DirectEntry {
	return DirectEntry{dom, e.DecidedAt, e.ExpiresAt, e.TestedIP, e.Reason, string(e.Verdict),
		now.After(e.ExpiresAt) && !e.lastSeen().After(now.Add(-idleTerm)), e.NoQUIC, e.NoTCP}
}

// NetCount: a network memory keeps, and how many verdicts it holds there
type NetCount struct {
	ID    string `json:"id"`
	Names int    `json:"names"`
}

// Load: the current network's verdicts.
func Load(statePath string) Snapshot { return LoadNet(statePath, "") }

// LoadNet: the verdicts of the network id, "" for the current one.
func LoadNet(statePath, id string) Snapshot {
	st := loadState(statePath)
	cur := st.Current
	if cur == "" {
		cur = networkID()
	}
	if id == "" {
		id = cur
	}
	s := Snapshot{NetworkID: id, Current: cur, Counts: map[string]int{}}
	st.mu.Lock()
	for n, m := range st.Networks {
		s.Nets = append(s.Nets, NetCount{n, len(m)})
	}
	for _, e := range st.Networks[id] {
		s.Counts[string(e.Verdict)]++
	}
	st.mu.Unlock()
	// the current one first, then by how much is known of them
	sort.Slice(s.Nets, func(i, j int) bool {
		a, b := s.Nets[i], s.Nets[j]
		if (a.ID == cur) != (b.ID == cur) {
			return a.ID == cur
		}
		if a.Names != b.Names {
			return a.Names > b.Names
		}
		return a.ID < b.ID
	})
	// names, and bare addresses with a CLEAN of their own: both go direct,
	// and the counts already held the addresses the list left out
	s.Direct = append(st.verified(id), st.cleanAddrs(id)...)
	set := LoadSettings(paths.Settings())
	// with the cut on, its names go direct too; off, they go through the
	// tunnel and are listed with the blocked
	cut := cutState{set.SplitHello, set.QUICFake}
	if cut.split {
		s.Direct = append(s.Direct, st.verifiedSplit(id, cut)...)
		sort.Strings(s.Direct)
	}
	if set.Families {
		s.Families = st.families(id)
	}
	now := time.Now()
	for _, d := range s.Direct {
		if e, ok := st.get(id, d); ok {
			s.Details = append(s.Details, directEntry(d, e, now))
		}
	}
	st.mu.Lock()
	for dom, e := range st.Networks[id] {
		if e.Verdict != probe.Clean && !cut.allowsSplit(e) {
			s.Others = append(s.Others, directEntry(dom, e, now))
		}
	}
	st.mu.Unlock()
	sort.Slice(s.Others, func(i, j int) bool { return s.Others[i].Domain < s.Others[j].Domain })
	return s
}

// snapCache: see LoadCached
var snapCache struct {
	sync.Mutex
	path        string
	mod         time.Time
	settingsMod time.Time
	size        int64
	// by the network asked for, "" the current one
	snaps map[string]cachedSnap
}

type cachedSnap struct {
	at   time.Time
	snap Snapshot
}

// LoadCached: Load for the readers that poll the same file -- the tray every
// ten seconds, the UI every five and twice over. The state is a few hundred
// KB and took 2.2 ms to parse each time. It is parsed again when the file
// changes, or after a minute: the direct count follows the clock too, as
// verdicts expire. The snapshot is shared: callers must not change it.
func LoadCached(path string) Snapshot { return LoadCachedNet(path, "") }

// LoadCachedNet: LoadNet as LoadCached is Load. The verdicts page may show
// another network while the header counts the current one: each is kept.
func LoadCachedNet(path, id string) Snapshot {
	fi, err := os.Stat(path)
	var settingsMod time.Time
	if settings, err := os.Stat(paths.Settings()); err == nil {
		settingsMod = settings.ModTime()
	}
	c := &snapCache
	c.Lock()
	defer c.Unlock()
	// the names asked for come from a page's address: a few are kept
	if err != nil || !settingsMod.Equal(c.settingsMod) || c.path != path || !fi.ModTime().Equal(c.mod) || fi.Size() != c.size || len(c.snaps) >= 8 {
		c.settingsMod = settingsMod
		c.snaps, c.path, c.mod, c.size = map[string]cachedSnap{}, path, time.Time{}, 0
		if err == nil {
			c.mod, c.size = fi.ModTime(), fi.Size()
		}
	}
	if s, ok := c.snaps[id]; ok && time.Since(s.at) < time.Minute {
		return s.snap
	}
	s := LoadNet(path, id)
	c.snaps[id] = cachedSnap{time.Now(), s}
	return s
}

// coreChanged: whether new settings need a core restart. The core runs on
// what its config was built from -- while there was no settings file, the
// defaults. The first save used to restart nothing, and the core kept the
// default resolvers while the prober asked the new ones: other CDN nodes.
// The defaults as a missing file is read: the second tunnel on with a .conf
// loaded for it (see oldSecond).
func coreChanged(ns, set Settings, haveSet bool) bool {
	if !haveSet {
		set = DefaultSettings()
	}
	return !ns.SameCore(set)
}

func readSettings(cfg Config) (Settings, bool) {
	if cfg.SettingsPath == "" {
		return Settings{}, false
	}
	if _, err := os.Stat(cfg.SettingsPath); err != nil {
		return Settings{}, false
	}
	return LoadSettings(cfg.SettingsPath), true
}

// onSettingsChanged applies new settings to verdicts already made,
// not only to future ones: if the TTL was shortened there is no need to wait out the old one
func onSettingsChanged(cfg Config, s Settings, a *api, st *state, netID string) Config {
	was, old := cfg.Apply, cfg
	cfg = s.apply(cfg)
	log.Printf("settings: auto-switch %s, direct TTL %s, blocked TTL %s, cap %s, compare latency %v, tolerance +%d%%, attempts %d, ClientHello cut %v, QUIC decoy %v",
		s.Mode(), cfg.TTL, cfg.FailTTL, cfg.MaxBackoff, s.CompareLatency, s.SlowPct, cfg.Attempts, cfg.Split, cfg.QUICFake)

	// Terms follow the setting they come from, and only when it changed.
	// The other verdicts' terms were left as they were -- a blocked re-check
	// shortened to 5 minutes still waited out the old hour -- and every
	// save, whatever it changed, reset the CLEAN ones, a CLEAN measured
	// slower once among them (see entry.SlowOnce).
	failChanged := cfg.FailTTL != old.FailTTL || cfg.MaxBackoff != old.MaxBackoff
	compareOff := old.CompareLatency && !cfg.CompareLatency
	// the cut switched on: the names blocked by their hello are tried with
	// it now, not when their re-check comes -- a day away for some
	splitOn := cfg.Split && !old.Split
	// the QUIC decoy switched on, the cut on: the names whose QUIC was
	// blocked are tried through it now
	quicOn := cfg.Split && cfg.QUICFake && !(old.Split && old.QUICFake)
	now := time.Now()
	// a new generation: a check made by the old settings is not filed after
	// the terms below are moved -- under listMu, as a check is filed
	listMu.Lock()
	if cfg.gen != nil {
		cfg.genAt = cfg.gen.Add(1)
	}
	st.mu.Lock()
	for _, m := range st.Networks {
		for _, e := range m {
			switch {
			case compareOff && e.Verdict == probe.Slower:
				// SLOWER says the paths otherwise worked. Re-check it now under
				// the new policy instead of leaving it in the tunnel until its
				// old backoff expires.
				e.ExpiresAt = now
			case compareOff && e.SlowOnce:
				// A clean name kept after one slow measurement no longer needs
				// the early confirmation scheduled for that measurement.
				e.SlowOnce = false
				e.ExpiresAt = now.Add(cfg.TTL)
			case splitOn && (e.Verdict == probe.BlockedTLS || e.Verdict == probe.BlockedDPI || e.Verdict == probe.BlockedTCP):
				e.ExpiresAt = now
			case quicOn && (e.Verdict == probe.BlockedQUIC || e.Verdict == probe.BlockedDPI || e.Verdict == probe.CleanSplit && e.NoQUIC):
				e.ExpiresAt = now
			case goesDirect(e.Verdict):
				if cfg.TTL != old.TTL && !e.SlowOnce {
					e.ExpiresAt = e.DecidedAt.Add(cfg.TTL)
				}
			case failChanged:
				e.ExpiresAt = e.DecidedAt.Add(failTerm(cfg, e.Streak, e.Reverts))
			}
		}
	}
	st.mu.Unlock()
	listMu.Unlock()
	if err := st.save(); err != nil {
		log.Printf("state not saved: %v", err)
	}

	switch {
	case was && !cfg.Apply:
		// disabled -- the detector's lists are emptied at once, not when
		// verdicts expire; memory is kept. Usually the watcher has done it.
		disableAuto(cfg, a, st, s.Mode() != ModeObserve)
	default:
		if cfg.Apply {
			enableAuto(cfg)
		}
		// started offline, there is no memory to write the list from yet:
		// the main loop writes it once it finds the network
		if netID != noNetwork {
			applyList(cfg, a, st, netID)
		}
		if splitOn && netID != noNetwork {
			n := closeVerifiedSplit(a, splitNames(cfg, st, netID))
			log.Printf("the ClientHello cut switched on: %d verified connections moved", n)
		}
		// the cut switched off: its list is empty now, and what it sent
		// direct goes through the tunnel once it opens again
		// By the outbound, not the rule: a family going direct and
		// inheritance lent the cut's way too, and theirs stayed open on it
		if old.Split && !cfg.Split {
			n := closeOnCut(a, "")
			log.Printf("the ClientHello cut switched off: %d open connections it carried closed", n)
		}
		// families switched off, the cut on: their lists are empty now, and
		// what they routed opens again by the names' own verdicts
		if old.Families && !cfg.Families && cfg.Split && old.Split {
			n := closeFamilies(a)
			log.Printf("families switched off: %d open connections they routed closed", n)
		}
		// the decoy switched off, the cut on: QUIC it carried opens again
		// refused, or plain in observe only; switched on there, the plain
		// QUIC opens again behind the decoy
		if cfg.Split && old.Split && old.QUICFake && !cfg.QUICFake {
			if s.Mode() == ModeObserve {
				listMu.Lock()
				syncUserFiles(a)
				listMu.Unlock()
			}
			// by the outbound, not the rule: a family going direct and
			// inheritance lend the cut's way too
			n := closeUDPOnCut(a)
			log.Printf("the QUIC decoy switched off: %d QUIC connections it carried closed", n)
		} else if cfg.Split && old.Split && !old.QUICFake && cfg.QUICFake && s.Mode() == ModeObserve {
			listMu.Lock()
			syncUserFiles(a)
			listMu.Unlock()
			n := closeByProviderNet(a, ObserveProvider, "udp")
			log.Printf("observe only, the QUIC decoy on: %d QUIC connections moved", n)
		}
	}
	return cfg
}
