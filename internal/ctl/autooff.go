package ctl

import (
	"context"
	"log"
	"net/netip"
	"slices"
	"strings"
	"time"

	"dpiswitch/internal/paths"
	"dpiswitch/internal/probe"
)

// Turning auto-switch off takes effect within a second. The main loop reads
// the settings once a minute, and not at all while a cycle's probes run --
// and even once it emptied the lists, the connections already open kept
// going direct: the core routes a connection once, when it opens. A browser
// holds its connections for minutes, so the sites looked as if the setting
// had not taken, until a service restart cut everything.

// autoOff: auto-switch has been turned off, and the lists emptied. Shared by
// every copy of the Config (a nil one is never off): a cycle started before
// holds Apply true, and its sync must not write the rules back.
func (cfg Config) off() bool { return cfg.autoOff != nil && cfg.autoOff.Load() }

// modeNow: the auto-switch mode chosen, see Settings.Mode; shared the same
// way. A Config without it (the tests') is on.
func (cfg Config) modeNow() string {
	if cfg.mode != nil {
		if m, ok := cfg.mode.Load().(string); ok {
			return m
		}
	}
	return ModeOn
}

// cutState: the ClientHello cut and the QUIC decoy, switched on or off
type cutState struct{ split, quicFake bool }

// A QUIC-only verdict is usable only with the QUIC decoy enabled.
func (c cutState) allowsSplit(e *entry) bool {
	return c.split && e.Verdict == probe.CleanSplit && (!e.NoTCP || c.quicFake)
}

// cutNow: the cut and the decoy as the user switched them now, not as the
// copy of the settings a cycle started with. A cycle begun with the cut on
// wrote its list after it was switched off -- 28 names cut again for
// seconds, and music.youtube.com opened on the cut's way and stayed (09.10).
func (cfg Config) cutNow() cutState {
	if cfg.cut != nil {
		if c, ok := cfg.cut.Load().(cutState); ok {
			return c
		}
	}
	return cutState{cfg.Split, cfg.QUICFake}
}

func (cfg Config) setCut(c cutState) {
	if cfg.cut != nil {
		cfg.cut.Store(c)
	}
}

func (cfg Config) setMode(m string) {
	if cfg.mode != nil {
		cfg.mode.Store(m)
	}
}

// disableAuto empties the detector's direct lists and closes the
// connections they sent direct -- unless observe only is what it was turned
// off for: everything goes direct then, and those connections with it. The
// ClientHello cut's list is the mode's, see splitNames: observe only keeps
// it. Once: a second call finds it done.
func disableAuto(cfg Config, a *api, st *state, closeDirect bool) {
	listMu.Lock()
	if cfg.autoOff != nil && !cfg.autoOff.CompareAndSwap(false, true) {
		listMu.Unlock()
		return
	}
	b := "# auto-switch disabled -- everything goes through the tunnel\n"
	var err error
	// observe only with the cut on keeps them: see directLists
	if !directLists(cfg) {
		err = replaceList(a, cfg.ListPath, cfg.Provider, b)
		if err == nil && cfg.AddrListPath != "" {
			err = replaceList(a, cfg.AddrListPath, cfg.AddrProvider, b)
		}
	}
	if err == nil && cfg.SplitListPath != "" {
		err = writeSplit(cfg, a, st, st.current(), splitNames(cfg, st, st.current()), true)
	}
	// inheritance is On's alone: emptied here whatever the mode turned to
	if err == nil {
		err = writeInherit(cfg, a, st, st.current(), nil, true)
	}
	if err != nil && cfg.autoOff != nil {
		// the next look tries again
		cfg.autoOff.Store(false)
	}
	listMu.Unlock()
	if err != nil {
		log.Print(err)
		return
	}
	if !closeDirect {
		// observe only: with the cut on the lists stay (see directLists)
		switch {
		case cfg.modeNow() == ModeTunnel:
			log.Printf("tunnel only: the detector's lists emptied")
		case directLists(cfg):
			log.Printf("observe only with the ClientHello cut: the detector's lists kept")
		default:
			log.Printf("observe only: the detector's lists emptied")
		}
		return
	}
	n := closeDetectorDirect(cfg, a)
	log.Printf("auto-switch disabled: direct path removed from all domains, %d open connections closed", n)
}

// enableAuto lets the lists be written again; the main loop writes them.
func enableAuto(cfg Config) {
	if cfg.autoOff == nil {
		return
	}
	listMu.Lock()
	cfg.autoOff.Store(false)
	listMu.Unlock()
}

// detectorMovesAfterSwitch matches tunnelled connections the restored
// detector rules send direct or refuse.
func detectorMovesAfterSwitch(cfg Config, st *state, id string) func(connection) bool {
	rules := slices.Concat(listRules(cfg.ListPath), listRules(cfg.SplitListPath), listRules(cfg.FamilyDirectPath), listRules(cfg.RefusePath))
	familyTunnel := listRules(cfg.FamilyTunnelPath)
	inherit := listRules(cfg.InheritPath)
	hold := listRules(cfg.HoldPath)
	var inheritNets []netip.Prefix
	for _, text := range listRules(cfg.InheritIPPath) {
		if prefix, err := netip.ParsePrefix(text); err == nil {
			inheritNets = append(inheritNets, prefix)
		}
	}
	var addressPorts map[string]map[int]bool
	if cfg.AddrListPath != "" {
		addressPorts = st.verifiedAddrPorts(id)
	}
	matches := func(rules []string, host string) bool {
		return slices.ContainsFunc(rules, func(r string) bool { return MatchDomainRule(r, host) })
	}
	return func(c connection) bool {
		ip, err := netip.ParseAddr(c.Metadata.DestinationIP)
		if dom := c.domain(); dom != "" {
			switch {
			case matches(familyTunnel, dom):
				return false
			case matches(rules, dom):
				return true
			case matches(hold, dom):
				return false
			default:
				return matches(inherit, dom) || err == nil && slices.ContainsFunc(inheritNets, func(p netip.Prefix) bool {
					return p.Contains(ip.Unmap())
				})
			}
		}
		return err == nil && strings.EqualFold(c.Metadata.Network, "tcp") && addressPorts[ip.Unmap().String()][c.port()]
	}
}

// closeDetectorDirect closes the open connections the detector's lists sent
// direct. The user's own lists, and everything in the tunnel, stay open.
func closeDetectorDirect(cfg Config, a *api) int {
	conns, err := a.connections()
	if err != nil {
		log.Printf("cannot read connections: %v", err)
		return 0
	}
	n := 0
	for _, c := range conns {
		if c.ID == "" || !(c.byProvider(cfg.Provider) ||
			cfg.AddrProvider != "" && c.byProvider(cfg.AddrProvider) ||
			cfg.SplitProvider != "" && c.byProvider(cfg.SplitProvider) || c.inherited()) {
			continue
		}
		if err := a.closeConnection(c.ID); err != nil {
			log.Printf("connection %s not closed: %v", c.ID, err)
			continue
		}
		n++
	}
	return n
}

// closeByProvider closes the open connections a rule of this provider routed
func closeByProvider(a *api, provider string) int {
	return closeByProviderNet(a, provider, "")
}

// closeByProviderNet: closeByProvider for one network only, tcp or udp;
// empty -- both
// closeUDPOnCut closes the UDP connections the cut's outbound carries,
// whatever rule sent them there, and says how many.
func closeUDPOnCut(a *api) int { return closeOnCut(a, "udp") }

// closeOnCut: the same for one network, tcp or udp; empty -- both
func closeOnCut(a *api, network string) int {
	conns, err := a.connections()
	if err != nil {
		log.Printf("cannot read connections: %v", err)
		return 0
	}
	n := 0
	for _, c := range conns {
		if c.ID == "" || len(c.Chains) == 0 || c.Chains[0] != SplitOutbound || network != "" && !strings.EqualFold(c.Metadata.Network, network) {
			continue
		}
		if err := a.closeConnection(c.ID); err != nil {
			log.Printf("connection %s not closed: %v", c.ID, err)
			continue
		}
		n++
	}
	return n
}

// closeFamilies closes the open connections the families' and inheritance's
// lists routed, either way
func closeFamilies(a *api) int {
	conns, err := a.connections()
	if err != nil {
		log.Printf("cannot read connections: %v", err)
		return 0
	}
	n := 0
	for _, c := range conns {
		if c.ID == "" || c.fromProbe() || !(c.inherited() || c.byProvider(FamilyTunnelProvider)) {
			continue
		}
		if err := a.closeConnection(c.ID); err != nil {
			log.Printf("connection %s not closed: %v", c.ID, err)
			continue
		}
		n++
	}
	return n
}

func closeByProviderNet(a *api, provider, network string) int {
	if provider == "" {
		return 0
	}
	conns, err := a.connections()
	if err != nil {
		log.Printf("cannot read connections: %v", err)
		return 0
	}
	n := 0
	for _, c := range conns {
		if c.ID == "" || !c.byProvider(provider) || network != "" && !strings.EqualFold(c.Metadata.Network, network) {
			continue
		}
		if err := a.closeConnection(c.ID); err != nil {
			log.Printf("connection %s not closed: %v", c.ID, err)
			continue
		}
		n++
	}
	return n
}

// settingsPoll: how often watchSettings reads the file; the tests shorten it
var settingsPoll = time.Second

// watchSettings reads the settings file every second. Auto-switch turned
// off is carried out here, whatever the main loop is busy with; any other
// change wakes the main loop, which applies it between cycles.
func watchSettings(ctx context.Context, cfg Config, a *api, st *state, last Settings, haveLast bool, wake chan<- struct{}) {
	t := time.NewTicker(settingsPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		ns, ok := readSettings(cfg)
		if !ok || haveLast && ns.Equal(last) {
			continue
		}
		was, awg2Was := ModeOn, Awg2Attached()
		if haveLast {
			was, awg2Was = last.Mode(), last.Awg2Carries()
		}
		last, haveLast = ns, true
		cfg.setMode(ns.Mode())
		cfg.setCut(cutState{ns.SplitHello, ns.QUICFake})
		// as the cycle has it: this copy's is the start's, and the lists of
		// inheritance were written for a first tunnel there was none of
		cfg.alone = noFirstTunnel()
		if cfg.gen != nil {
			cfg.genAt = cfg.gen.Load()
		}
		switch now := ns.Mode(); {
		case now != was:
			// the settings as they are now: this copy may have started
			// with auto-switch off, Apply false
			switchMode(ns.apply(cfg), a, st, was, now, awg2Was != ns.Awg2Carries())
		case now == ModeOn:
			enableAuto(cfg)
		default:
			disableAuto(ns.apply(cfg), a, st, now != ModeObserve)
		}
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

// closeVerifiedSplit closes only the application connections whose route is
// changed when the ClientHello cut is enabled. In Observe they were plain
// direct; in On they were in the tunnel. User-pinned routes stay untouched.
func closeVerifiedSplit(a *api, names []string) int {
	if len(names) == 0 {
		return 0
	}
	conns, err := a.connections()
	if err != nil {
		log.Printf("cannot read connections: %v", err)
		return 0
	}
	n := 0
	for _, c := range conns {
		dom := c.domain()
		if c.ID == "" || dom == "" || c.fromProbe() || c.fixedModeRoute() {
			continue
		}
		matched := false
		for _, name := range names {
			if MatchDomainRule(name, dom) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if err := a.closeConnection(c.ID); err == nil {
			n++
		}
	}
	return n
}

// switchMode carries out a change of auto-switch mode at once. The files the
// mode decides are written first -- the catch-all of observe only, the
// direct lists tunnel only sets aside -- since a connection closed after
// reconnects at once, and must meet the new rules. Then the detector's
// lists, then every open connection the new mode sends another way -- the
// second tunnel's too, when the new mode has it switched otherwise.
func switchMode(cfg Config, a *api, st *state, from, to string, awg2Flipped bool) {
	listMu.Lock()
	syncUserFiles(a)
	syncRoutes(a)
	listMu.Unlock()
	id := st.current()
	var detectorMoves func(connection) bool
	if to == ModeOn {
		enableAuto(cfg)
		if id != "" && id != noNetwork {
			syncList(cfg, a, st, id, true)
			detectorMoves = detectorMovesAfterSwitch(cfg, st, id)
		}
	} else {
		disableAuto(cfg, a, st, false)
		// off already, observe only and tunnel only one after the other:
		// the cut's list follows the mode all the same
		if id != "" && id != noNetwork {
			syncList(cfg, a, st, id, false)
		}
	}
	var awg2 func(connection) bool
	if awg2Flipped {
		awg2 = awg2Moved()
	}
	n := closeRerouted(a, to, detectorMoves, awg2)
	log.Printf("auto-switch: %s -> %s, %d open connections sent the new way", from, to, n)
}

// closeRerouted closes the open connections a change of mode moves: the core
// routes a connection once, when it opens. Explicit routes and presets
// apply in every mode. A simultaneous awg2 switch can also move connections.
func closeRerouted(a *api, to string, detectorMoves, awg2 func(connection) bool) int {
	conns, err := a.connections()
	if err != nil {
		log.Printf("cannot read connections: %v", err)
		return 0
	}
	n := 0
	for _, c := range conns {
		if c.ID == "" || c.fromProbe() || c.Rule != "RuleSet" && c.Rule != "Match" && !c.inherited() {
			continue
		}
		moved := awg2 != nil && awg2(c)
		if !moved && !c.fixedModeRoute() {
			switch to {
			case ModeObserve:
				moved = !c.viaDirect() || c.inherited()
			case ModeTunnel:
				moved = c.viaDirect()
			case ModeOn:
				moved = c.byProvider(ObserveProvider) || c.byProvider(ObserveSplitProvider) ||
					detectorMoves != nil && (c.viaTunnel("awg1") || c.viaTunnel("awg2")) && detectorMoves(c)
			}
		}
		if !moved {
			continue
		}
		if err := a.closeConnection(c.ID); err != nil {
			log.Printf("connection %s not closed: %v", c.ID, err)
			continue
		}
		n++
	}
	return n
}

func (c connection) fixedModeRoute() bool {
	return c.byProvider(PresetsProvider) || c.byProvider(EnabledPresetsProvider) ||
		c.Rule == "RuleSet" && slices.ContainsFunc(paths.UserLists, c.byList)
}

// byList: the connection was routed by one of a user list's rule-providers
func (c connection) byList(name string) bool {
	return slices.ContainsFunc(ListProviders(name), c.byProvider)
}

// awg2Moved: the connections the second tunnel switched on or off moves --
// the ones its presets and list routed, and the ones their files, as the
// core now reads them, take. Read after the files are written.
func awg2Moved() func(connection) bool {
	takes := awg2Takes()
	return func(c connection) bool {
		return c.byProvider(PresetsProvider) || c.byList(paths.Awg2List) || takes(c)
	}
}

// Awg2Moved: awg2Moved for CloseConns -- the UI's switch of the second
// tunnel. The files are read at the first call: after the service took it.
func Awg2Moved() func(Conn) bool {
	var m func(connection) bool
	return func(v Conn) bool {
		if m == nil {
			m = awg2Moved()
		}
		var c connection
		if v.RulePayload != "" {
			c.Rule, c.RulePayload = "RuleSet", v.RulePayload
		}
		c.Metadata.Host, c.Metadata.DestinationIP = v.Host, v.IP
		c.Metadata.Process, c.Metadata.ProcessPath = v.Process, v.ProcessPath
		return m(c)
	}
}

// awg2Takes: whether the second tunnel's files, as the core now reads them,
// take a connection. A program by its name or path; a name by the presets'
// suffixes and the list's lines; an address only on a connection with no
// name, as those rules ask no resolving.
func awg2Takes() func(connection) bool {
	var apps, names []string
	var nets []netip.Prefix
	for _, r := range append(listRules(paths.Presets()), listRules(paths.Data(paths.AppList(paths.Awg2List)))...) {
		f := strings.Split(r, ",")
		if len(f) < 2 {
			continue
		}
		if line := PresetNameLine(r); line != "" {
			names = append(names, line)
			continue
		}
		switch strings.ToUpper(f[0]) {
		case "PROCESS-NAME", "PROCESS-PATH":
			apps = append(apps, strings.ToUpper(f[0])+","+f[1])
		case "IP-CIDR", "IP-CIDR6":
			if p, err := netip.ParsePrefix(f[1]); err == nil {
				nets = append(nets, p)
			}
		}
	}
	names = append(names, listRules(paths.Awg2Hosts())...)
	for _, r := range listRules(paths.Data(paths.IPList(paths.Awg2List))) {
		if p, err := netip.ParsePrefix(r); err == nil {
			nets = append(nets, p)
		}
	}
	return func(c connection) bool {
		for _, r := range apps {
			kind, v, _ := strings.Cut(r, ",")
			if kind == "PROCESS-NAME" && strings.EqualFold(v, c.Metadata.Process) ||
				kind == "PROCESS-PATH" && strings.EqualFold(v, c.Metadata.ProcessPath) {
				return true
			}
		}
		dom := c.domain()
		if dom == "" {
			a, err := netip.ParseAddr(c.Metadata.DestinationIP)
			for _, p := range nets {
				if err == nil && p.Contains(a.Unmap()) {
					return true
				}
			}
			return false
		}
		for _, r := range names {
			if MatchDomainRule(r, dom) {
				return true
			}
		}
		return false
	}
}

// closeOnNetworkChange closes the open connections the detector's lists
// routed: the verdicts are a network's own, and the lists were just
// rewritten for the new one. The core routes a connection once, when it
// opens -- a site through the tunnel on one network and direct on the next
// kept the tunnel for as long as the browser held it. The user's lists,
// the presets and the local network stay: their way is the same on every
// network. Tunnel only routes nothing by the detector.
func closeOnNetworkChange(cfg Config, a *api) int {
	if cfg.mode != nil && cfg.modeNow() == ModeTunnel {
		return 0
	}
	conns, err := a.connections()
	if err != nil {
		log.Printf("cannot read connections: %v", err)
		return 0
	}
	byDetector := map[string]bool{}
	for _, p := range []string{cfg.Provider, cfg.AddrProvider, cfg.SplitProvider, cfg.NoQUICProvider, cfg.NoTCPProvider,
		ObserveSplitProvider, ObserveProvider, HoldProvider, InheritProvider, FamilyDirectProvider, FamilyTunnelProvider} {
		if p != "" {
			byDetector[p] = true
		}
	}
	n := 0
	for _, c := range conns {
		if c.ID == "" || c.fromProbe() {
			continue
		}
		if !(c.Rule == "Match" || c.inherited() || c.Rule == "RuleSet" && byDetector[c.RulePayload]) {
			continue
		}
		if err := a.closeConnection(c.ID); err != nil {
			log.Printf("connection %s not closed: %v", c.ID, err)
			continue
		}
		n++
	}
	return n
}
