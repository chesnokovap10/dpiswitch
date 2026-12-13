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

// TestCorePrivateIPRoutes checks the real core: an explicit private IP
// reaches only its selected tunnel, unlisted LAN IPs remain direct, a
// forbidden IP still wins, and disabling the selected route cannot leak.
func TestCorePrivateIPRoutes(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a local WireGuard peer and the real core")
	}
	core := coreBinary(t)
	peer := buildPeer(t)
	setupRouting(t, ctl.ModeOn, "awg2 on")
	cPriv, cPub := wgKeys(t)
	sPriv, sPub := wgKeys(t)
	port := startPeer(t, peer, sPriv, cPub)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.1.3/32\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\n", b64(cPriv), b64(sPub), port)
	for p, body := range map[string]string{
		paths.SourceConf2():           conf,
		paths.User(paths.Tunnel2List): "192.168.33.101\n192.168.33.103\n192.168.33.104\n",
		paths.User(paths.BlockList):   "192.168.33.103\n",
	} {
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctl.SyncUserFiles()
	out, err := RenderNoFirst()
	if err != nil {
		t.Fatal(err)
	}
	out, _ = localCoreHealth(t, out)
	socks, api := freePort(t), freePort(t)
	ls := fmt.Sprintf("listeners:\n  - name: in-rules\n    type: socks\n    listen: 127.0.0.1\n    port: %d\n", socks)
	ctrl, log := startCore(t, core, coreSafe(t, out, ls, api, freePort(t)), api)
	check := func(host, want string) {
		t.Helper()
		socksDialHost(t, socks, host, 80)
		rule, target := routedBy(t, log, host)
		got, chain := ctrl.resolve(target)
		if got != want {
			t.Fatalf("%s: %s (%s), want %s; rule %s", host, got, chain, want, rule)
		}
		if host == "192.168.33.101" && !strings.Contains(chain, "awg2") {
			t.Fatalf("explicit private IP did not use AWG2: %s", chain)
		}
	}
	check("192.168.33.101", "awg2")
	check("192.168.33.102", "DIRECT")
	check("192.168.33.103", "REJECT")
	if err := ctrl.put("/proxies/"+ctl.RouteAwg2Group, map[string]string{"name": "REJECT"}); err != nil {
		t.Fatal(err)
	}
	check("192.168.33.104", "REJECT")
}
