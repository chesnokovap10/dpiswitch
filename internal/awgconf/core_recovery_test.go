//go:build routing

package awgconf

import (
	"dpiswitch/internal/ctl"
	"dpiswitch/internal/paths"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"
)

// Exercise the real core API and both independent UDP transports against
// local WireGuard peers. No installed service or public peer is touched.
func TestCoreTransportRecovery(t *testing.T) {
	core := coreBinary(t)
	peer := buildPeer(t)
	setupRouting(t, ctl.ModeOn, "both")
	for i, path := range []string{paths.SourceConf(), paths.SourceConf2()} {
		priv, pub := wgKeys(t)
		serverPriv, serverPub := wgKeys(t)
		port := startPeer(t, peer, serverPriv, pub)
		conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.%d.1.3/32\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\n", b64(priv), 8+i, b64(serverPub), port)
		if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := ParseFile(paths.SourceConf())
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	out, healthURL := localCoreHealth(t, out)
	api := freePort(t)
	ctrl, _ := startCore(t, core, coreSafe(t, out, "listeners: []\n", api, freePort(t)), api)
	client := &http.Client{Timeout: 8 * time.Second}
	check := func(name string) {
		t.Helper()
		req, _ := http.NewRequest("GET", ctrl.base+"/proxies/"+name+"/delay?timeout=5000&url="+url.QueryEscape(healthURL), nil)
		req.Header.Set("Authorization", "Bearer "+ctrl.secret)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s health: %s", name, resp.Status)
		}
	}
	check("awg1")
	check("awg2")
	for _, name := range []string{"awg1", "awg2"} {
		req, _ := http.NewRequest("POST", ctrl.base+"/proxies/"+name+"/reconnect", nil)
		req.Header.Set("Authorization", "Bearer "+ctrl.secret)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s reconnect: %s", name, resp.Status)
		}
		check("awg1")
		check("awg2")
	}
}
