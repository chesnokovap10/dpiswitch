package supervisor

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"time"

	"dpiswitch/internal/ctl"
	"dpiswitch/internal/paths"
)

type transportRecovery struct {
	fails int
	last  time.Time
}

func (r *transportRecovery) observe(ok bool, now time.Time) bool {
	if ok {
		r.fails = 0
		return false
	}
	r.fails++
	if r.fails < 2 || !r.last.IsZero() && now.Sub(r.last) < 30*time.Second {
		return false
	}
	r.fails = 0
	r.last = now
	return true
}

func (h *healthChecker) reconnect(ctx context.Context, name string) error {
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+h.apiAddr+"/proxies/"+url.PathEscape(name)+"/reconnect", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+h.secret)
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("reconnect: %s", resp.Status)
	}
	return nil
}

// Each loaded tunnel has an independent worker, so one timeout cannot delay
// another tunnel's checks. No transport is reset while disabled or offline.
func recoverTunnels(ctx context.Context, hc *healthChecker, names []string) {
	for _, name := range names {
		go func(name string) {
			var recovery transportRecovery
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				set := ctl.LoadSettings(paths.Settings())
				enabled := name == "awg1" && set.Awg1Active() || name == "awg2" && set.Awg2Active()
				if !enabled || !physicalNetwork() {
					recovery.fails = 0
					continue
				}
				ok, _ := hc.check(name, ctl.HealthURL, 3000)
				if ctx.Err() != nil {
					return
				}
				// Settings may have changed during the request.
				set = ctl.LoadSettings(paths.Settings())
				enabled = name == "awg1" && set.Awg1Active() || name == "awg2" && set.Awg2Active()
				if !enabled || !physicalNetwork() {
					recovery.fails = 0
					continue
				}
				if recovery.observe(ok, time.Now()) {
					if err := hc.reconnect(ctx, name); err != nil {
						log.Printf("%s: UDP transport recovery failed: %v", name, err)
					} else {
						log.Printf("%s: two failed checks, UDP transport reopened", name)
					}
				}
			}
		}(name)
	}
}
