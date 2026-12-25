package supervisor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"dpiswitch/internal/awgconf"
)

// Without a suffix, GetAddrInfoW does not issue a DNS query for a flat name
// even though an explicit DnsQuery works. Give only our own empty TUN adapter
// the standard multicast suffix. No global search list or physical adapter is
// changed. The suffix belongs to the program-owned adapter only.
func ensureLocalSuffix() error {
	ads, err := adapters()
	if err != nil {
		return err
	}
	for _, a := range ads {
		if !needsLocalSuffix(a) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", fmt.Sprintf("$ErrorActionPreference='Stop'; Set-DnsClient -InterfaceIndex %d -ConnectionSpecificSuffix 'local'", a.index))
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			return fmt.Errorf("local DNS suffix: %w: %s", err, out)
		}
	}
	return nil
}

func needsLocalSuffix(a adapter) bool {
	if !a.up || a.suffix != "" {
		return false
	}
	for _, ip := range a.v4 {
		if ip.String() == "198.18.0.1" {
			return true
		}
	}
	return false
}

// Ignore a transient loss of all routes. The next usable network may be
// the same one, in which case there is no reason to interrupt the core.
func activeSuffixes() ([]string, bool) {
	ads, err := adapters()
	if err != nil {
		return nil, false
	}
	v4, err := defaultRoutes4()
	if err != nil {
		return nil, false
	}
	v6, err := defaultRoutes6()
	if err != nil {
		v6 = nil
	}
	return uplinkSuffixes(ads, v4, v6)
}

func uplinkSuffixes(ads []adapter, v4, v6 map[uint32]bool) ([]string, bool) {
	var raw []string
	for _, a := range ads {
		if !a.up || a.ours() {
			continue
		}
		if v4[a.index] && a.usable() || v6[a.index6] && len(a.v6) > 0 {
			raw = append(raw, a.suffix)
		}
	}
	return awgconf.LocalExtras(raw), len(raw) > 0
}
