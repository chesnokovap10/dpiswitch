package supervisor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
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
