package awgconf

import (
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// DHCP input goes into both YAML and comma-separated routing rules.
// Allow private namespaces (including Windows underscores), never let a
// network claim a public DNS tree or override multicast resolution.
var suffixLabel = regexp.MustCompile("^[a-z0-9_][a-z0-9_-]{0,62}$")

func LocalExtras(raw []string) []string {
	var extra []string
next:
	for _, name := range raw {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if len(name) > 253 {
			continue
		}
		labels := strings.Split(name, ".")
		for _, label := range labels {
			if !suffixLabel.MatchString(label) {
				continue next
			}
		}
		top := labels[len(labels)-1]
		if _, icann := publicsuffix.PublicSuffix(top); icann || strings.HasPrefix(top, "xn--") || strings.Trim(top, "0123456789") == "" || top == "onion" || top == "arpa" {
			continue
		}
		for _, fixed := range localSuffixes {
			if name == fixed || strings.HasSuffix(name, "."+fixed) {
				continue next
			}
		}
		extra = append(extra, name)
	}
	slices.Sort(extra)
	return slices.Compact(extra)
}
