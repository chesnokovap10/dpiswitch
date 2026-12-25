package supervisor

import (
	"net"
	"testing"
)

func TestLocalSuffixScope(t *testing.T) {
	for _, tc := range []struct {
		name string
		a    adapter
		want bool
	}{
		{"own empty TUN", adapter{up: true, v4: []net.IP{net.ParseIP("198.18.0.1")}}, true},
		{"own configured TUN", adapter{up: true, suffix: "corp.example", v4: []net.IP{net.ParseIP("198.18.0.1")}}, false},
		{"already set", adapter{up: true, suffix: "local", v4: []net.IP{net.ParseIP("198.18.0.1")}}, false},
		{"physical adapter", adapter{up: true, name: "Wi-Fi", v4: []net.IP{net.ParseIP("192.0.2.55")}}, false},
		{"name alone is not ownership", adapter{up: true, name: "Meta", v4: []net.IP{net.ParseIP("192.0.2.55")}}, false},
		{"down", adapter{v4: []net.IP{net.ParseIP("198.18.0.1")}}, false},
	} {
		if got := needsLocalSuffix(tc.a); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestUplinkSuffixes(t *testing.T) {
	ip := []net.IP{net.IPv4(192, 168, 0, 2).To4()}
	ads := []adapter{
		{up: true, index: 1, v4: ip, suffix: "IGD_Rostelecom."},
		{up: true, index: 2, v4: ip, suffix: "unrouted"},
		{index: 3, v4: ip, suffix: "down"},
		{up: true, index: 4, v4: ip, name: "Meta", suffix: "tunnel"},
		{up: true, index6: 5, v6: []net.IP{net.ParseIP("2001:db8::1")}, suffix: "office.corp"},
	}
	routes := map[uint32]bool{1: true, 3: true, 4: true}
	if got, ok := uplinkSuffixes(ads, routes, map[uint32]bool{5: true}); !ok || len(got) != 2 || got[0] != "igd_rostelecom" || got[1] != "office.corp" {
		t.Fatal(got, ok)
	}
	if _, ok := uplinkSuffixes(ads, nil, nil); ok {
		t.Fatal("offline")
	}
	ads[0].suffix = ""
	if got, ok := uplinkSuffixes(ads, routes, nil); !ok || len(got) != 0 {
		t.Fatal("old suffix must be removed", got, ok)
	}
}
