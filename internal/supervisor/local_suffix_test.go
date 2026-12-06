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
