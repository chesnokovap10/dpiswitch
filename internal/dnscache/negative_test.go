package dnscache

import (
	"testing"
	"time"
)

func TestRegressionNX(t *testing.T) {
	s := newCache(t, "192.0.2.1", "192.0.2.2")
	// Send only to the first resolver initially. Its negative answer
	// triggers the second upstream without relying on goroutine timing.
	s.lastRace = time.Now()
	s.ups[0].rtt, s.ups[1].rtt = time.Millisecond, 2*time.Millisecond
	fakeServers(t, map[string]*fakeServer{
		"192.0.2.1": {answer: func(q []byte) ([]byte, error) {
			_, n, _ := question(q)
			return failure(q, n, rcodeNXDomain), nil
		}},
		"192.0.2.2": {answer: gives("192.0.2.3", 120)},
	})
	msg, err := s.Exchange(query("test.example", 3))
	if err != nil || firstIP(msg) != "192.0.2.3" {
		t.Fatalf("second resolver did not supply the answer: %v", err)
	}
	if len(s.holes) > 0 {
		t.Error("NXDOMAIN logged as loopback")
	}
}
