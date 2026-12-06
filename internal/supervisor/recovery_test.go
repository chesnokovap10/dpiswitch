package supervisor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTransportRecovery(t *testing.T) {
	now := time.Now()
	var a, b transportRecovery
	if a.observe(false, now) {
		t.Fatal("first failure reset transport")
	}
	if !a.observe(false, now.Add(10*time.Second)) {
		t.Fatal("second failure did not reset")
	}
	if b.observe(true, now) || b.fails != 0 {
		t.Fatal("healthy other transport affected")
	}
	if a.observe(false, now.Add(20*time.Second)) || a.observe(false, now.Add(30*time.Second)) {
		t.Fatal("cooldown ignored")
	}
	if !a.observe(false, now.Add(40*time.Second)) {
		t.Fatal("no retry after cooldown")
	}
	a.observe(false, now.Add(50*time.Second))
	a.observe(true, now.Add(60*time.Second))
	if a.observe(false, now.Add(70*time.Second)) {
		t.Fatal("success did not clear failures")
	}
}

func TestReconnectAPI(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusBadRequest} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" || r.URL.Path != "/proxies/awg2/reconnect" || r.Header.Get("Authorization") != "Bearer test" {
				t.Error("incorrect recovery request")
			}
			w.WriteHeader(status)
		}))
		hc := newHealthChecker(strings.TrimPrefix(srv.URL, "http://"), "test")
		err := hc.reconnect(context.Background(), "awg2")
		srv.Close()
		if (err == nil) != (status == http.StatusNoContent) {
			t.Fatalf("status %d: error %v", status, err)
		}
	}
}
