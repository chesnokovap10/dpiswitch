package supervisor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCoreHealthIndependentOfTunnels(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/version" {
					t.Errorf("unexpected tunnel-dependent request: %s", r.URL.Path)
				}
				if r.Header.Get("Authorization") != "Bearer test" {
					t.Error("missing authentication")
				}
				w.WriteHeader(status)
			}))
			defer srv.Close()
			hc := newHealthChecker(strings.TrimPrefix(srv.URL, "http://"), "test")
			if err := hc.coreHealth(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCoreHealthUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	hc := newHealthChecker(strings.TrimPrefix(srv.URL, "http://"), "")
	hc.client.Timeout = 30 * time.Millisecond
	if err := hc.coreHealth(); err == nil {
		t.Fatal("unresponsive API reported healthy")
	}
	srv.Close()
	if err := hc.coreHealth(); err == nil {
		t.Fatal("closed API reported healthy")
	}
}
