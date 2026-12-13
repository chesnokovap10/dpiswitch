package webui

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"dpiswitch/internal/ctl"
	"dpiswitch/internal/paths"
	"dpiswitch/internal/presets"
)

func TestRegressionSaveError(t *testing.T) {
	s, _ := testServer(t)
	if err := os.Mkdir(paths.Settings(), 0700); err != nil {
		t.Fatal(err)
	}
	w := apiRequest(t, s.Handler(), "PATCH", "/api/v1/settings", map[string]any{"settings": map[string]any{"compare_latency": false}}, nil)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("status=%d, requested compare_latency=false, disk=%v", w.Code, ctl.LoadSettings(paths.Settings()).CompareLatency)
	}
}

type interleavedBody struct {
	*strings.Reader
	before func()
}

func (r *interleavedBody) Read(b []byte) (int, error) {
	if r.before != nil {
		r.before()
		r.before = nil
	}
	return r.Reader.Read(b)
}

func TestRegressionSettingsConcurrency(t *testing.T) {
	s, _ := testServer(t)
	h := s.Handler()
	rev := apiRevision(loadSettings())
	body := &interleavedBody{strings.NewReader("{\"settings\":{\"attempts\":4}}"), func() {
		w := apiRequest(t, h, "PATCH", "/api/v1/settings", map[string]any{"settings": map[string]any{"compare_latency": false}}, map[string]string{"If-Match": rev})
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
	}}
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/settings", body)
	r.Host = "127.0.0.1:8080"
	r.Header.Set("If-Match", rev)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusPreconditionFailed || loadSettings().CompareLatency {
		t.Errorf("expected 412 and the first change preserved, got %d", w.Code)
	}
}

func TestRegressionMissingRules(t *testing.T) {
	s, _ := testServer(t)
	if err := os.WriteFile(paths.User(paths.BlockList), []byte("blocked.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rev := apiRevision(currentAPIRoutes())
	for _, body := range []map[string]any{{"revision": rev}, {"revision": rev, "rules": nil}} {
		w := apiRequest(t, s.Handler(), "PUT", "/api/v1/routes", body, nil)
		if w.Code != http.StatusBadRequest || apiRevision(currentAPIRoutes()) != rev {
			t.Errorf("missing/null rules: expected 400 and unchanged routes, got %d", w.Code)
		}
	}
	w := apiRequest(t, s.Handler(), "PUT", "/api/v1/routes", apiRoutesDocument{Revision: rev, Rules: []apiRouteRule{}}, nil)
	if w.Code != http.StatusOK || len(currentAPIRoutes()) != 0 {
		t.Errorf("explicit empty rules did not clear routes: %d", w.Code)
	}
}

func TestRegressionRoutesConcurrency(t *testing.T) {
	s, _ := testServer(t)
	h := s.Handler()
	rev := apiRevision(currentAPIRoutes())
	body := &interleavedBody{strings.NewReader("{\"rules\":[{\"entry\":\"a.example\",\"route\":\"direct\"}]}"), func() {
		w := apiRequest(t, h, "PUT", "/api/v1/routes", apiRoutesDocument{Revision: rev, Rules: []apiRouteRule{{"b.example", "block"}}}, map[string]string{"If-Match": rev})
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
	}}
	r := httptest.NewRequest(http.MethodPut, "/api/v1/routes", body)
	r.Host = "127.0.0.1:8080"
	r.Header.Set("If-Match", rev)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusPreconditionFailed || strings.Join(readEntries(paths.BlockList), ",") != "b.example" {
		t.Errorf("expected 412 and the first rule preserved, got %d", w.Code)
	}
}

func TestRegressionImport(t *testing.T) {
	s, _ := testServer(t)
	if err := os.WriteFile(paths.User(paths.DirectList), []byte("original.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(paths.User(routeSpecs[0].List), 0700); err != nil {
		t.Fatal(err)
	}
	p := importPlan{kinds: routingParts, lists: map[string][]string{"direct": {"new.example"}}}
	_, err := s.applyImport(p)
	if err == nil {
		t.Fatal("expected read error")
	}
	if got := readEntries(paths.DirectList); len(got) != 1 || got[0] != "original.example" {
		t.Errorf("import returned error, direct list changed: %v", got)
	}
}

func TestRegressionETag(t *testing.T) {
	s, _ := testServer(t)
	h := s.Handler()
	w := apiRequest(t, h, "PATCH", "/api/v1/settings", map[string]any{"settings": map[string]any{"tunnel_only": true}}, map[string]string{"If-Match": apiRevision(loadSettings())})
	if w.Code != http.StatusOK || loadSettings().Mode() != ctl.ModeTunnel {
		t.Fatalf("switch to tunnel-only: %d, mode %s", w.Code, loadSettings().Mode())
	}
	g := apiRequest(t, h, "GET", "/api/v1/settings", nil, nil)
	if g.Code != http.StatusOK || w.Header().Get("ETag") == "" || w.Header().Get("ETag") != g.Header().Get("ETag") {
		t.Errorf("ETag changed immediately, effective mode %s", loadSettings().Mode())
	}
}

func TestRegressionSort(t *testing.T) {
	testServer(t)
	want := []string{"Е", "Ё", "Ж", "Я"}
	err := presets.UpdateCatalog(func(c presets.Catalog) (presets.Catalog, error) {
		for i := len(want) - 1; i >= 0; i-- {
			id := fmt.Sprintf("sort%d", i)
			c.Categories = append(c.Categories, presets.Category{ID: id, Title: want[i]})
			c.Presets = append(c.Presets, presets.Preset{ID: id, Title: want[i], Category: "other", Lines: []string{id + ".example"}})
		}
		return c, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	v := &view{Lang: "ru", Data: awg2Data()}
	groups := v.PresetGroups()
	if len(groups) == 0 || groups[len(groups)-1].ID != "other" {
		t.Fatal("Other must be the last group")
	}
	var categories, services []string
	for _, g := range groups {
		if strings.HasPrefix(g.ID, "sort") {
			categories = append(categories, g.Title)
		}
		for _, p := range g.Presets {
			if strings.HasPrefix(p.ID, "sort") {
				services = append(services, p.Title)
			}
		}
	}
	if !slices.Equal(categories, want) || !slices.Equal(services, want) {
		t.Fatalf("categories=%v services=%v", categories, services)
	}
}

func TestRegressionResetNetwork(t *testing.T) {
	s, _ := testServer(t)
	if err := os.WriteFile(paths.State(), []byte("{\"current\":\"AS100\",\"networks\":{\"AS100\":{},\"AS200\":{}}}"), 0600); err != nil {
		t.Fatal(err)
	}
	do(t, s.Handler(), "POST", "/act/reset", url.Values{"net": {"AS100"}}, nil)
	files, err := filepath.Glob(paths.ResetRequests())
	if err != nil || len(files) != 1 {
		t.Fatalf("request count = %d, err=%v", len(files), err)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), ctl.NetworkLine("AS100")) {
		t.Errorf("offline reset not bound to AS100, can apply to AS200 on next start")
	}
	do(t, s.Handler(), "POST", "/act/forget", url.Values{"key": {"one.example"}}, nil)
	files, err = filepath.Glob(paths.ForgetRequests())
	if err != nil || len(files) != 1 {
		t.Fatalf("forget count=%d, err=%v", len(files), err)
	}
	b, err = os.ReadFile(files[0])
	if err != nil || string(b) != ctl.NetworkLine("AS100")+"one.example\n" {
		t.Errorf("forget not bound to saved network: %q, %v", b, err)
	}
	if w := do(t, s.Handler(), "POST", "/act/reset", url.Values{"net": {"invalid!"}}, nil); w.Code != http.StatusBadRequest {
		t.Errorf("invalid network: %d", w.Code)
	}
}

func TestRegressionCounts(t *testing.T) {
	testServer(t)
	if err := os.WriteFile(paths.State(), []byte("{\"current\":\"AS100\",\"networks\":{\"AS100\":{\"test.example\":{\"verdict\":\"CLEAN_SPLIT\",\"expires_at\":\"2099-01-01T00:00:00Z\"}}}}"), 0600); err != nil {
		t.Fatal(err)
	}
	snap := ctl.Load(paths.State())
	d := verdictsData(httptest.NewRequest("GET", "/verdicts?cat=blocked", nil))
	if d.Counts["blocked"] != 1 || d.Counts["blocked"] != snap.Blocked() {
		t.Errorf("overview=%d, tab=%d", snap.Blocked(), d.Counts["blocked"])
	}
}

func TestRejectAmbiguousSettings(t *testing.T) {
	s, _ := testServer(t)
	h := s.Handler()
	rev := apiRevision(loadSettings())
	for _, body := range []map[string]any{
		{}, {"settings": nil},
		{"settings": map[string]any{"tunnel_only": true, "auto_switch": true}},
		{"settings": map[string]any{"attempts": nil}},
	} {
		w := apiRequest(t, h, "PATCH", "/api/v1/settings", body, nil)
		if w.Code != http.StatusBadRequest || apiRevision(loadSettings()) != rev {
			t.Fatalf("expected 400 and no changes, got %d for %v", w.Code, body)
		}
	}
}

func TestImportRollbackAfterWrite(t *testing.T) {
	s, _ := testServer(t)
	const original = "# original formatting\nblocked.example\n"
	if err := os.WriteFile(paths.User(paths.BlockList), []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	// Block is committed before Direct. A failure at Direct must restore
	// the original bytes, including comments, and remove newly created files.
	plan := importPlan{kinds: routingParts, lists: map[string][]string{
		"block": {"replacement.example"}, "direct": {strings.Repeat("x", ctl.UserListMax+1)},
	}}
	if _, err := s.applyImport(plan); !errors.Is(err, errListTooLarge) {
		t.Fatalf("expected size failure: %v", err)
	}
	if b, err := os.ReadFile(paths.User(paths.BlockList)); err != nil || string(b) != original {
		t.Fatalf("rollback: %q, %v", b, err)
	}
	for _, route := range routeSpecs {
		if _, err := os.Stat(paths.User(route.List)); !os.IsNotExist(err) {
			t.Fatalf("rollback left %s: %v", route.List, err)
		}
	}
}
