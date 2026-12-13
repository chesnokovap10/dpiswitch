package webui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"dpiswitch/internal/ctl"
	"dpiswitch/internal/paths"
	"dpiswitch/internal/presets"
)

const apiV1MaxBody = 8 << 20

type apiV1Error struct {
	Error string `json:"error"`
}

func apiV1Fail(w http.ResponseWriter, code int, err any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	writeJSON(w, apiV1Error{Error: fmt.Sprint(err)})
}

func apiRevision(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func apiETag(w http.ResponseWriter, revision string) { w.Header().Set("ETag", `"`+revision+`"`) }

func apiMatch(r *http.Request, revision string) bool {
	want := strings.Trim(r.Header.Get("If-Match"), `" `)
	return want == "" || want == revision
}

func apiDecode(w http.ResponseWriter, r *http.Request, dst any) bool {
	d := json.NewDecoder(io.LimitReader(r.Body, apiV1MaxBody))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		apiV1Fail(w, http.StatusBadRequest, err)
		return false
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		apiV1Fail(w, http.StatusBadRequest, "one JSON value is required")
		return false
	}
	return true
}

func (s *Server) handleAPIV1(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1", "/api/v1/":
		if r.Method != http.MethodGet {
			apiV1Fail(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		writeJSON(w, map[string]any{"version": 1, "resources": map[string]string{
			"status": "/api/v1/status", "settings": "/api/v1/settings", "routes": "/api/v1/routes",
			"verdicts": "/api/v1/verdicts", "presets": "/api/v1/presets",
		}})
	case "/api/v1/status":
		s.apiV1Status(w, r)
	case "/api/v1/settings":
		s.apiV1Settings(w, r)
	case "/api/v1/routes":
		s.apiV1Routes(w, r)
	case "/api/v1/verdicts":
		s.apiV1Verdicts(w, r)
	case "/api/v1/presets":
		s.apiV1Presets(w, r)
	default:
		apiV1Fail(w, http.StatusNotFound, "unknown API resource")
	}
}

func (s *Server) apiV1Status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiV1Fail(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	st := s.status()
	writeJSON(w, map[string]any{
		"version": st.Version, "commit": st.Commit, "mode": st.Mode, "network_id": st.NetworkID,
		"service":        map[string]any{"installed": st.Installed, "running": st.ServiceRun, "pending": st.Pending, "network_up": st.NetworkUp},
		"verdict_counts": map[string]int{"direct": st.DirectCount, "blocked": st.Blocked, "slower": st.Slower, "unverified": st.Unverified, "families": st.Families},
		"tunnels": map[string]any{
			"awg1": map[string]any{"configured": st.HasConfig, "enabled": st.Awg1On, "alive": st.TunnelAlive, "note": st.TunnelNote, "endpoint": st.Endpoint},
			"awg2": map[string]any{"configured": st.Awg2, "enabled": st.Awg2On, "alive": st.Awg2Alive, "note": st.Awg2Note, "endpoint": st.Endpoint2, "error": st.Awg2Err},
		},
	})
}

type apiSettingsDocument struct {
	Revision string       `json:"revision"`
	Settings ctl.Settings `json:"settings"`
}

type apiSettingsPatch struct {
	Revision string                     `json:"revision,omitempty"`
	Settings map[string]json.RawMessage `json:"settings"`
}

// Build the document from the version held under ctl.UpdateSettings.
func (req apiSettingsPatch) merge(old ctl.Settings, patch bool) (ctl.Settings, error) {
	base := map[string]json.RawMessage{}
	defaults, _ := json.Marshal(ctl.DefaultSettings())
	var allowed map[string]json.RawMessage
	if err := json.Unmarshal(defaults, &allowed); err != nil {
		return old, err
	}
	if patch {
		b, err := json.Marshal(old)
		if err != nil {
			return old, err
		}
		if err = json.Unmarshal(b, &base); err != nil {
			return old, err
		}
	}
	for k, v := range req.Settings {
		if _, ok := allowed[k]; !ok {
			return old, fmt.Errorf("unknown setting %s", k)
		}
		if string(v) == "null" {
			return old, fmt.Errorf("null setting %s", k)
		}
		base[k] = v
	}
	// Enabling one exclusive mode by itself replaces the previous mode.
	auto := string(req.Settings["auto_switch"]) == "true"
	tunnel := string(req.Settings["tunnel_only"]) == "true"
	switch {
	case auto && tunnel:
		return old, errors.New("auto_switch and tunnel_only cannot both be enabled")
	case auto:
		base["tunnel_only"] = json.RawMessage("false")
	case tunnel:
		base["auto_switch"] = json.RawMessage("false")
	}
	b, err := json.Marshal(base)
	if err != nil {
		return old, err
	}
	return ctl.DecodeSettings(b)
}

func (s *Server) apiV1Settings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		old := loadSettings()
		revision := apiRevision(old)
		apiETag(w, revision)
		writeJSON(w, apiSettingsDocument{revision, old})
		return
	}
	if r.Method != http.MethodPatch && r.Method != http.MethodPut {
		apiV1Fail(w, http.StatusMethodNotAllowed, "GET, PATCH or PUT required")
		return
	}
	var req apiSettingsPatch
	if !apiDecode(w, r, &req) {
		return
	}
	if req.Settings == nil {
		apiV1Fail(w, http.StatusBadRequest, "settings object required")
		return
	}
	if err := paths.UserReady(); err != nil {
		apiV1Fail(w, http.StatusInternalServerError, err)
		return
	}
	var old ctl.Settings
	status := http.StatusInternalServerError
	s.listMu.Lock() // also serialize with a settings archive and its rollback
	next, err := ctl.UpdateSettings(paths.Settings(), func(current *ctl.Settings) error {
		old = *current
		rev := apiRevision(old)
		if !apiMatch(r, rev) {
			status = http.StatusPreconditionFailed
			return errors.New("settings changed; fetch them again")
		}
		if req.Revision != "" && req.Revision != rev {
			status = http.StatusConflict
			return errors.New("settings changed; fetch them again")
		}
		updated, err := req.merge(old, r.Method == http.MethodPatch)
		if err != nil {
			status = http.StatusBadRequest
			return err
		}
		*current = updated
		return nil
	})
	s.listMu.Unlock()
	if err != nil {
		apiV1Fail(w, status, err)
		return
	}
	secret := ctl.SecretFromConfig(paths.Config())
	if old.DefaultTunnel != next.DefaultTunnel || old.Awg1On != next.Awg1On || old.Awg2On != next.Awg2On {
		ctl.SyncRoutesNow(apiAddr, secret)
		_, _ = ctl.CloseConns(apiAddr, secret, func(ctl.Conn) bool { return true })
	}
	if !slices.Equal(old.Awg2Presets, next.Awg2Presets) {
		ps := presets.Load()
		_, _ = closePresetImport(appliedImport{oldPresets: ps, newPresets: ps, oldSettings: old, newSettings: next})
	}
	revision := apiRevision(next)
	apiETag(w, revision)
	writeJSON(w, apiSettingsDocument{revision, next})
}

type apiRouteRule struct {
	Entry string `json:"entry"`
	Route string `json:"route"`
}
type apiRoutesDocument struct {
	Revision string         `json:"revision"`
	Rules    []apiRouteRule `json:"rules"`
	Moved    int            `json:"moved_connections,omitempty"`
	Warning  string         `json:"warning,omitempty"`
}

func currentAPIRoutes() []apiRouteRule {
	out := []apiRouteRule{}
	for _, spec := range ruleSpecs {
		for _, entry := range readEntries(spec.List) {
			out = append(out, apiRouteRule{entry, spec.ID})
		}
	}
	return out
}

func (s *Server) apiV1Routes(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.listMu.Lock()
		current := currentAPIRoutes()
		s.listMu.Unlock()
		revision := apiRevision(current)
		apiETag(w, revision)
		writeJSON(w, apiRoutesDocument{Revision: revision, Rules: current})
		return
	}
	if r.Method != http.MethodPut {
		apiV1Fail(w, http.StatusMethodNotAllowed, "GET or PUT required")
		return
	}
	var req apiRoutesDocument
	if !apiDecode(w, r, &req) {
		return
	}
	valid := map[string]string{}
	for _, spec := range ruleSpecs {
		valid[spec.ID] = spec.List
	}
	byFile, seen := map[string][]string{}, map[string]bool{}
	for i, row := range req.Rules {
		file := valid[row.Route]
		if file == "" {
			apiV1Fail(w, http.StatusBadRequest, fmt.Sprintf("rule %d: unknown route %q", i+1, row.Route))
			return
		}
		doc := ctl.ParseList(row.Entry, ctl.ListPolicy{AllowEnabledPresets: file != ""})
		if len(doc.Issues) != 0 || len(doc.Values()) != 1 {
			apiV1Fail(w, http.StatusBadRequest, fmt.Sprintf("rule %d: exactly one valid entry is required", i+1))
			return
		}
		entry := doc.Values()[0]
		key := strings.ToLower(entry)
		if seen[key] {
			apiV1Fail(w, http.StatusBadRequest, fmt.Sprintf("rule %d: duplicate entry %q", i+1, entry))
			return
		}
		seen[key] = true
		byFile[file] = append(byFile[file], entry)
	}
	// Revision check, write and response snapshot share the editor lock.
	s.listMu.Lock()
	revision := apiRevision(currentAPIRoutes())
	switch {
	case !apiMatch(r, revision):
		s.listMu.Unlock()
		apiV1Fail(w, http.StatusPreconditionFailed, "routes changed; fetch them again")
		return
	case req.Revision != "" && req.Revision != revision:
		s.listMu.Unlock()
		apiV1Fail(w, http.StatusConflict, "routes changed; fetch them again")
		return
	case req.Rules == nil:
		s.listMu.Unlock()
		apiV1Fail(w, http.StatusBadRequest, "rules array required")
		return
	}
	old, err := commitRouteEntries(byFile)
	next := currentAPIRoutes()
	s.listMu.Unlock()
	if err != nil {
		apiV1Fail(w, http.StatusInternalServerError, err)
		return
	}
	moved, closeErr := closeRouteEntriesChange(ruleSpecs, old, byFile)
	out := apiRoutesDocument{Revision: apiRevision(next), Rules: next, Moved: moved}
	if closeErr != nil {
		out.Warning = closeErr.Error()
	}
	apiETag(w, out.Revision)
	writeJSON(w, out)
}

func (s *Server) apiV1Verdicts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiV1Fail(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	d := verdictsData(r)
	writeJSON(w, map[string]any{"network": d.Cur, "selected_network": d.Net, "category": d.Cat, "counts": d.Counts, "rows": d.Rows})
}

func (s *Server) apiV1Presets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiV1Fail(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	on := map[string]bool{}
	for _, id := range loadSettings().Awg2Presets {
		on[id] = true
	}
	type item struct {
		presets.Preset
		Enabled bool `json:"enabled"`
	}
	var out []item
	for _, p := range presets.Load() {
		out = append(out, item{p, on[p.ID]})
	}
	type category struct {
		ID      string `json:"id"`
		Title   string `json:"title"`
		Builtin bool   `json:"builtin"`
	}
	var categories []category
	for _, c := range presets.Categories() {
		categories = append(categories, category{c.ID, c.Title, !c.Custom})
	}
	writeJSON(w, map[string]any{"categories": categories, "presets": out})
}
