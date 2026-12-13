package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabReadOnlyAllowPattern(t *testing.T) {
	re := regexp.MustCompile(revlabReadOnlyAllowPattern)
	for _, tool := range []string{
		"revlab_static_triage",
		"revlab_static_apk_info",
		"revlab_host_probe",
		"revlab_ida_analyze",
		"revlab_ghidra_analyze",
		"revlab_neverd_analyze",
		"revlab_deobf_run",
		"revlab_emulate_unicorn",
		"revlab_device_read",
		"revlab_custom_tool_run",
	} {
		for _, prefix := range []string{"", "mcp__revlab-hostd__", "mcp__revlab_static__"} {
			if !re.MatchString(prefix + tool) {
				t.Errorf("missing readonly allow match: %s%s", prefix, tool)
			}
		}
	}
	for _, tool := range []string{
		"Bash",
		"revlab_device_exec",
		"revlab_frida_run",
		"revlab_dbg_exec",
		"mcp__revlab-hostd__revlab_device_exec",
		"mcp__revlab-hostd__revlab_frida_run",
		"mcp__revlab-hostd__revlab_dbg_exec",
		"not_revlab_host_probe",
	} {
		if re.MatchString(tool) {
			t.Errorf("unexpected readonly allow match: %s", tool)
		}
	}
}

func TestRevlabDynamicApprovalPattern(t *testing.T) {
	re := regexp.MustCompile(revlabDynamicApprovalPattern)
	for _, tool := range []string{"revlab_device_exec", "revlab_frida_run", "revlab_dbg_exec"} {
		for _, prefix := range []string{"", "mcp__host__", "mcp__host_one__", "mcp__revlab-hostd__"} {
			if !re.MatchString(prefix + tool) {
				t.Errorf("missing approval match: %s%s", prefix, tool)
			}
		}
	}
	for _, tool := range []string{"Bash", "mcp__other__read", "revlab_device_read", "revlab_static_info", "revlab_neverd_analyze", "revlab_dbg_exec_extra", "not_revlab_device_exec"} {
		if re.MatchString(tool) {
			t.Errorf("unexpected approval match: %s", tool)
		}
	}
}

func TestRevlabHostToolConfigProxy(t *testing.T) {
	var stored = map[string]any{
		"config_path": "/tmp/tools.json",
		"overrides":   map[string]string{"neverd": "/opt/neverd"},
		"env":         map[string]string{},
		"custom_tools": []map[string]any{
			{"id": "radare2-fast", "name": "R2 Fast", "binary": "/usr/local/bin/r2", "args": []string{"-v"}},
		},
	}
	probed := 0
	hostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer secret-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/probe":
			probed++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"host": map[string]any{
					"id":       "mac-test",
					"name":     "Mac Test",
					"os":       "darwin",
					"arch":     "arm64",
					"endpoint": "http://" + r.Host,
					"online":   true,
					"tools":    []string{"neverd", "radare2-fast"},
					"devices":  []any{},
				},
			})
		case "/v1/config/tools":
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPut {
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					http.Error(w, "bad json", http.StatusBadRequest)
					return
				}
				stored["overrides"] = body["overrides"]
				stored["env"] = body["env"]
				stored["custom_tools"] = body["custom_tools"]
			}
			_ = json.NewEncoder(w).Encode(stored)
		default:
			http.NotFound(w, r)
		}
	}))
	defer hostd.Close()

	rs := newRevlabTestServer(t, hostd.URL, "secret-tok")
	// Register host via heartbeat so GET/PUT /api/revlab/hosts/mac-test/tool-config resolves it.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/hosts/heartbeat", map[string]any{
		"id":       "mac-test",
		"name":     "Mac Test",
		"os":       "darwin",
		"arch":     "arm64",
		"endpoint": hostd.URL,
		"online":   true,
		"tools":    []string{"neverd"},
	})
	if code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", code, body)
	}

	code, body = rs.do(t, http.MethodGet, "/api/revlab/hosts/mac-test/tool-config", nil)
	if code != http.StatusOK {
		t.Fatalf("GET tool-config: %d %s", code, body)
	}
	if !strings.Contains(string(body), "/opt/neverd") {
		t.Fatalf("GET tool-config missing override: %s", body)
	}

	code, body = rs.do(t, http.MethodPut, "/api/revlab/hosts/mac-test/tool-config", map[string]any{
		"overrides":    map[string]string{"neverd": "/usr/local/bin/neverd"},
		"env":          map[string]string{"REVLAB_NEVERD_PATH": "/usr/local/bin/neverd"},
		"custom_tools": []map[string]any{},
	})
	if code != http.StatusOK {
		t.Fatalf("PUT tool-config: %d %s", code, body)
	}
	if !strings.Contains(string(body), "/usr/local/bin/neverd") {
		t.Fatalf("PUT tool-config did not echo updated path: %s", body)
	}
	if probed == 0 {
		t.Fatalf("expected PUT tool-config to refresh host probe")
	}
}

func TestRevlabResearchProjectScopeAPI(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	code, body := rs.upload(t, nil, "shared.apk", []byte("PK\x03\x04shared-project-fixture"))
	if code != http.StatusCreated {
		t.Fatalf("upload: %d %s", code, body)
	}
	targetID := revlabDecode(t, body)["id"].(string)
	base := "/api/revlab/targets/" + targetID + "/research"
	do := func(method, path string, data map[string]string, want int) []byte {
		t.Helper()
		code, body := rs.do(t, method, base+path, data)
		if code != want {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, code, want, body)
		}
		return body
	}
	// Unbound business project_id must be rejected with 403 Forbidden.
	do(http.MethodPost, "/lines", map[string]string{"title": "Unbound", "project_id": "a"}, http.StatusForbidden)
	// Attach projects "a" and "b" to this target in revlab_project_objects.
	st := rs.s.revlabSvc().store
	for _, pid := range []string{"a", "b"} {
		if _, err := st.UpsertBusinessProject(t.Context(), revlabstore.BusinessProjectRecord{ID: pid, Name: pid, Status: "active"}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AttachProjectObject(t.Context(), revlabstore.ProjectObjectRecord{ProjectID: pid, TargetID: targetID}); err != nil {
			t.Fatal(err)
		}
	}
	a := revlabDecode(t, do(http.MethodPost, "/lines", map[string]string{"title": "A", "project_id": "a"}, http.StatusCreated))
	b := revlabDecode(t, do(http.MethodPost, "/lines?project_id=b", map[string]string{"title": "B"}, http.StatusCreated))
	if a["project_id"] != "a" || b["project_id"] != "b" {
		t.Fatalf("incorrect project in created lines: %v %v", a, b)
	}
	do(http.MethodPost, "/lines?project_id=b", map[string]string{"title": "bad", "project_id": "a"}, http.StatusBadRequest)
	line := "/lines/" + a["id"].(string)
	entry := revlabDecode(t, do(http.MethodPost, line+"/entries?project_id=a", map[string]string{"title": "A note"}, http.StatusCreated))
	entryPath := "/entries/" + entry["id"].(string)
	// P0-01: Unscoped (empty project_id) write against a project-scoped entry must be rejected (404).
	do(http.MethodPatch, entryPath, map[string]string{"line_id": b["id"].(string)}, http.StatusNotFound)
	// Scoped project "a" cannot move an entry into project "b"'s line (400).
	do(http.MethodPatch, entryPath+"?project_id=a", map[string]string{"line_id": b["id"].(string)}, http.StatusBadRequest)
	// Unscoped delete of a project-scoped entry must also be rejected (404).
	do(http.MethodDelete, entryPath, nil, http.StatusNotFound)
	do(http.MethodDelete, entryPath+"?project_id=b", nil, http.StatusNotFound)
	do(http.MethodDelete, line+"?project_id=b", nil, http.StatusNotFound)
	for project, count := range map[string]int{"a": 1, "b": 0} {
		var ws revlabResearchWorkspaceDTO
		if err := json.Unmarshal(do(http.MethodGet, "?project_id="+project, nil, http.StatusOK), &ws); err != nil {
			t.Fatal(err)
		}
		if len(ws.Lines) != 1 || ws.Lines[0].ProjectID != project || len(ws.Lines[0].Entries) != count {
			t.Fatalf("project %s: unexpected workspace %+v", project, ws)
		}
	}
}
