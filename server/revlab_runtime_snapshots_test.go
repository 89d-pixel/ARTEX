package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/revlab/hostd"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabRuntimeSnapshotBranches(t *testing.T) {
	rs, _, id := analysisRunFixture(t)
	svc := rs.s.revlabSvc()
	u := "/api/revlab/targets/" + id
	runResponse(t, rs, u+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Inspect local fixture", Strategy: "static", Key: "snapshots"})
	run := waitAnalysisRun(t, rs, u+"/analysis-runs?project_id=p1&mode=feature&line_id=one", "waiting")
	data := revlabTestELF(t)
	var calls atomic.Int32
	var extra, corrupt, legacy atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/v1/devices/dev/runtime-snapshots":
			var req hostd.RuntimeCaptureRequest
			if json.NewDecoder(r.Body).Decode(&req) != nil || !req.Consent || req.TaskID != run.TaskID {
				w.WriteHeader(400)
				return
			}
			c := hostd.RuntimeCapture{ID: req.ID, DeviceID: "dev", HostID: "local", TaskID: req.TaskID, Package: req.Package}
			if !legacy.Load() {
				runtimeTestIdentity(&c)
			}
			for _, name := range []string{"liba.so", "libb.so"} {
				if !extra.Load() && name == "libb.so" {
					continue
				}
				p := "/data/app/com.example.demo-abc/lib/" + name
				m := hostd.RuntimeModule{ID: fmt.Sprintf("mod-%x", sha256.Sum256([]byte(p)))[:28], Path: p, Name: name, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Status: "captured"}
				m.ArtifactRelPath = m.ArtifactPath(c.ID)
				c.Modules = append(c.Modules, m)
			}
			json.NewEncoder(w).Encode(c)
		case "/v1/workspace/file":
			if r.URL.Query().Get("task_id") != run.TaskID {
				w.WriteHeader(403)
				return
			}
			if corrupt.Load() {
				w.Write(make([]byte, len(data)))
				return
			}
			w.Write(data)
		default:
			w.WriteHeader(404)
		}
	}))
	defer fake.Close()
	if err := svc.store.UpsertHost(context.Background(), revlabstore.HostRecord{ID: "local", Name: "local", Endpoint: fake.URL, Online: true}); err != nil {
		t.Fatal(err)
	}
	bindRuntimeTestTarget(t, rs, id, "local", "dev", "com.example.demo")
	endpoint := u + "/runtime-snapshots"
	req := runtimeSnapshotRequest{ProjectID: "p1", RunID: run.ID, DeviceID: "dev", HostID: "local", Package: "com.example.demo", Phase: "baseline", Consent: true, Branch: "A"}
	send := func(method, query string, status int) revlabRuntimeSnapshot {
		t.Helper()
		body, _ := json.Marshal(req)
		r, err := http.NewRequest(method, rs.ts.URL+endpoint+query, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+rs.token)
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		w.Code = response.StatusCode
		_, _ = w.Body.ReadFrom(response.Body)
		response.Body.Close()
		if w.Code != status {
			t.Fatalf("%s %d: %s", method, w.Code, w.Body)
		}
		var res struct {
			Snapshot  revlabRuntimeSnapshot   `json:"snapshot"`
			Snapshots []revlabRuntimeSnapshot `json:"snapshots"`
		}
		if status == 200 && json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatal(w.Body)
		}
		if method == "GET" && status == 200 && len(res.Snapshots) != 3 {
			t.Fatal(w.Body)
		}
		return res.Snapshot
	}
	a := send("POST", "", 200)
	req.Branch = "B"
	b := send("POST", "", 200)
	req.Phase = "authenticated"
	req.BaselineID = a.ID
	before := calls.Load()
	send("POST", "", 409)
	req.DeviceID = "other"
	req.BaselineID = b.ID
	send("POST", "", 409)
	req.DeviceID = "dev"
	req.RunID = "unknown"
	send("POST", "", 409)
	req.RunID = run.ID
	req.Consent = false
	send("POST", "", 400)
	req.Consent = true
	if calls.Load() != before {
		t.Fatal("invalid scope reached hostd")
	}
	extra.Store(true)
	c := send("POST", "", 200)
	if len(c.Modules) != 2 || c.Modules[0].IsNew || !c.Modules[1].IsNew || c.Modules[0].ComponentTargetID == "" || c.Modules[0].ComponentTargetID != a.Modules[0].ComponentTargetID {
		t.Fatal(c)
	}
	p := filepath.Join(rs.dataDir, "tasks", run.TaskID, c.Modules[0].ArtifactRelPath)
	if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, data) {
		t.Fatal(err)
	}
	component, found, err := svc.store.GetTargetByID(t.Context(), c.Modules[0].ComponentTargetID)
	if err != nil || !found || component.ID == id || component.Meta["static_analyzed_sha256"] != component.SHA256 {
		t.Fatalf("%+v %v warnings=%v", component, err, c.Warnings)
	}
	objs, err := svc.store.ListProjectObjects(t.Context(), "p1")
	if err != nil || len(objs) != 2 {
		t.Fatal(objs, err)
	}
	for _, o := range objs {
		if (o.TargetID == id && o.Role != "primary") || (o.TargetID == component.ID && o.Role != "component") {
			t.Fatal(o)
		}
	}
	legacy.Store(true)
	send("POST", "", 501)
	legacy.Store(false)
	corrupt.Store(true)
	send("POST", "", 502)
	query := "?project_id=p1&run_id=" + run.ID
	send("GET", query, 200)
	send("GET", strings.Replace(query, "p1", "other", 1), 409)
	// The test driver calls the shared service, without a loopback HTTP call.
	corrupt.Store(false)
	req.Phase, req.BaselineID = "baseline", ""
	direct, err := rs.s.captureRuntimeSnapshot(t.Context(), id, req)
	if err != nil || direct.RunID != run.ID || direct.SchemaVersion != 1 {
		t.Fatal(direct, err)
	}
}
