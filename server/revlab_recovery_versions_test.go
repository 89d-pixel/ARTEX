package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryConcurrentPublicationAndEvidenceScope(t *testing.T) {
	rs, _, target := analysisRunFixture(t)
	base := "/api/revlab/targets/" + target
	runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Record provenance", Strategy: "static", Key: "metadata"})
	run := waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=p1&mode=feature&line_id=one", "waiting")
	sc, err := rs.s.resolveRuntimeScope(t.Context(), target, RuntimeScopeInput{ProjectID: "p1", RunID: run.ID}, RuntimeScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	obs := runtimeObservation{SchemaVersion: 1, Revision: 1, ID: "obs-test-note", Scope: sc, TargetID: target, State: "completed", CreatedAt: now, FinishedAt: &now}
	if _, err := rs.s.revlabSvc().store.SaveRuntimeObservation(t.Context(), obs.entity(), 0, nil); err != nil {
		t.Fatal(err)
	}
	dir := revlabDecompiledDir(rs.dataDir, target)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "note.c"), []byte("int a;"), 0600); err != nil {
		t.Fatal(err)
	}
	path := base + "/code/recovery?project_id=p1&kind=workspace&path=note.c"
	head := ""
	q := recoveryRequest{Expected: &head, SourceSHA: recoveryHash("int a;"), Recovered: "int renamed;", recoveryNotes: recoveryNotes{Tool: "editor", Logic: "note", Steps: "rename", ObservationRefs: []recoveryObservationRef{{ID: obs.ID, RunID: "wrong-run"}}}}
	revlabExpectStatus(t, rs, "POST", path, q, 409)
	q.ObservationRefs[0].RunID = run.ID
	q.ObservationRefs[0].SHA = strings.Repeat("a", 64)
	revlabExpectStatus(t, rs, "POST", path, q, 409)
	q.ObservationRefs[0].SHA = ""
	start := make(chan struct{})
	responses := make(chan int, 2)
	for _, key := range []string{"first", "second"} {
		q.IdempotencyKey = key
		raw, _ := json.Marshal(q)
		req, err := http.NewRequestWithContext(t.Context(), "POST", rs.ts.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+rs.token)
		go func() {
			<-start
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				responses <- 0
				return
			}
			res.Body.Close()
			responses <- res.StatusCode
		}()
	}
	close(start)
	counts := map[int]int{}
	for range 2 {
		counts[<-responses]++
	}
	if counts[201] != 1 || counts[409] != 1 {
		t.Fatal(counts)
	}
	history := revlabExpectStatus(t, rs, "GET", base+"/code/recovery?project_id=p1", nil, 200)
	var result struct {
		Versions []recoveryManifest `json:"versions"`
	}
	if json.Unmarshal(history, &result) != nil || len(result.Versions) != 1 || result.Versions[0].ObservationRefs[0].SHA != recoveryDigest(obs) {
		t.Fatal(string(history))
	}
	id := result.Versions[0].ID
	revlabExpectStatus(t, rs, "GET", base+"/code/recovery/"+id+"/export?project_id=p1", nil, 200)
	obs.Revision++
	obs.Purpose = "changed"
	if _, err := rs.s.revlabSvc().store.SaveRuntimeObservation(t.Context(), obs.entity(), 1, nil); err != nil {
		t.Fatal(err)
	}
	revlabExpectStatus(t, rs, "GET", base+"/code/recovery/"+id+"/export?project_id=p1", nil, 409)
}

func TestRecoveryRestoreCASAndReconciliation(t *testing.T) {
	rs, _, target := analysisRunFixture(t)
	dir := revlabDecompiledDir(rs.dataDir, target)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	original := "int a = 1;\n"
	file := filepath.Join(dir, "notes.c")
	if err := os.WriteFile(file, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	base := "/api/revlab/targets/" + target + "/code/recovery"
	source := base + "?project_id=p1&kind=workspace&path=notes.c"
	save := func(text, head, key string) recoveryVersion {
		q := recoveryRequest{SourceSHA: recoveryHash(original), Recovered: text, Expected: &head, IdempotencyKey: key, recoveryNotes: recoveryNotes{Tool: "editor", Logic: "local note", Steps: "rename"}}
		var v recoveryVersion
		if err := json.Unmarshal(revlabExpectStatus(t, rs, "POST", source, q, 201), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	a := save("int b = 1;", "", "save-one")
	b := save("int c = 1;", a.ID, "save-two")
	if b.Parent != a.ID {
		t.Fatal("parent lost")
	}
	route := base + "/" + a.ID + "/restore"
	body := map[string]string{"project_id": "p1", "expected_current_version_id": b.ID, "source_sha256": a.SourceSHA, "note": "restore local draft", "idempotency_key": "restore-one"}
	revlabExpectStatus(t, rs, "POST", route+"?project_id=p1", body, 400)
	var restored recoveryVersion
	raw := revlabExpectStatus(t, rs, "POST", route, body, 201)
	if json.Unmarshal(raw, &restored) != nil || restored.ID == a.ID || restored.Parent != b.ID || restored.RestoredFrom != a.ID || restored.Recovered != a.Recovered {
		t.Fatal(string(raw))
	}
	again := revlabDecode(t, revlabExpectStatus(t, rs, "POST", route, body, 200))
	if again["id"] != restored.ID {
		t.Fatal("duplicate restore")
	}
	body["note"] = "different request"
	revlabExpectStatus(t, rs, "POST", route, body, 409)
	body["idempotency_key"] = "restore-two"
	revlabExpectStatus(t, rs, "POST", route, body, 409)
	body["expected_current_version_id"] = restored.ID
	if err := os.WriteFile(file, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	revlabExpectStatus(t, rs, "POST", route, body, 409)
	revlabExpectStatus(t, rs, "GET", base+"/"+restored.ID+"/export?project_id=p1", nil, 200)
	versionFile := filepath.Join(rs.dataDir, restored.dir(), restored.ID)
	saved, err := os.ReadFile(versionFile)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(versionFile, []byte(strings.Replace(string(saved), "restore local draft", "modified note", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	revlabExpectStatus(t, rs, "GET", base+"/"+restored.ID+"/export?project_id=p1", nil, 404)
}
