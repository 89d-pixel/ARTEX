package server

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestRevlabFailedPreparationNeverStartsTask(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	fake := newRevlabFakeTasks(rs)
	code, body := rs.upload(t, nil, "fixture.apk", []byte("sample fixture"))
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, body)
	}
	id := revlabDecode(t, body)["id"].(string)
	// A regular file in place of the workspace blocks preparation even as root.
	if err := os.MkdirAll(filepath.Join(rs.dataDir, "tasks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rs.dataDir, "tasks", "101"), []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", nil, http.StatusInternalServerError)
	specs, started := fake.snapshot()
	if len(specs) != 1 || len(started) != 0 {
		t.Fatalf("preparation must stop before dispatch: created=%d started=%v", len(specs), started)
	}
}
