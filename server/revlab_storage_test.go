package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

// Fail the first migration statement without opening a real connection.
type revlabOfflineConnector struct{ attempts int }

func (c *revlabOfflineConnector) Connect(context.Context) (driver.Conn, error) {
	c.attempts++
	return nil, errors.New("synthetic database failure")
}

func (*revlabOfflineConnector) Driver() driver.Driver { return nil }

func checkRevlabStorageStatus(t *testing.T, mux *apiMux, available bool) {
	t.Helper()
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/revlab/status", nil))
	var body map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil ||
		body["storage_available"] != available || body["enabled"] != available {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	if !available && body["storage_error"] != revlabStorageUnavailable {
		t.Fatalf("expected a generic storage error, got %s", w.Body)
	}
}

func TestRevlabStorageMigrationFailure(t *testing.T) {
	t.Setenv("ARTEX_REVLAB_ENABLED", "1")
	t.Setenv("ARTEX_REVLAB_HOSTD_URL", "")
	c := &revlabOfflineConnector{}
	pool := sql.OpenDB(c)
	defer pool.Close()
	s := &Server{m: &Manager{pg: &db.DB{DB: pool}}}
	s.initRevlab(t.TempDir())
	svc := s.revlab
	if svc == nil || svc.enabled || svc.store != nil || c.attempts != 1 {
		t.Fatalf("failed migration must disable RevLab without fallback (attempts=%d)", c.attempts)
	}
	defer svc.close()

	mux := newAPIMux()
	s.registerRevlabRoutes(mux)
	checkRevlabStorageStatus(t, mux, false)
	params := strings.NewReplacer("{id}", "test", "{targetId}", "test")
	for pattern := range mux.perms {
		if pattern == "GET /api/revlab/status" {
			continue
		}
		method, path, _ := strings.Cut(pattern, " ")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, params.Replace(path), nil))
		var body map[string]any
		if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != revlabStorageUnavailable {
			t.Errorf("%s: got %d %s", pattern, w.Code, w.Body)
		}
	}
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health", nil))
	if w.Code != http.StatusNoContent {
		t.Errorf("unrelated route: got %d", w.Code)
	}

	check := func(err error) {
		t.Helper()
		var apiErr *revlabAPIError
		if !errors.As(err, &apiErr) || apiErr.status != http.StatusServiceUnavailable || apiErr.msg != revlabStorageUnavailable {
			t.Errorf("expected storage 503, got %v", err)
		}
	}
	ctx := t.Context()
	_, err := s.revlabFindTarget(ctx, "test", 0)
	check(err)
	_, err = s.revlabLoadFlows(ctx, "test")
	check(err)
	_, err = s.revlabSaveFlows(ctx, "test", []callgraph.FeatureFlow{{ID: "one"}})
	check(err)
	_, err = s.revlabResetCallGraph(ctx, "test")
	check(err)
	_, err = s.revlabQueryPaths(ctx, "test", "", "", "", 0, 0)
	check(err)
	_, err = s.revlabUpsertCallGraph(ctx, "test", revlabUpsertRequest{}, 0)
	check(err)
	if s.revlabSvc() != svc || c.attempts != 1 {
		t.Errorf("request retried initialization or accessed SQL after failure (attempts=%d)", c.attempts)
	}
}

func TestRevlabStorageMissingHandle(t *testing.T) {
	s := &Server{m: &Manager{pg: &db.DB{}}}
	if st, err := s.openRevlabStore(t.Context()); err == nil || st != nil {
		t.Fatal("configured PostgreSQL without a handle must not use memory")
	}
}

func TestRevlabStorageStatusReadFailure(t *testing.T) {
	pool := sql.OpenDB(&revlabOfflineConnector{})
	defer pool.Close()
	s := &Server{revlab: &revlabService{enabled: true, store: revlabstore.New(pool)}}
	mux := newAPIMux()
	s.registerRevlabRoutes(mux)
	checkRevlabStorageStatus(t, mux, false)
}

func TestRevlabStorageNoDatabase(t *testing.T) {
	t.Setenv("ARTEX_REVLAB_ENABLED", "1")
	t.Setenv("ARTEX_REVLAB_HOSTD_URL", "")
	for _, m := range []*Manager{nil, {}} {
		s := &Server{m: m}
		s.initRevlab(t.TempDir())
		defer s.revlab.close()
		mux := newAPIMux()
		s.registerRevlabRoutes(mux)
		checkRevlabStorageStatus(t, mux, true)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/revlab/hosts", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("in-memory hosts: %d %s", w.Code, w.Body)
		}
		if reset, err := s.revlabResetCallGraph(t.Context(), "test"); err != nil || reset {
			t.Fatalf("in-memory reset: got %v, %v", reset, err)
		}
	}
}
