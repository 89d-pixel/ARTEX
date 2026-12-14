package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const revlabStorageUnavailable = "RevLab storage unavailable"

func revlabIsE2EFixture(t revlabstore.TargetRecord) bool {
	return revlabMetaBool(t.Meta, "is_e2e_fixture")
}

func revlabIsTestModeRequest(r *http.Request) bool {
	return r != nil && strings.TrimSpace(r.Header.Get("X-Revlab-Test-Mode")) == "1"
}

func revlabIsWriteMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func revlabRequestTargetIDForGuard(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v := strings.TrimSpace(r.PathValue("targetId")); v != "" {
		return v
	}
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/revlab/targets/") {
		if v := strings.TrimSpace(r.PathValue("id")); v != "" {
			return v
		}
	}
	return ""
}

func (s *Server) openRevlabStore(ctx context.Context) (*revlabstore.Store, error) {
	// Bare test servers have no PostgreSQL backend. Never substitute memory
	// once a backend is configured: Open(ctx, nil) also creates a memory store.
	if s.m == nil || s.m.pg == nil {
		return revlabstore.NewMemory(), nil
	}
	if s.m.pg.DB == nil {
		return nil, errors.New("missing PostgreSQL database handle")
	}
	return revlabstore.Open(ctx, s.m.pg.DB)
}

// Internal callers bypass the HTTP middleware. Use the same error for both
// paths, including operations that would otherwise use the raw SQL handle.
func (s *Server) revlabStore() (*revlabstore.Store, error) {
	st := s.revlabSvc().store
	if st == nil {
		return nil, revlabErrf(http.StatusServiceUnavailable, revlabStorageUnavailable)
	}
	return st, nil
}

func (s *Server) requireRevlabStorage(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st, err := s.revlabStore()
		if err != nil {
			writeRevlabAPIErr(w, err)
			return
		}
		if revlabIsTestModeRequest(r) && revlabIsWriteMethod(r.Method) {
			if targetID := revlabRequestTargetIDForGuard(r); targetID != "" && revlabValidateTargetID(targetID) == nil {
				if t, ok, gErr := st.GetTargetByID(r.Context(), targetID); gErr == nil && ok && !revlabIsE2EFixture(t) {
					writeErr(w, http.StatusForbidden, fmt.Sprintf("X-Revlab-Test-Mode: 1 refuses writes against non-fixture target %q", targetID))
					return
				}
			}
		}
		next(w, r)
	}
}
