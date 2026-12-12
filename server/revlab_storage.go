package server

import (
	"context"
	"errors"
	"net/http"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const revlabStorageUnavailable = "RevLab storage unavailable"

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
		if _, err := s.revlabStore(); err != nil {
			writeRevlabAPIErr(w, err)
			return
		}
		next(w, r)
	}
}
