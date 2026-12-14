package hostd

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

// handleDoctor serves GET /v1/doctor: this machine's readiness report.
//
// Query parameters:
//
//	refresh=1        re-run the probe first (after the user installed a tool)
//	ca_cert_ready=1  the ARTEX server holds the MITM CA; hostd cannot see the
//	                 server's data dir, so the caller vouches for it
func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	snap := s.Snapshot()
	if queryFlag(q.Get("refresh")) || snap.ProbedAt.IsZero() {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		snap = s.RefreshProbe(ctx)
	}
	paths := doctorToolPaths(snap)
	writeJSON(w, http.StatusOK, HostDoctorResponse{
		DoctorReport:  revlab.EvaluateReadiness(snap.Host, paths, queryFlag(q.Get("ca_cert_ready"))),
		ToolPaths:     paths,
		PythonPath:    snap.PythonPath,
		PythonModules: snap.PythonModules,
		Env:           probeEnvSnapshot(),
		EnvVars:       append([]string(nil), probeEnvVars...),
		ProbedAt:      snap.ProbedAt,
	})
}

// doctorToolPaths keys detected paths by catalog tool ID, which is what
// revlab.EvaluateReadiness looks up. The probe stores paths under finer keys
// (avd_emulator, frida_python, ...); without this the report would say "avd
// ok" with an empty detected_path.
func doctorToolPaths(snap ProbeResult) map[string]string {
	out := make(map[string]string, len(snap.ToolPaths)+len(snap.Host.Tools))
	for k, v := range snap.ToolPaths {
		out[k] = v
	}
	keys := make([]string, 0, len(snap.ToolPaths))
	for k := range snap.ToolPaths {
		keys = append(keys, k)
	}
	// Prefer an executable key (avd_emulator) over a data dir key (avd_dir).
	sort.Slice(keys, func(i, j int) bool {
		di, dj := strings.HasSuffix(keys[i], "_dir"), strings.HasSuffix(keys[j], "_dir")
		if di != dj {
			return dj
		}
		return keys[i] < keys[j]
	})
	for _, id := range snap.Host.Tools {
		if out[id] != "" {
			continue
		}
		for _, k := range keys {
			if strings.HasPrefix(k, id+"_") && snap.ToolPaths[k] != "" {
				out[id] = snap.ToolPaths[k]
				break
			}
		}
	}
	return out
}

func queryFlag(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
