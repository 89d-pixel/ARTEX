package hostd

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

const LiveScoreCase = "liveScoreSequence"

type FixtureTestRequest struct {
	FixtureBinding
	CaseID  string `json:"case_id"`
	TestSHA string `json:"test_apk_sha256"`
	Action  string `json:"action"`
}
type FixtureTestResult struct {
	Diagnostics map[string]string `json:"diagnostics,omitempty"`
	FixtureTestRequest
	DeviceID   string  `json:"device_id"`
	Generation int64   `json:"reset_generation"`
	Scores     []int32 `json:"fixture_score"`
	Sequence   []int   `json:"fixture_event_seq"`
	OK         bool    `json:"ok"`
}

func RegisteredTest(f runtimeexp.Fixture) bool {
	return f.Package == runtimeexp.Package && runtimeexp.DigestPattern.MatchString(f.TestAPK.SHA256) && len(f.APK.CertificateSHA256) > 0 && slices.Equal(f.TestAPK.CertificateSHA256, f.APK.CertificateSHA256) && slices.Contains(f.Cases, LiveScoreCase)
}

func (s *Server) installedFixtureTest(ctx context.Context, device string, q FixtureTestRequest) bool {
	f, ok := s.fridaRuns.fixtures[q.ManifestID]
	if !ok || !RegisteredTest(f) || q.TestSHA != f.TestAPK.SHA256 || q.CaseID != LiveScoreCase {
		return false
	}
	d := runtimeDevice{s, s.toolPath("adb"), device, runtimeexp.Package + ".test"}
	path, err := d.query(ctx, "pm", "path", d.pkg)
	apk := strings.TrimPrefix(path, "package:")
	if err != nil || path == apk || !validRuntimePath(apk) || !strings.HasPrefix(apk, "/data/app/") || !strings.HasSuffix(apk, "/base.apk") {
		return false
	}
	hash, err := d.query(ctx, "sha256sum", apk)
	parts := strings.Fields(hash)
	return err == nil && len(parts) == 2 && parts[0] == q.TestSHA && parts[1] == apk
}

func parseFixtureResult(output string, v *FixtureTestResult) error {
	bad := errors.New("invalid fixture instrumentation result")
	// Keep only bounded diagnostics, never arbitrary runner output or node text.
	for _, line := range strings.Split(output, "\n") {
		line, ok := strings.CutPrefix(strings.TrimSpace(line), "INSTRUMENTATION_RESULT: ")
		if !ok {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "failure", "step", "foreground", "message", "nodes":
			if v.Diagnostics == nil {
				v.Diagnostics = map[string]string{}
			}
			limit := 256
			if key == "nodes" {
				limit = 1536
			}
			if len(value) > limit {
				value = value[:limit]
			}
			v.Diagnostics[key] = value
		}
	}
	if len(v.Diagnostics) != 0 {
		v.OK = false
		return bad
	}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "INSTRUMENTATION_RESULT: samples="):
			if len(v.Scores) != 0 {
				return bad
			}
			for i, item := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "INSTRUMENTATION_RESULT: samples="), ";"), ";") {
				seq, score, ok := strings.Cut(item, ":")
				n, err := strconv.ParseInt(score, 10, 32)
				if !ok || err != nil || seq != strconv.Itoa(i) || i >= 4 {
					return bad
				}
				v.Sequence = append(v.Sequence, i)
				v.Scores = append(v.Scores, int32(n))
			}
		case strings.HasPrefix(line, "INSTRUMENTATION_RESULT: generation="):
			if v.Generation != 0 {
				return bad
			}
			n, err := strconv.ParseInt(strings.TrimPrefix(line, "INSTRUMENTATION_RESULT: generation="), 10, 64)
			if err != nil || n <= 0 {
				return bad
			}
			v.Generation = n
		case line == "INSTRUMENTATION_CODE: -1" && !v.OK:
			v.OK = true
		case line != "":
			return bad
		}
	}
	if !v.OK || v.Generation <= 0 || len(v.Scores) != 4 || v.Scores[0] != 0 {
		return bad
	}
	return nil
}

func (s *Server) handleFixtureTests(w http.ResponseWriter, r *http.Request) {
	var q FixtureTestRequest
	if !decodeFixtureRequest(w, r, &q) {
		return
	}
	if q.Action != "instrumentation" && q.Action != "back" {
		writeJSONError(w, 400, "unsupported fixture action")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	device := r.PathValue("id")
	if !s.fixtureBound(ctx, device, q.FixtureBinding) || !s.installedFixtureTest(ctx, device, q) || !s.fixtureForeground(ctx, device) {
		writeJSONError(w, 409, "fixture preconditions not met")
		return
	}
	args := []string{"-s", device, "shell", "am", "instrument", "-w", runtimeexp.Package + ".test/" + runtimeexp.Package + ".LiveScoreRunner"}
	if q.Action == "back" {
		var err error
		args, err = buildInputADBArgs(device, InputEvent{Action: "keyevent", KeyCode: "KEYCODE_BACK"})
		if err != nil {
			writeJSONError(w, 400, "invalid fixture input")
			return
		}
	}
	out, err := s.runTool(ctx, ToolExecRequest{Binary: s.toolPath("adb"), Args: args, Timeout: 18 * time.Second, StdoutLimit: 8192, StderrLimit: 1024})
	v := FixtureTestResult{FixtureTestRequest: q, DeviceID: device}
	if err == nil && !out.Truncated && !out.TimedOut && out.ExitCode == 0 {
		if q.Action == "instrumentation" {
			v.OK = parseFixtureResult(out.Stdout, &v) == nil
		} else {
			v.OK = true
		}
	}
	if !s.fixtureBound(ctx, device, q.FixtureBinding) {
		writeJSONError(w, 409, "fixture identity changed during test")
		return
	}
	writeJSON(w, 200, v)
}
