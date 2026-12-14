package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

// No client paths, command lines, log selectors or cached stream frames.
type FixtureBinding struct {
	ManifestID   string                      `json:"fixture_manifest_id"`
	ManifestSHA  string                      `json:"fixture_manifest_sha"`
	Process      RuntimeProcessIdentity      `json:"process_identity"`
	Installation RuntimeInstallationIdentity `json:"installation"`
	RequestID    string                      `json:"request_id"`
}
type RuntimeEvidenceRequest struct {
	FixtureBinding
	Kind string `json:"kind"`
}
type RuntimeEvidenceResult struct {
	RuntimeEvidenceRequest
	DeviceID   string    `json:"device_id"`
	StartedAt  time.Time `json:"started_at"`
	CapturedAt time.Time `json:"captured_at"`
	Width      int       `json:"width,omitempty"`
	Height     int       `json:"height,omitempty"`
	Filter     string    `json:"filter"`
	Truncated  bool      `json:"truncated"`
	SHA256     string    `json:"sha256"`
	Size       int       `json:"size"`
	Data       []byte    `json:"data,omitempty"`
}

func decodeFixtureRequest(w http.ResponseWriter, r *http.Request, q any) bool {
	w.Header().Set("Cache-Control", "no-store")
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if validateDeviceID(r.PathValue("id")) != nil || r.URL.RawQuery != "" || d.Decode(q) != nil || d.Decode(new(any)) != io.EOF {
		writeJSONError(w, 400, "invalid fixture request")
		return false
	}
	return true
}

func (s *Server) fixtureBound(ctx context.Context, device string, b FixtureBinding) bool {
	f, ok := s.fridaRuns.fixtures[b.ManifestID]
	if !ok || !runtimeexp.IDPattern.MatchString(b.RequestID) || f.ManifestSHA256 != b.ManifestSHA || f.Package != runtimeexp.Package || f.APK.SHA256 != b.Installation.BaseAPKSHA256 || b.Installation.Status != "registered_build" || b.Process.PID <= 0 {
		return false
	}
	p, i, err := s.runtimeIdentity(ctx, device, runtimeexp.Package)
	return err == nil && p == b.Process && runtimeexp.JSONSHA(i) == runtimeexp.JSONSHA(b.Installation)
}

func (s *Server) fixtureForeground(ctx context.Context, device string) bool {
	d := runtimeDevice{s, s.toolPath("adb"), device, runtimeexp.Package}
	return queryFixtureFocus(func(view string) (string, error) { return d.query(ctx, "dumpsys", "window", view) })
}

var focusComponent = regexp.MustCompile(`^mCurrentFocus=Window\{[[:xdigit:]]+\s+u[0-9]+\s+([a-zA-Z0-9_.]+)/[a-zA-Z0-9_.$]+\}$`)

// A missing field may be a platform difference. An explicit null, foreign
// or ambiguous focus is never a reason to look for a more favorable answer.
func queryFixtureFocus(query func(string) (string, error)) bool {
	for _, view := range []string{"windows", "displays"} {
		raw, err := query(view)
		if err != nil {
			continue
		}
		found := false
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "mCurrentFocus=") {
				continue
			}
			match := focusComponent.FindStringSubmatch(line)
			if found || len(match) != 2 || match[1] != runtimeexp.Package {
				return false
			}
			found = true
		}
		if found {
			return true
		}
	}
	return false
}

func fixtureLogFilter(pid int) string {
	return fmt.Sprintf("main pid=%d RevLabFixture:I last=200 window=30s", pid)
}

func PNGDimensions(data []byte) (int, int, error) {
	if len(data) > runtimeexp.MaxScreenshot {
		return 0, 0, errors.New("screenshot too large")
	}
	c, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || c.Width > 8192 || c.Height > 8192 || c.Width*c.Height > 16000000 {
		return 0, 0, errors.New("invalid screen dimensions")
	}
	r := bytes.NewReader(data)
	if _, err = png.Decode(r); err != nil || r.Len() != 0 {
		return 0, 0, errors.New("invalid screenshot")
	}
	return c.Width, c.Height, nil
}

func (v RuntimeEvidenceResult) Validate(q RuntimeEvidenceRequest, device string) error {
	bad := errors.New("invalid fixture evidence receipt")
	if runtimeexp.JSONSHA(v.RuntimeEvidenceRequest) != runtimeexp.JSONSHA(q) || v.DeviceID != device || v.Size != len(v.Data) || v.SHA256 != runtimeexp.SHA(v.Data) || v.StartedAt.IsZero() || v.CapturedAt.Before(v.StartedAt) || v.CapturedAt.Sub(v.StartedAt) > 30*time.Second {
		return bad
	}
	switch q.Kind {
	case "screenshot":
		w, h, err := PNGDimensions(v.Data)
		if err != nil || w != v.Width || h != v.Height || v.Filter != "foreground_only" || v.Truncated {
			return bad
		}
	case "logcat":
		if len(v.Data) > runtimeexp.MaxLog || v.Filter != fixtureLogFilter(q.Process.PID) || v.Width != 0 || v.Height != 0 {
			return bad
		}
		if !bytes.Equal(v.Data, fixtureLogs(string(v.Data), q.Process.PID, v.StartedAt)) {
			return bad
		}
	default:
		return bad
	}
	return nil
}

// Parse only complete epoch-format lines. Never forward unrelated tags, device
// banners or unowned continuation lines, even if logcat ignores a selector.
func fixtureLogs(out string, pid int, now time.Time) []byte {
	var b bytes.Buffer
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[1] != strconv.Itoa(pid) || fields[4] != "RevLabFixture:" {
			continue
		}
		t, err := strconv.ParseInt(strings.SplitN(fields[0], ".", 2)[0], 10, 64)
		if err != nil || t < now.Unix()-30 || t > now.Unix()+2 {
			continue
		}
		if b.Len()+len(line)+1 > runtimeexp.MaxLog {
			break
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func (s *Server) handleRuntimeEvidence(w http.ResponseWriter, r *http.Request) {
	var q RuntimeEvidenceRequest
	if !decodeFixtureRequest(w, r, &q) {
		return
	}
	if q.Kind != "screenshot" && q.Kind != "logcat" {
		writeJSONError(w, 400, "unsupported attachment")
		return
	}
	device := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if !s.fixtureBound(ctx, device, q.FixtureBinding) {
		writeJSONError(w, 409, "fixture changed")
		return
	}
	v := RuntimeEvidenceResult{RuntimeEvidenceRequest: q, DeviceID: device, StartedAt: time.Now().UTC()}
	var err error
	if q.Kind == "screenshot" {
		if !s.fixtureForeground(ctx, device) {
			writeJSONError(w, 409, "fixture not foreground")
			return
		}
		v.Filter = "foreground_only"
		v.Data, err = s.captureScreenshot(ctx, device)
		if err == nil {
			v.Width, v.Height, err = PNGDimensions(v.Data)
		}
		if err == nil && !s.fixtureForeground(ctx, device) {
			err = errors.New("foreground changed")
		}
	} else {
		v.Filter = fixtureLogFilter(q.Process.PID)
		args := []string{"-s", device, "logcat", "-b", "main", "--pid=" + strconv.Itoa(q.Process.PID), "-v", "epoch", "-t", "200", "RevLabFixture:I", "*:S"}
		out, e := s.runTool(ctx, ToolExecRequest{Binary: s.toolPath("adb"), Args: args, Timeout: 5 * time.Second, StdoutLimit: runtimeexp.MaxLog, StderrLimit: 1024})
		if e != nil || out.TimedOut || out.ExitCode != 0 {
			err = errors.New("logcat unavailable")
		} else {
			v.Truncated = out.Truncated || out.StdoutTruncated || len(out.Stdout) >= runtimeexp.MaxLog || strings.Count(out.Stdout, "\n") >= 200
			v.Data = fixtureLogs(out.Stdout, q.Process.PID, v.StartedAt)
		}
	}
	v.CapturedAt = time.Now().UTC()
	if err != nil || !s.fixtureBound(ctx, device, q.FixtureBinding) {
		writeJSONError(w, 409, "capture failed or identity changed")
		return
	}
	v.Size = len(v.Data)
	v.SHA256 = runtimeexp.SHA(v.Data)
	writeJSON(w, 200, v)
}
