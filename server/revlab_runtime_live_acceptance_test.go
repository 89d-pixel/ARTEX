package server

// This opt-in acceptance test executes the existing registered fixture script on
// a real device. Neither hostd's CommandRunner nor FrameCapturer is replaced.
// Only analysis-task metadata and the RevLab store use isolated in-memory state.
import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const liveFixtureDevice = "127.0.0.1:26656"
const liveFixtureAPK = "eb14d639a78020d8b438068e35e8ffe55b25e82109d6f0e632bd1b963251893f"
const liveFixtureTestAPK = "9c51a2f36a2fc8f925b00b3fe4b429b864e1e342793e6712b0af8e1d69468901"
const liveFixtureScript = "e615d319f8d0045c783994cc3e2ab02efd10995ffde7b12724f0fb2c08963ba0"

func TestRuntimeFixtureLiveAcceptance(t *testing.T) {
	if os.Getenv("ARTEX_RUNTIME_LIVE_DEVICE") == "" {
		t.Skip("explicit owned-device opt-in required")
	}
	if os.Getenv("ARTEX_RUNTIME_LIVE_DEVICE") != liveFixtureDevice {
		t.Fatal("this acceptance is limited to the authorized fixture device")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	out := os.Getenv("ARTEX_RUNTIME_LIVE_RUN")
	allowed := filepath.Join(root, "dist/revlab-runtime-validation") + string(os.PathSeparator)
	if !filepath.IsAbs(out) || filepath.Clean(out) != out || !strings.HasPrefix(out, allowed+"run-") || filepath.Dir(out) != strings.TrimSuffix(allowed, string(os.PathSeparator)) {
		t.Fatal("new validation run directory required")
	}
	attempt, err := os.MkdirTemp(out, "attempt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("real-device evidence:", attempt)
	save := func(name string, v any) {
		t.Helper()
		b, e := json.MarshalIndent(v, "", "  ")
		if e == nil {
			e = os.WriteFile(filepath.Join(attempt, name), append(b, '\n'), 0600)
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	summary := map[string]any{"device": liveFixtureDevice, "execution_plane": "real_android_adb_frida", "task_backend": "isolated_in_memory_metadata", "store": "isolated_in_memory", "baseline": "not_run", "experiment": "not_run", "post_experiment_recovery": "not_run", "manual_review": "not_run", "postgresql": "not_run", "apk_build": "not_run", "attempt": filepath.Base(attempt), "release_ready": false}
	t.Cleanup(func() {
		summary["test_failed"] = t.Failed()
		if t.Failed() {
			summary["status"] = "failed"
		} else {
			summary["status"] = "passed"
		}
		save("summary.json", summary)
		b, _ := json.MarshalIndent(summary, "", "  ")
		if err := os.WriteFile(filepath.Join(out, "summary.json"), append(b, '\n'), 0600); err != nil {
			t.Error(err)
		}
	})
	var commandNo atomic.Int32
	command := func(label, binary string, args ...string) (string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		start := time.Now().UTC()
		e := cmd.Run()
		code := 0
		if e != nil {
			code = -1
			if ee, ok := e.(*exec.ExitError); ok {
				code = ee.ExitCode()
			}
		}
		save(fmt.Sprintf("command-%03d-%s.json", commandNo.Add(1), label), map[string]any{"binary": binary, "argv": args, "started_at": start, "finished_at": time.Now().UTC(), "exit_code": code, "timed_out": ctx.Err() != nil, "stdout": stdout.String(), "stderr": stderr.String()})
		return stdout.String(), code
	}
	adb := func(label string, args ...string) (string, int) {
		return command(label, "/opt/homebrew/bin/adb", append([]string{"-s", liveFixtureDevice}, args...)...)
	}
	requireADB := func(label string, args ...string) string {
		t.Helper()
		s, c := adb(label, args...)
		if c != 0 {
			t.Fatalf("%s failed (%d): %s", label, c, s)
		}
		return s
	}
	if strings.TrimSpace(requireADB("device-state", "get-state")) != "device" {
		t.Fatal("authorized device is not ready")
	}
	packages := []string{runtimeexp.Package, runtimeexp.Package + ".test"}
	for _, pkg := range packages {
		p, code := adb("preinstall-path", "shell", "pm", "path", pkg)
		if (code != 0 && code != 1) || strings.TrimSpace(p) != "" {
			t.Fatal("refusing to replace a preexisting package", pkg)
		}
	}
	installed := map[string]bool{}
	t.Cleanup(func() {
		final := map[string]any{}
		clean := true
		for i := len(packages) - 1; i >= 0; i-- {
			pkg := packages[i]
			if installed[pkg] {
				s, c := adb("uninstall", "uninstall", pkg)
				if c != 0 || strings.TrimSpace(s) != "Success" {
					clean = false
					t.Errorf("cleanup uninstall %s: %d %s", pkg, c, s)
				}
			}
			p, pc := adb("final-path", "shell", "pm", "path", pkg)
			pid, pidc := adb("final-pid", "shell", "pidof", pkg)
			listed, lc := adb("final-package", "shell", "pm", "list", "packages", pkg)
			ok := (pc == 0 || pc == 1) && strings.TrimSpace(p) == "" && (pidc == 0 || pidc == 1) && strings.TrimSpace(pid) == "" && lc == 0 && strings.TrimSpace(listed) == ""
			if !ok {
				clean = false
				t.Errorf("fixture cleanup incomplete: %s", pkg)
			}
			final[pkg] = map[string]any{"path": strings.TrimSpace(p), "pid": strings.TrimSpace(pid), "packages": strings.TrimSpace(listed), "absent": ok}
		}
		summary["device_restore"] = clean
		summary["final_device_state"] = final
		save("cleanup.json", final)
	})
	manifestPath := filepath.Join(out, "runtime-fixture-manifest.json")
	fixtures, err := runtimeexp.Load(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	fixture := fixtures["android-runtime-lab-v1"]
	if fixture.APK.SHA256 != liveFixtureAPK || fixture.TestAPK.SHA256 != liveFixtureTestAPK || fixture.Scripts["score_plus_25_v1"] != liveFixtureScript || runtimeexp.SHA(runtimeexp.RegisteredScript("score_plus_25_v1")) != liveFixtureScript {
		t.Fatal("fixture manifest or registered script differs from authorized artifacts")
	}
	summary["manifest_sha256"] = fixture.ManifestSHA256
	summary["apk_sha256"] = liveFixtureAPK
	summary["test_apk_sha256"] = liveFixtureTestAPK
	summary["script_sha256"] = liveFixtureScript
	apks := []string{"app-debug.apk", "app-debug-androidTest.apk"}
	var apk []byte
	for i, name := range apks {
		b, e := os.ReadFile(filepath.Join(out, name))
		if e != nil {
			t.Fatal(e)
		}
		expected := []string{liveFixtureAPK, liveFixtureTestAPK}[i]
		if runtimeexp.SHA(b) != expected {
			t.Fatal("artifact SHA mismatch", name)
		}
		if i == 0 {
			apk = b
		}
	}
	// Import the actual DEX declaration, including its exact overload. The static
	// skeleton retains only a native method name; dexdump supplies byte-backed
	// selector metadata, not a node invented from fixture expectations.
	zr, err := zip.NewReader(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		t.Fatal(err)
	}
	descriptor := ""
	selectorSource := ""
	for _, f := range zr.File {
		if !regexp.MustCompile(`^classes[0-9]*\.dex$`).MatchString(f.Name) {
			continue
		}
		rc, e := f.Open()
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(io.LimitReader(rc, 8<<20))
		rc.Close()
		if e != nil {
			t.Fatal(e)
		}
		file := filepath.Join(attempt, f.Name)
		if e = os.WriteFile(file, b, 0600); e != nil {
			t.Fatal(e)
		}
		dump, code := command("dexdump", "/Users/leo/Library/Android/sdk/build-tools/34.0.0/dexdump", "-d", file)
		if code != 0 {
			t.Fatal("dexdump failed")
		}
		for _, block := range regexp.MustCompile(`(?m)^Class #[0-9]+`).Split(dump, -1) {
			if !strings.Contains(block, "Class descriptor  : 'Lio/artex/revlab/fixture/FixtureNative;'") {
				continue
			}
			matches := regexp.MustCompile(`(?s)name\s+: 'scoreDelta'\s+type\s+: '([^']+)'\s+access\s+: [^\n]*NATIVE`).FindAllStringSubmatch(block, -1)
			if len(matches) != 1 || descriptor != "" {
				t.Fatal("ambiguous or missing real fixture overload")
			}
			descriptor = matches[0][1]
			selectorSource = f.Name + ":" + runtimeexp.SHA(b)
		}
	}
	if descriptor != "(I)I" {
		t.Fatal("actual DEX selector mismatch", descriptor)
	}
	t.Setenv("ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS", manifestPath)
	t.Setenv("ARTEX_REVLAB_ENABLED", "true")
	t.Setenv("ARTEX_REVLAB_HOSTD_TOKEN", "live-isolated-token")
	t.Setenv(revlabHostAllowlistEnv, "")
	hostRoot := filepath.Join(attempt, "hostd")
	hs, err := hostd.NewServer(hostd.Config{HostID: "local", Token: "live-isolated-token", WorkspaceRoot: hostRoot, ToolsConfigPath: filepath.Join(hostRoot, "tools.json"), RuntimeFixtureManifests: manifestPath, Prober: func(_ context.Context, c hostd.Config) hostd.ProbeResult {
		devices := []revlab.DeviceSummary{{ID: liveFixtureDevice, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true}}
		return hostd.ProbeResult{Host: revlab.HostNode{ID: c.HostID, Online: true, Tools: []string{"adb", "frida"}, Devices: devices}, Devices: devices, ToolPaths: map[string]string{"adb": "/opt/homebrew/bin/adb", "frida": "/Users/leo/.venvs/reverse315/bin/frida", "frida_python": "/Users/leo/.venvs/reverse315/bin/python3"}}
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	var httpNo atomic.Int32
	hostHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seq := httpNo.Add(1)
		at := time.Now().UTC()
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		rec := httptest.NewRecorder()
		hs.Handler().ServeHTTP(rec, r)
		data, _ := json.MarshalIndent(map[string]any{"started_at": at, "finished_at": time.Now().UTC(), "method": r.Method, "path": r.URL.String(), "request": string(body), "status": rec.Code, "response": rec.Body.String()}, "", "  ")
		if e := os.WriteFile(filepath.Join(attempt, fmt.Sprintf("hostd-http-%04d.json", seq)), data, 0600); e != nil {
			t.Error(e)
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(hostHTTP.Close)
	t.Setenv("ARTEX_REVLAB_HOSTD_URL", hostHTTP.URL)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{ctx: ctx, jwtKey: key}
	s.applyPasswordVersion(1)
	token, err := signJWTVersion(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(attempt, "server")
	s.initRevlab(dataDir)
	mux := newAPIMux()
	s.registerRevlabRoutes(mux)
	httpServer := httptest.NewServer(s.requirePerm(mux))
	t.Cleanup(httpServer.Close)
	rs := &revlabTestServer{s: s, ts: httpServer, token: token, dataDir: dataDir}
	newRevlabFakeTasks(rs)
	svc := s.revlabSvc()
	t.Cleanup(svc.analysisRuns.close)
	t.Cleanup(svc.observations.close)
	t.Cleanup(svc.experiments.close)
	target := revlabCGUpload(t, rs, "owned-runtime-fixture.apk", apk).ID
	if _, err = svc.store.UpsertBusinessProject(ctx, revlabstore.BusinessProjectRecord{ID: "live-project", Name: "Owned fixture live acceptance", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.store.AttachProjectObject(ctx, revlabstore.ProjectObjectRecord{ProjectID: "live-project", TargetID: target}); err != nil {
		t.Fatal(err)
	}
	base := "/api/revlab/targets/" + target
	runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "live-project", Mode: "full"}, Goal: "Authorized real fixture score experiment and recovery", Strategy: "static", Key: "live-" + filepath.Base(attempt)})
	run := waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=live-project&mode=full", "waiting")
	bindRuntimeTestTarget(t, rs, target, "local", liveFixtureDevice, runtimeexp.Package)
	graph, err := svc.store.LoadCallGraph(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "java:" + runtimeexp.Package + ".FixtureNative.scoreDelta"
	node, ok := graph.Node(nodeID)
	if !ok {
		t.Fatal("actual APK static graph lacks fixture native declaration")
	}
	node.Name = runtimeexp.Package + ".FixtureNative.scoreDelta"
	if node.Meta == nil {
		node.Meta = map[string]any{}
	}
	node.Meta["signature"] = descriptor
	node.Meta["selector_source"] = selectorSource
	node.Meta["selector_source_apk_sha256"] = liveFixtureAPK
	graph.Merge([]callgraph.Node{node}, nil)
	if err = svc.store.SaveCallGraph(ctx, target, graph); err != nil {
		t.Fatal(err)
	}
	scope := RuntimeScopeInput{ProjectID: "live-project", RunID: run.ID, HostID: "local", DeviceID: liveFixtureDevice, Package: runtimeexp.Package, Branch: "live-acceptance"}
	if err = svc.store.UpsertHost(ctx, revlabstore.HostRecord{ID: "local", Endpoint: hostHTTP.URL, Online: true}); err != nil {
		t.Fatal(err)
	}
	summary["analysis_run_id"] = run.ID
	summary["target_id"] = target
	summary["scope"] = scope
	save("scope.json", scope)
	node, _ = graph.Node(nodeID)
	save("real-dex-node.json", node)
	for i, name := range apks {
		installed[packages[i]] = true
		if strings.TrimSpace(requireADB("install", "install", filepath.Join(out, name))) != "Success" { // Some adb versions prefix the streaming installation notice.
			path := requireADB("installed-path", "shell", "pm", "path", packages[i])
			if !strings.HasPrefix(strings.TrimSpace(path), "package:") {
				t.Fatal("installation not confirmed")
			}
		}
	}
	summary["install"] = "passed"
	requireADB("launch", "shell", "am", "start", "-W", "-n", runtimeexp.Package+"/.MainActivity")
	// Ownership is established before ensure; never stop or remove a preexisting
	// Frida daemon or artifact. Cleanup runs after the executor/server shutdown.
	remoteTool := "/data/local/tmp/frida-server"
	_, toolExists := adb("frida-path-before", "shell", "test", "-e", remoteTool)
	_, logExists := adb("frida-log-before", "shell", "test", "-e", remoteTool+".log")
	var ensure hostd.FridaEnsureResult
	t.Cleanup(func() {
		svc.experiments.close()
		svc.observations.close()
		hs.Close()
		if toolExists != 1 {
			return
		}
		pidText, _ := adb("owned-frida-pid", "shell", "pidof", "frida-server")
		for _, pid := range strings.Fields(pidText) {
			if _, err := strconv.Atoi(pid); err != nil {
				t.Error(err)
				continue
			}
			exe, code := adb("owned-frida-exe", "shell", "readlink", "/proc/"+pid+"/exe")
			if code != 0 || strings.TrimSpace(exe) != remoteTool {
				t.Errorf("cannot confirm owned Frida daemon %s", pid)
				continue
			}
			if _, code = adb("owned-frida-stop", "shell", "kill", pid); code != 0 {
				t.Error("owned Frida daemon stop failed")
			}
		}
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			p, _ := adb("owned-frida-stopped", "shell", "pidof", "frida-server")
			if strings.TrimSpace(p) == "" {
				break
			}
		}
		p, _ := adb("owned-frida-final-pid", "shell", "pidof", "frida-server")
		if strings.TrimSpace(p) != "" {
			t.Error("owned Frida daemon remains running")
			return
		}
		if _, c := adb("owned-frida-remove", "shell", "rm", "-f", remoteTool); c != 0 {
			t.Error("owned Frida binary removal failed")
		}
		if logExists == 1 {
			if _, c := adb("owned-frida-log-remove", "shell", "rm", "-f", remoteTool+".log"); c != 0 {
				t.Error("owned Frida log removal failed")
			}
		}
		_, c := adb("owned-frida-final-path", "shell", "test", "-e", remoteTool)
		summary["owned_frida_cleanup"] = c == 1
	})
	if err = s.runtimeHostJSON(ctx, "local", "POST", "/v1/devices/"+liveFixtureDevice+"/frida/ensure", hostd.FridaEnsureRequest{AutoDownload: true}, &ensure); err != nil {
		save("ensure.json", ensure)
		t.Fatal(err)
	}
	save("ensure.json", ensure)
	if !ensure.OK {
		t.Fatal("real Frida ensure failed", ensure)
	}
	callNo := 0
	api := func(method, path string, body any, status int) []byte {
		t.Helper()
		callNo++
		code, raw := rs.do(t, method, path, body)
		save(fmt.Sprintf("server-http-%03d.json", callNo), map[string]any{"method": method, "path": path, "request": body, "status": code, "response": string(raw)})
		if code != status {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, code, status, raw)
		}
		return raw
	}
	identity := func() runtimePreflight {
		t.Helper()
		pf, e := s.readRuntimeIdentity(ctx, scope)
		if e != nil {
			t.Fatal(e)
		}
		return pf
	}
	live := func(phase string, pf runtimePreflight, expected []int32) hostd.FixtureTestResult {
		t.Helper()
		q := hostd.FixtureTestRequest{FixtureBinding: hostd.FixtureBinding{ManifestID: fixture.ID, ManifestSHA: fixture.ManifestSHA256, Process: pf.Process, Installation: pf.Installation, RequestID: "live-" + phase + "-" + randomHex(6)}, CaseID: hostd.LiveScoreCase, TestSHA: liveFixtureTestAPK, Action: "instrumentation"}
		var result hostd.FixtureTestResult
		e := s.runtimeHostJSON(ctx, "local", "POST", "/v1/devices/"+liveFixtureDevice+"/fixture-tests", q, &result)
		save(phase+"-instrumentation.json", result)
		if e != nil {
			t.Fatal(e)
		}
		if !result.OK || !slices.Equal(result.Scores, expected) || !slices.Equal(result.Sequence, []int{0, 1, 2, 3}) {
			t.Fatalf("real %s sequence mismatch: %+v", phase, result)
		}
		return result
	}
	// The existing live instrumentation runner is the independent observer. The
	// legacy dynamic-trace path also stimulates UI, so it must not run alongside
	// the deterministic UI scenario or replace the active modifier's method hook.
	// Archive the actual receipt with explicit UI provenance, without inventing
	// per-method return values, call counts, or a human review.
	observe := func(phase, experimentID string, pf runtimePreflight) runtimeObservation {
		t.Helper()
		started := time.Now().UTC()
		result := live(phase, pf, []int32{0, 10, 20, 30})
		finished := time.Now().UTC()
		fresh := identity()
		if fresh.Process != pf.Process || runtimeexp.JSONSHA(fresh.Installation) != runtimeexp.JSONSHA(pf.Installation) {
			t.Fatal("identity changed across independent UI observation")
		}
		resolved, err := s.resolveRuntimeScope(ctx, target, scope, RuntimeScopeRead)
		if err != nil {
			t.Fatal(err)
		}
		resolved.ProcessIdentity = &pf.Process
		resolved.Installation = &pf.Installation
		o := runtimeObservation{SchemaVersion: 1, Revision: 1, ID: "obs-live-" + randomHex(12), TargetID: target, Scope: resolved, ExperimentID: experimentID, Purpose: phase, NodeIDs: []string{nodeID}, State: "completed", CreatedAt: started, FinishedAt: &finished, PID: pf.Process.PID, Gaps: []string{"ui_samples_do_not_prove_individual_method_returns", "imported_from_real_hostd_fixture_receipt_by_isolated_acceptance_adapter", "operator_review_not_run"}}
		for i, score := range result.Scores {
			o.Samples = append(o.Samples, runtimeObservationSample{ID: fmt.Sprintf("%s-ui-%d", o.ID, i), Source: "real_hostd_fixture_instrumentation", Value: map[string]any{"fixture_score": score, "fixture_event_seq": result.Sequence[i], "reset_generation": result.Generation, "receipt_sha256": runtimeexp.JSONSHA(result)}})
		}
		if _, err = svc.store.SaveRuntimeObservation(ctx, o.entity(), 0, nil); err != nil {
			t.Fatal(err)
		}
		save(phase+"-observation.json", o)
		return o
	}

	pf := identity()
	save("identity-before.json", pf)
	baseline := observe("baseline", "", pf)
	summary["baseline"] = "passed"
	var preflight runtimePreflight
	raw := api("POST", base+"/runtime/preflight", map[string]any{"scope": scope, "node_ids": []string{nodeID}, "operation_kind": "script"}, 200)
	if err = json.Unmarshal(raw, &preflight); err != nil {
		t.Fatal(err)
	}
	timeout := 60
	prefix := base + "/runtime-experiments"
	var envelope struct {
		Experiment runtimeExperiment `json:"experiment"`
	}
	raw = api("POST", prefix+"/preview", runtimePreviewRequest{Scope: scope, PreflightID: preflight.ID, Kind: "script", FixtureManifestID: fixture.ID, NodeIDs: []string{nodeID}, Operation: runtimeOperation{ScriptArtifactID: "score_plus_25_v1", ScriptSHA256: liveFixtureScript}, BaselineObservationID: baseline.ID, TimeoutSec: &timeout}, 201)
	if err = json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	e := envelope.Experiment
	if !e.Executable {
		t.Fatal("preview blockers", e.Blockers)
	}
	summary["experiment_id"] = e.ID
	query := "?project_id=live-project&run_id=" + run.ID
	read := func() runtimeExperiment {
		t.Helper()
		raw := api("GET", prefix+"/"+e.ID+query, nil, 200)
		var v struct {
			Experiment runtimeExperiment `json:"experiment"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return v.Experiment
	}
	control := func(action string, q runtimeControl, status int) runtimeExperiment {
		t.Helper()
		q.Scope = scope
		q.ExpectedRevision = e.Revision
		if q.IdempotencyKey == "" {
			q.IdempotencyKey = "live-" + action + "-" + randomHex(6)
		}
		raw := api("POST", prefix+"/"+e.ID+"/"+action, q, status)
		var v struct {
			Experiment runtimeExperiment `json:"experiment"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return v.Experiment
	}
	e = control("approvals", runtimeControl{Consent: true, PreviewSHA256: e.PreviewSHA256}, 201)
	e = control("execute", runtimeControl{ApprovalID: e.Approval.ID, PreviewSHA256: e.PreviewSHA256}, 202)
	summary["execution_id"] = e.ExecutionID
	save("execution-dispatch.json", e)
	for deadline := time.Now().Add(100 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		e = read()
		if e.Execution != nil && (e.Execution.State == "running" || !runtimeHostActive(e.Execution.State)) {
			break
		}
		if e.Lifecycle == "failed" || e.Lifecycle == "reconciliation_required" {
			break
		}
	}
	if e.Execution == nil || e.Execution.State != "running" {
		save("execution-failed.json", e)
		t.Fatalf("registered real executor did not run: %+v", e)
	}
	time.Sleep(3 * time.Second)
	observedStart := time.Now().UTC()
	live("experiment", identity(), []int32{0, 25, 50, 75})
	observedEnd := time.Now().UTC()
	e = read()
	e = control("stop", runtimeControl{}, 202)
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		e = read()
		if e.Execution != nil && !runtimeHostActive(e.Execution.State) && e.Execution.State != "unknown" {
			break
		}
	}
	save("execution-stopped.json", e)
	if e.Execution == nil || runtimeHostActive(e.Execution.State) || e.Execution.State == "unknown" || e.Execution.ExitCode == nil || e.Execution.TimedOut {
		t.Fatal("owned executor stop was not confirmed")
	}
	if err = os.WriteFile(filepath.Join(attempt, "stdout.txt"), []byte(e.Execution.Stdout), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(attempt, "stderr.txt"), []byte(e.Execution.Stderr), 0600); err != nil {
		t.Fatal(err)
	}
	samples, parseErr := liveRegisteredScoreSamples(e.Execution.Stdout, nodeID)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	scopeWithIdentity := e.Scope
	observation := runtimeObservation{SchemaVersion: 1, Revision: 1, ID: "obs-live-" + randomHex(12), TargetID: target, Scope: scopeWithIdentity, ExperimentID: e.ID, Purpose: "after", NodeIDs: []string{nodeID}, State: "completed", CreatedAt: observedStart, FinishedAt: &observedEnd, PID: pf.Process.PID, Samples: samples, Gaps: []string{"imported_from_real_executor_receipt_by_isolated_acceptance_adapter", "operator_review_not_run"}}
	if _, err = svc.store.SaveRuntimeObservation(ctx, observation.entity(), 0, nil); err != nil {
		t.Fatal(err)
	}
	e, err = s.updateRuntimeExperiment(ctx, e.ID, "live_acceptance_observation", func(current *runtimeExperiment) {
		current.ObservationIDs = append(current.ObservationIDs, observation.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	save("experiment-observation.json", observation)
	summary["experiment"] = "passed"
	summary["experiment_observation_id"] = observation.ID
	// Wait for monitor completion before the existing restoration worker starts.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		svc.experiments.mu.Lock()
		active := svc.experiments.active[e.ID] != nil
		svc.experiments.mu.Unlock()
		if !active {
			break
		}
	}
	e = read()
	e = control("restorations", runtimeControl{Action: "restart_and_verify", Consent: true}, 202)
	for deadline := time.Now().Add(130 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		e = read()
		r := latestRuntimeRestoration(e)
		if r != nil && (r.State == "pending" || r.State == "failed" || r.State == "unknown") {
			break
		}
	}
	save("restoration.json", e)
	restored := latestRuntimeRestoration(e)
	if restored == nil || restored.State != "pending" || restored.After == nil || restored.SnapshotID == "" || restored.After.ProcessInstance == pf.Process.ProcessInstance {
		t.Fatal("real restoration did not establish a fresh process and archived baseline", e.Recovery)
	}
	after := identity()
	save("identity-after.json", after)
	if after.Process != *restored.After || runtimeexp.JSONSHA(after.Installation) != runtimeexp.JSONSHA(pf.Installation) {
		t.Fatal("recovery process or installation mismatch")
	}
	recovery := observe("recovery", e.ID, after)
	summary["post_experiment_recovery"] = "passed"
	summary["recovery_observation_id"] = recovery.ID
	summary["restoration_id"] = restored.ID
	summary["before_pid"] = pf.Process.PID
	summary["after_pid"] = after.Process.PID
	save("review.json", map[string]any{"reviewer": "automated isolated acceptance harness under user authorization", "automated_verdict": "passed", "manual_verdict": "not_run", "experiment_id": e.ID, "execution_id": e.ExecutionID, "baseline_observation_id": baseline.ID, "experiment_observation_id": observation.ID, "recovery_observation_id": recovery.ID, "checks": []string{"baseline 0,10,20,30", "registered script original=10 returned=25 for three events", "experiment 0,25,50,75", "owned executor stopped", "same installed APK and certificate", "fresh process and archived recovery snapshot", "recovery 0,10,20,30"}, "note": "Automated validation does not sign the human verified field. No exit status or cumulative graph count is used as effect evidence."})
	e = read()
	save("final-experiment.json", e)
	export := api("GET", prefix+"/"+e.ID+"/export"+query, nil, 200)
	if err = os.WriteFile(filepath.Join(attempt, "experiment.zip"), export, 0600); err != nil {
		t.Fatal(err)
	}
	summary["real_execution_blocker_resolved"] = true
}

func liveRegisteredScoreSamples(stdout, nodeID string) ([]runtimeObservationSample, error) {
	re := regexp.MustCompile(`'kind': 'fixture_score', 'sequence': ([0-9]+), 'event': (-?[0-9]+), 'observed_original': (-?[0-9]+), 'returned': (-?[0-9]+)`)
	matches := re.FindAllStringSubmatch(stdout, -1)
	if len(matches) != 3 {
		return nil, fmt.Errorf("need three actual registered-script events, got %d: %s", len(matches), stdout)
	}
	samples := []runtimeObservationSample{}
	for i, m := range matches {
		if m[1] != strconv.Itoa(i+1) || m[2] != "1" || m[3] != "10" || m[4] != "25" {
			return nil, fmt.Errorf("registered-script event mismatch: %v", m)
		}
		samples = append(samples, runtimeObservationSample{ID: fmt.Sprintf("receipt-event-%d", i+1), NodeID: nodeID, Source: "real_frida_registered_script_stdout", Value: map[string]any{"sequence": i + 1, "event": 1, "observed_original": 10, "returned": 25, "stdout_sha256": runtimeexp.SHA([]byte(stdout))}})
	}
	return samples, nil
}

func TestLiveRegisteredScoreReceiptRejectsMissingOrChangedEvents(t *testing.T) {
	line := func(n int, ret string) string {
		return fmt.Sprintf("message: {'type': 'send', 'payload': {'kind': 'fixture_score', 'sequence': %d, 'event': 1, 'observed_original': 10, 'returned': %s}} data: None\n", n, ret)
	}
	good := line(1, "25") + line(2, "25") + line(3, "25")
	if samples, err := liveRegisteredScoreSamples(good, "node"); err != nil || len(samples) != 3 {
		t.Fatal(samples, err)
	}
	for _, bad := range []string{"", line(1, "25"), line(1, "25") + line(2, "10") + line(3, "25"), good + line(4, "25"), line(1, "25") + line(1, "25") + line(3, "25")} {
		if _, err := liveRegisteredScoreSamples(bad, "node"); err == nil {
			t.Fatal("accepted invalid real receipt", bad)
		}
	}
}
