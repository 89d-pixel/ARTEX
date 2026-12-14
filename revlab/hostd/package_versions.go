package hostd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/revlab/fixtures"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

type PackageRequest struct {
	OriginalSet        *InstallationSet `json:"original_installation_set,omitempty"`
	CandidateSet       *InstallationSet `json:"candidate_installation_set,omitempty"`
	Protocol           int              `json:"protocol"`
	Action             string           `json:"action"`
	VersionID          string           `json:"version_id"`
	OperationID        string           `json:"operation_id"`
	TaskID             string           `json:"task_id"`
	Profile            string           `json:"build_profile_id"`
	SourcePatchVersion string           `json:"source_patch_version"`
	TreeSHA            string           `json:"tree_sha256"`
	TargetSHA          string           `json:"target_sample_sha"`
	Certificate        string           `json:"signature"`
	CandidateSHA       string           `json:"candidate_apk_sha,omitempty"`
	ExpectedSHA        string           `json:"expected_installation_sha,omitempty"`
	BackupID           string           `json:"backup_id,omitempty"`
	ApprovalID         string           `json:"approval_id"`
}

type BackupManifest struct {
	ID                 string       `json:"backup_id"`
	Device             string       `json:"device_id"`
	VersionID          string       `json:"version_id"`
	Complete           bool         `json:"complete"`
	InstallationSetSHA string       `json:"installation_set_sha256"`
	Files              []PackageAPK `json:"files"`
}

func (b BackupManifest) Valid(q PackageRequest, device string) bool {
	if !b.Complete || b.Device != device || b.VersionID != q.VersionID || b.ID != q.BackupID || !runtimeexp.IDPattern.MatchString(b.ID) {
		return false
	}
	if q.Profile == fixtures.SplitProfile {
		s := q.OriginalSet
		return s.Valid() && s.Base.SHA == q.TargetSHA && s.Base.Certificate == q.Certificate && b.InstallationSetSHA == s.SHA && runtimeexp.JSONSHA(b.Files) == runtimeexp.JSONSHA(s.Files())
	}
	if q.OriginalSet != nil || len(b.Files) != 1 || b.InstallationSetSHA != runtimeexp.JSONSHA(b.Files) || b.Files[0].Split != "" || b.Files[0].Config != "" {
		return false
	}
	f := b.Files[0]
	return f.Package == runtimeexp.Package && f.Version > 0 && f.Bytes > 0 && f.SHA == q.TargetSHA && f.Certificate == q.Certificate && len(f.ABIs) > 0
}

type PackageResult struct {
	CandidateSet *InstallationSet  `json:"candidate_installation_set,omitempty"`
	CurrentSet   *InstallationSet  `json:"current_installation_set,omitempty"`
	OperationID  string            `json:"operation_id"`
	Device       string            `json:"device_id"`
	RequestSHA   string            `json:"request_sha256"`
	Stage        string            `json:"stage"`
	Error        string            `json:"error,omitempty"`
	Toolchain    map[string]string `json:"toolchain,omitempty"`
	Compiled     bool              `json:"compiled"`
	Aligned      bool              `json:"aligned"`
	Candidate    *PackageAPK       `json:"candidate,omitempty"`
	Backup       *BackupManifest   `json:"backup,omitempty"`
	CurrentSHA   string            `json:"current_installation_sha,omitempty"`
	Attempted    bool              `json:"attempted"`
}

func (j packageJob) save(name string, data []byte) error {
	return runtimeexp.WriteArtifact(j.s.cfg.WorkspaceRoot, j.q.TaskID, j.q.VersionID, name, data)
}
func (j packageJob) load(name string) ([]byte, error) {
	return runtimeexp.ReadArtifact(j.s.cfg.WorkspaceRoot, j.q.TaskID, j.q.VersionID, name)
}
func (j packageJob) adb(args ...string) (string, error) {
	return j.run(j.s.toolPath("adb"), append([]string{"-s", j.device}, args...)...)
}

var baseAPK = regexp.MustCompile(`^package:(/data/app/[a-zA-Z0-9._=+~-]+(?:/[a-zA-Z0-9._=+~-]+)?/base\.apk)$`)

// Query one install set without starting the app. A split, path change, pull
// mismatch or signer mismatch is an unknown identity, not a successful query.
func (j packageJob) current() (m PackageAPK, data []byte, err error) {
	j.result.CurrentSHA = ""
	path, e := j.adb("shell", "pm", "path", runtimeexp.Package)
	match := baseAPK.FindStringSubmatch(path)
	if e != nil || len(match) != 2 {
		return m, nil, errors.New("single APK required")
	}
	if _, e = j.adb("pull", match[1], "installed.apk"); e != nil {
		return m, nil, e
	}
	m, data, e = j.inspect("installed.apk")
	if e != nil {
		return m, nil, e
	}
	digest, e := j.adb("shell", "sha256sum", match[1])
	again, e2 := j.adb("shell", "pm", "path", runtimeexp.Package)
	if e != nil || e2 != nil || again != path || !slices.Equal(strings.Fields(digest), []string{m.SHA, match[1]}) || m.Certificate != j.q.Certificate {
		return m, nil, errors.New("installation or signer changed")
	}
	j.result.CurrentSHA = m.SHA
	return m, data, nil
}

func (j packageJob) backup() error {
	j.result.Stage = "backup"
	m, b, err := j.current()
	if err != nil {
		return err
	}
	if m.SHA != j.q.TargetSHA {
		return errors.New("original installation changed")
	}
	manifest := BackupManifest{ID: j.q.BackupID, Device: j.device, VersionID: j.q.VersionID, Complete: true, Files: []PackageAPK{m}}
	manifest.InstallationSetSHA = runtimeexp.JSONSHA(manifest.Files)
	raw, _ := json.Marshal(manifest)
	if !manifest.Valid(j.q, j.device) || j.save("backup.apk", b) != nil || j.save("backup.json", raw) != nil {
		return errors.New("backup incomplete")
	}
	if _, err = j.backupFile(); err != nil {
		return err
	}
	j.result.Backup = &manifest
	j.result.Stage = "backed_up"
	return nil
}
func (j packageJob) backupFile() ([]byte, error) {
	var b BackupManifest
	raw, e := j.load("backup.json")
	file, err := j.load("backup.apk")
	if e != nil || err != nil || json.Unmarshal(raw, &b) != nil || !b.Valid(j.q, j.device) || runtimeexp.SHA(file) != j.q.TargetSHA || int64(len(file)) != b.Files[0].Bytes {
		return nil, errors.New("backup missing or changed")
	}
	return file, nil
}

func compatibleAPK(current, next PackageAPK, abis, df string) error {
	if current.Certificate != next.Certificate || current.Package != next.Package || next.Version < current.Version {
		return errors.New("signature or downgrade conflict; manual intervention required")
	}
	if !slices.ContainsFunc(strings.Split(abis, ","), func(abi string) bool { return slices.Contains(next.ABIs, abi) }) {
		return errors.New("incompatible ABI")
	}
	lines := strings.Split(strings.TrimSpace(df), "\n")
	last := strings.Fields(lines[len(lines)-1])
	if len(lines) < 2 || len(last) < 5 || !strings.Contains(lines[0], "Available") {
		return errors.New("storage unknown")
	}
	available, err := strconv.ParseInt(last[3], 10, 64)
	if err != nil || available < 65536+3*(next.Bytes/1024+1) {
		return errors.New("insufficient device storage")
	}
	return nil
}

func (j packageJob) replace() error {
	q, r := j.q, j.result
	r.Stage = "preflight"
	data, err := j.backupFile()
	if err != nil {
		return err
	}
	want := q.TargetSHA
	if q.Action == "install" {
		data, err = j.load("candidate.apk")
		want = q.CandidateSHA
	}
	if err != nil || runtimeexp.SHA(data) != want || os.WriteFile(filepath.Join(j.dir, "replace.apk"), data, 0600) != nil {
		return errors.New("package artifact changed")
	}
	next, _, err := j.inspect("replace.apk")
	if err != nil {
		return err
	}
	if next.Certificate != q.Certificate {
		return errors.New("signer conflict: manual intervention required")
	}
	abis, e := j.adb("shell", "getprop", "ro.product.cpu.abilist")
	df, e2 := j.adb("shell", "df", "-k", "/data")
	if e != nil || e2 != nil {
		return errors.New("device capability unknown")
	}
	current, _, err := j.current()
	if err != nil {
		return err
	}
	if current.SHA != q.ExpectedSHA {
		return errors.New("current installation changed")
	}
	if err = compatibleAPK(current, next, abis, df); err != nil {
		return err
	}
	r.Stage = "replace"
	r.Attempted = true
	out, installErr := j.adb("install", "-r", "replace.apk")
	post, _, readErr := j.current()
	if installErr != nil || !slices.Contains(strings.Split(out, "\n"), "Success") || readErr != nil || post.SHA != want {
		return errors.New("replacement not confirmed; manual intervention required")
	}
	r.Stage = "installed_unverified"
	if q.Action == "rollback" {
		r.Stage = "rolled_back"
	}
	return nil
}

func (j packageJob) execute() error {
	if j.q.Profile == fixtures.SplitProfile && j.q.Action != "build" {
		return j.executeSet()
	}
	switch j.q.Action {
	case "build":
		return j.build()
	case "backup":
		return j.backup()
	case "install", "rollback":
		return j.replace()
	case "verify":
		j.result.Stage = "verify"
		m, _, err := j.current()
		if err != nil {
			return err
		}
		if m.SHA != j.q.CandidateSHA {
			return errors.New("verification SHA mismatch")
		}
		j.result.Stage = "verified"
		return nil
	}
	return errors.New("unsupported package task")
}

func (q PackageRequest) valid(registry map[string]runtimeexp.Fixture) bool {
	if q.Protocol != 1 || !strings.HasPrefix(q.VersionID, "apk-") || !runtimeexp.IDPattern.MatchString(q.VersionID) || !runtimeexp.IDPattern.MatchString(q.OperationID) || !runtimeexp.IDPattern.MatchString(q.ApprovalID) || !packageTaskID.MatchString(q.TaskID) {
		return false
	}
	for _, hash := range []string{q.SourcePatchVersion, q.TargetSHA, q.TreeSHA, q.Certificate} {
		if !runtimeexp.DigestPattern.MatchString(hash) {
			return false
		}
	}
	f, ok := runtimeexp.PackageFixture(registry, q.TargetSHA)
	if !ok || f.APK.CertificateSHA256[0] != q.Certificate {
		return false
	}
	original, candidate := q.TargetSHA, q.CandidateSHA
	if q.Profile == fixtures.SplitProfile {
		if !q.OriginalSet.Matches(f.InstallationSet) {
			return false
		}
		original = q.OriginalSet.SHA
		if q.Action != "build" {
			if !q.CandidateSet.CandidateFor(q.OriginalSet) || q.CandidateSet.Base.SHA != q.CandidateSHA {
				return false
			}
			candidate = q.CandidateSet.SHA
		}
	} else if q.Profile != fixtures.Profile || f.InstallationSet != nil || q.OriginalSet != nil || q.CandidateSet != nil {
		return false
	}
	if q.Action == "build" {
		return q.CandidateSet == nil && q.CandidateSHA == "" && q.BackupID == "" && q.ExpectedSHA == ""
	}
	if !runtimeexp.IDPattern.MatchString(q.BackupID) || !runtimeexp.DigestPattern.MatchString(q.CandidateSHA) || q.TargetSHA == q.CandidateSHA {
		return false
	}
	switch q.Action {
	case "backup", "install":
		return q.ExpectedSHA == original
	case "rollback", "verify":
		return q.ExpectedSHA == candidate
	}
	return false
}

var packageTaskID = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
var packageWorker sync.Mutex

func (s *Server) packageCapabilities() map[string]any {
	tools, err := packageToolchain()
	available := err == nil && len(s.fridaRuns.fixtures) > 0 && s.toolPath("adb") != ""
	var sets []string
	if st, e := os.Stat(tools.tool("aapt2")); available && e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
		for _, f := range s.fridaRuns.fixtures {
			if f.InstallationSet.Valid() {
				sets = append(sets, f.InstallationSet.SHA)
			}
		}
	}
	slices.Sort(sets)
	return map[string]any{"protocol": 1, "profile": fixtures.Profile, "single_apk": true, "available": available, "split": len(sets) > 0, "split_profile": fixtures.SplitProfile, "split_order": []string{"base", "config.en", "config.fr"}, "split_package": runtimeexp.Package, "split_set_sha256": sets, "split_app_data_restore": false}
}

func (s *Server) handlePackageVersions(w http.ResponseWriter, r *http.Request) {
	var q PackageRequest
	device := r.PathValue("id")
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if validateDeviceID(device) != nil || d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || !q.valid(s.fridaRuns.fixtures) {
		writeJSONError(w, 400, "invalid package request")
		return
	}
	if !packageWorker.TryLock() {
		writeJSONError(w, 409, "package worker busy")
		return
	}
	defer packageWorker.Unlock()
	v := PackageResult{Device: device, OperationID: q.OperationID, RequestSHA: runtimeexp.JSONSHA(q), Stage: "blocked"}
	tools, err := packageToolchain()
	if err != nil || s.toolPath("adb") == "" {
		v.Error = "fixed toolchain unavailable"
		writeJSON(w, 200, v)
		return
	}
	dir, err := os.MkdirTemp("", "revlab-package-")
	if err != nil {
		writeJSONError(w, 500, "cannot stage package")
		return
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	j := packageJob{s, ctx, dir, device, tools, q, &v}
	if err = j.execute(); err != nil {
		v.Error = fmt.Sprint(err)
	}
	writeJSON(w, 200, v)
}
