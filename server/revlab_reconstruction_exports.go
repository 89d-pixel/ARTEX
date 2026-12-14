package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/revlab/fixtures"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

type reconstructionRequest struct {
	Project  string   `json:"project_id"`
	Versions []string `json:"version_ids"`
	Template string   `json:"template_id"`
	Key      string   `json:"idempotency_key"`
}
type reconstructionManifest struct {
	OriginalSet *runtimeexp.InstallationSet `json:"original_installation_set,omitempty"`
	Schema      int                         `json:"schema_version"`
	Scope       recoveryScope               `json:"scope"`
	Template    string                      `json:"template_id"`
	Versions    []string                    `json:"source_version_ids"`
	Patch       string                      `json:"source_patch_version"`
	Diff        string                      `json:"source_diff"`
	Tree        string                      `json:"tree_sha256"`
	Status      string                      `json:"build_status"`
	BuildID     string                      `json:"build_id,omitempty"`
	Missing     []string                    `json:"missing"`
	Refs        []recoveryExperimentRef     `json:"experiment_refs,omitempty"`
}
type reconstructionExport struct {
	reconstructionManifest
	ID       string `json:"export_id"`
	Request  string `json:"request_sha256"`
	Artifact string `json:"artifact"`
}

func reconstructionTree(sc recoveryScope, base string, q reconstructionRequest) (reconstructionManifest, map[string][]byte, error) {
	m := reconstructionManifest{Schema: 1, Scope: sc, Template: q.Template, Versions: q.Versions, Status: "not_run", Missing: []string{}}
	if len(q.Versions) < 1 || len(q.Versions) > 8 || (q.Template != fixtures.Profile && q.Template != fixtures.SplitProfile) || !runtimeexp.IDPattern.MatchString(q.Key) {
		return m, nil, revlabErrf(400, "invalid reconstruction request")
	}
	evidence := map[string][]byte{}
	for _, id := range q.Versions {
		v, err := sc.read(base, id, true)
		if err != nil || evidence["evidence/"+id+".json"] != nil {
			return m, nil, revlabErrf(409, "invalid or duplicate recovery version")
		}
		raw, _ := json.Marshal(v)
		evidence["evidence/"+id+".json"] = raw
		m.Refs = append(m.Refs, v.ExperimentRefs...)
		todo := strings.TrimSpace(v.Pending)
		if todo != "" {
			m.Missing = append(m.Missing, "TODO "+id+": "+todo)
		}
		if strings.TrimSpace(v.Recovered) == "" {
			m.Missing = append(m.Missing, "TODO "+id+": missing implementation")
		}
	}
	m.Patch = fixtures.TreeSHA(evidence)
	m.Diff = fmt.Sprintf("MainActivity.onCreate: + setTitle(FixtureBuild.title()); versionName: 1.0-p0 -> 1.0-%s", m.Patch[:12])
	if q.Template == fixtures.SplitProfile {
		f, ok := registeredPackage(sc.TargetSHA)
		if !ok || !f.InstallationSet.Valid() {
			return m, nil, revlabErrf(409, "registered split fixture required")
		}
		m.OriginalSet = f.InstallationSet
		m.Diff += "; fixture_language (default, en, fr); base + config.en + config.fr"
	}
	files, err := fixtures.ProfileProject(m.Patch, m.Template)
	if err != nil {
		return m, nil, err
	}
	m.Tree = fixtures.TreeSHA(files)
	for name, data := range evidence {
		files[name] = data
	}
	return m, files, nil
}

func reconstructionZip(m reconstructionManifest, files map[string][]byte) ([]byte, error) {
	files["reconstruction-manifest.json"], _ = json.MarshalIndent(m, "", "  ")
	files["TODO.txt"] = []byte(strings.Join(m.Missing, "\n"))
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err = w.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func readReconstruction(root, task, id string, sc recoveryScope) (reconstructionExport, []byte, error) {
	var v reconstructionExport
	fail := revlabErrf(409, "reconstruction unavailable or changed")
	if !strings.HasPrefix(id, "export-") || !runtimeexp.IDPattern.MatchString(id) {
		return v, nil, fail
	}
	b, e := runtimeexp.ReadArtifact(root, task, id, "source-patch.json")
	if e != nil || json.Unmarshal(b, &v) != nil || v.Scope != sc || v.ID != id || !(v.Template == fixtures.Profile && v.OriginalSet == nil || v.Template == fixtures.SplitProfile && v.OriginalSet.Valid() && v.OriginalSet.Base.SHA == sc.TargetSHA) {
		return v, nil, fail
	}
	zipData, e := runtimeexp.ReadArtifact(root, task, id, "reconstruction.zip")
	if e != nil || runtimeexp.SHA(zipData) != v.Artifact {
		return v, nil, fail
	}
	return v, zipData, nil
}

func (s *Server) reconstructionExports(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	svc := s.revlabSvc()
	root, task := runtimeArtifactRoot(svc), "project-exports"
	q := reconstructionRequest{Project: r.URL.Query().Get("project_id")}
	if r.Method == "POST" {
		if err := runtimeDecode(w, r, &q, 8192); err != nil {
			runtimeWriteError(w, err)
			return
		}
	}
	if q.Project == "" || !revlabToolProjectID.MatchString(q.Project) {
		writeErr(w, 400, "project required")
		return
	}
	if !s.revlabRequireProjectTargetBinding(w, r, q.Project, t.ID) {
		return
	}
	sc := recoveryScope{t.ID, q.Project, t.SHA256}
	if r.Method == "GET" {
		v, data, err := readReconstruction(root, task, r.PathValue("export"), sc)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+v.ID+`.zip"`)
		w.Header().Set("ETag", `"`+v.Artifact+`"`)
		_, _ = w.Write(data)
		return
	}
	id := "export-" + runtimeexp.JSONSHA([]string{sc.TargetID, sc.ProjectID, q.Key})[:32]
	digest := runtimeexp.JSONSHA(q)
	if old, _, err := readReconstruction(root, task, id, sc); err == nil {
		if old.Request != digest {
			writeErr(w, 409, "export key reused")
			return
		}
		packageJSON(w, 200, old)
		return
	}
	m, files, err := reconstructionTree(sc, svc.baseDataDir(), q)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	rows, err := svc.store.PackageVersions(r.Context(), sc.TargetID, q.Project, "")
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	for _, row := range rows {
		v, e := decodePackage(row)
		if e == nil && v.Tree == m.Tree && v.TargetSHA == sc.TargetSHA && v.BuildID != "" && v.BuildStatus != "not_run" {
			m.Status = v.BuildStatus
			m.BuildID = v.BuildID
			if m.Status == "compiled" {
				break
			}
		}
	}
	data, err := reconstructionZip(m, files)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	v := reconstructionExport{m, id, digest, runtimeexp.SHA(data)}
	raw, _ := json.Marshal(v)
	if runtimeexp.WriteArtifact(root, task, id, "reconstruction.zip", data) != nil || runtimeexp.WriteArtifact(root, task, id, "source-patch.json", raw) != nil {
		writeErr(w, 409, "export conflict or artifact limit exceeded")
		return
	}
	packageJSON(w, 201, v)
}
