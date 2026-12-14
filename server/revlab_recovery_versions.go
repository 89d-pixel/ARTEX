package server

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

func recoveryDigest(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return recoveryHash(string(raw))
}

func (v recoveryManifest) validManifest() bool {
	if v.ManifestSHA == "" {
		return v.EvidenceSHA == "" && v.Parent == "" && v.RestoredFrom == "" && v.RestoreNote == "" && v.IntentHash == "" && v.RequestHash == "" && len(v.ExperimentRefs)+len(v.ObservationRefs) == 0
	}
	digest := v.ManifestSHA
	v.ManifestSHA = ""
	return recoveryDigest(v) == digest && v.EvidenceSHA == recoveryDigest(v.evidenceIndex())
}

func syncRecoveryDir(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// The published manifest is the sole commit point. The index can be rebuilt
// after a crash without replaying a create or a restore.
type recoveryVersionIndex struct {
	Count   int               `json:"count"`
	Heads   map[string]string `json:"heads"`
	Intents map[string]string `json:"intents"`
	Last    time.Time         `json:"last"`
}

func (idx recoveryVersionIndex) head(origin recoveryOrigin) string {
	return idx.Heads[origin.Kind+"\x00"+origin.Key]
}
func (idx *recoveryVersionIndex) add(v recoveryManifest) error {
	idx.Count++
	if v.ManifestSHA != "" && v.Parent != idx.head(v.recoveryOrigin) {
		return fs.ErrInvalid
	}
	if v.IntentHash != "" {
		if idx.Intents[v.IntentHash] != "" {
			return fs.ErrInvalid
		}
		idx.Intents[v.IntentHash] = v.ID
	}
	idx.Heads[v.Kind+"\x00"+v.Key] = v.ID
	if v.Created.After(idx.Last) {
		idx.Last = v.Created
	}
	return nil
}
func (sc recoveryScope) recoveryIndex(base string) (recoveryVersionIndex, error) {
	idx := recoveryVersionIndex{Heads: map[string]string{}, Intents: map[string]string{}}
	root, err := revlabOpenCodeDir(base, sc.dir())
	if errors.Is(err, fs.ErrNotExist) {
		return idx, nil
	}
	if err != nil {
		return idx, err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return idx, err
	}
	for _, entry := range entries {
		if !recoveryID.MatchString(entry.Name()) {
			continue
		}
		if !entry.Type().IsRegular() {
			return idx, fs.ErrInvalid
		}
		v, err := sc.read(base, entry.Name(), false)
		if err != nil {
			return idx, err
		}
		if err = idx.add(v.recoveryManifest); err != nil {
			return idx, err
		}
	}
	return idx, nil
}

type recoveryAncestor struct {
	ID           string `json:"id"`
	Parent       string `json:"parent_version_id,omitempty"`
	RestoredFrom string `json:"restored_from_version_id,omitempty"`
	RecoveredSHA string `json:"recovered_sha256"`
	SourceSHA    string `json:"source_sha256"`
}

func (idx recoveryVersionIndex) lineage(base string, v recoveryVersion) ([]recoveryAncestor, error) {
	chain := []recoveryAncestor{}
	seen := map[string]bool{}
	var restores []string
	for {
		if seen[v.ID] {
			return nil, fs.ErrInvalid
		}
		seen[v.ID] = true
		chain = append(chain, recoveryAncestor{v.ID, v.Parent, v.RestoredFrom, v.RecoveredSHA, v.SourceSHA})
		if v.RestoredFrom != "" {
			restores = append(restores, v.RestoredFrom)
		}
		if v.Parent == "" {
			break
		}
		parent, err := v.recoveryScope.read(base, v.Parent, true)
		if err != nil || parent.Kind != v.Kind || parent.Key != v.Key || parent.ID >= v.ID {
			return nil, fs.ErrInvalid
		}
		v = parent
	}
	for _, source := range restores {
		if !seen[source] {
			old, err := v.recoveryScope.read(base, source, true)
			if err != nil || old.Kind != v.Kind || old.Key != v.Key {
				return nil, fs.ErrInvalid
			}
		}
	}
	return chain, nil
}

func (s *Server) publishRecovery(w http.ResponseWriter, r *http.Request, v recoveryVersion, expected *string, key, requestHash string) {
	if (key != "" && !runtimeScopeText(key, true)) || (expected != nil && *expected != "" && !recoveryID.MatchString(*expected)) {
		writeErr(w, 400, "invalid recovery precondition")
		return
	}
	base := s.revlabSvc().baseDataDir()
	unlock := revlabLockGraph("recovery:" + v.dir())
	defer unlock()
	idx, err := v.recoveryScope.recoveryIndex(base)
	if err != nil {
		writeErr(w, 409, "cannot reconcile version history")
		return
	}
	head := idx.head(v.recoveryOrigin)
	if key != "" {
		v.IntentHash = recoveryHash(key)
		v.RequestHash = recoveryDigest([]string{v.Kind, v.Key, v.RestoredFrom, requestHash})
		if prior := idx.Intents[v.IntentHash]; prior != "" {
			previous, err := v.recoveryScope.read(base, prior, true)
			if err != nil || previous.RequestHash != v.RequestHash {
				writeErr(w, 409, "idempotency conflict")
				return
			}
			previous.CurrentVersion = head
			writeJSON(w, 200, previous)
			return
		}
	}
	if expected != nil && *expected != head {
		writeErr(w, 409, "current version changed; refresh history")
		return
	}
	srcRequest := r.Clone(r.Context())
	values := url.Values{"kind": {v.Kind}, "path": {v.Key}, "node_id": {v.Key}}
	srcRequest.URL.RawQuery = values.Encode()
	current, err := s.recoveryReadSource(srcRequest, v.TargetID)
	if err != nil || current.SourceSHA != v.SourceSHA {
		writeErr(w, 409, "source unavailable or changed; reload before saving")
		return
	}
	if err := s.checkRecoveryRefs(r.Context(), &v.recoveryManifest, v.RestoredFrom == ""); err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	v.Created = time.Now().UTC()
	if !v.Created.After(idx.Last) {
		v.Created = idx.Last.Add(time.Nanosecond)
	}
	v.Parent = head
	v.ID = fmt.Sprintf("%019d-%s", v.Created.UnixNano(), rand.Text())
	v.CurrentVersion = v.ID
	v.RecoveredSHA = recoveryHash(v.Recovered)
	v.EvidenceSHA = recoveryDigest(v.evidenceIndex())
	v.ManifestSHA = ""
	v.ManifestSHA = recoveryDigest(v.recoveryManifest)
	if err = v.persist(base); err != nil {
		writeErr(w, 500, "publication not confirmed; reconcile version history")
		return
	}
	writeJSON(w, 201, v)
}

func (s *Server) recoveryRestore(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		Project   *string `json:"project_id"`
		Expected  *string `json:"expected_current_version_id"`
		SourceSHA string  `json:"source_sha256"`
		Note      string  `json:"note"`
		Key       string  `json:"idempotency_key"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if r.URL.RawQuery != "" || dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || body.Project == nil || body.Expected == nil || !recoveryID.MatchString(*body.Expected) || !runtimeScopeText(body.Key, true) || strings.TrimSpace(body.Note) == "" || len(body.Note) > 2048 || strings.IndexFunc(body.Note, unicode.IsControl) >= 0 {
		writeErr(w, 400, "invalid restore request")
		return
	}
	scoped := r.Clone(r.Context())
	scoped.URL.RawQuery = url.Values{"project_id": {*body.Project}}.Encode()
	sc, ok := s.recoveryScopeFor(w, scoped)
	if !ok {
		return
	}
	v, err := sc.read(s.revlabSvc().baseDataDir(), r.PathValue("version"), true)
	if err != nil {
		writeErr(w, 404, "version unavailable")
		return
	}
	if v.SourceSHA != body.SourceSHA {
		writeErr(w, 409, "source digest does not match historical version")
		return
	}
	v.RestoredFrom = v.ID
	v.RestoreNote = body.Note
	v.IntentHash = ""
	v.RequestHash = ""
	v.Verification = "pending"
	s.publishRecovery(w, r, v, body.Expected, body.Key, recoveryDigest(body))
}
