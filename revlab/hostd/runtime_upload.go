package hostd

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

func experimentNamespace(rel string) bool {
	return strings.HasPrefix(path.Clean(strings.ReplaceAll(rel, `\`, "/")), "revlab/runtime-experiments/")
}

// Publish immutable scripts with a pinned directory and an atomic hard link.
// The final pathname never exposes a partial write and never replaces bytes.
func (s *Server) handleRuntimeUpload(w http.ResponseWriter, r *http.Request, task, rel, want string) {
	q := r.URL.Query()
	parts := strings.Split(rel, "/")
	if len(q) != 3 || len(q["task_id"]) != 1 || len(q["rel_path"]) != 1 || len(q["sha256"]) != 1 || len(parts) != 4 || parts[0] != "revlab" || parts[1] != "runtime-experiments" || !runtimeexp.IDPattern.MatchString(parts[2]) || parts[3] != "script.js" || !runtimeexp.DigestPattern.MatchString(want) {
		writeJSONError(w, 400, "invalid immutable experiment upload")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, runtimeexp.MaxScript))
	if err != nil {
		writeJSONError(w, 413, "script exceeds limit")
		return
	}
	if runtimeexp.SHA(data) != want {
		writeJSONError(w, 400, "script SHA mismatch")
		return
	}
	d, err := runtimeDir(s.cfg.WorkspaceRoot, path.Join(task, path.Dir(rel)), true)
	if err != nil {
		writeJSONError(w, 400, "unsafe experiment path")
		return
	}
	defer d.Close()
	name := path.Base(rel)
	tmp := randomRunID("upload") + ".tmp"
	f, err := d.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil {
		writeJSONError(w, 500, "create immutable upload")
		return
	}
	defer d.Remove(tmp)
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		writeJSONError(w, 500, "flush immutable upload")
		return
	}
	if err = d.Link(tmp, name); err != nil {
		if !errors.Is(err, os.ErrExist) {
			writeJSONError(w, 500, "publish immutable upload")
			return
		}
		st, e := d.Lstat(name)
		if e != nil || !st.Mode().IsRegular() {
			writeJSONError(w, 409, "existing script is not a regular file")
			return
		}
		old, e := d.Open(name)
		if e != nil {
			writeJSONError(w, 409, "existing script unreadable")
			return
		}
		b, e := io.ReadAll(io.LimitReader(old, runtimeexp.MaxScript+1))
		old.Close()
		if e != nil || !bytes.Equal(b, data) {
			writeJSONError(w, 409, "immutable experiment script differs")
			return
		}
	}
	directory, err := d.Open(".")
	if err != nil {
		writeJSONError(w, 500, "sync immutable upload")
		return
	}
	err = directory.Sync()
	directory.Close()
	if err != nil {
		writeJSONError(w, 500, "sync immutable upload")
		return
	}
	writeJSON(w, 200, WorkspaceSyncResponse{TaskID: task, RelPath: rel, SHA256: want, Size: int64(len(data))})
}
