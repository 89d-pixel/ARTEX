package runtimeexp

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
)

var taskPattern = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

func artifactDir(root, task, id string, create bool) (*os.Root, error) {
	// Project exports exist before analysis tasks and are shared by subsequent
	// runs. Only export IDs may use this reserved non-task directory.
	projectExport := task == "project-exports" && strings.HasPrefix(id, "export-")
	if (!projectExport && !taskPattern.MatchString(task)) || !IDPattern.MatchString(id) {
		return nil, errors.New("invalid artifact identity")
	}
	if create {
		if err := os.Mkdir(root, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	st, err := os.Lstat(root)
	if err != nil || !st.IsDir() {
		return nil, errors.New("unsafe task root")
	}
	d, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	if pinned, e := d.Stat("."); e != nil || !os.SameFile(st, pinned) {
		d.Close()
		return nil, errors.New("task root changed")
	}
	for _, part := range strings.Split(path.Join(task, "revlab/runtime-experiments", id), "/") {
		if create {
			if err = d.Mkdir(part, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				d.Close()
				return nil, err
			}
		}
		st, err = d.Lstat(part)
		if err != nil || !st.IsDir() {
			d.Close()
			return nil, errors.New("unsafe experiment directory")
		}
		next, e := d.OpenRoot(part)
		d.Close()
		if e != nil {
			return nil, e
		}
		pinned, e := next.Stat(".")
		if e != nil || !os.SameFile(st, pinned) {
			next.Close()
			return nil, errors.New("experiment directory changed")
		}
		d = next
	}
	return d, nil
}

const MaxScreenshot = 6 << 20
const MaxLog = 64 << 10

var evidenceName = regexp.MustCompile(`^ev-[a-f0-9]{24}\.(png|log)$`)

func artifactLimit(name string) int {
	switch name {
	case "reconstruction.zip":
		return 16 << 20
	case "candidate.apk", "backup.apk", "candidate-en.apk", "candidate-fr.apk", "backup-en.apk", "backup-fr.apk":
		return 32 << 20
	case "backup.json", "build.json", "source-patch.json":
		return 128 << 10
	case "script.js", "spec.json", "stdout.txt", "stderr.txt":
		return 96 << 10
	}
	if !evidenceName.MatchString(name) {
		return 0
	}
	if strings.HasSuffix(name, ".png") {
		return MaxScreenshot
	}
	return MaxLog
}

func WriteArtifact(root, task, id, name string, b []byte) error {
	limit := artifactLimit(name)
	if limit == 0 {
		return errors.New("unsupported experiment artifact")
	}
	if len(b) > limit {
		return errors.New("artifact exceeds limit")
	}
	d, err := artifactDir(root, task, id, true)
	if err != nil {
		return err
	}
	defer d.Close()
	f, err := d.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if errors.Is(err, os.ErrExist) {
		existing, readErr := ReadArtifact(root, task, id, name)
		if readErr == nil && bytes.Equal(existing, b) {
			return nil
		}
		return errors.New("immutable artifact differs")
	}
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		d.Remove(name)
	}
	return err
}
func ReadArtifact(root, task, id, name string) ([]byte, error) {
	limit := artifactLimit(name)
	if limit == 0 {
		return nil, errors.New("unsupported experiment artifact")
	}
	d, err := artifactDir(root, task, id, false)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	st, err := d.Lstat(name)
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("unsafe experiment artifact")
	}
	f, err := d.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if pinned, e := f.Stat(); e != nil || !os.SameFile(st, pinned) {
		return nil, errors.New("artifact changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(b) > limit {
		return nil, errors.New("artifact exceeds limit")
	}
	return bytes.Clone(b), nil
}
