package hostd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

var partConfigs = [...]string{"base", "en", "fr"}

func partFile(prefix string, i int) string {
	if i == 0 {
		return prefix + ".apk"
	}
	return prefix + "-" + partConfigs[i] + ".apk"
}

func (j packageJob) inspectSet(prefix string) (*InstallationSet, [][]byte, error) {
	var files []PackageAPK
	var data [][]byte
	for i, config := range partConfigs {
		m, b, e := j.inspectPart(partFile(prefix, i), config)
		if e != nil {
			return nil, nil, e
		}
		files = append(files, m)
		data = append(data, b)
	}
	base := files[0]
	set := &InstallationSet{Package: base.Package, Version: base.Version, Certificates: []string{base.Certificate}, Base: base, Splits: files[1:]}
	set.SHA = set.Digest()
	if !set.Valid() {
		return nil, nil, errors.New("incompatible installation set")
	}
	return set, data, nil
}

func (j packageJob) saveSet(prefix string, data [][]byte) error {
	if len(data) != len(partConfigs) {
		return errors.New("incomplete installation set")
	}
	for i, b := range data {
		name := partFile(prefix, i)
		if err := j.save(name, b); err != nil {
			return err
		}
		stored, err := j.load(name)
		if err != nil || runtimeexp.SHA(stored) != runtimeexp.SHA(b) {
			return errors.New("installation artifact readback failed")
		}
	}
	return nil
}

func (j packageJob) buildSet(apk string) error {
	r := j.result
	r.Stage = "splitting"
	if _, e := j.run(j.tools.tool("aapt2"), "optimize", "--split", "en.apk:en", "--split", "fr.apk:fr", "-o", "base.apk", apk); e != nil {
		return e
	}
	r.Toolchain["split"] = "aapt2 optimize en,fr"
	for i, config := range partConfigs {
		r.Stage = "aligning"
		if _, e := j.run(j.tools.tool("zipalign"), "-f", "-p", "4", config+".apk", "aligned.apk"); e != nil {
			return e
		}
		r.Stage = "signing"
		if e := j.sign(partFile("candidate", i)); e != nil {
			return e
		}
	}
	r.Aligned = true
	set, data, e := j.inspectSet("candidate")
	if e != nil {
		return e
	}
	r.CandidateSet = set
	r.Candidate = &set.Base
	if set.Base.Certificate != j.q.Certificate || set.Base.SHA == j.q.TargetSHA {
		return errors.New("signature conflict or unchanged split base")
	}
	if err := j.saveSet("candidate", data); err != nil {
		return errors.New("split candidate publication failed")
	}
	r.Stage = "ready"
	return nil
}

func (j packageJob) stageSet(prefix string, set *InstallationSet) error {
	if !set.Valid() {
		return errors.New("invalid installation set manifest")
	}
	for i, m := range set.Files() {
		name := partFile(prefix, i)
		b, e := j.load(name)
		if e != nil || runtimeexp.SHA(b) != m.SHA || int64(len(b)) != m.Bytes || os.WriteFile(filepath.Join(j.dir, name), b, 0600) != nil {
			return errors.New("missing or changed installation artifact")
		}
	}
	return nil
}

func setPaths(raw string) ([]string, error) {
	lines := strings.Split(raw, "\n")
	match := baseAPK.FindStringSubmatch(lines[0])
	if len(lines) != len(partConfigs) || len(match) != 2 {
		return nil, errors.New("expected complete base and language splits")
	}
	dir := strings.TrimSuffix(match[1], "base.apk")
	paths := []string{match[1], dir + "split_config.en.apk", dir + "split_config.fr.apk"}
	for i, path := range paths {
		if lines[i] != "package:"+path {
			return nil, errors.New("unexpected split path or order")
		}
	}
	return paths, nil
}

func (j packageJob) currentSet() (*InstallationSet, [][]byte, error) {
	r := j.result
	r.CurrentSet, r.CurrentSHA = nil, ""
	raw, e := j.adb("shell", "pm", "path", runtimeexp.Package)
	if e != nil {
		return nil, nil, e
	}
	paths, e := setPaths(raw)
	if e != nil {
		return nil, nil, e
	}
	for i, path := range paths {
		if _, e = j.adb("pull", path, partFile("installed", i)); e != nil {
			return nil, nil, e
		}
	}
	set, data, e := j.inspectSet("installed")
	if e != nil {
		return nil, nil, e
	}
	for i, m := range set.Files() {
		digest, e := j.adb("shell", "sha256sum", paths[i])
		if e != nil || !slices.Equal(strings.Fields(digest), []string{m.SHA, paths[i]}) {
			return nil, nil, errors.New("device member changed during pull")
		}
	}
	again, e := j.adb("shell", "pm", "path", runtimeexp.Package)
	if e != nil || again != raw {
		return nil, nil, errors.New("installation changed during pull")
	}
	r.CurrentSet, r.CurrentSHA = set, set.SHA
	return set, data, nil
}

func (j packageJob) checkBackupSet() error {
	var b BackupManifest
	raw, e := j.load("backup.json")
	if e != nil || json.Unmarshal(raw, &b) != nil || !b.Valid(j.q, j.device) {
		return errors.New("incomplete split backup")
	}
	return j.stageSet("backup", j.q.OriginalSet)
}

func (j packageJob) executeSet() error {
	q, r := j.q, j.result
	if !q.CandidateSet.CandidateFor(q.OriginalSet) {
		return errors.New("invalid split manifests")
	}
	switch q.Action {
	case "backup":
		r.Stage = "backup"
		set, data, e := j.currentSet()
		if e != nil {
			return e
		}
		if !set.Matches(q.OriginalSet) {
			return errors.New("original set changed")
		}
		b := BackupManifest{ID: q.BackupID, Device: j.device, VersionID: q.VersionID, Complete: true, Files: set.Files(), InstallationSetSHA: set.SHA}
		raw, _ := json.Marshal(b)
		if !b.Valid(q, j.device) || j.saveSet("backup", data) != nil || j.save("backup.json", raw) != nil || j.checkBackupSet() != nil {
			return errors.New("split backup failed")
		}
		r.Backup, r.Stage = &b, "backed_up"
		return nil
	case "verify":
		r.Stage = "verify"
		current, _, e := j.currentSet()
		if e != nil {
			return e
		}
		if !current.Matches(q.CandidateSet) {
			return errors.New("independent set verification mismatch")
		}
		r.Stage = "verified"
		return nil
	case "install", "rollback":
		return j.replaceSet()
	}
	return errors.New("unsupported split action")
}

func (j packageJob) replaceSet() error {
	q, r := j.q, j.result
	r.Stage = "preflight"
	if err := j.checkBackupSet(); err != nil {
		return err
	}
	prefix, want, prior := "backup", q.OriginalSet, q.CandidateSet
	if q.Action == "install" {
		prefix, want, prior = "candidate", q.CandidateSet, q.OriginalSet
		if err := j.stageSet(prefix, want); err != nil {
			return err
		}
	}
	next, _, e := j.inspectSet(prefix)
	if e != nil || !next.Matches(want) {
		return errors.New("staged installation set mismatch")
	}
	abis, e := j.adb("shell", "getprop", "ro.product.cpu.abilist")
	df, e2 := j.adb("shell", "df", "-k", "/data")
	if e != nil || e2 != nil {
		return errors.New("device capability unknown")
	}
	current, _, e := j.currentSet()
	if e != nil {
		return e
	}
	if current.SHA != q.ExpectedSHA || !current.Matches(prior) {
		return errors.New("current installation set changed")
	}
	total := next.Base
	for _, part := range next.Splits {
		total.Bytes += part.Bytes
	}
	if e = compatibleAPK(current.Base, total, abis, df); e != nil {
		return e
	}
	args := []string{"install-multiple", "-r"}
	for i := range partConfigs {
		args = append(args, partFile(prefix, i))
	}
	r.Stage, r.Attempted = "replace", true
	out, installErr := j.adb(args...)
	post, _, readErr := j.currentSet()
	if installErr != nil || !slices.Contains(strings.Split(out, "\n"), "Success") || readErr != nil || !post.Matches(want) {
		return errors.New("split replacement not confirmed; manual intervention required")
	}
	r.Stage = "installed_unverified"
	if q.Action == "rollback" {
		r.Stage = "rolled_back"
	}
	return nil
}
