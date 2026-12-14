package hostd

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

type PackageAPK = runtimeexp.PackageAPK
type InstallationSet = runtimeexp.InstallationSet

var packageCert = regexp.MustCompile(`(?m)^Signer #[0-9]+ certificate SHA-256 digest: ([A-Fa-f0-9]{64})\s*$`)
var packageName = regexp.MustCompile(`(?m)^package: name='([^']+)' versionCode='([0-9]+)'`)
var packageABI = regexp.MustCompile(`(?m)^native-code: (.+)$`)

func (j packageJob) sign(output string) error {
	signer := j.tools.tool("apksigner")
	v, err := j.run(signer, "version")
	if err != nil || v == "" || len(v) > 40 {
		return errors.New("apksigner unavailable")
	}
	j.result.Toolchain["apksigner"] = v
	_, err = j.run(signer, "sign", "--ks", j.tools.key, "--ks-key-alias", "androiddebugkey", "--ks-pass", "stdin", "--key-pass", "stdin", "--out", output, "aligned.apk")
	if err != nil {
		return err
	}
	_, err = j.run(j.tools.tool("zipalign"), "-c", "-p", "4", output)
	return err
}

func (j packageJob) inspect(name string) (m PackageAPK, data []byte, err error) {
	return j.inspectPart(name, "")
}

var apkSplit = regexp.MustCompile(`(?m)^package: .* split='([^']+)'`)

func (j packageJob) inspectPart(name, config string) (m PackageAPK, data []byte, err error) {
	invalid := errors.New("invalid fixture APK or certificate")
	path := filepath.Join(j.dir, name)
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 32<<20 {
		return m, nil, invalid
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return m, nil, invalid
	}
	sig, e := j.run(j.tools.tool("apksigner"), "verify", "--print-certs", name)
	certs := packageCert.FindAllStringSubmatch(sig, -1)
	if e != nil || len(certs) != 1 {
		return m, nil, invalid
	}
	info, e := j.run(j.tools.tool("aapt"), "dump", "badging", name)
	pkg := packageName.FindStringSubmatch(info)
	abi := packageABI.FindStringSubmatch(info)
	if e != nil || len(pkg) != 3 || pkg[1] != runtimeexp.Package {
		return m, nil, invalid
	}
	version, e := strconv.Atoi(pkg[2])
	if e != nil || version <= 0 {
		return m, nil, invalid
	}
	m = PackageAPK{Package: pkg[1], Version: version, Certificate: strings.ToLower(certs[0][1]), SHA: runtimeexp.SHA(b), Bytes: int64(len(b)), Config: config, ABIs: []string{}}
	if config == "" || config == "base" {
		if len(abi) != 2 || strings.Contains(info, " split='") {
			return m, nil, errors.New("expected native base APK")
		}
		m.ABIs = strings.Fields(strings.ReplaceAll(abi[1], "'", ""))
		if config != "" {
			slices.Sort(m.ABIs)
		}
	} else {
		split := apkSplit.FindStringSubmatch(info)
		if len(split) != 2 || split[1] != "config."+config || len(abi) != 0 {
			return m, nil, errors.New("unexpected language split or ABI")
		}
		m.Split = split[1]
		configs, e := j.run(j.tools.tool("aapt"), "dump", "configurations", name)
		if e != nil || configs != config {
			return m, nil, errors.New("unexpected resource configuration")
		}
	}
	return m, b, nil
}
