package hostd

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/fixtures"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

type packageTools struct{ sdk, gradle, key, java, javac string }

func (t packageTools) tool(name string) string {
	return filepath.Join(t.sdk, "build-tools", "34.0.0", name)
}
func packageToolchain() (packageTools, error) {
	home, _ := os.UserHomeDir()
	sdk := os.Getenv("ANDROID_SDK_ROOT")
	if sdk == "" {
		sdk = os.Getenv("ANDROID_HOME")
	}
	if sdk == "" {
		sdk = filepath.Join(home, "Library/Android/sdk")
	}
	g := os.Getenv("GRADLE_USER_HOME")
	if g == "" {
		g = filepath.Join(home, ".gradle")
	}
	dist, _ := filepath.Glob(filepath.Join(g, "wrapper/dists/gradle-8.4-bin/*/gradle-8.4/bin/gradle"))
	t := packageTools{sdk: sdk, key: filepath.Join(home, ".android/debug.keystore")}
	if userHome := os.Getenv("ANDROID_USER_HOME"); userHome != "" {
		t.key = filepath.Join(userHome, "debug.keystore")
	}
	t.java, _ = exec.LookPath("java")
	t.javac, _ = exec.LookPath("javac")
	if jdk := os.Getenv("JAVA_HOME"); jdk != "" {
		t.java = filepath.Join(jdk, "bin/java")
		t.javac = filepath.Join(jdk, "bin/javac")
	}
	for _, p := range []string{"ndk/25.1.8937393/source.properties", "cmake/3.22.1/bin/cmake", "platforms/android-34/android.jar"} {
		if st, e := os.Stat(filepath.Join(sdk, p)); e != nil || !st.Mode().IsRegular() {
			return t, errors.New("pinned Android SDK components unavailable")
		}
	}
	if len(dist) != 1 {
		return t, errors.New("offline Gradle 8.4 unavailable")
	}
	t.gradle = dist[0]
	for _, f := range []string{t.gradle, t.java, t.javac, t.key, t.tool("zipalign"), t.tool("aapt"), t.tool("apksigner")} {
		st, e := os.Stat(f)
		if e != nil || !filepath.IsAbs(f) || !st.Mode().IsRegular() {
			return t, errors.New("fixture toolchain or debug signing profile unavailable")
		}
	}
	props, e := os.ReadFile(t.tool("source.properties"))
	if e != nil || !strings.Contains(strings.ReplaceAll(string(props), " ", ""), "Pkg.Revision=34.0.0\n") {
		return t, errors.New("Android build tools version mismatch")
	}
	return t, nil
}

type packageJob struct {
	s           *Server
	ctx         context.Context
	dir, device string
	tools       packageTools
	q           PackageRequest
	result      *PackageResult
}

// Never return command lines, tool logs, local paths or key material to callers.
func (j packageJob) run(binary string, args ...string) (string, error) {
	req := ToolExecRequest{Binary: binary, Args: args, WorkDir: j.dir, Timeout: 30 * time.Second, StdoutLimit: 128 << 10, StderrLimit: 4096}
	if binary == j.tools.gradle {
		req.Timeout = 4 * time.Minute
		req.Env = []string{"ANDROID_HOME=" + j.tools.sdk, "ANDROID_SDK_ROOT=" + j.tools.sdk}
	}
	if binary == j.tools.tool("apksigner") && args[0] == "sign" {
		req.Stdin = []byte("android\nandroid\n")
	}
	out, err := j.s.runTool(j.ctx, req)
	if err != nil || out.ExitCode != 0 || out.TimedOut || out.Truncated {
		return "", errors.New("fixed package task failed")
	}
	return strings.TrimSpace(out.Stdout), nil
}

func (j packageJob) build() error {
	p, r := j.q, j.result
	profile := p.Profile
	if profile == "" {
		profile = fixtures.Profile
	}
	files, err := fixtures.ProfileProject(p.SourcePatchVersion, profile)
	if err != nil || fixtures.TreeSHA(files) != p.TreeSHA {
		return errors.New("build tree mismatch")
	}
	for name, b := range files {
		f := filepath.Join(j.dir, name)
		if os.MkdirAll(filepath.Dir(f), 0700) != nil || os.WriteFile(f, b, 0600) != nil {
			return errors.New("cannot stage owned project")
		}
	}
	r.Toolchain = map[string]string{"gradle": "8.4", "build_tools": "34.0.0", "profile": profile, "signing": "fixture-debug-v1"}
	r.Stage = "building"
	if _, err = j.run(j.tools.gradle, "--offline", "--no-daemon", "--console=plain", ":app:assembleDebug"); err != nil {
		return err
	}
	r.Stage = "testing"
	if _, err = j.run(j.tools.javac, "-d", "build-test", fixtures.SourceDir+"FixtureBuild.java", "tests/BuildTest.java"); err != nil {
		return err
	}
	if _, err = j.run(j.tools.java, "-cp", "build-test", "BuildTest"); err != nil {
		return err
	}
	for name, data := range files {
		b, e := os.ReadFile(filepath.Join(j.dir, name))
		if e != nil || runtimeexp.SHA(b) != runtimeexp.SHA(data) {
			return errors.New("build inputs changed")
		}
	}
	r.Compiled = true
	r.Stage = "aligning"
	apk := "app/build/outputs/apk/debug/app-debug-unsigned.apk"
	if profile == fixtures.SplitProfile {
		return j.buildSet(apk)
	}
	if _, err = j.run(j.tools.tool("zipalign"), "-p", "4", apk, "aligned.apk"); err != nil {
		return err
	}
	if _, err = j.run(j.tools.tool("zipalign"), "-c", "-p", "4", "aligned.apk"); err != nil {
		return err
	}
	r.Aligned = true
	r.Stage = "signing"
	if err = j.sign("candidate.apk"); err != nil {
		return err
	}
	meta, data, err := j.inspect("candidate.apk")
	if err != nil {
		return err
	}
	if meta.Version != 1 || meta.SHA == p.TargetSHA {
		return errors.New("unexpected fixture version")
	}
	r.Candidate = &meta
	if meta.Certificate != p.Certificate {
		return errors.New("signature conflict: manual intervention required")
	}
	if err = j.save("candidate.apk", data); err != nil {
		return errors.New("candidate publication failed")
	}
	r.Stage = "ready"
	return nil
}
