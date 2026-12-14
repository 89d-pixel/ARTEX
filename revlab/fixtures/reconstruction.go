// Package fixtures contains the only executable source template accepted by P3.
package fixtures

import (
	"embed"
	"errors"
	"io/fs"
	"strings"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

const Profile = "android-runtime-lab-v1"
const SplitProfile = "android-runtime-lab-split-en-fr-v1"
const SourceDir = "app/src/main/java/io/artex/revlab/fixture/"

//go:embed android-runtime-lab/app/src android-runtime-lab/app/build.gradle android-runtime-lab/app/gradle.lockfile android-runtime-lab/build.gradle android-runtime-lab/settings.gradle android-runtime-lab/gradle.properties
var lab embed.FS

// Project is materialized independently by the exporter and the builder. The
// only variable in the executable tree is a validated digest, never recovered text.
func Project(patch string) (map[string][]byte, error) {
	if !runtimeexp.DigestPattern.MatchString(patch) {
		return nil, errors.New("invalid source version")
	}
	files := map[string][]byte{}
	const root = "android-runtime-lab"
	err := fs.WalkDir(lab, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := lab.ReadFile(p)
		if err != nil {
			return err
		}
		files[strings.TrimPrefix(p, root+"/")] = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	gradle := strings.Replace(string(files["app/build.gradle"]), "versionName '1.0-p0'", "versionName '1.0-"+patch[:12]+"'", 1)
	// Keep versionCode fixed for non-destructive replacement in either direction.
	files["app/build.gradle"] = []byte(gradle + "\nandroid.buildTypes.debug.signingConfig = null\n")
	files[SourceDir+"FixtureBuild.java"] = []byte(`package io.artex.revlab.fixture;
public final class FixtureBuild {
    private FixtureBuild() {}
    public static String title() { return "RevLab ` + patch[:12] + `"; }
}
`)
	const main = SourceDir + "MainActivity.java"
	text := string(files[main])
	i := strings.Index(text, "super.onCreate(")
	if i < 0 || !strings.Contains(text[i:], ");") {
		return nil, errors.New("fixture template changed")
	}
	i += strings.Index(text[i:], ");") + 2
	files[main] = []byte(text[:i] + "\n        setTitle(FixtureBuild.title());" + text[i:])
	files["tests/BuildTest.java"] = []byte(`import io.artex.revlab.fixture.FixtureBuild;
public final class BuildTest {
    public static void main(String[] args) {
        if (!"RevLab ` + patch[:12] + `".equals(FixtureBuild.title())) throw new AssertionError();
    }
}
`)
	files["dependencies.lock"] = []byte("gradle=8.4\nandroid-gradle-plugin=8.2.2\ncompileSdk=34\nbuildTools=34.0.0\nndk=25.1.8937393\ncmake=3.22.1\n")
	files["README.md"] = []byte(`# RevLab reconstructed project

Owned fixture only. Not recovered original source. The source change sets the
activity title and version name to the reviewed revision fingerprint. Recovery
notes in evidence/ are inert references, not compiled code. TODOs are listed in
reconstruction-manifest.json. The build tree digest covers only the pinned
template inputs (including tests); the archive digest also covers the evidence.

Use JDK 17, the local Gradle 8.4 distribution and the offline dependencies in
dependencies.lock. No signing key is included.

    gradle --offline --no-daemon :app:assembleDebug
    javac -d build-test app/src/main/java/io/artex/revlab/fixture/FixtureBuild.java tests/BuildTest.java
    java -cp build-test BuildTest
`)
	return files, nil
}

func TreeSHA(files map[string][]byte) string {
	hashes := make(map[string]string, len(files))
	for p, b := range files {
		hashes[p] = runtimeexp.SHA(b)
	}
	return runtimeexp.JSONSHA(hashes)
}

func ProfileProject(patch, profile string) (map[string][]byte, error) {
	files, err := Project(patch)
	if err != nil || profile == Profile {
		return files, err
	}
	if profile != SplitProfile {
		return nil, errors.New("unknown fixture profile")
	}
	for dir, text := range map[string]string{"values": "RevLab", "values-en": "Lab", "values-fr": "Laboratoire"} {
		files["app/src/main/res/"+dir+"/fixture_language.xml"] = []byte(`<resources><string name="fixture_language">` + text + ` ` + patch[:12] + `</string></resources>`)
	}
	files["README.md"] = append(files["README.md"], []byte("\nSplit profile: aapt2 optimize --split en.apk:en --split fr.apk:fr -o base.apk app/build/outputs/apk/debug/app-debug-unsigned.apk; align and sign all three APKs together.\n")...)
	return files, nil
}
