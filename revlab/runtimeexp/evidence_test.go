package runtimeexp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeEvidenceLimits(t *testing.T) {
	root := t.TempDir()
	name := "ev-" + strings.Repeat("a", 24)
	id := "experiment-test"
	for _, file := range []string{"../" + name + ".png", "/tmp/test.png", name + ".js", name + ".log/../x", "screenshot.png"} {
		if WriteArtifact(root, "1", id, file, []byte("x")) == nil {
			t.Fatal(file)
		}
	}
	for ext, n := range map[string]int{".png": MaxScreenshot, ".log": MaxLog} {
		if WriteArtifact(root, "1", id, name+ext, make([]byte, n+1)) == nil {
			t.Fatal(ext)
		}
	}
	if err := WriteArtifact(root, "1", id, name+".log", []byte("fixed")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(name+".log", filepath.Join(root, "1", "revlab/runtime-experiments", id, name+".png")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadArtifact(root, "1", id, name+".png"); err == nil {
		t.Fatal("symlink accepted")
	}
}
