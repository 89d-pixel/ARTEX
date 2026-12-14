package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

type offlineFixture struct {
	stopped, modified, hold, entered atomic.Bool
	backs                            atomic.Int32
}

func (f *offlineFixture) handle(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case strings.HasSuffix(r.URL.Path, "/fixture-tests"):
		var q hostd.FixtureTestRequest
		_ = json.NewDecoder(r.Body).Decode(&q)
		f.entered.Store(true)
		for f.hold.Load() && r.Context().Err() == nil {
			time.Sleep(time.Millisecond)
		}
		v := hostd.FixtureTestResult{FixtureTestRequest: q, DeviceID: "dev", OK: true, Generation: 2, Sequence: []int{0, 1, 2, 3}, Scores: []int32{0, 10, 20, 30}}
		if f.modified.Load() {
			v.Scores = []int32{0, 25, 50, 75}
		}
		if q.Action == "back" {
			f.backs.Add(1)
		}
		writeJSON(w, 200, v)
	case strings.HasSuffix(r.URL.Path, "/runtime-evidence"):
		var q hostd.RuntimeEvidenceRequest
		_ = json.NewDecoder(r.Body).Decode(&q)
		now := time.Now().UTC()
		v := hostd.RuntimeEvidenceResult{RuntimeEvidenceRequest: q, DeviceID: "dev", StartedAt: now, CapturedAt: now}
		if q.Kind == "screenshot" {
			var buf bytes.Buffer
			_ = png.Encode(&buf, image.NewGray(image.Rect(0, 0, 3, 2)))
			v.Width = 3
			v.Height = 2
			v.Data = buf.Bytes()
			v.Filter = "foreground_only"
		} else {
			v.Filter = fmt.Sprintf("main pid=%d RevLabFixture:I last=200 window=30s", q.Process.PID)
			v.Data = []byte(fmt.Sprintf("%d.001 %d 123 I RevLabFixture: score=0\n", now.Unix(), q.Process.PID))
		}
		v.Size = len(v.Data)
		v.SHA256 = runtimeexp.SHA(v.Data)
		writeJSON(w, 200, v)
	default:
		return false
	}
	return true
}

func checkFixtureZip(t *testing.T, b []byte, n int) {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name], err = io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	var sums map[string]string
	var attachments []runtimeAttachment
	if json.Unmarshal(files["checksums.json"], &sums) != nil || len(sums) != len(files)-1 || json.Unmarshal(files["evidence/index.json"], &attachments) != nil || len(attachments) != n {
		t.Fatal("incomplete archive")
	}
	for name, sha := range sums {
		if runtimeexp.SHA(files[name]) != sha {
			t.Fatal(name)
		}
	}
	for _, a := range attachments {
		if a.SHA256 != sums["evidence/"+a.fileName()] || files["observations/"+a.ObservationID+".json"] == nil {
			t.Fatal("attachment provenance missing", a.ID)
		}
	}
	for _, name := range []string{"reviews.json", "review-summary.json", "tests.json", "restorations.json", "manifest.json", "observations/index.json"} {
		if !json.Valid(files[name]) {
			t.Fatal(name)
		}
	}
	if n == 2 && (bytes.Contains(files["tests.json"], []byte("obs-after")) || string(files["reviews.json"]) != "[]") {
		t.Fatal("future event leaked")
	}
}
