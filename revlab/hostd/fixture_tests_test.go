package hostd

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFixtureInstrumentationReceipt(t *testing.T) {
	valid := "INSTRUMENTATION_RESULT: samples=0:0;1:10;2:20;3:30;\nINSTRUMENTATION_RESULT: generation=2\nINSTRUMENTATION_CODE: -1\n"
	for _, bad := range []string{"", "INSTRUMENTATION_CODE: -1", strings.Replace(valid, "2:20", "1:20", 1), strings.Replace(valid, "-1", "0", 1), valid + valid} {
		if parseFixtureResult(bad, &FixtureTestResult{}) == nil {
			t.Fatal("invalid receipt accepted")
		}
	}
	var result FixtureTestResult
	if parseFixtureResult(valid, &result) != nil || result.Scores[3] != 30 {
		t.Fatal(result)
	}
}
func TestFixtureDiagnostics(t *testing.T) {
	var receipt FixtureTestResult
	raw := "INSTRUMENTATION_RESULT: failure=IllegalStateException\nINSTRUMENTATION_RESULT: step=await:fixture_generation\nINSTRUMENTATION_RESULT: foreground=io.artex.revlab.fixture\nINSTRUMENTATION_RESULT: message=not unique\nINSTRUMENTATION_RESULT: nodes=" + strings.Repeat("a", 2000) + "\nINSTRUMENTATION_RESULT: other=ignored\nINSTRUMENTATION_CODE: -1"
	if parseFixtureResult(raw, &receipt) == nil || receipt.OK || len(receipt.Diagnostics) != 5 || receipt.Diagnostics["step"] != "await:fixture_generation" || len(receipt.Diagnostics["nodes"]) != 1536 {
		t.Fatal("missing or unbounded diagnostics")
	}
}

func TestRuntimeFixtureFocus(t *testing.T) {
	own := "  mCurrentFocus=Window{ab2345 u0 io.artex.revlab.fixture/.ScoreActivity}"
	foreign := strings.Replace(own, "fixture/", "fixture.test/", 1)
	for _, tc := range []struct {
		name, windows, displays string
		want                    bool
		calls                   int
	}{
		{"windows", own, "", true, 1}, {"displays", "mFocusedApp=ActivityRecord", own, true, 2}, {"windows unavailable", "error", own, true, 2},
		{"foreign", foreign, own, false, 1}, {"null", "mCurrentFocus=null", own, false, 1}, {"multiple", own + "\n" + foreign, own, false, 1},
		{"title spoof", "mCurrentFocus=Window{123 u0 other/.App io.artex.revlab.fixture/.Title}", own, false, 1},
		{"foreign fallback", "", foreign, false, 2}, {"no focus", "", "", false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got := queryFixtureFocus(func(view string) (string, error) {
				calls++
				if view == "windows" {
					if tc.windows == "error" {
						return "", errors.New("unavailable")
					}
					return tc.windows, nil
				}
				if view != "displays" {
					t.Fatal(view)
				}
				return tc.displays, nil
			})
			if got != tc.want || calls != tc.calls {
				t.Fatalf("got %t after %d calls", got, calls)
			}
		})
	}
}

func TestRuntimeEvidenceFilter(t *testing.T) {
	line := "95.001 42 44 I RevLabFixture: score=20\n"
	raw := line + "95.001 41 44 I RevLabFixture: foreign\n95.001 42 44 I Other: private\n11.001 42 44 I RevLabFixture: stale\n"
	if string(fixtureLogs(raw, 42, time.Unix(100, 0))) != line {
		t.Fatal("log attribution failed")
	}
	if _, _, err := PNGDimensions([]byte("not a PNG")); err == nil {
		t.Fatal("invalid screenshot")
	}
}
