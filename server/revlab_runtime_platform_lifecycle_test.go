package server

import (
	"testing"

	"github.com/Autumn-27/artex/revlab/hostd"
)

func TestPlatformLifecycleUnavailable(t *testing.T) {
	for _, reason := range []string{"no_device", "tool_missing", "identity_unavailable"} {
		t.Run(reason, func(t *testing.T) {
			c := &hostd.PlatformCheck{Adapter: "ios", Plane: "device", Status: "not_run", Reason: reason}
			p := &platformEvidence{Adapter: "ios", ExecutionPlane: c.Plane, Operation: runtimeOperation{TargetKey: "platform_self_check"}, Check: c, Recovery: "not_applicable", Acceptance: "not_run", Verification: "unreviewed"}
			o := runtimeObservation{ID: "obs-fixture", Revision: 1, TargetID: "t", Scope: ResolvedRuntimeScope{TargetID: "t", RuntimeScopeInput: RuntimeScopeInput{HostID: "h", ProjectID: "p", RunID: "r"}}, Purpose: "platform_check", Platform: p, State: c.Status}
			p.CheckSHA = platformCheckDigest(o)
			v, ok := checkedPlatformLifecycle(o)
			if !ok || v.DeviceEvidence || v.Reason != reason || v.Identity != "not_run" || v.Installation != "not_run" || v.Observation != "not_run" || v.Stop != "not_run" || v.Restoration != "not_run" || len(v.Runs) > 0 {
				t.Fatalf("false evidence: %+v", v)
			}
			o.Scope.RunID = "other"
			if _, ok = checkedPlatformLifecycle(o); ok {
				t.Fatal("accepted cross-run digest")
			}
			o.Scope.RunID = "r"
			p.Restorations = []runtimeRestoration{{State: "restored"}}
			if _, ok = checkedPlatformLifecycle(o); ok {
				t.Fatal("accepted fabricated recovery")
			}
			p.Restorations = nil
			o.Samples = []runtimeObservationSample{{ID: "sample-1"}}
			if _, ok = checkedPlatformLifecycle(o); ok {
				t.Fatal("accepted fabricated samples")
			}
			o.Samples = nil
			o.Revision = 2
			p.Reviews = []runtimeReview{{Verdict: "verified"}}
			if _, ok = checkedPlatformLifecycle(o); ok {
				t.Fatal("reviewed unavailable device")
			}
			p.Reviews = nil
			o.Revision = 1
			c.DeviceEvidence = true
			p.CheckSHA = platformCheckDigest(o)
			if _, ok = checkedPlatformLifecycle(o); ok {
				t.Fatal("accepted false device evidence")
			}
		})
	}
}
