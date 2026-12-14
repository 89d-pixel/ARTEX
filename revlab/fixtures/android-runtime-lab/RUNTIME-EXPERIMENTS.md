# P1 fixture registration and execution

The repository template remains unbuilt. P1 execution is disabled until a real
signed fixture build manifest has been registered on both Server and hostd.
No APK or device acceptance record is supplied by this implementation.

The existing fixture build helper now adds `runtime_targets` and
`runtime_scripts` to its actual build manifest. The manifest must include a
compiled build status, source SHA, signed APK SHA and signing certificate SHA.
Application ID is fixed to `io.artex.revlab.fixture`.

Configure `ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS` on Server and
`REVLAB_RUNTIME_FIXTURE_MANIFESTS` on hostd with trusted local manifest paths
(separated by the operating system path-list separator). Hostd also accepts
`Config.RuntimeFixtureManifests`. Reload hostd after changing its registry.
Paths and credentials are never accepted from a browser request.

The default Native registration is arm64-v8a; another Native ABI needs a
separate explicit registration with the matching built library digest.
Java targets can be used on the fixture's supported ABIs. Native execution
also checks the current ABI and the mapped installed library bytes.

Select an analysis run and a real graph node with its original method signature.
Read-only preflight records the current process/installation and capabilities.
Collect a baseline observation using that preflight, then preview the fixed
operation. The operator must approve its exact script/scope/identity before
execution. Old hostd instances remain readable but cannot execute P1 requests.

The supplied registered script is `score_plus_25_v1`; its exact source is
`revlab/runtimeexp/scripts/score_plus_25_v1.js`. Other submitted script text is
archive-only unless its digest is in the trusted fixture registry.

Stopping an executor does not restore application behavior. Restart restoration
records a new process and an archived baseline, leaving recovery pending until
matching fresh observations are signed by an operator. Recovery signing uses
`claim_scope: recovery`; it does not rewrite the original execution verdict or
turn unknown execution into success. Three-phase automatic device suites,
screenshots/logcat attachments and recovery/report integration are P2.
