# RevLab Android runtime fixture

Owned, local Java/JNI debug application: `io.artex.revlab.fixture`.
No account, payment, leaderboard, external service or network permission.

`FixtureState.reset(73021)` clears local login/entitlement, score and event sequence;
reset generation increases within a process. Normal local sign in sets the two
local flags. JNI event 1 adds 10, yielding 0 → 10 → 20 → 30. Resource IDs and
instrumentation assert each step and emit reset generation/event sequence.
They do not claim that an injected experiment or recovery has been verified.

From the repository root run `scripts/build-revlab-runtime-fixture.sh --check`
to check local prerequisites without building. The build command is the same
script without arguments. It uses the pinned wrapper, offline Gradle resolution,
fixed debug tasks and no device commands. Missing prerequisites stop the build.
Install or run instrumentation only in a separately authorized device session.

Toolchain pins, target signatures and fixed instrumentation cases are in
`fixture-manifest.json`. Application/test dependencies are empty and locked;
AGP is fixed to 8.2.2. Wrapper JAR was extracted from the local Gradle 8.4
wrapper plugin; its digest and the official distribution digest are pinned.
The Gradle wrapper is Apache-2.0 licensed (see LICENSE-gradle.txt).

No APK or acceptance record is included. A successful future build creates
`build/runtime-fixture-manifest.json` with actual tool versions, source/lock,
APK/test APK/certificate hashes and per-ABI native libraries. It reports
`device_validation: not_run`; compile success is not runtime verification.
P1 registers bounded experiments separately; this P0 tree has no scripts or
modification executor. NDK/CMake and offline dependency completeness must be
checked on the build machine before any APK build.
