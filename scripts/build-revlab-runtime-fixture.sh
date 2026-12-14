#!/usr/bin/env bash
set -euo pipefail

fixture_repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
fixture_root="$fixture_repo/revlab/fixtures/android-runtime-lab"
fixture_sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Library/Android/sdk}}"
fixture_gradle_home="${GRADLE_USER_HOME:-$HOME/.gradle}"
fixture_mode="${1:-build}"
if [[ $# -gt 1 || ( "$fixture_mode" != build && "$fixture_mode" != --check ) ]]; then
  echo 'Usage: scripts/build-revlab-runtime-fixture.sh [--check]' >&2
  exit 2
fi

# This preflight reads local metadata only. It never starts Gradle or a device.
python3 "$fixture_root/build_manifest.py" check "$fixture_root" "$fixture_sdk" "$fixture_gradle_home"
if [[ "$fixture_mode" == --check ]]; then exit 0; fi

cd -- "$fixture_root"
export ANDROID_HOME="$fixture_sdk"
export ANDROID_SDK_ROOT="$fixture_sdk"
"$fixture_root/gradlew" --offline --no-daemon --console=plain :app:assembleDebug :app:assembleDebugAndroidTest
python3 "$fixture_root/build_manifest.py" record "$fixture_root" "$fixture_sdk" "$fixture_gradle_home"
