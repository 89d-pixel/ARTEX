#!/usr/bin/env bash
# Build ARTEX RevLab hostd sidecars and, optionally, native Tauri bundles.
#
# Usage:
#   scripts/build-revlab-desktop.sh [--mac] [--win] [--all] [--bundle]
#
#   --mac       build revlab-hostd for macOS ARM64
#   --win       build revlab-hostd for Windows x64
#   --all       build both sidecars (default when no target is selected)
#   --bundle    also build the Tauri installer for the current host OS/arch
#   -h, --help  show this help
set -euo pipefail
cd "$(dirname "$0")/.."

ROOT_DIR=$(pwd)
DESKTOP_DIR="$ROOT_DIR/revlab/desktop"
BINARY_DIR="$DESKTOP_DIR/src-tauri/binaries"
HOSTD_SOURCE_DIR="$ROOT_DIR/cmd/revlab-hostd"

usage() { sed -n '2,11p' "$0" | sed -E 's/^# ?//'; }

fail() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "missing prerequisite: $1"
}

BUILD_MAC=0
BUILD_WIN=0
BUNDLE=0
TARGET_SELECTED=0

while [ $# -gt 0 ]; do
  case "$1" in
    --mac) BUILD_MAC=1; TARGET_SELECTED=1; shift ;;
    --win) BUILD_WIN=1; TARGET_SELECTED=1; shift ;;
    --all) BUILD_MAC=1; BUILD_WIN=1; TARGET_SELECTED=1; shift ;;
    --bundle) BUNDLE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ "$TARGET_SELECTED" -eq 0 ]; then
  BUILD_MAC=1
  BUILD_WIN=1
fi

require_cmd go
[ -d "$HOSTD_SOURCE_DIR" ] || fail "hostd source not found: $HOSTD_SOURCE_DIR"
mkdir -p "$BINARY_DIR"

build_sidecar() {
  local goos=$1
  local goarch=$2
  local output=$3
  local temporary="$output.tmp"

  rm -f "$temporary"
  printf '==> Building revlab-hostd (%s/%s)\n' "$goos" "$goarch"
  if ! (
    cd "$ROOT_DIR"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
      go build -trimpath -ldflags='-s -w' -o "$temporary" ./cmd/revlab-hostd
  ); then
    rm -f "$temporary"
    return 1
  fi
  chmod +x "$temporary"
  mv -f "$temporary" "$output"
  printf '    %s\n' "$output"
}

if [ "$BUILD_MAC" -eq 1 ]; then
  build_sidecar darwin arm64 "$BINARY_DIR/revlab-hostd-aarch64-apple-darwin"
fi
if [ "$BUILD_WIN" -eq 1 ]; then
  build_sidecar windows amd64 "$BINARY_DIR/revlab-hostd-x86_64-pc-windows-msvc.exe"
fi

if [ "$BUNDLE" -eq 1 ]; then
  require_cmd node
  require_cmd npm
  require_cmd cargo
  require_cmd rustc

  HOST_OS=$(uname -s)
  HOST_ARCH=$(uname -m)
  NATIVE_TARGET=
  case "$HOST_OS" in
    Darwin)
      case "$HOST_ARCH" in
        arm64|aarch64) NATIVE_TARGET=mac ;;
        *) fail "macOS bundles require an ARM64 host; found $HOST_ARCH" ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$HOST_ARCH" in
        x86_64|amd64|AMD64) NATIVE_TARGET=win ;;
        *) fail "Windows bundles require an x64 host; found $HOST_ARCH" ;;
      esac
      ;;
    *) fail "--bundle is supported only on macOS ARM64 and Windows x64; use --all to cross-compile sidecars on $HOST_OS" ;;
  esac

  if [ "$NATIVE_TARGET" = mac ] && [ "$BUILD_MAC" -ne 1 ]; then
    fail "this macOS host can only bundle the mac target; use --mac --bundle or --all --bundle"
  fi
  if [ "$NATIVE_TARGET" = win ] && [ "$BUILD_WIN" -ne 1 ]; then
    fail "this Windows host can only bundle the win target; use --win --bundle or --all --bundle"
  fi

  cd "$DESKTOP_DIR"
  if [ -f package-lock.json ]; then
    npm ci
  else
    npm install
  fi

  if [ "$NATIVE_TARGET" = mac ]; then
    printf '==> Building ARTEX RevLab .app and .dmg (aarch64-apple-darwin)\n'
    npm run build:mac
  else
    printf '==> Building ARTEX RevLab .exe and .msi (x86_64-pc-windows-msvc)\n'
    npm run build:win
  fi
fi

printf '==> RevLab desktop build completed successfully.\n'
