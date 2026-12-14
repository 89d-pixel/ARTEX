#!/usr/bin/env bash
# Usage: scripts/sync-upstream.sh [--dry-run] [upstream-git-url]
# The URL may instead be supplied through ARTEX_UPSTREAM_URL.
set -euo pipefail
cd "$(dirname "$0")/.."

DRY_RUN=0
UPSTREAM_URL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      sed -n '2,3p' "$0" | sed 's/^# \?//'
      exit 0
      ;;
    --*)
      printf 'unknown option: %s\n' "$1" >&2
      exit 2
      ;;
    *)
      if [ -n "$UPSTREAM_URL" ]; then
        printf 'only one upstream URL may be supplied\n' >&2
        exit 2
      fi
      UPSTREAM_URL="$1"
      shift
      ;;
  esac
done

UPSTREAM_URL="${UPSTREAM_URL:-${ARTEX_UPSTREAM_URL:-}}"
if [ -z "$UPSTREAM_URL" ]; then
  printf 'upstream URL required: pass it as an argument or set ARTEX_UPSTREAM_URL\n' >&2
  exit 2
fi

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '+'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  printf 'not inside a git work tree\n' >&2
  exit 1
fi
if [ "$DRY_RUN" -eq 0 ] && [ -n "$(git status --porcelain)" ]; then
  printf 'working tree is not clean; commit or stash changes before merging upstream\n' >&2
  exit 1
fi

if git remote get-url upstream-sync >/dev/null 2>&1; then
  run git remote set-url upstream-sync "$UPSTREAM_URL"
else
  run git remote add upstream-sync "$UPSTREAM_URL"
fi
run git fetch --prune upstream-sync
run git remote set-head upstream-sync --auto
run git merge --no-edit upstream-sync/HEAD
run go test ./revlab/...
