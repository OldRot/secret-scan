#!/usr/bin/env bash
set -euo pipefail

PATH_ARG="${1:-.}"
GIT_HISTORY="${2:-true}"
JSON="${3:-false}"
FAIL_ON_FINDINGS="${4:-true}"

# Resolve binary: prefer pre-built secret-scan on PATH, then local build, then cargo run.
if command -v secret-scan >/dev/null 2>&1; then
  BIN="secret-scan"
elif [ -x "./target/release/secret-scan" ]; then
  BIN="./target/release/secret-scan"
elif [ -x "./target/release/secret-scan.exe" ]; then
  BIN="./target/release/secret-scan.exe"
else
  echo "secret-scan binary not found; attempting cargo build --release" >&2
  cargo build --release
  if [ -x "./target/release/secret-scan" ]; then
    BIN="./target/release/secret-scan"
  elif [ -x "./target/release/secret-scan.exe" ]; then
    BIN="./target/release/secret-scan.exe"
  else
    echo "Failed to build secret-scan" >&2
    exit 2
  fi
fi

ARGS=("$PATH_ARG")
if [ "$GIT_HISTORY" = "true" ]; then
  ARGS+=("--git-history")
fi
if [ "$JSON" = "true" ]; then
  ARGS+=("--json")
fi

set +e
"$BIN" "${ARGS[@]}"
RC=$?
set -e

# Exit codes: 0 clean, 1 findings, 2 error
if [ "$RC" -eq 2 ]; then
  exit 2
fi
if [ "$RC" -eq 1 ] && [ "$FAIL_ON_FINDINGS" = "true" ]; then
  echo "secret-scan found secrets; failing." >&2
  exit 1
fi

exit 0