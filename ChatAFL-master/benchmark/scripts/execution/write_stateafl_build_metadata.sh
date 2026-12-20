#!/usr/bin/env bash
set -Eeuo pipefail

binary="${1:?target binary path required}"
output="${2:-/home/ubuntu/experiments/stateafl-build.txt}"

case "$binary" in
  /*) instrumented_target="$binary" ;;
  *) instrumented_target="$PWD/$binary" ;;
esac

printf 'instrumented_target=%s\n' "$instrumented_target" > "$output"
