#!/usr/bin/env bash
# Build and exercise both LLM clients with the caller's environment.
set -euo pipefail

PREFLIGHT_ATTEMPTS="${CHATAFL_LLM_PREFLIGHT_ATTEMPTS:-3}"
if [[ ! "$PREFLIGHT_ATTEMPTS" =~ ^[1-3]$ ]]; then
  echo "[ERROR] CHATAFL_LLM_PREFLIGHT_ATTEMPTS must be 1, 2, or 3" >&2
  exit 2
fi
PREFLIGHT_BACKOFF_SEC="${CHATAFL_LLM_PREFLIGHT_BACKOFF_SEC:-5}"

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PREFLIGHT_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/loopfuzz-llm-preflight.XXXXXXXX")"
trap 'rm -rf -- "$PREFLIGHT_BUILD"' EXIT
export CHATAFL_LLM_PREFLIGHT_DIR="$PREFLIGHT_BUILD"

"${CC:-gcc}" -O1 -g -ffunction-sections -fdata-sections -Wno-unused-result \
  -I "$PROJECT_ROOT/LoopFuzz" \
  "$PROJECT_ROOT/LoopFuzz/chat-llm.c" \
  "$PROJECT_ROOT/LoopFuzz/llm_preflight.c" \
  -o "$PREFLIGHT_BUILD/llm-preflight" \
  -Wl,--gc-sections -lcurl -ljson-c -lpcre2-8 -lpthread -lm

"${CC:-gcc}" -O1 -g -ffunction-sections -fdata-sections -Wno-unused-result \
  -I "$PROJECT_ROOT/ChatAFL" \
  "$PROJECT_ROOT/ChatAFL/chat-llm.c" \
  "$PROJECT_ROOT/ChatAFL/llm_preflight.c" \
  -o "$PREFLIGHT_BUILD/chatafl-llm-preflight" \
  -Wl,--gc-sections -lcurl -ljson-c -lpcre2-8 -lpthread -lm

run_preflight() {
  local label="$1"
  local binary="$2"
  for _attempt in $(seq 1 "$PREFLIGHT_ATTEMPTS"); do
    if "$binary"; then
      return 0
    fi
    echo "[LLM preflight] $label attempt $_attempt/$PREFLIGHT_ATTEMPTS failed" >&2
    if [[ "$_attempt" -lt "$PREFLIGHT_ATTEMPTS" ]]; then
      sleep "$PREFLIGHT_BACKOFF_SEC"
    fi
  done
  return 1
}

run_preflight LoopFuzz "$PREFLIGHT_BUILD/llm-preflight"
run_preflight ChatAFL "$PREFLIGHT_BUILD/chatafl-llm-preflight"
