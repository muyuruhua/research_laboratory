#!/usr/bin/env bash
# Native execution adapter for hosts without a Docker daemon.
# Launcher contract: NUM_CONTAINERS TIMEOUT_SECONDS TARGET_LIST FUZZER_LIST
set -Eeuo pipefail

NUM_CONTAINERS="${1:-}"
TIMEOUT_SECONDS="${2:-}"
TARGET_LIST="${3:-}"
FUZZER_LIST="${4:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
PFBENCH="${PFBENCH:-$REPO_ROOT/benchmark}"

fail() {
  printf '[native] ERROR: %s\n' "$*" >&2
  exit 2
}

[[ "$NUM_CONTAINERS" =~ ^[1-9][0-9]*$ ]] || fail "NUM_CONTAINERS must be a positive integer"
[[ "$TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]] || fail "TIMEOUT_SECONDS must be a positive integer"
NATIVE_IMAGE_ROOTS="${NATIVE_IMAGE_ROOTS:-${HOME}/.cache/chatafl/native-rootfs}"
if [[ -d "$NATIVE_IMAGE_ROOTS" ]]; then
  exec "$SCRIPT_DIR/profuzzbench_exec_native_matrix.sh" \
    "$NUM_CONTAINERS" "$TIMEOUT_SECONDS" "$TARGET_LIST" "$FUZZER_LIST"
fi

command -v unshare >/dev/null 2>&1 || fail "unshare is required for isolated legacy pilot runs"
[[ "$TARGET_LIST" == "bftpd" ]] || fail "missing native image rootfs for requested target(s); expected $NATIVE_IMAGE_ROOTS/<target>/rootfs"
[[ "$FUZZER_LIST" == "aflnet" ]] || fail "missing native image rootfs for requested fuzzer(s); expected $NATIVE_IMAGE_ROOTS/<target>/rootfs"
[[ "$NUM_CONTAINERS" == "1" ]] || fail "legacy BFTPD pilot supports one replica"

PILOT_ROOT="${NATIVE_PILOT_ROOT:-/tmp/cve-proot-pilot/native-aflnet-pilot}"
for required in run.sh bftpd bftpd.conf aflnet/afl-fuzz in-ftp; do
  [[ -e "$PILOT_ROOT/$required" ]] || fail "missing $PILOT_ROOT/$required; prepare the verified BFTPD/AFLNet pilot first"
done

TIMESTAMP="${TIMESTAMP:-$(date '+%b-%d_%H-%M-%S')}"
RESULTS_ROOT="${RESULTS_ROOT:-$PFBENCH}"
RUN_DIR="${RESULTS_ROOT%/}/results-bftpd_${TIMESTAMP}"
RESULT_DIR="${NATIVE_RESULTS_DIR:-$RUN_DIR/native-aflnet}"
[[ -n "${NATIVE_RESULTS_DIR:-}" ]] && RUN_DIR="$(dirname "$RESULT_DIR")"
[[ ! -e "$RESULT_DIR" || "${CHATAFL_ALLOW_RERUN:-0}" == "1" ]] || fail "result directory exists: $RESULT_DIR (set CHATAFL_ALLOW_RERUN=1 to reuse it)"
mkdir -p "$RESULT_DIR"

ARCHIVE_NAME="out-bftpd-aflnet_1.tar.gz"
MANIFEST="$RUN_DIR/.result_manifest.tsv"
STATUS_DIR="$RUN_DIR/.sample_status"
STATUS_FILE="$STATUS_DIR/$ARCHIVE_NAME.status"
NATIVE_RUN_ID="native:$(hostname):$$"
mkdir -p "$STATUS_DIR"
if [[ "${CHATAFL_ALLOW_RERUN:-0}" == "1" ]]; then
  rm -rf -- "$RESULT_DIR/out-ftp" "$RESULT_DIR/logs"
  rm -f -- "$RUN_DIR/$ARCHIVE_NAME" "$RUN_DIR/run_summary.csv" "$STATUS_FILE"
fi
printf 'run\tcontainer_id\tcontainer_name\timage\tfuzzer\toutdir\tarchive_name\n' > "$MANIFEST"
printf '1\t%s\t%s\tnative:bftpd-aflnet\taflnet\tout-bftpd-aflnet\t%s\n' \
  "$NATIVE_RUN_ID" "$(hostname)" "$ARCHIVE_NAME" >> "$MANIFEST"

write_status() {
  local status="$1" reason="$2" exit_code="$3" stats_present="$4" archive_present="$5" archive_sha256="$6"
  local tmp="$STATUS_FILE.tmp.$$"
  {
    printf 'archive_name=%s\n' "$ARCHIVE_NAME"
    printf 'backend=native\ncontainer_id=%s\n' "$NATIVE_RUN_ID"
    printf 'status=%s\nreason=%s\nexit_code=%s\n' "$status" "$reason" "$exit_code"
    printf 'started_at=%s\nfinished_at=%s\n' "$STARTED_AT" "$(date -Iseconds)"
    printf 'fuzzer_stats_present=%s\narchive_present=%s\narchive_sha256=%s\n' \
      "$stats_present" "$archive_present" "$archive_sha256"
    printf 'coverage_replay=not_available_native\ncoverage_acceptance=not_available_native\n'
  } > "$tmp"
  mv -f "$tmp" "$STATUS_FILE"
}

WORK_ROOT="${NATIVE_WORK_ROOT:-${TMPDIR:-/tmp}}"
mkdir -p "$WORK_ROOT"
WORK_DIR="$(mktemp -d "$WORK_ROOT/chatafl-native-bftpd.XXXXXX")" || fail "cannot create native work directory under $WORK_ROOT"
cleanup() { rm -rf -- "$WORK_DIR"; }
trap cleanup EXIT INT TERM

cp -a "$PILOT_ROOT/run.sh" "$PILOT_ROOT/bftpd" "$PILOT_ROOT/bftpd.conf" "$WORK_DIR/"
cp -a "$PILOT_ROOT/aflnet" "$WORK_DIR/aflnet"
cp -a "$PILOT_ROOT/in-ftp" "$WORK_DIR/in-ftp"
mkdir -p "$WORK_DIR/logs"

cat > "$RESULT_DIR/run-metadata.txt" <<META
backend=native
target=bftpd
fuzzer=aflnet
replicas=1
timeout_seconds=$TIMEOUT_SECONDS
pilot_root=$PILOT_ROOT
namespace=unshare -Urn
META
STARTED_AT="$(date -Iseconds)"
write_status running "" "" false false ""

printf '[native] target=bftpd fuzzer=aflnet replicas=1 duration=%ss\n' "$TIMEOUT_SECONDS"
printf '[native] output=%s\n' "$RESULT_DIR"
set +e
(cd "$WORK_DIR" && DURATION="$TIMEOUT_SECONDS" F="$WORK_DIR/aflnet/afl-fuzz" \
  unshare -Urn bash ./run.sh) >"$RESULT_DIR/native-run.log" 2>&1
RUN_RC=$?
set -e

[[ ! -d "$WORK_DIR/out-ftp" ]] || cp -a "$WORK_DIR/out-ftp" "$RESULT_DIR/out-ftp"
[[ ! -d "$WORK_DIR/logs" ]] || cp -a "$WORK_DIR/logs" "$RESULT_DIR/logs"
cp -a "$WORK_DIR/bftpd.conf" "$WORK_DIR/in-ftp" "$RESULT_DIR/"

ARCHIVE_PATH="$RUN_DIR/$ARCHIVE_NAME"
if [[ -d "$RESULT_DIR/out-ftp" ]]; then
  tar -czf "$ARCHIVE_PATH.tmp.$$" -C "$RESULT_DIR" out-ftp && mv -f "$ARCHIVE_PATH.tmp.$$" "$ARCHIVE_PATH"
fi
STATS_PRESENT=false
[[ -s "$RESULT_DIR/out-ftp/fuzzer_stats" ]] && STATS_PRESENT=true
ARCHIVE_PRESENT=false
[[ -s "$ARCHIVE_PATH" ]] && ARCHIVE_PRESENT=true
ARCHIVE_SHA256=""
if [[ "$ARCHIVE_PRESENT" == true ]]; then
  ARCHIVE_SHA256="$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')"
fi

if [[ "$RUN_RC" -eq 0 && "$STATS_PRESENT" == true && "$ARCHIVE_PRESENT" == true ]]; then
  write_status completed completed 0 "$STATS_PRESENT" "$ARCHIVE_PRESENT" "$ARCHIVE_SHA256"
else
  write_status failed "native_run_or_archive_incomplete" "$RUN_RC" "$STATS_PRESENT" "$ARCHIVE_PRESENT" "$ARCHIVE_SHA256"
fi

SUMMARY_SCRIPT="$SCRIPT_DIR/../analysis/run_summary.py"
if [[ -f "$SUMMARY_SCRIPT" && -s "$ARCHIVE_PATH" ]]; then
  python3 "$SUMMARY_SCRIPT" "$RUN_DIR" -o "$RUN_DIR/run_summary.csv" \
    --timeout-min "$(( (TIMEOUT_SECONDS + 59) / 60 ))" || \
    printf '[native] warning: run_summary.csv generation failed\n' >&2
fi

if [[ "$RUN_RC" -ne 0 ]]; then
  printf '[native] trial failed (rc=%s); partial output retained at %s\n' "$RUN_RC" "$RESULT_DIR" >&2
  exit "$RUN_RC"
fi
[[ "$STATS_PRESENT" == true ]] || fail "AFLNet exited without fuzzer_stats; inspect $RESULT_DIR/native-run.log"
[[ "$ARCHIVE_PRESENT" == true ]] || fail "native archive could not be created; inspect $RESULT_DIR/native-run.log"
printf '[native] completed; results saved to %s\n' "$RESULT_DIR"
