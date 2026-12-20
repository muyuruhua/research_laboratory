#!/usr/bin/env bash
# Execute the standard ProFuzzBench 9-target x 4-fuzzer matrix from exported
# image root filesystems. This adapter owns native execution; Docker remains
# isolated behind the existing Docker dispatcher.
set -Eeuo pipefail

NUM_RUNS="${1:-}"
TIMEOUT_SECONDS="${2:-}"
TARGET_LIST="${3:-}"
FUZZER_LIST="${4:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
PFBENCH="${PFBENCH:-$REPO_ROOT/benchmark}"
source "$SCRIPT_DIR/matrix_contract.sh"
NATIVE_IMAGE_ROOTS="${NATIVE_IMAGE_ROOTS:-${HOME}/.cache/chatafl/native-rootfs}"
NATIVE_UNSHARE_BIN="${NATIVE_UNSHARE_BIN:-$(command -v unshare 2>/dev/null || true)}"
RESULTS_ROOT="${RESULTS_ROOT:-$PFBENCH}"
NATIVE_COVERAGE_V4_SOURCE="${NATIVE_COVERAGE_V4_SOURCE:-$REPO_ROOT/benchmark/scripts/analysis/coverage_v4.py}"
TIMESTAMP="${TIMESTAMP:-$(date '+%b-%d_%H-%M-%S')}"
SKIPCOUNT="${SKIPCOUNT:-1}"
TEST_TIMEOUT="${TEST_TIMEOUT:-5000}"
NATIVE_STOP_GRACE_SECONDS="${NATIVE_STOP_GRACE_SECONDS:-120}"
[[ "$NATIVE_STOP_GRACE_SECONDS" =~ ^[1-9][0-9]*$ ]] || fail 'NATIVE_STOP_GRACE_SECONDS must be a positive integer'
NATIVE_RUN_FAILED=0
NATIVE_STOP_REQUESTED=0
NATIVE_STOP_SIGNAL=''

native_campaign_signal() {
  NATIVE_STOP_REQUESTED=1
  NATIVE_STOP_SIGNAL="$1"
}
trap 'native_campaign_signal HUP' HUP
trap 'native_campaign_signal INT' INT
trap 'native_campaign_signal TERM' TERM

fail() { printf '[native] ERROR: %s\n' "$*" >&2; exit 2; }
[[ "$NUM_RUNS" =~ ^[1-9][0-9]*$ ]] || fail 'NUM_CONTAINERS must be a positive integer'
[[ "$TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]] || fail 'TIMEOUT_SECONDS must be a positive integer'
command -v proot >/dev/null 2>&1 || fail 'proot is required for native rootfs execution'
[[ -f "$NATIVE_COVERAGE_V4_SOURCE" ]] || fail "missing coverage-v4 module: $NATIVE_COVERAGE_V4_SOURCE"

TARGETS=("${STANDARD_TARGETS[@]}" )
EXTRA_TARGETS=(mosquitto)
FUZZERS=("${STANDARD_FUZZERS[@]}" )

read_selection() {
  local raw="$1" kind="$2" output_name="$3"
  if [[ "$kind" == TARGETS ]]; then
    matrix_expand_selection targets "$raw" TARGETS "$output_name" "${EXTRA_TARGETS[@]}" || fail "invalid targets selection"
  else
    matrix_expand_selection fuzzers "$raw" FUZZERS "$output_name" || fail "invalid fuzzers selection"
  fi
}

SELECTED_TARGETS=()
SELECTED_FUZZERS=()
read_selection "$TARGET_LIST" TARGETS SELECTED_TARGETS
read_selection "$FUZZER_LIST" FUZZERS SELECTED_FUZZERS

target_config() {
  local target="$1" fuzzer="$2" test_timeout="$TEST_TIMEOUT"
  local protocol port options suffix subject workpath
  subject="$(matrix_target_value "$target" native_subject)" || fail "no native target configuration for $target"
  protocol="$(matrix_target_value "$target" native_protocol)" || fail "no native protocol for $target"
  port="$(matrix_target_value "$target" native_port)" || fail "no native port for $target"
  options="$(matrix_target_value "$target" native_options)" || fail "no native options for $target"
  workpath="$(matrix_target_value "$target" native_workpath)" || fail "no native workpath for $target"
  suffix="$(matrix_fuzzer_value "$fuzzer" output_suffix)" || fail "no native fuzzer configuration for $fuzzer"
  options="${options//%T4%/$((test_timeout * 4))}"
  options="${options//%T%/$test_timeout}"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$subject" "$protocol" "$port" "$options" "out-${subject}-${suffix}" "$workpath"
}

# Validate every selected asset and output path before creating the first
# result directory, so an incomplete matrix cannot leave a partial campaign.
for target in "${SELECTED_TARGETS[@]}"; do
  rootfs="$NATIVE_IMAGE_ROOTS/$target/rootfs"
  [[ -d "$rootfs" ]] || fail "missing target rootfs: $rootfs (export and install the native rootfs bundle first)"
  [[ -x "$rootfs/home/ubuntu/experiments/run" ]] || fail "missing image run script: $rootfs/home/ubuntu/experiments/run"
  native_privilege="$(matrix_target_value "$target" native_proot)" || fail "no native privilege mode for $target"
  if [[ "$native_privilege" == root && "$EUID" -ne 0 ]]; then
    [[ -n "$NATIVE_UNSHARE_BIN" && -x "$NATIVE_UNSHARE_BIN" ]] || fail "$target requires unshare -Ur so PRoot can emulate kernel root operations (for example chroot)"
    "$NATIVE_UNSHARE_BIN" -Ur true >/dev/null 2>&1 || fail "$target requires working rootless user namespaces (unshare -Ur) for native PRoot execution"
  fi
  for fuzzer in "${SELECTED_FUZZERS[@]}"; do
    asset_rootfs="$rootfs"
    if [[ "$fuzzer" == stateafl ]]; then
      asset_rootfs="$NATIVE_IMAGE_ROOTS/$target-stateafl/rootfs"
      [[ -d "$asset_rootfs" ]] || fail "missing StateAFL instrumented rootfs: $asset_rootfs"
      [[ -x "$asset_rootfs/home/ubuntu/experiments/run" ]] || fail "missing StateAFL run script: $asset_rootfs/home/ubuntu/experiments/run"
    fi
    [[ -x "$asset_rootfs/home/ubuntu/$fuzzer/afl-fuzz" ]] || fail "missing executable fuzzer: $asset_rootfs/home/ubuntu/$fuzzer/afl-fuzz"
    if [[ "$fuzzer" == loopfuzz ]]; then
      [[ -f "${NATIVE_LOOPFUZZ_SOURCE:-$REPO_ROOT/LoopFuzz}/Makefile" ]] || fail "missing LoopFuzz source: ${NATIVE_LOOPFUZZ_SOURCE:-$REPO_ROOT/LoopFuzz}"
    fi
  done
  run_dir="${RESULTS_ROOT%/}/results-${target}_${TIMESTAMP}"
  [[ ! -e "$run_dir" || "${CHATAFL_ALLOW_RERUN:-0}" == 1 ]] || fail "result directory exists: $run_dir (set CHATAFL_ALLOW_RERUN=1 to reuse it)"
done

safe_extract() {
  local archive="$1" destination="$2"
  python3 - "$archive" "$destination" <<'PY'
import pathlib, sys, tarfile
archive, destination = sys.argv[1:]
root = pathlib.Path(destination).resolve()
with tarfile.open(archive, "r:gz") as bundle:
    members = []
    for member in bundle.getmembers():
        path = (root / member.name).resolve()
        if path != root and root not in path.parents:
            raise SystemExit(f"unsafe path in fuzzer archive: {member.name}")
        if member.issym() or member.islnk():
            link_base = root if member.islnk() else path.parent
            link = (link_base / member.linkname).resolve()
            if link != root and root not in link.parents:
                # AFL's variable_behavior directory can contain absolute
                # links back to the original queue entry. Keep the archive
                # intact for audit, but omit links that would escape the
                # extracted output tree.
                continue
        members.append(member)

    def safe_filter(member, destination):
        path = (pathlib.Path(destination) / member.name).resolve()
        if path != root and root not in path.parents:
            raise ValueError(f"unsafe path in fuzzer archive: {member.name}")
        if member.issym() or member.islnk():
            link_base = root if member.islnk() else path.parent
            link = (link_base / member.linkname).resolve()
            if link != root and root not in link.parents:
                return None
        if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
            return None
        return member

    try:
        bundle.extractall(root, members=members, filter=safe_filter)
    except TypeError:  # Python < 3.12
        bundle.extractall(root, members=members)
PY
}

run_trial() {
  local target="$1" fuzzer="$2" run_index="$3" rootfs="$4" run_dir="$5"
  local subject protocol port options outdir workpath archive_name archive_path result_dir metadata monitor_outdir runtime_path proot_bin asan_options runtime_user runtime_home inputs source_sha='' native_proot native_path_prefix native_patch input_profile tracer_disabled user_namespace=host reset_command="${COVERAGE_V4_RESET_COMMAND_JSON:-}"
  local coverage_require_coordinates="${COVERAGE_V4_REQUIRE_COORDINATES:-}"
  if [[ -z "$coverage_require_coordinates" ]]; then
    if [[ "$fuzzer" == loopfuzz ]]; then
      coverage_require_coordinates=1
    else
      coverage_require_coordinates=0
    fi
  fi
  [[ "$coverage_require_coordinates" == 0 || "$coverage_require_coordinates" == 1 ]] || fail "COVERAGE_V4_REQUIRE_COORDINATES must be 0 or 1, got: $coverage_require_coordinates"
  local -a proot_flags=(-i 1000:1000) service_proot_flags=(-0) service_binds=() native_proot_command=()
  local service_bus_pid='' service_avahi_pid='' service_dir=''
  IFS=$'\t' read -r subject protocol port options outdir workpath < <(target_config "$target" "$fuzzer")
  archive_name="${outdir}_${run_index}.tar.gz"
  archive_path="$run_dir/$archive_name"
  result_dir="$run_dir"
  monitor_outdir="${outdir}_${run_index}"
  metadata="$run_dir/run-metadata.txt"
  local binary="$rootfs/home/ubuntu/$fuzzer/afl-fuzz"
  # `docker export` preserves files but drops image Config.Env. Recreate the
  # standard ProFuzzBench image defaults inside proot so its run script can
  # resolve cov_script and AFL tools, and so AFL handles the host's piped
  # core_pattern the same way the Docker images do.
  runtime_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/home/ubuntu/aflnet:/home/ubuntu/.local/bin:/home/ubuntu/experiments"
  runtime_user="$(matrix_target_value "$target" native_user)"
  runtime_home="$(matrix_target_value "$target" native_home)"
  native_proot="$(matrix_target_value "$target" native_proot)"
  proot_bin="$(command -v proot)"
  native_path_prefix="$(matrix_target_value "$target" native_path_prefix)"
  native_patch="$(matrix_target_value "$target" native_patch)"
  input_profile="$(matrix_target_value "$target" native_input_profile)"
  tracer_disabled="$(matrix_target_value "$target" stateafl_disable_tracer)"
  [[ "$native_proot" != root ]] || proot_flags=(-0)
  native_proot_command=("$proot_bin")
  if [[ "$native_proot" == root && "$EUID" -ne 0 ]]; then
    # PRoot's fake-root mode remaps file ownership, but cannot grant kernel
    # CAP_SYS_CHROOT. A rootless user namespace supplies that capability while
    # keeping host files owned by the invoking user.
    native_proot_command=("$NATIVE_UNSHARE_BIN" -Ur "$proot_bin")
    user_namespace=unshare-user
  fi
  [[ "$native_path_prefix" == - ]] || runtime_path="$native_path_prefix:$runtime_path"
  case "$input_profile" in
    daap) inputs=/home/ubuntu/experiments/in-daap ;;
    protocol) inputs="/home/ubuntu/experiments/in-${protocol,,}" ;;
    *) fail "unknown native input profile $input_profile for $target" ;;
  esac
  if [[ "$fuzzer" == stateafl ]]; then
    runtime_path="$runtime_path:/home/ubuntu/stateafl"
    inputs="$(matrix_target_value "$target" stateafl_inputs)" || fail "StateAFL target has no verified replay-seed configuration: $target"
    options="$(matrix_target_value "$target" stateafl_options)" || fail "StateAFL target has no verified options: $target"
    options="${options//%T4%/$((TEST_TIMEOUT * 4))}"
    options="${options//%T%/$TEST_TIMEOUT}"
  fi
  asan_options="${ASAN_OPTIONS:-abort_on_error=1:symbolize=0:detect_leaks=0}"
  [[ -x "$binary" ]] || fail "missing executable fuzzer: $binary"
  [[ -x "$rootfs/home/ubuntu/experiments/run" ]] || fail "missing image run script: $rootfs/home/ubuntu/experiments/run"

  local work_root="${NATIVE_WORK_ROOT:-${TMPDIR:-/tmp}}" work_dir extract_dir trial_started run_rc stats_present archive_present sha256 coverage_replay coverage_unavailable collection_source=none trial_pid=''
  coverage_replay=unavailable_native
  mkdir -p "$work_root"
  work_dir="$(mktemp -d "$work_root/chatafl-native-${target}-${fuzzer}.XXXXXX")"
  cp -a "$rootfs/home/ubuntu/experiments" "$work_dir/experiments"
  python3 "$SCRIPT_DIR/stage_native_subject.py" "$target" "$work_dir/experiments"
  # Docker normally injects the container hostname into /etc/hosts. Native
  # proot trials need the same mapping for daemons that resolve their local
  # hostname during startup.
  if [[ -f "$rootfs/etc/hosts" ]]; then cp "$rootfs/etc/hosts" "$work_dir/hosts"; else : > "$work_dir/hosts"; fi
  printf '\n127.0.0.1 localhost\n' >> "$work_dir/hosts"
  for host_alias in "$(hostname -s 2>/dev/null || true)" "$(hostname 2>/dev/null || true)"; do
    [[ "$host_alias" =~ ^[A-Za-z0-9_.-]+$ ]] || continue
    grep -Fq " $host_alias" "$work_dir/hosts" || printf '127.0.0.1 %s\n' "$host_alias" >> "$work_dir/hosts"
  done
  service_binds+=( -b "$work_dir/hosts:/etc/hosts" )
  if [[ "$fuzzer" == stateafl ]]; then
    [[ -d "$work_dir/experiments/$inputs" ]] || fail "missing StateAFL replay seeds: $work_dir/experiments/$inputs"
  fi
  local -a fuzzer_binds=()
  if [[ "$fuzzer" == loopfuzz ]]; then
    cp -a "${NATIVE_LOOPFUZZ_SOURCE:-$REPO_ROOT/LoopFuzz}" "$work_dir/loopfuzz"
    fuzzer_binds=(-b "$work_dir/loopfuzz:/home/ubuntu/loopfuzz")
    NATIVE_BUILD_DIR="$work_dir/loopfuzz" PATH="$runtime_path" \
      "$proot_bin" "${proot_flags[@]}" -r "$rootfs" -b /proc -b /dev -b /sys -b /tmp \
        "${fuzzer_binds[@]}" -w /home/ubuntu/loopfuzz /usr/bin/make clean \
      > "$run_dir/native-${target}-${fuzzer}-${run_index}-build.log" 2>&1 || fail "LoopFuzz clean failed: $run_dir/native-${target}-${fuzzer}-${run_index}-build.log"
    NATIVE_BUILD_DIR="$work_dir/loopfuzz" PATH="$runtime_path" \
      "$proot_bin" "${proot_flags[@]}" -r "$rootfs" -b /proc -b /dev -b /sys -b /tmp \
        "${fuzzer_binds[@]}" -w /home/ubuntu/loopfuzz /usr/bin/make "-j${NATIVE_BUILD_JOBS:-2}" \
      >> "$run_dir/native-${target}-${fuzzer}-${run_index}-build.log" 2>&1 || fail "LoopFuzz build failed: $run_dir/native-${target}-${fuzzer}-${run_index}-build.log"
    [[ -x "$work_dir/loopfuzz/afl-fuzz" ]] || fail "LoopFuzz build produced no afl-fuzz: $work_dir/loopfuzz"
    source_sha="$(find "${NATIVE_LOOPFUZZ_SOURCE:-$REPO_ROOT/LoopFuzz}" -maxdepth 1 -type f \( -name '*.c' -o -name '*.h' -o -name Makefile \) -printf '%f\n' | LC_ALL=C sort | while IFS= read -r source_file; do sha256sum "${NATIVE_LOOPFUZZ_SOURCE:-$REPO_ROOT/LoopFuzz}/$source_file"; done | sha256sum | awk '{print $1}')"
    printf 'loopfuzz_source_sha256=%s\n' "$source_sha" >> "$run_dir/run-metadata.txt"
  fi
  service_binds+=(-b "$REPO_ROOT/benchmark/scripts/analysis:/tmp/coverage-v4-src")
  if [[ -z "$reset_command" && -f "$REPO_ROOT/benchmark/scripts/analysis/reset_commands/$target.sh" ]]; then
    reset_command="[\"bash\",\"/tmp/coverage-v4-src/reset_commands/$target.sh\"]"
  fi
  if [[ "$native_patch" == bftpd-2121 ]]; then
    if [[ -f "$work_dir/experiments/bftpd-gcov/commands.c" ]]; then
      local bftpd_gcov="$work_dir/experiments/bftpd-gcov"
      local bftpd_patch="$REPO_ROOT/benchmark/scripts/analysis/install_bftpd_coverage_exit.py"
      # Patch sources on the host, but compile with the target rootfs compiler
      # and libc. Host-built replay binaries can require a newer GLIBC than
      # this pinned image provides and then fail every coverage replay.
      python3 "$bftpd_patch" "$bftpd_gcov" --no-build > "$run_dir/native-bftpd-coverage-patch.log" 2>&1 || fail "BFTPD coverage replay patch failed"
      HOME=/home/ubuntu USER=ubuntu LOGNAME=ubuntu PATH="$runtime_path" \
        "$proot_bin" "${proot_flags[@]}" -r "$rootfs" -b /proc -b /dev -b /sys -b /tmp \
          -b "$work_dir/experiments:/home/ubuntu/experiments" \
          -w /home/ubuntu/experiments/bftpd-gcov /usr/bin/make -B -j2 \
          >> "$run_dir/native-bftpd-coverage-patch.log" 2>&1 || fail "BFTPD rootfs coverage build failed"
      python3 "$bftpd_patch" "$bftpd_gcov" --no-build >> "$run_dir/native-bftpd-coverage-patch.log" 2>&1 || fail "BFTPD coverage build metadata failed"
    fi
  fi
  mkdir -p "$work_dir/experiments/coverage_v4"
  cp -f "$NATIVE_COVERAGE_V4_SOURCE" "$work_dir/experiments/coverage_v4/coverage_v4.py"
  if [[ "$input_profile" == daap ]]; then
    mkdir -p "$work_dir/experiments/native-bin"
    cat > "$work_dir/experiments/native-bin/sudo" <<'SH'
#!/bin/sh
# Exported root filesystems cannot retain setuid-root ownership for sudo.
# Proot's fake-root mode emulates the service setup needed by this target.
if [ "$1" = /etc/init.d/dbus ] || [ "$1" = /etc/init.d/avahi-daemon ]; then
  [ "$2" = start ] || [ "$2" = status ] || exit 2
  [ -S /run/dbus/system_bus_socket ] || exit 1
  /usr/sbin/avahi-daemon -c
  exit $?
fi
exec "$@"
SH
    chmod +x "$work_dir/experiments/native-bin/sudo"
    command -v dbus-daemon >/dev/null 2>&1 || fail 'dbus-daemon is required for forked-daapd native trials'
    command -v dbus-send >/dev/null 2>&1 || fail 'dbus-send is required for forked-daapd native trials'
    service_dir="$work_dir/services"
    mkdir -p "$service_dir/dbus" "$service_dir/avahi"
    cp "$rootfs/etc/passwd" "$service_dir/passwd"
    cp "$rootfs/etc/group" "$service_dir/group"
    sed -i -E 's/^(avahi:x:)[0-9]+:[0-9]+:/\10:0:/' "$service_dir/passwd"
    sed -i -E 's/^(avahi:x:)[0-9]+:/\10:0:/' "$service_dir/group"
    cat > "$service_dir/bus.conf" <<EOF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>system</type><listen>unix:path=$service_dir/dbus/system_bus_socket</listen><auth>ANONYMOUS</auth><allow_anonymous/><policy context="default"><allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy></busconfig>
EOF
    dbus-daemon --config-file="$service_dir/bus.conf" --nofork --nopidfile > "$run_dir/native-${target}-${fuzzer}-${run_index}-dbus.log" 2>&1 &
    service_bus_pid=$!
    service_binds+=(
      -b "$service_dir/dbus:/run/dbus"
      -b "$service_dir/avahi:/run/avahi-daemon"
      -b "$service_dir/passwd:/etc/passwd"
      -b "$service_dir/group:/etc/group"
    )
    for ((service_wait=0; service_wait<50; service_wait++)); do
      [[ -S "$service_dir/dbus/system_bus_socket" ]] && break
      sleep 0.1
    done
    if [[ ! -S "$service_dir/dbus/system_bus_socket" ]]; then
      kill "$service_bus_pid" 2>/dev/null || true
      fail "forked-daapd private DBus failed; inspect $run_dir/native-${target}-${fuzzer}-${run_index}-dbus.log"
    fi
    DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket \
      "$proot_bin" "${service_proot_flags[@]}" -r "$rootfs" -b /proc -b /dev -b /sys -b /tmp \
        "${service_binds[@]}" -w / /usr/sbin/avahi-daemon --no-drop-root --no-chroot --debug \
        > "$run_dir/native-${target}-${fuzzer}-${run_index}-avahi.log" 2>&1 &
    service_avahi_pid=$!
    for ((service_wait=0; service_wait<100; service_wait++)); do
      if DBUS_SYSTEM_BUS_ADDRESS="unix:path=$service_dir/dbus/system_bus_socket" \
          dbus-send --system --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.ListNames 2>/dev/null \
          | grep -Fq 'org.freedesktop.Avahi'; then
        break
      fi
      kill -0 "$service_avahi_pid" 2>/dev/null || break
      sleep 0.1
    done
    if ! DBUS_SYSTEM_BUS_ADDRESS="unix:path=$service_dir/dbus/system_bus_socket" \
        dbus-send --system --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.ListNames 2>/dev/null \
        | grep -Fq 'org.freedesktop.Avahi'; then
      kill "$service_avahi_pid" "$service_bus_pid" 2>/dev/null || true
      fail "forked-daapd Avahi failed; inspect $run_dir/native-${target}-${fuzzer}-${run_index}-avahi.log"
    fi
  fi
  case "$native_patch" in
    none) ;;
    bftpd-2121)
      sed -i 's#tcp://127\.0\.0\.1/21#tcp://127.0.0.1/2121#g' "$work_dir/experiments/run"
      sed -i 's/ 21 ${SKIPCOUNT}/ 2121 ${SKIPCOUNT}/g' "$work_dir/experiments/run"
      sed -i 's/PORT="21"/PORT="2121"/' "$work_dir/experiments/basic.conf"
      ;;
    proftpd-2121)
      sed -i 's#tcp://127\.0\.0\.1/21#tcp://127.0.0.1/2121#g' "$work_dir/experiments/run"
      sed -i 's/ 21 ${SKIPCOUNT}/ 2121 ${SKIPCOUNT}/g' "$work_dir/experiments/run"
      sed -i -E 's/^([[:space:]]*Port[[:space:]]+)21([[:space:]]*)$/\12121\2/' "$work_dir/experiments/basic.conf"
      sed -i 's#^[[:space:]]*ScoreboardFile[[:space:]].*#ScoreboardFile none#; s#^[[:space:]]*PidFile[[:space:]].*#PidFile /home/ubuntu/experiments/.native-proftpd.pid#; s#^[[:space:]]*User[[:space:]].*#User ubuntu#; s#^[[:space:]]*Group[[:space:]].*#Group ubuntu#' "$work_dir/experiments/basic.conf"
      ;;
    pure-ftpd-2121)
      sed -i 's#tcp://127\.0\.0\.1/21#tcp://127.0.0.1/2121#g; s@src/pure-ftpd -A@src/pure-ftpd -A -S 2121@g; s/ -S 21$/ -S 2121/' "$work_dir/experiments/run"
      ;;
    exim-2525)
      sed -i 's#tcp://127\.0\.0\.1/25#tcp://127.0.0.1/2525#g; s/-oX 25/-oX 2525/g' "$work_dir/experiments/run"
      ;;
    *) fail "unknown native setup capability $native_patch for $target" ;;
  esac
  trial_started="$(date -Iseconds)"
  printf 'run\tcontainer_id\tcontainer_name\timage\tfuzzer\toutdir\tarchive_name\n' > "$run_dir/.result_manifest.tsv.tmp"
  if [[ -f "$run_dir/.result_manifest.tsv" ]]; then
    cp "$run_dir/.result_manifest.tsv" "$run_dir/.result_manifest.tsv.tmp"
  else
    printf 'run\tcontainer_id\tcontainer_name\timage\tfuzzer\toutdir\tarchive_name\n' > "$run_dir/.result_manifest.tsv.tmp"
  fi
  printf '%s\tnative:%s:%s:%s\t%s\t%s:native-rootfs\t%s\t%s\t%s\n' \
    "$run_index" "$(hostname)" "$target" "$fuzzer" "$(hostname)" "$target" "$fuzzer" "$monitor_outdir" "$archive_name" \
    >> "$run_dir/.result_manifest.tsv.tmp"
  mv -f "$run_dir/.result_manifest.tsv.tmp" "$run_dir/.result_manifest.tsv"

  {
    printf 'backend=native\ntarget=%s\nreplicas=%s\ntimeout_seconds=%s\n' \
      "$target" "$NUM_RUNS" "$TIMEOUT_SECONDS"
    printf 'rootfs=%s\nexecution=proot\nnetwork=host\nprotocol=%s\nport=%s\n' \
      "$rootfs" "$protocol" "$port"
    printf 'user_namespace=%s\n' "$user_namespace"
    printf 'llm_base_url=%s\n' "${CHATAFL_LLM_BASE:-${OPENAI_BASE_URL:-${LLM_BASE_URL:-}}}"
    printf 'loopfuzz_source_sha256=%s\n' "$source_sha"
    printf 'campaign_stop_mode=%s\ncampaign_duration_sec=%s\ncampaign_call_budget=%s\n' \
      "${CHATAFL_CAMPAIGN_STOP_MODE:-}" "${CHATAFL_CAMPAIGN_DURATION_SEC:-}" "${CHATAFL_CAMPAIGN_CALL_BUDGET:-}"
  } > "$metadata"

  local status_file="$run_dir/.sample_status/$archive_name.status"
  mkdir -p "$run_dir/.sample_status"
  write_status() {
    local status="$1" reason="$2" rc="$3" stats="$4" archive="$5" digest="$6"
    local tmp="$status_file.tmp.$$"
    local stop_requested=false
    [[ "$NATIVE_STOP_REQUESTED" == 1 ]] && stop_requested=true
    {
      printf 'archive_name=%s\nbackend=native\ncontainer_id=native:%s:%s:%s\n' "$archive_name" "$(hostname)" "$target" "$fuzzer"
      printf 'target=%s\nfuzzer=%s\nstatus=%s\nreason=%s\nexit_code=%s\n' "$target" "$fuzzer" "$status" "$reason" "$rc"
      printf 'started_at=%s\nfinished_at=%s\nfuzzer_stats_present=%s\narchive_present=%s\narchive_sha256=%s\ncollection_source=%s\n' \
        "$trial_started" "$(date -Iseconds)" "$stats" "$archive" "$digest" "$collection_source"
      printf 'stop_requested=%s\nstop_signal=%s\n' "$stop_requested" "$NATIVE_STOP_SIGNAL"
      printf 'coverage_replay=%s\n' "$coverage_replay"
      if [[ "$fuzzer" == loopfuzz ]]; then
        printf 'coverage_acceptance=required\n'
      else
        printf 'coverage_acceptance=not_applicable_standard_fuzzer\n'
      fi
    } > "$tmp"
    mv -f "$tmp" "$status_file"
  }
  stop_trial_services() {
    if [[ -n "$service_avahi_pid" ]]; then
      kill "$service_avahi_pid" "$service_bus_pid" 2>/dev/null || true
      wait "$service_avahi_pid" 2>/dev/null || true
      wait "$service_bus_pid" 2>/dev/null || true
      service_avahi_pid=''
      service_bus_pid=''
    fi
  }
  write_status running '' '' false false ''
  rm -rf -- "$run_dir/$outdir" "$archive_path" "$run_dir/$archive_name.tmp"
  rm -f -- "$work_dir/experiments/$outdir.tar.gz"
  mkdir -p "$work_dir/experiments/$workpath/$outdir"
  rm -rf -- "$run_dir/$monitor_outdir"
  mkdir -p "$run_dir/$monitor_outdir"
  printf 'target=%s\nfuzzer=%s\nreplica=%s\nbackend=native\n' "$target" "$fuzzer" "$run_index" > "$run_dir/$monitor_outdir/run-metadata.txt"

  printf '[native] target=%s fuzzer=%s replica=%s/%s duration=%ss\n' "$target" "$fuzzer" "$run_index" "$NUM_RUNS" "$TIMEOUT_SECONDS"
  native_trial_session_pids() {
    ps -eo sid=,pid=,stat= | awk -v sid="$trial_pid" '$1 == sid && $3 !~ /Z/ { print $2 }'
  }
  native_trial_session_alive() {
    ps -eo sid=,stat= | awk -v sid="$trial_pid" '$1 == sid && $2 !~ /Z/ { found = 1 } END { exit !found }'
  }
  native_trial_signal_session() {
    local signal="$1" pid
    while IFS= read -r pid; do
      [[ "$pid" =~ ^[0-9]+$ ]] || continue
      kill -"$signal" "$pid" 2>/dev/null || true
    done < <(native_trial_session_pids)
  }
  native_trial_signal() {
    local signal="$1"
    NATIVE_STOP_REQUESTED=1
    NATIVE_STOP_SIGNAL="$signal"
    [[ -n "$trial_pid" ]] || return 0
    native_trial_signal_session TERM
    local grace_deadline=$((SECONDS + NATIVE_STOP_GRACE_SECONDS))
    while native_trial_session_alive && (( SECONDS < grace_deadline )); do
      sleep 0.2
    done
    native_trial_signal_session KILL
  }
  set +e
  trap 'native_trial_signal HUP' HUP
  trap 'native_trial_signal INT' INT
  trap 'native_trial_signal TERM' TERM
  if [[ "$NATIVE_STOP_REQUESTED" == 1 ]]; then
    local stop_exit=143 stop_reason=stopped_by_signal_before_trial
    case "$NATIVE_STOP_SIGNAL" in
      HUP) stop_exit=129; stop_reason=stopped_by_hup_before_trial ;;
      INT) stop_exit=130; stop_reason=stopped_by_int_before_trial ;;
      TERM) stop_exit=143; stop_reason=stopped_by_term_before_trial ;;
    esac
    trap 'native_campaign_signal HUP' HUP
    trap 'native_campaign_signal INT' INT
    trap 'native_campaign_signal TERM' TERM
    stop_trial_services
    write_status failed "$stop_reason" "$stop_exit" false false ''
    NATIVE_RUN_FAILED=1
    rm -rf -- "$work_dir"
    return 1
  fi
  setsid --wait env \
    HOME="$runtime_home" USER="$runtime_user" LOGNAME="$runtime_user" \
    AFLNET=/home/ubuntu/aflnet AFL_PATH="$([[ "$fuzzer" == stateafl ]] && echo /home/ubuntu/stateafl || echo /home/ubuntu/aflnet)" \
    INPUTS="$([[ "$fuzzer" == stateafl ]] && echo "/home/ubuntu/experiments/$(matrix_target_value "$target" stateafl_inputs)" || echo "$inputs")" \
    PATH="$runtime_path" \
    AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
    AFL_SKIP_CPUFREQ=1 \
    AFL_NO_AFFINITY=1 \
    WORKDIR=/home/ubuntu/experiments \
    COVERAGE_V4_MODULE=/home/ubuntu/experiments/coverage_v4/coverage_v4.py \
    COVERAGE_V4_REQUIRE_COORDINATES="$coverage_require_coordinates" \
    COVERAGE_V4_RESET_COMMAND_JSON="$reset_command" \
    DURATION="$TIMEOUT_SECONDS" \
    KEY="${KEY:-}" \
    OPENAI_API_KEY="${OPENAI_API_KEY:-${KEY:-}}" \
    OPENAI_BASE_URL="${CHATAFL_LLM_BASE:-${OPENAI_BASE_URL:-${LLM_BASE_URL:-}}}" \
    ASAN_OPTIONS="$asan_options" \
    STATEAFL_DISABLE_TRACER="${STATEAFL_DISABLE_TRACER:-$([[ "$fuzzer" == stateafl && "$tracer_disabled" == 1 ]] && echo 1 || true)}" \
    CHATAFL_LLM_TOTAL_CALL_CAP="${CHATAFL_LLM_TOTAL_CALL_CAP:-}" \
    CHATAFL_CAMPAIGN_CALL_BUDGET="${CHATAFL_CAMPAIGN_CALL_BUDGET:-}" \
    CHATAFL_CAMPAIGN_STOP_MODE="${CHATAFL_CAMPAIGN_STOP_MODE:-}" \
    CHATAFL_CAMPAIGN_DURATION_SEC="${CHATAFL_CAMPAIGN_DURATION_SEC:-}" \
    CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC="${CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC:-}" \
    CHATAFL_NO_REFINEMENT="${CHATAFL_NO_REFINEMENT:-}" \
    CHATAFL_NO_FRONTIER="${CHATAFL_NO_FRONTIER:-}" \
    CHATAFL_NO_ADAPTIVE="${CHATAFL_NO_ADAPTIVE:-}" \
    CHATAFL_NO_STATE_PROMPT="${CHATAFL_NO_STATE_PROMPT:-}" \
    CHATAFL_NO_ADMISSION="${CHATAFL_NO_ADMISSION:-}" \
    CHATAFL_MAX_TOKENS="${CHATAFL_MAX_TOKENS:-}" \
    CHATAFL_LOOPFUZZ_SOURCE_SHA256="${source_sha:-}" \
    CHATAFL_HYPOTHESIS="${CHATAFL_HYPOTHESIS:-1}" \
    NATIVE_TARGET="$target" NATIVE_FUZZER="$fuzzer" NATIVE_OUTDIR="$outdir" NATIVE_TRIAL_WORKDIR="$work_dir/experiments" NATIVE_OUTPUT_PATH="$work_dir/experiments/$workpath/$outdir" NATIVE_MONITOR_OUTDIR="$run_dir/$monitor_outdir" \
    "${native_proot_command[@]}" "${proot_flags[@]}" -r "$rootfs" -b /proc -b /dev -b /sys -b /tmp \
      "${service_binds[@]}" \
      "${fuzzer_binds[@]}" \
      -b "$work_dir/experiments:/home/ubuntu/experiments" \
      -b "$run_dir/$monitor_outdir:/home/ubuntu/experiments/$workpath/$outdir" \
      -w /home/ubuntu/experiments /bin/bash /home/ubuntu/experiments/run \
      "$fuzzer" "$outdir" "$options" "$TIMEOUT_SECONDS" "$SKIPCOUNT" \
      > "$run_dir/native-${target}-${fuzzer}-${run_index}.log" 2>&1 &
  trial_pid=$!
  if [[ "$NATIVE_STOP_REQUESTED" == 1 ]]; then
    native_trial_signal "$NATIVE_STOP_SIGNAL"
  fi
  while kill -0 "$trial_pid" 2>/dev/null; do
    sleep 0.2
  done
  wait "$trial_pid"
  run_rc=$?
  trap 'native_campaign_signal HUP' HUP
  trap 'native_campaign_signal INT' INT
  trap 'native_campaign_signal TERM' TERM
  set -e
  stop_trial_services

  if [[ -s "$work_dir/experiments/$outdir.tar.gz" ]]; then
    extract_dir="$(mktemp -d "$work_root/chatafl-native-extract.XXXXXX")"
    if ! safe_extract "$work_dir/experiments/$outdir.tar.gz" "$extract_dir" || \
      [[ ! -d "$extract_dir/$outdir" ]] || \
      [[ -z "$(find "$extract_dir/$outdir" -type f -print -quit 2>/dev/null)" ]]; then
      mv -f "$work_dir/experiments/$outdir.tar.gz" "$archive_path.invalid"
      printf '[native] rejected invalid or incomplete target archive: %s\n' "$archive_path.invalid" >&2
    elif [[ -d "$run_dir/$monitor_outdir" && -n "$(find "$run_dir/$monitor_outdir" -type f ! -name run-metadata.txt -print -quit 2>/dev/null)" ]]; then
      # Keep coverage/audit files from run.sh's archive and overlay the latest
      # bind-mounted AFL files, which may be newer than the target tar.
      local live_snapshot="$extract_dir/live"
      mkdir -p "$live_snapshot"
      cp -a "$run_dir/$monitor_outdir/." "$live_snapshot/"
      cp -f "$work_dir/experiments/$outdir.tar.gz" "$archive_path.target"
      rm -rf -- "$run_dir/$monitor_outdir"
      mkdir -p "$run_dir/$monitor_outdir"
      cp -a "$extract_dir/$outdir/." "$run_dir/$monitor_outdir/"
      cp -a "$live_snapshot/." "$run_dir/$monitor_outdir/"
      tar -czf "$archive_path.tmp" -C "$run_dir" "$monitor_outdir" && mv -f "$archive_path.tmp" "$archive_path"
      collection_source=container_archive+live_bind_mount
    else
      cp -f "$work_dir/experiments/$outdir.tar.gz" "$archive_path"
      collection_source=container_archive
      cp -a "$extract_dir/$outdir/." "$run_dir/$monitor_outdir/"
    fi
    rm -rf -- "$extract_dir"
  fi
  if [[ "$collection_source" == none && -d "$run_dir/$monitor_outdir" && -n "$(find "$run_dir/$monitor_outdir" -type f ! -name run-metadata.txt -print -quit 2>/dev/null)" ]]; then
    # The output directory is bind-mounted into proot, so a timeout can leave
    # a valid partial AFL session even when run.sh never reaches its tar step.
    tar -czf "$archive_path.tmp" -C "$run_dir" "$monitor_outdir" && mv -f "$archive_path.tmp" "$archive_path"
    collection_source=live_bind_mount
  elif [[ "$collection_source" == none && -d "$work_dir/experiments/$workpath/$outdir" && -n "$(find "$work_dir/experiments/$workpath/$outdir" -type f -print -quit 2>/dev/null)" ]]; then
    cp -a "$work_dir/experiments/$workpath/$outdir/." "$run_dir/$monitor_outdir/"
    tar -czf "$archive_path.tmp" -C "$run_dir" "$monitor_outdir" && mv -f "$archive_path.tmp" "$archive_path"
    collection_source=live_workdir
  fi
  stats_present=false
  [[ -s "$run_dir/$monitor_outdir/fuzzer_stats" ]] && stats_present=true
  coverage_replay=unavailable_native
  [[ -s "$run_dir/$monitor_outdir/cov_over_time.csv" ]] && coverage_replay=present_native
  archive_present=false
  [[ -s "$archive_path" ]] && archive_present=true
  sha256=""
  if [[ "$archive_present" == true ]]; then sha256="$(sha256sum "$archive_path" | awk '{print $1}')"; fi
  # Match the established Docker adapter's treatment of AFLNet's post-crash
  # signal shutdown while still requiring a valid, inspectable result archive.
  [[ "$fuzzer" == stateafl && "$run_rc" -eq 139 ]] && run_rc=0
  coverage_unavailable=false
  if [[ "$run_rc" -ne 0 && "$stats_present" == true && "$archive_present" == true ]] && \
    [[ "$fuzzer" != loopfuzz ]] && grep -Fq '[ERROR] coverage replay failed' "$run_dir/native-${target}-${fuzzer}-${run_index}.log" && \
    ! grep -Fq 'PROGRAM ABORT' "$run_dir/native-${target}-${fuzzer}-${run_index}.log"; then
    coverage_unavailable=true
  fi
  if [[ "$NATIVE_STOP_REQUESTED" == 0 && "$stats_present" == true && "$archive_present" == true && \
        ( "$run_rc" -eq 0 || "$coverage_unavailable" == true ) ]]; then
    if [[ "$coverage_unavailable" == true ]]; then
      write_status completed completed_coverage_unavailable "$run_rc" "$stats_present" "$archive_present" "$sha256"
    else
      write_status completed completed 0 "$stats_present" "$archive_present" "$sha256"
    fi
  else
    local failure_reason=native_run_or_archive_incomplete
    if [[ "$NATIVE_STOP_REQUESTED" == 1 ]]; then
      case "$NATIVE_STOP_SIGNAL" in
        HUP|INT|TERM) failure_reason="stopped_by_${NATIVE_STOP_SIGNAL,,}" ;;
        *) failure_reason=stopped_by_signal ;;
      esac
      if [[ "$stats_present" != true || "$archive_present" != true ]]; then
        failure_reason="${failure_reason}_incomplete_artifacts"
      fi
    fi
    write_status failed "$failure_reason" "$run_rc" "$stats_present" "$archive_present" "$sha256"
    NATIVE_RUN_FAILED=1
    rm -rf -- "$work_dir"
    printf '[native] failed target=%s fuzzer=%s replica=%s; inspect %s\n' "$target" "$fuzzer" "$run_index" "$run_dir/native-${target}-${fuzzer}-${run_index}.log" >&2
    return 1
  fi
  rm -rf -- "$work_dir"
}

for target in "${SELECTED_TARGETS[@]}"; do
  rootfs="$NATIVE_IMAGE_ROOTS/$target/rootfs"
  [[ -d "$rootfs" ]] || fail "missing target rootfs: $rootfs (export and install the native rootfs bundle first)"
  run_dir="${RESULTS_ROOT%/}/results-${target}_${TIMESTAMP}"
  [[ ! -e "$run_dir" || "${CHATAFL_ALLOW_RERUN:-0}" == 1 ]] || fail "result directory exists: $run_dir (set CHATAFL_ALLOW_RERUN=1 to reuse it)"
  mkdir -p "$run_dir"
  for fuzzer in "${SELECTED_FUZZERS[@]}"; do
    [[ "$NATIVE_STOP_REQUESTED" == 0 ]] || break
    trial_rootfs="$rootfs"
    [[ "$fuzzer" != stateafl ]] || trial_rootfs="$NATIVE_IMAGE_ROOTS/$target-stateafl/rootfs"
    for ((run_index=1; run_index<=NUM_RUNS; run_index++)); do
      if ! run_trial "$target" "$fuzzer" "$run_index" "$trial_rootfs" "$run_dir"; then
        NATIVE_RUN_FAILED=1
      fi
      [[ "$NATIVE_STOP_REQUESTED" == 0 ]] || break
    done
  done
  summary_script="$SCRIPT_DIR/../analysis/run_summary.py"
  if [[ -f "$summary_script" ]]; then
    python3 "$summary_script" "$run_dir" -o "$run_dir/run_summary.csv" \
      --timeout-min "$(( (TIMEOUT_SECONDS + 59) / 60 ))" || printf '[native] warning: summary generation failed for %s\n' "$target" >&2
  fi
  printf '[native] target=%s complete; audit=%s\n' "$target" "$run_dir"
done

if [[ "$NATIVE_STOP_REQUESTED" == 1 ]]; then
  case "$NATIVE_STOP_SIGNAL" in HUP) exit 129 ;; INT) exit 130 ;; TERM) exit 143 ;; esac
fi
exit "$NATIVE_RUN_FAILED"
