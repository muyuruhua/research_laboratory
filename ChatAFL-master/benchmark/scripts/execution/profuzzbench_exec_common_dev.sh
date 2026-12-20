#!/bin/bash

DOCIMAGE=$1   #name of the docker image
RUNS=$2       #number of runs
SAVETO=$3     #path to folder keeping the results

# 2026-10-10 防护：参数不全或 RUNS 非正整数时立即退出。同日 rogue 事故中，
# 裸调用靠下游默认值才拉起了 10 容器；此处兜底杜绝空/坏参数进入 seq 与 docker。
if [[ $# -lt 8 || ! "$RUNS" =~ ^[1-9][0-9]*$ ]]; then
    echo "[ERROR] usage: $0 <image> <runs> <results-dir> <fuzzer> <outdir> <options> <timeout-s> <skipcount>" >&2
    exit 2
fi

# The image run scripts use `timeout -k 30s` by default.  Keep the production
# grace period at 360 seconds (enough for an in-flight LLM request), while
# allowing short integrity smoke runs to select a smaller, bounded value.
ABLATION_KILL_GRACE_SEC="${ABLATION_KILL_GRACE_SEC:-360}"
if [[ ! "$ABLATION_KILL_GRACE_SEC" =~ ^[1-9][0-9]*$ ]]; then
    echo "[ERROR] ABLATION_KILL_GRACE_SEC must be a positive integer number of seconds: ${ABLATION_KILL_GRACE_SEC}" >&2
    exit 2
fi

# Container retention (2026-09-25): fuzz containers are STOPPED but KEPT
# after result collection by default so truncated archives / wedged runs
# can be autopsied (docker cp & docker logs work on stopped containers).
# Set CHATAFL_CLEAN_CONTAINERS=1 to restore remove-immediately behaviour.
# Container-name uniqueness: run_ablation.sh launches several groups for the
# SAME target+fuzzer in the same second, and a seconds-granularity RUN_TS
# alone makes ${DOCIMAGE}-${FUZZER}-run${i}-${RUN_TS} collide across groups
# (docker "name already in use" kills the whole group). Append the ablation
# TIMESTAMP label (group-unique) plus PID/$RANDOM as a collision-proof suffix.
RUN_TS="$(date +%m%d-%H%M%S)"
if [[ -n "${TIMESTAMP:-}" ]]; then
  RUN_TS+="-$(printf '%s' "$TIMESTAMP" | tr -cs 'a-zA-Z0-9_.-' '-' | sed 's/^-//; s/-$//' | cut -c1-40)"
fi
RUN_TS+="-$$-${RANDOM}"
CLEAN_CONTAINERS="${CHATAFL_CLEAN_CONTAINERS:-0}"

keep_or_clean_container() {
  local cid="$1"
  [ -z "$cid" ] && return 0
  docker stop "$cid" >/dev/null 2>&1 || true
  # Data preservation: when the recovery helper could NOT collect the
  # archive, the container holds the ONLY copy of the measurements — remove
  # it only after successful collection, regardless of CHATAFL_CLEAN_CONTAINERS.
  if [[ "$CLEAN_CONTAINERS" == "1" && "$COLLECTION_COMPLETE" == "1" ]]; then
    docker rm -f "$cid" >/dev/null 2>&1 || true
  fi
}

print_kept_containers() {
  [[ "$CLEAN_CONTAINERS" == "1" ]] && return 0
  printf "\n${LOG_TAG}: [KEEP] %d fuzz container(s) STOPPED but RETAINED for post-mortem:\n" "${#cids[@]}"
  local id name
  for id in "${cids[@]}"; do
    name="$(docker inspect --format '{{.Name}}' "$id" 2>/dev/null | tr -d /)"
    [ -n "$name" ] || name="$id"
    printf "${LOG_TAG}: [KEEP]   %s  (docker logs %s ; docker cp %s:<path> .)\n" "$name" "$name" "$name"
  done
  printf "${LOG_TAG}: [KEEP] remove them with:  docker rm -f %s\n" "${cids[*]}"
  printf "${LOG_TAG}: [KEEP] or export CHATAFL_CLEAN_CONTAINERS=1 to auto-remove next time.\n"
}

FUZZER=$4     #fuzzer name (e.g., aflnet) -- this name must match the name of the fuzzer folder inside the Docker container
OUTDIR=$5     #name of the output folder created inside the docker container
OPTIONS=$6    #all configured options for fuzzing
TIMEOUT=$7    #time for fuzzing
SKIPCOUNT=$8  #used for calculating coverage over time. e.g., SKIPCOUNT=5 means we run gcovr after every 5 test cases
DELETE=$9

# Keep the AFLNet parser tied to the target image.  forked-daapd is stored
# under a DAAP directory, but it speaks HTTP and must use ``-P HTTP``.  A
# stale caller that passed ``-P DAAP`` (or omitted -P) used to create a valid
# looking container with protocol-misattributed results.  Reject it before
# launching any container.
expected_wire_protocol() {
  case "$1" in
    lightftp|bftpd|proftpd|pure-ftpd) echo FTP ;;
    exim) echo SMTP ;;
    live555) echo RTSP ;;
    kamailio) echo SIP ;;
    forked-daapd|lighttpd1) echo HTTP ;;
    mosquitto|mosquitto-v2.0.18|mosquitto-v2.1.2) echo MQTT ;;
    *) return 1 ;;
  esac
}

validate_wire_protocol_option() {
  local expected actual="" token i
  local -a option_tokens=()
  expected="$(expected_wire_protocol "$DOCIMAGE")" || return 0
  read -r -a option_tokens <<< "$OPTIONS"
  for ((i = 0; i < ${#option_tokens[@]}; i++)); do
    token="${option_tokens[$i]}"
    if [[ "$token" == "-P" ]]; then
      if (( i + 1 >= ${#option_tokens[@]} )); then
        printf "[ERROR] %s: -P requires a protocol (expected %s)\n" "$DOCIMAGE" "$expected" >&2
        exit 2
      fi
      actual="${option_tokens[$((i + 1))]}"
      break
    elif [[ "$token" == -P* && "$token" != "-P" ]]; then
      actual="${token#-P}"
      break
    fi
  done
  if [[ -z "$actual" ]]; then
    printf "[ERROR] %s: missing -P protocol (expected %s)\n" "$DOCIMAGE" "$expected" >&2
    exit 2
  fi
  if [[ "$actual" != "$expected" ]]; then
    printf "[ERROR] %s: protocol -P %s conflicts with wire protocol %s\n" \
      "$DOCIMAGE" "$actual" "$expected" >&2
    exit 2
  fi
}

validate_wire_protocol_option
if [[ "$DOCIMAGE" == "forked-daapd" && "$FUZZER" == "loopfuzz" &&
      "${CHATAFL_MOCK_LLM:-0}" != "1" && "${SKIP_LOOPFUZZ_REBUILD:-0}" == "1" ]]; then
  echo "[ERROR] live DAAP LoopFuzz requires rebuilding current source (SKIP_LOOPFUZZ_REBUILD=1)" >&2
  exit 2
fi
if [[ "$DOCIMAGE" == "forked-daapd" && "$FUZZER" == "loopfuzz" &&
      "${CHATAFL_MOCK_LLM:-0}" != "1" && "${CHATAFL_NO_LLM:-0}" != "1" &&
      "${CHATAFL_LLM_TOTAL_CALL_CAP+x}" != x ]]; then
  echo "[ERROR] live DAAP LoopFuzz requires CHATAFL_LLM_TOTAL_CALL_CAP before LLM preflight" >&2
  exit 2
fi
if [ "${CHATAFL_LLM_TOTAL_CALL_CAP+x}" = x ] &&
   [[ ! "$CHATAFL_LLM_TOTAL_CALL_CAP" =~ ^[1-9][0-9]*$ ]]; then
  echo "[ERROR] CHATAFL_LLM_TOTAL_CALL_CAP must be a positive integer" >&2
  exit 2
fi
FUZZER_MEMORY_CAP="${ABLATION_DOCKER_MEM_CAP:-6g}"
if [[ ! "${FUZZER_MEMORY_CAP}" =~ ^[1-9][0-9]*g$ ]]; then
    echo "[ERROR] ABLATION_DOCKER_MEM_CAP must be an integer GiB (for example 1g): ${FUZZER_MEMORY_CAP}" >&2
    exit 2
fi

WORKDIR="/home/ubuntu/experiments"

RESULT_OWNER="${SUDO_USER:-$USER}"
RESULT_GROUP="$(id -gn "${RESULT_OWNER}")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/archive_contract.sh"
RECOVERY_HELPER="${SCRIPT_DIR}/recover_result_archives.sh"
WATCHDOG_HELPER="${SCRIPT_DIR}/fuzz_stall_watchdog.sh"
RESULT_MANIFEST="${SAVETO}/.result_manifest.tsv"
STATUS_DIR="${SAVETO}/.sample_status"
FORENSICS_DIR="${SAVETO}/.forensics"
COLLECTION_DONE=0
COLLECTION_COMPLETE=0
COLLECTION_STATUS=0
CLEANUP_DONE=0
RUN_COMPLETED=0
WATCHDOG_DONE=0

fix_result_permissions() {
  local path="$1"
  [[ -e "$path" ]] || return 0
  chown -R "${RESULT_OWNER}:${RESULT_GROUP}" "$path"
  chmod -R u+rwX "$path"
}

init_result_manifest() {
  mkdir -p "${SAVETO}"
  if [[ ! -f "$RESULT_MANIFEST" ]]; then
    printf 'run\tcontainer_id\tcontainer_name\timage\tfuzzer\toutdir\tarchive_name\n' > "$RESULT_MANIFEST"
  fi
  fix_result_permissions "$SAVETO"
}

append_result_manifest() {
  local run_index="$1"
  local container_id="$2"
  local container_name="${3:--}"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$run_index" "$container_id" "$container_name" "$DOCIMAGE" "$FUZZER" "$OUTDIR" "${OUTDIR}_${run_index}.tar.gz" >> "$RESULT_MANIFEST"
}

sample_status_file() {
  local archive_name="$1"
  printf '%s/%s.status' "$STATUS_DIR" "$archive_name"
}

init_sample_status_dir() {
  mkdir -p "$STATUS_DIR" "$FORENSICS_DIR"
  fix_result_permissions "$STATUS_DIR"
  fix_result_permissions "$FORENSICS_DIR"
}

write_sample_status() {
  local archive_name="$1"
  shift
  local status_file
  local tmp_file

  status_file="$(sample_status_file "$archive_name")"
  tmp_file="${status_file}.tmp"

  {
    printf 'archive_name=%s\n' "$archive_name"
    for kv in "$@"; do
      printf '%s\n' "$kv"
    done
  } > "$tmp_file"

  mv "$tmp_file" "$status_file"
  fix_result_permissions "$status_file"
}

read_sample_status_value() {
  local archive_name="$1"
  local key="$2"
  local status_file

  status_file="$(sample_status_file "$archive_name")"
  [[ -f "$status_file" ]] || return 0
  awk -F'=' -v want="$key" '$1 == want { print substr($0, index($0, "=") + 1); exit }' "$status_file"
}

archive_is_complete() {
  local archive="$1" listing
  archive_tar_is_structurally_complete "$archive" && return 0
  # Older baseline images may still emit only the legacy CSV. LoopFuzz must
  # always supply a terminal; partially written v4/v5 output is never legacy.
  [[ "$FUZZER" != "loopfuzz" && -s "$archive" ]] || return 1
  listing="$(tar tzf "$archive" 2>/dev/null)" || return 1
  [[ "$listing" != *cov_over_time.csv.v4/* && "$listing" != *cov_over_time.csv.v5/* ]] || return 1
  archive_listing_has_member "$listing" fuzzer_stats || return 1
  archive_listing_has_member "$listing" cov_over_time.csv
}

mark_completed_samples() {
  local idx archive_name container_id current_status exit_code oom_killed

  for idx in "${!cids[@]}"; do
    archive_name="${archive_names[$idx]}"
    container_id="${cids[$idx]}"
    current_status="$(read_sample_status_value "$archive_name" status)"

    if [[ -z "$current_status" || "$current_status" == "running" || "$current_status" == "collection_pending" ]]; then
      exit_code="$(docker inspect --format '{{.State.ExitCode}}' "$container_id" 2>/dev/null || true)"
      oom_killed="$(docker inspect --format '{{.State.OOMKilled}}' "$container_id" 2>/dev/null || true)"
      if [[ "$exit_code" == "0" ]]; then
        _status="collection_pending"
        _reason="archive_pending"
      else
        _status="failed"
        _reason="exit_code_${exit_code:-unknown}"
      fi
      write_sample_status "$archive_name" \
        "container_id=${container_id}" \
        "status=${_status}" \
        "reason=${_reason}" \
        "finished_at=$(date -Iseconds)" \
        "oom_killed=${oom_killed}" \
        "exit_code=${exit_code}"
    fi
  done
}

finalize_sample_status() {
  local idx archive_name container_id exit_code oom_killed archive_path
  local acceptance files_complete final_status final_reason
  local -a coverage_args=()
  [[ "$FUZZER" != "loopfuzz" ]] && coverage_args+=(--allow-legacy)

  for idx in "${!cids[@]}"; do
    archive_name="${archive_names[$idx]}"
    container_id="${cids[$idx]}"
    archive_path="${SAVETO}/${archive_name}"
    exit_code="$(docker inspect --format '{{.State.ExitCode}}' "$container_id" 2>/dev/null || true)"
    oom_killed="$(docker inspect --format '{{.State.OOMKilled}}' "$container_id" 2>/dev/null || true)"

    files_complete=false
    acceptance=unknown
    if archive_is_complete "$archive_path"; then
      files_complete=true
      acceptance="$(python3 "${SCRIPT_DIR}/reconcile_result_status.py" \
        --archive-acceptance "$archive_path" "${coverage_args[@]}" 2>/dev/null)" || acceptance=invalid
    fi
    final_status=failed
    if [[ "$exit_code" != "0" ]]; then
      final_reason="exit_code_${exit_code:-unknown}"
    elif [[ "$oom_killed" == "true" ]]; then
      final_reason=oom_killed
    elif [[ "$files_complete" != "true" ]]; then
      final_reason=archive_incomplete
    elif [[ "$acceptance" == "incomplete" ]]; then
      final_reason=coverage_incomplete
    elif [[ "$acceptance" != "complete" && !( "$FUZZER" != "loopfuzz" && "$acceptance" == "not_applicable" ) ]]; then
      final_reason=coverage_evidence_invalid
    else
      final_status=completed
      final_reason=completed
    fi
    write_sample_status "$archive_name" \
      "container_id=${container_id}" \
      "status=${final_status}" \
      "reason=${final_reason}" \
      "finished_at=$(date -Iseconds)" \
      "oom_killed=${oom_killed}" \
      "exit_code=${exit_code}" \
      "archive_files_complete=${files_complete}" \
      "coverage_acceptance=${acceptance}"
  done
}

cleanup_watchdogs() {
  local pid

  if [[ $WATCHDOG_DONE -eq 1 ]]; then
    return 0
  fi
  WATCHDOG_DONE=1

  for pid in "${watchdog_pids[@]}"; do
    kill "$pid" >/dev/null 2>&1 || true
  done

  for pid in "${watchdog_pids[@]}"; do
    wait "$pid" >/dev/null 2>&1 || true
  done
}

launch_watchdog() {
  local container_id="$1"
  local archive_name="$2"

  if [[ "${CHATAFL_ENABLE_WATCHDOG:-0}" != "1" ]]; then
    return 0
  fi

  if [[ ! -x "$WATCHDOG_HELPER" ]]; then
    if [[ -f "$WATCHDOG_HELPER" ]]; then
      chmod +x "$WATCHDOG_HELPER" >/dev/null 2>&1 || true
    fi
  fi

  if [[ -x "$WATCHDOG_HELPER" ]]; then
    bash "$WATCHDOG_HELPER" \
      "$container_id" \
      "$WORKDIR" \
      "$OUTDIR" \
      "$SAVETO" \
      "$archive_name" \
      "$LOG_TAG" &
    watchdog_pids+=("$!")
  else
    printf "\n%s: [WARN] Watchdog helper not executable: %s\n" "$LOG_TAG" "$WATCHDOG_HELPER"
  fi
}

generate_run_summary() {
  local results_dir="$1"
  local summary_py="${SCRIPT_DIR}/../analysis/run_summary.py"
  local output_file="$(cd "$results_dir" 2>/dev/null && pwd)/run_summary.csv"

  if [[ ! -f "$summary_py" ]]; then
    printf "\n${LOG_TAG}: [WARN] run_summary.py not found at %s, skipping summary generation\n" "$summary_py"
    return 0
  fi

  local tarball_count
  tarball_count=$(find "$results_dir" -maxdepth 1 -name '*.tar.gz' 2>/dev/null | wc -l)
  if [[ $tarball_count -eq 0 ]]; then
    printf "\n${LOG_TAG}: [WARN] No tarballs found in %s, skipping summary generation\n" "$results_dir"
    return 0
  fi

  local timeout_min=$(( TIMEOUT / 60 ))
  printf "\n${LOG_TAG}: Generating run_summary.csv (%d tarballs, timeout=%d min)...\n" "$tarball_count" "$timeout_min"
  if python3 "$summary_py" "$results_dir" -o "$output_file" --timeout-min "$timeout_min" 2>&1; then
    fix_result_permissions "$output_file"
    printf "${LOG_TAG}: ✓ run_summary.csv written to %s\n" "$output_file"
  else
    printf "${LOG_TAG}: [WARN] run_summary.py exited with error; summary may be incomplete\n"
  fi
}

collect_results_with_recovery() {
  local helper_status=0
  local archive_name
  local -a recovery_args=()

  if [[ $COLLECTION_DONE -eq 1 ]]; then
    return "$COLLECTION_STATUS"
  fi
  COLLECTION_DONE=1

  printf "\n${LOG_TAG}: Collecting results and save them to ${SAVETO}"
  mkdir -p "${SAVETO}"
  fix_result_permissions "${SAVETO}"

  if [[ ${#archive_names[@]} -eq 0 ]]; then
    COLLECTION_STATUS=1
    printf "\n${LOG_TAG}: [ERROR] No archive belongs to this exec job; skipping shared-directory recovery\n" >&2
    return "$COLLECTION_STATUS"
  fi

  if [[ $RUN_COMPLETED -eq 1 && -n "$DELETE" ]]; then
    recovery_args+=(--delete)
  fi
  for archive_name in "${archive_names[@]}"; do
    recovery_args+=(--archive "$archive_name")
  done

  if [[ -f "$RESULT_MANIFEST" && -f "$RECOVERY_HELPER" ]]; then
    bash "$RECOVERY_HELPER" "$SAVETO" "${recovery_args[@]}"
    helper_status=$?
    if [[ $helper_status -ne 0 ]]; then
      COLLECTION_STATUS=$helper_status
      printf "\n${LOG_TAG}: [ERROR] Recovery helper failed (exit ${helper_status}); containers are kept for manual inspection\n" >&2
    else
      COLLECTION_COMPLETE=1
    fi
  else
    COLLECTION_STATUS=1
    printf "\n${LOG_TAG}: [ERROR] Recovery helper or manifest missing; result collection was skipped\n" >&2
  fi

  fix_result_permissions "${SAVETO}"
  return "$COLLECTION_STATUS"
}

cleanup_mqtt_resources() {
  if [[ $CLEANUP_DONE -eq 1 ]]; then
    return 0
  fi
  CLEANUP_DONE=1

  if [[ -n "$MQTT_AUTO_NETWORK" ]]; then
    if [[ -n "${MQTT_STABLE_CONTAINER:-}" ]]; then
      printf "\n${LOG_TAG}: Stopping stable reference broker...\n"
      docker rm -f "$MQTT_STABLE_CONTAINER" >/dev/null 2>&1 || true
    fi
    # B3: Also clean up multi-broker fleet container
    if [[ -n "${MQTT_MULTI_CONTAINER:-}" ]]; then
      printf "${LOG_TAG}: Stopping multi-broker fleet...\n"
      docker rm -f "$MQTT_MULTI_CONTAINER" >/dev/null 2>&1 || true
    fi
    # P0: Clean up heterogeneous broker containers
    if [[ ${#HETERO_CONTAINERS[@]} -gt 0 ]]; then
      printf "${LOG_TAG}: Stopping heterogeneous brokers...\n"
      for _hc in "${HETERO_CONTAINERS[@]}"; do
        docker rm -f "$_hc" >/dev/null 2>&1 || true
      done
    fi
    # Force-disconnect any remaining containers from the network before removal
    for _cid in $(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "$MQTT_AUTO_NETWORK" 2>/dev/null); do
      docker network disconnect -f "$MQTT_AUTO_NETWORK" "$_cid" >/dev/null 2>&1 || true
    done
    docker network rm "$MQTT_AUTO_NETWORK" >/dev/null 2>&1 || true
    if docker network inspect "$MQTT_AUTO_NETWORK" >/dev/null 2>&1; then
      printf "${LOG_TAG}: [WARN] Network %s still exists, retrying after container removal...\n" "$MQTT_AUTO_NETWORK"
    fi
  fi
}

on_exit() {
  # If containers are still running (e.g. Ctrl+C during docker wait),
  # wait for them to finish so cov_script completes and tar includes cov_over_time.csv.
  if [[ $RUN_COMPLETED -eq 0 && ${#cids[@]} -gt 0 ]]; then
    printf "\n${LOG_TAG}: [TRAP] Interrupted – waiting for containers to finish (cov_script must complete)...\n"
    printf "${LOG_TAG}: [TRAP] Press Ctrl+C again to force-collect without waiting.\n"
    local _force_collected=0
    trap '_force_collected=1; printf "\n${LOG_TAG}: [TRAP] Force-collecting now (data may be incomplete)...\n"' INT
    for id in "${cids[@]}"; do
      [[ $_force_collected -eq 1 ]] && break
      docker wait "$id" >/dev/null 2>&1 || true
    done
    if [[ $_force_collected -eq 0 ]]; then
      RUN_COMPLETED=1
    else
      # Force-collected: containers may still be running.
      # Allow COLLECTION_DONE to be reset so recovery can re-run later.
      printf "${LOG_TAG}: [TRAP] Containers may still be running – collected archives may be incomplete.\n"
      printf "${LOG_TAG}: [TRAP] After containers finish, re-run: bash %s %s\n" "$RECOVERY_HELPER" "$SAVETO"
    fi
    trap '' INT
  fi
  if [[ $RUN_COMPLETED -eq 1 ]]; then
    mark_completed_samples
  fi
  cleanup_watchdogs
  collect_results_with_recovery
  # Collection determines whether the archive is complete.  Do not leave the
  # provisional status written by mark_completed_samples as the final truth.
  finalize_sample_status
  for id in "${cids[@]}"; do
    keep_or_clean_container "$id"
  done
  print_kept_containers
  cleanup_mqtt_resources
  # Final safety net for network
  if [[ -n "${MQTT_AUTO_NETWORK:-}" ]] && docker network inspect "$MQTT_AUTO_NETWORK" >/dev/null 2>&1; then
    docker network rm "$MQTT_AUTO_NETWORK" >/dev/null 2>&1 || true
  fi
  generate_run_summary "${SAVETO}" || true
}

trap on_exit EXIT INT TERM
cids=()
archive_names=()
watchdog_pids=()

# 获取项目根目录
PROJECT_ROOT="${PROJECT_ROOT:-$PWD/../..}"

# Log tag: FUZZER(target) e.g. loopfuzz(bftpd)
LOG_TAG="${FUZZER^^}(${DOCIMAGE})"

init_result_manifest
init_sample_status_dir

is_mqtt_target() {
  case "$1" in
    mosquitto|mosquitto-v2.0.18|mosquitto-v2.1.2) return 0 ;;
    *) return 1 ;;
  esac
}

sanitize_docker_name() {
  local name
  name=$(echo "$1" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9_.-' '-')
  name=$(echo "$name" | sed 's/^-*//; s/-*$//')
  if [[ -z "$name" ]]; then
    name="mqtt-auto"
  fi
  echo "$name"
}

docker_name_hash() {
  local value="$1"
  if command -v sha1sum >/dev/null 2>&1; then
    printf '%s' "$value" | sha1sum | awk '{print substr($1, 1, 12)}'
  elif command -v md5sum >/dev/null 2>&1; then
    printf '%s' "$value" | md5sum | awk '{print substr($1, 1, 12)}'
  else
    printf '%s' "$value" | cksum | awk '{print $1}'
  fi
}

build_unique_docker_name() {
  local raw_name="$1"
  local max_len="${2:-63}"
  local sanitized hash suffix keep_len base

  sanitized=$(sanitize_docker_name "$raw_name")
  hash=$(docker_name_hash "$sanitized")
  suffix="-${hash}"
  keep_len=$((max_len - ${#suffix}))
  if (( keep_len < 1 )); then
    printf '%s' "${hash:0:max_len}"
    return 0
  fi

  base="${sanitized:0:keep_len}"
  base=$(echo "$base" | sed 's/-*$//')
  if [[ -z "$base" ]]; then
    base="mqtt-auto"
  fi

  printf '%s%s' "$base" "$suffix"
}

remove_existing_named_container() {
  local container_name="$1"
  [[ -n "$container_name" ]] || return 0

  if docker container inspect "$container_name" >/dev/null 2>&1; then
    printf "\n${LOG_TAG}: [DEV] Removing stale container with exact name: %s\n" "$container_name"
    docker rm -f "$container_name" >/dev/null 2>&1 || return 1
  fi

  return 0
}

recreate_named_network() {
  local network_name="$1"
  local err_file
  [[ -n "$network_name" ]] || return 1

  if docker network inspect "$network_name" >/dev/null 2>&1; then
    printf "\n${LOG_TAG}: [DEV] Removing stale network with exact name: %s\n" "$network_name"
    docker network rm "$network_name" >/dev/null 2>&1 || return 1
  fi

  err_file=$(mktemp)
  if docker network create "$network_name" >/dev/null 2>"$err_file"; then
    rm -f "$err_file"
    return 0
  fi

  if grep -q 'available, non-overlapping IPv4 address pool' "$err_file" 2>/dev/null; then
    printf "\n${LOG_TAG}: [DEV] Docker bridge address pool exhausted, pruning unused loopfuzz-mqtt-* networks...\n" >&2
    while IFS= read -r stale_network; do
      [[ -n "$stale_network" ]] || continue
      if [[ "$(docker network inspect --format '{{len .Containers}}' "$stale_network" 2>/dev/null || echo 1)" == "0" ]]; then
        docker network rm "$stale_network" >/dev/null 2>&1 || true
      fi
    done < <(docker network ls --format '{{.Name}}' | grep '^loopfuzz-mqtt-' || true)

    if docker network create "$network_name" >/dev/null 2>"$err_file"; then
      rm -f "$err_file"
      return 0
    fi

    # ── 3rd attempt: fall back to 10.0.0.0/8 with explicit --subnet ──
    # Docker's default pool (172.16.0.0/12 → 192.168.0.0/16) is exhausted
    # and prune found zero empty networks to recycle.  Pick a random /16
    # from 10.0.0.0/8 (RFC 1918, 16M+ addresses) to keep existing
    # containers untouched — no Docker daemon restart required.
    if grep -q 'available, non-overlapping IPv4 address pool' "$err_file" 2>/dev/null; then
      printf "\n${LOG_TAG}: [DEV] Address pool still exhausted after prune, falling back to 10.0.0.0/8...\n" >&2
      local _existing_subnets _second_octet _subnet _fallback_attempt _fallback_ok
      _existing_subnets="$(docker network ls -q 2>/dev/null | xargs -r docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}}{{"\n"}}{{end}}' 2>/dev/null | grep -v '^$' | sort || true)"
      _fallback_attempt=0
      _fallback_ok=0
      while [[ $_fallback_attempt -lt 20 ]]; do
        _second_octet=$(( RANDOM % 256 ))
        _subnet="10.${_second_octet}.0.0/16"
        if echo "$_existing_subnets" | grep -qFx "$_subnet" 2>/dev/null; then
          _fallback_attempt=$((_fallback_attempt + 1))
          continue
        fi
        if docker network create --subnet="$_subnet" "$network_name" >/dev/null 2>"$err_file"; then
          printf "${LOG_TAG}: [DEV] Created network %s with fallback subnet %s\n" "$network_name" "$_subnet"
          _fallback_ok=1
          break
        fi
        _fallback_attempt=$((_fallback_attempt + 1))
      done
      if [[ $_fallback_ok -eq 1 ]]; then
        rm -f "$err_file"
        return 0
      fi
      printf "${LOG_TAG}: [DEV] Fallback subnet allocation also failed after %d attempts\n" "$_fallback_attempt" >&2
    fi
  fi

  printf "\n${LOG_TAG}: [ERROR] docker network create %s failed: %s\n" "$network_name" "$(tr '\n' ' ' < "$err_file")" >&2
  rm -f "$err_file"
  return 1
}

require_container_id() {
  local container_id="$1"
  local context="$2"

  if [[ -z "$container_id" ]] || [[ ! "$container_id" =~ ^[a-f0-9]{12,64}$ ]]; then
    printf "\n${LOG_TAG}: [ERROR] Failed to start %s\n" "$context" >&2
    exit 1
  fi
}

# Subject directory mapping: docker image name → host subject directory
# Volume mount run.sh，改宿主机的 run.sh / cov_script.sh 不用重建镜像
get_subject_dir() {
    local target=$1
    local base="${PROJECT_ROOT}/benchmark/subjects"
    case "$target" in
        lightftp)      echo "${base}/FTP/LightFTP" ;;
        bftpd)         echo "${base}/FTP/BFTPD" ;;
        proftpd)       echo "${base}/FTP/ProFTPD" ;;
        pure-ftpd)     echo "${base}/FTP/PureFTPD" ;;
        exim)          echo "${base}/SMTP/Exim" ;;
        live555)       echo "${base}/RTSP/Live555" ;;
        kamailio)      echo "${base}/SIP/Kamailio" ;;
        forked-daapd)  echo "${base}/DAAP/forked-daapd" ;;
        lighttpd1)     echo "${base}/HTTP/Lighttpd1" ;;
        mosquitto)     echo "${base}/MQTT/Mosquitto" ;;
      mosquitto-v2.0.18) echo "${base}/MQTT/Mosquitto-v2.0.18" ;;
      mosquitto-v2.1.2) echo "${base}/MQTT/Mosquitto-v2.1.2" ;;
        *) echo "" ;;
    esac
}

SUBJECT_DIR=$(get_subject_dir "$DOCIMAGE")
if [[ -n "$SUBJECT_DIR" ]] && [[ -d "$SUBJECT_DIR" ]]; then
    printf "\n${LOG_TAG}: [DEV] Subject dir mounted: ${SUBJECT_DIR}\n"
    STAGE_SUBJECT_HELPER="${PROJECT_ROOT}/benchmark/scripts/execution/stage_native_subject.py"
    if [[ ! -f "$STAGE_SUBJECT_HELPER" && -n "${PFBENCH:-}" ]]; then
      STAGE_SUBJECT_HELPER="${PFBENCH}/scripts/execution/stage_native_subject.py"
    fi
    if [[ ! -f "$STAGE_SUBJECT_HELPER" ]]; then
      printf "\n${LOG_TAG}: [ERROR] stable subject staging helper not found: %s\n" "$STAGE_SUBJECT_HELPER" >&2
      exit 2
    fi
    SUBJECT_MOUNT="-v ${SUBJECT_DIR}:/tmp/subject-src:ro -v ${STAGE_SUBJECT_HELPER}:/tmp/stage_native_subject.py:ro"
    SUBJECT_COPY="python3 /tmp/stage_native_subject.py ${DOCIMAGE} ${WORKDIR} /tmp/subject-src && "
    # v3 (P0-3): cov_script.sh is patched on the host (idx column,
    # monotone timestamps, campaign-end row); dev mode must use it,
    # otherwise the image-embedded pre-v3 script silently produces
    # the old mtime-artifact trajectories.
    # NOTE: test the HOST path ($SUBJECT_DIR) — /tmp/subject-src only
    # exists INSIDE the container; a host-side -f on it is always false.
    if [[ -f "${SUBJECT_DIR}/cov_script.sh" ]]; then SUBJECT_COPY+="cp -f /tmp/subject-src/cov_script.sh ${WORKDIR}/cov_script && chmod +x ${WORKDIR}/cov_script && "; fi
    # Phase-2 (#13): the rewritten cov_script.sh wrappers exec the coverage_v4
    # measurement module from ${WORKDIR}/coverage_v4/coverage_v4.py (or
    # COVERAGE_V4_MODULE).  Mount the shared analysis dir and stage the module
    # so the in-container replay works without rebuilding the image.
    if [[ -f "${PROJECT_ROOT}/benchmark/scripts/analysis/coverage_v4.py" ]]; then
      SUBJECT_MOUNT="${SUBJECT_MOUNT} -v ${PROJECT_ROOT}/benchmark/scripts/analysis:/tmp/coverage-v4-src:ro"
      SUBJECT_COPY+="mkdir -p ${WORKDIR}/coverage_v4 && cp -f /tmp/coverage-v4-src/coverage_v4.py ${WORKDIR}/coverage_v4/ && "
      if [[ "$DOCIMAGE" == bftpd ]]; then
        # Coverage-only SIGPIPE cleanup: rebuild the gcov subject, never the
        # fuzz target. Strict coverage replay authenticates this policy.
        SUBJECT_COPY+="python3 /tmp/coverage-v4-src/install_bftpd_coverage_exit.py ${WORKDIR}/bftpd-gcov && "
      fi
      # Default verified per-input reset command for targets that have a
      # validated reset script (COVERAGE_V4.md contract).  An operator-provided
      # COVERAGE_V4_RESET_COMMAND_JSON always wins; no default is injected for
      # targets without a script, so the pipeline keeps failing fast there.
      case "$DOCIMAGE" in
        lightftp|bftpd|forked-daapd|lighttpd1|kamailio|exim|proftpd|pure-ftpd|live555)
          if [[ -z "${COVERAGE_V4_RESET_COMMAND_JSON:-}" ]] \
             && [[ -f "${PROJECT_ROOT}/benchmark/scripts/analysis/reset_commands/${DOCIMAGE}.sh" ]]; then
            export COVERAGE_V4_RESET_COMMAND_JSON='["bash","/tmp/coverage-v4-src/reset_commands/'"${DOCIMAGE}"'.sh"]'
          fi
          ;;
      esac
    fi
    if is_mqtt_target "$DOCIMAGE" && [[ -f "${SUBJECT_DIR}/mosquitto.conf" ]]; then
      SUBJECT_COPY+="cp -f /tmp/subject-src/mosquitto.conf ${WORKDIR}/mosquitto.conf && "
    fi
else
    printf "\n${LOG_TAG}: [WARN] No subject dir for ${DOCIMAGE}, using image-embedded run.sh\n"
    SUBJECT_MOUNT=""
    SUBJECT_COPY=""
fi

# ── StateAFL 扩展（开闭：仅新增检查与下方 docker run 分支，不改既有路径）──
# StateAFL 的目标必须用它自带的 afl-clang-fast 编译，因此运行在独立镜像
# ${DOCIMAGE}-stateafl 上；种子必须为 4 字节长度前缀的 replayable 格式，
# 由分发层通过 STATEAFL_INPUTS 环境变量注入（容器内转为 -e INPUTS，
# run.sh 以 ${INPUTS:-默认} 读取）。SUBJECT_DIR 仍按基础目标名解析，
# 使 dev 模式的 run.sh 挂载刷新对其同样生效。
STATEAFL_IMAGE=""
if [[ "$FUZZER" == "stateafl" ]]; then
    STATEAFL_IMAGE="${DOCIMAGE}-stateafl"
    if ! docker image inspect "$STATEAFL_IMAGE" >/dev/null 2>&1; then
        printf "\n${LOG_TAG}: [ERROR] StateAFL 镜像 %s 不存在。请先构建：\n" "$STATEAFL_IMAGE"
        printf "${LOG_TAG}:   PFBENCH='%s' FORCE=0 bash '%s/profuzzbench_build_stateafl.sh'\n" "$PFBENCH" "$SCRIPT_DIR"
        exit 2
    fi
    if [[ -z "${STATEAFL_INPUTS:-}" ]]; then
        printf "\n${LOG_TAG}: [WARN] STATEAFL_INPUTS 未设置，容器将使用镜像默认种子（StateAFL 只认 replayable 格式）\n"
    fi
fi

PRODUCTION_IMAGE=""
if [[ "${CHATAFL_EXECUTION_MODE:-dev}" == image ]]; then
    PRODUCTION_IMAGE="$(bash "$SCRIPT_DIR/prepare_production_image.sh" "$DOCIMAGE" "$FUZZER" "${STATEAFL_IMAGE:-$DOCIMAGE}" "$SUBJECT_DIR")" || exit $?
    SUBJECT_MOUNT=""
    SUBJECT_COPY=""
else
    # The fuzzer's own binary stays native. The shared coverage postprocessor
    # needs a frame-ledger-capable replay client; old subject images contain
    # an AFLNet client that fails coverage_v4's capability check.
    COVERAGE_REPLAYER_HOST="${PROJECT_ROOT}/LoopFuzz/aflnet-replay"
    if [[ ! -x "$COVERAGE_REPLAYER_HOST" ]]; then
        echo "[ERROR] Missing coverage replayer: $COVERAGE_REPLAYER_HOST (run via run_dev.sh)" >&2
        exit 2
    fi
    SUBJECT_MOUNT+=" -v ${COVERAGE_REPLAYER_HOST}:/tmp/coverage-v4-aflnet-replay:ro"
fi

MQTT_AUTO_NETWORK=""
MQTT_AUTO_BROKER_LIST=""
MQTT_STABLE_CONTAINER=""
MQTT_STABLE_ALIAS=""
MQTT_STABLE_ALIAS_HASH=""
MQTT_MULTI_CONTAINER=""
MQTT_MULTI_ALIAS=""
declare -a MQTT_AUTO_CONTAINER_NAMES=()
declare -a MQTT_AUTO_BROKER_ALIASES=()

if [[ -z "${CHATAFL_MQTT_BROKERS:-}" ]] && is_mqtt_target "$DOCIMAGE"; then
  MQTT_AUTO_NETWORK="$(build_unique_docker_name "loopfuzz-mqtt-${DOCIMAGE}-${FUZZER}-${TIMESTAMP:-manual}-${$}")"
  if ! recreate_named_network "$MQTT_AUTO_NETWORK"; then
    echo "[ERROR] Failed to create MQTT auto network: ${MQTT_AUTO_NETWORK}"
    exit 1
  fi

  for idx in $(seq 1 "$RUNS"); do
    auto_container_name="${MQTT_AUTO_NETWORK}-broker-${idx}"
    auto_broker_alias="mqttb${idx}"
    MQTT_AUTO_CONTAINER_NAMES+=("$auto_container_name")
    MQTT_AUTO_BROKER_ALIASES+=("$auto_broker_alias")
  done

  # ── Launch a stable (non-fuzzed) reference broker for differential testing ──
  # Each fuzzer container's mosquitto is killed/restarted ~6/sec by afl-fuzz,
  # making cross-container differential probes fail >99% of the time.
  # A dedicated stable broker solves this: fuzzer compares its own fuzzed
  # mosquitto against the stable reference to detect behavioural divergence.
  MQTT_STABLE_CONTAINER="${MQTT_AUTO_NETWORK}-stable"
  MQTT_STABLE_ALIAS_HASH="$(docker_name_hash "${MQTT_AUTO_NETWORK}-stable-alias")"
  MQTT_STABLE_ALIAS="mqtt-stable-${MQTT_STABLE_ALIAS_HASH:0:8}"
  printf "\n${LOG_TAG}: [DEV] Launching stable reference broker (%s)...\n" "$MQTT_STABLE_ALIAS"
  remove_existing_named_container "$MQTT_STABLE_CONTAINER" || {
    echo "[ERROR] Failed to remove stale MQTT stable container: ${MQTT_STABLE_CONTAINER}"
    exit 1
  }

  stable_id=$(docker run --cpus=0.5 --memory=256m \
    --network "$MQTT_AUTO_NETWORK" \
    --name "$MQTT_STABLE_CONTAINER" \
    --hostname "$MQTT_STABLE_ALIAS" \
    --network-alias "$MQTT_STABLE_ALIAS" \
    --network-alias mqtt-stable \
    --restart=unless-stopped \
    ${SUBJECT_MOUNT} \
    -d "$DOCIMAGE" /bin/bash -c \
    "cat > /tmp/mosquitto-stable.conf <<'STABLE_EOF'
listener 1883 0.0.0.0
allow_anonymous true
max_connections -1
log_type none
persistence false
user root
STABLE_EOF
     exec /home/ubuntu/experiments/mosquitto-gcov/src/mosquitto -c /tmp/mosquitto-stable.conf")
  require_container_id "$stable_id" "MQTT stable broker container ${MQTT_STABLE_CONTAINER}"

  # Wait for stable broker to be ready (up to 30 sec)
  _stable_ok=0
  for _w in $(seq 1 60); do
    if docker exec "$MQTT_STABLE_CONTAINER" bash -c "nc -z 127.0.0.1 1883" 2>/dev/null; then
      _stable_ok=1; break
    fi
    sleep 0.5
  done
  if [[ $_stable_ok -eq 1 ]]; then
    printf "${LOG_TAG}: [DEV] ✓ Stable broker ready on %s:1883\n" "$MQTT_STABLE_ALIAS"
  else
    printf "${LOG_TAG}: [ERROR] Stable broker is not reachable on %s:1883; aborting this run to avoid invalid differential metrics\n" "$MQTT_STABLE_ALIAS"
    exit 1
  fi

  # ── B3: Multi-broker differential fleet (MBFuzzer-style 6-impl support) ──
  # When CHATAFL_MULTI_BROKER=1 and chatafl-multibroker image exists, launch
  # a container running 2 Mosquitto instances (different configs) for differential testing
  # alongside the existing stable reference broker.
  #
  # Architecture:
  #   Entry 0: tcp://127.0.0.1/1883                 (fuzzed broker, AFL fork-server)
  #   Entry 1: mosquitto@tcp://mqtt-stable/1883      (stable reference, same impl)
  #   Entry 2: mosquitto@tcp://multibroker/1883       (Broker A, default config)
  #   Entry 3: mosquitto-b@tcp://multibroker/1884     (Broker B, restricted config)
  #
  # Enable via:  export CHATAFL_MULTI_BROKER=1
  # Build image: cd benchmark/subjects/MQTT/multi-broker && docker build -t chatafl-multibroker .
  MQTT_MULTI_ALIAS=""
  MQTT_MULTI_CONTAINER=""
  if [[ "${CHATAFL_MULTI_BROKER:-0}" == "1" ]] && docker image inspect chatafl-multibroker >/dev/null 2>&1; then
    MQTT_MULTI_CONTAINER="${MQTT_AUTO_NETWORK}-multibroker"
    _multi_hash="$(docker_name_hash "${MQTT_AUTO_NETWORK}-multi-alias")"
    MQTT_MULTI_ALIAS="multibroker-${_multi_hash:0:8}"
    printf "${LOG_TAG}: [DEV] Launching multi-broker fleet (%s)...\n" "$MQTT_MULTI_ALIAS"
    remove_existing_named_container "$MQTT_MULTI_CONTAINER" || true

    multi_id=$(docker run --cpus=1 --memory=1g \
      --network "$MQTT_AUTO_NETWORK" \
      --name "$MQTT_MULTI_CONTAINER" \
      --hostname "$MQTT_MULTI_ALIAS" \
      --network-alias "$MQTT_MULTI_ALIAS" \
      --restart=unless-stopped \
      -d chatafl-multibroker)

    if [[ -n "$multi_id" ]]; then
      # Wait for at least mosquitto (port 1883) to be ready
      _multi_ok=0
      for _w in $(seq 1 30); do
        if docker exec "$MQTT_MULTI_CONTAINER" bash -c "nc -z 127.0.0.1 1883" 2>/dev/null; then
          _multi_ok=1; break
        fi
        sleep 0.5
      done
      if [[ $_multi_ok -eq 1 ]]; then
        printf "${LOG_TAG}: [DEV] ✓ Multi-broker fleet ready on %s:1883-1887\n" "$MQTT_MULTI_ALIAS"
      else
        printf "${LOG_TAG}: [WARN] Multi-broker fleet not ready; continuing with stable-only mode\n"
        docker rm -f "$MQTT_MULTI_CONTAINER" >/dev/null 2>&1 || true
        MQTT_MULTI_ALIAS=""
        MQTT_MULTI_CONTAINER=""
      fi
    else
      MQTT_MULTI_ALIAS=""
      MQTT_MULTI_CONTAINER=""
    fi
  elif [[ "${CHATAFL_MULTI_BROKER:-0}" == "1" ]]; then
    printf "${LOG_TAG}: [WARN] CHATAFL_MULTI_BROKER=1 but chatafl-multibroker image not found.\n"
    printf "${LOG_TAG}: [WARN] Build it: cd benchmark/subjects/MQTT/multi-broker && docker build -t chatafl-multibroker .\n"
  fi

  # ── P0: Heterogeneous broker fleet (NanoMQ, EMQX, VerneMQ) ──
  # Launch lightweight containers from locally available images for
  # cross-implementation differential testing (MBFuzzer-style).
  # Each broker listens on default port 1883 within the Docker network.
  # The fuzzer reaches them via hostname aliases on the shared network.
  HETERO_BROKER_SPECS=""  # will be appended to _brokers
  HETERO_CONTAINERS=()    # for cleanup tracking

  # _launch_hetero_broker IMAGE NAME ALIAS PORT CMD EXTRA_DOCKER_ARGS TIMEOUT_SEC
  _launch_hetero_broker() {
    local _img="$1" _name="$2" _alias="$3" _port="${4:-1883}" _cmd="$5"
    local _extra_args="$6" _timeout="${7:-60}"
    local _cname="${MQTT_AUTO_NETWORK}-${_name}"
    local _iters=$(( _timeout * 2 ))   # sleep 0.5 per iter
    if ! docker image inspect "$_img" >/dev/null 2>&1; then
      printf "${LOG_TAG}: [P0] Image %s not found, skipping %s\n" "$_img" "$_name"
      return 1
    fi
    remove_existing_named_container "$_cname" 2>/dev/null || true
    local _hid _mem="256m"
    # Heavy brokers get more memory
    case "$_name" in emqx|hivemq) _mem="512m";; vernemq) _mem="384m";; esac
    _hid=$(docker run --cpus=0.5 --memory="$_mem" \
      --network "$MQTT_AUTO_NETWORK" \
      --name "$_cname" \
      --hostname "$_alias" \
      --network-alias "$_alias" \
      --restart=unless-stopped \
      $_extra_args \
      -d "$_img" $_cmd 2>/dev/null)
    if [[ -z "$_hid" ]]; then
      printf "${LOG_TAG}: [P0] Failed to start %s\n" "$_name"
      return 1
    fi
    # Wait for port ready with multiple probe strategies
    local _ok=0
    # Brief initial wait for container init to accept exec (esp. Java-based brokers)
    sleep 2
    for _w in $(seq 1 "$_iters"); do
      # Strategy 1: bash /dev/tcp (built-in, no extra package needed)
      if docker exec "$_cname" bash -c "echo >/dev/tcp/127.0.0.1/$_port" 2>/dev/null; then
        _ok=1; break
      fi
      # Strategy 2: nc -z (works if netcat installed)
      if docker exec "$_cname" sh -c "nc -z 127.0.0.1 $_port" 2>/dev/null; then
        _ok=1; break
      fi
      # Progress every 30s
      if (( _w % 60 == 0 )); then
        printf "${LOG_TAG}: [P0] %s still starting... (%ds/%ds)\n" "$_name" $(( (_w+4)/2 )) "$_timeout"
      fi
      sleep 0.5
    done
    if [[ $_ok -eq 1 ]]; then
      printf "${LOG_TAG}: [P0] ✓ %s ready on %s:%s (took ~%ds)\n" "$_name" "$_alias" "$_port" $((_w/2))
      HETERO_CONTAINERS+=("$_cname")
      HETERO_BROKER_SPECS="${HETERO_BROKER_SPECS},${_name}@tcp://${_alias}/${_port}"
      return 0
    else
      printf "${LOG_TAG}: [P0] %s not ready after %ds, removing\n" "$_name" "$_timeout"
      docker rm -f "$_cname" >/dev/null 2>&1 || true
      return 1
    fi
  }

  # Launch available heterogeneous brokers (EXACT match with MBFuzzer's 6 implementations)
  # MBFuzzer refs: Mosquitto=v2.0.18, NanoMQ=236c9c5, EMQX=v5.6.0, FlashMQ=d82cba5, VerneMQ=f0e6dc15, HiveMQ=v4.24.0
  # All images are built locally from benchmark/scripts/execution/dockerfiles/
  # Build with:  for d in nanomq emqx flashmq vernemq hivemq; do
  #                docker build -t chatafl-${d}:<tag> benchmark/scripts/execution/dockerfiles/${d}/
  #              done
  # ABLATION: set CHATAFL_NO_HETERO_BROKERS=1 to skip hetero fleet (saves ~2 GB/group).
  # In parallel ablation runs, 6× hetero fleets cause kernel-level OOM from memory overcommit.
  if [[ "${CHATAFL_NO_HETERO_BROKERS:-0}" != "1" ]]; then
  # 1. NanoMQ — MBFuzzer git:236c9c5; built from source at exact commit
  _launch_hetero_broker "chatafl-nanomq:236c9c5" "nanomq" "mqtt-nanomq" "1883" "" "" "60"
  # 2. EMQX — MBFuzzer v5.6.0; wrapper around emqx/emqx:5.6.0 with anonymous auth
  _launch_hetero_broker "chatafl-emqx:5.6.0" "emqx" "mqtt-emqx" "1883" "" "" "180"
  # 3. FlashMQ — MBFuzzer git:d82cba5 (v1.12.1); built from synced source
  _launch_hetero_broker "chatafl-flashmq:d82cba5" "flashmq" "mqtt-flashmq" "1883" "" "" "60"
  # 4. VerneMQ — MBFuzzer EXACT: 2.0.0-rc1-5-gf0e6dc15 (extracted from LFS tarball)
  _launch_hetero_broker "chatafl-vernemq:f0e6dc15" "vernemq" "mqtt-vernemq" "1883" "" \
    "-e DOCKER_VERNEMQ_ALLOW_ANONYMOUS=on -e DOCKER_VERNEMQ_ACCEPT_EULA=yes" "180"
  # 5. HiveMQ — MBFuzzer v4.24.0 Enterprise; wrapper around hivemq/hivemq4:4.24.0
  _launch_hetero_broker "chatafl-hivemq:4.24.0" "hivemq" "mqtt-hivemq" "1883" "" "" "180"
  fi
  # (6th = Mosquitto itself, the SUT, already running as the primary target)

  if [[ ${#HETERO_CONTAINERS[@]} -gt 0 ]]; then
    printf "${LOG_TAG}: [P0] Heterogeneous fleet: %d brokers launched\n" "${#HETERO_CONTAINERS[@]}"
  fi

  printf "${LOG_TAG}: [DEV] MQTT auto network: %s\n" "$MQTT_AUTO_NETWORK"
  if [[ -n "$MQTT_MULTI_ALIAS" ]]; then
    printf "${LOG_TAG}: [DEV] Architecture: each fuzzer → tcp://<self>/1883 + tcp://%s/1883 + broker-b on %s:1884%s\n" "$MQTT_STABLE_ALIAS" "$MQTT_MULTI_ALIAS" "$HETERO_BROKER_SPECS"
  else
    printf "${LOG_TAG}: [DEV] Architecture: each fuzzer → tcp://<self>/1883 + tcp://%s/1883%s\n" "$MQTT_STABLE_ALIAS" "$HETERO_BROKER_SPECS"
  fi
fi

#keep all container ids
cids=()

DIAG_PTRACE_FLAGS=""
if [[ "${CHATAFL_ENABLE_DIAG_PTRACE:-1}" == "1" ]]; then
  DIAG_PTRACE_FLAGS=" --cap-add SYS_PTRACE --security-opt seccomp=unconfined"
fi


short_container_id() {
  local container_id="$1"
  printf '%s' "${container_id:0:12}"
}

#create one container for each run
for i in $(seq 1 $RUNS); do
  run_index=$((i-1))
  archive_name="${OUTDIR}_${i}.tar.gz"
  container_name=""
  MQTT_RUN_FLAGS=""
  if [[ -n "$MQTT_AUTO_NETWORK" ]] && [[ ${#MQTT_AUTO_CONTAINER_NAMES[@]} -gt $run_index ]]; then
    remove_existing_named_container "${MQTT_AUTO_CONTAINER_NAMES[$run_index]}" || {
      echo "[ERROR] Failed to remove stale MQTT broker container: ${MQTT_AUTO_CONTAINER_NAMES[$run_index]}"
      exit 1
    }
    MQTT_RUN_FLAGS=" --network ${MQTT_AUTO_NETWORK} --name ${MQTT_AUTO_CONTAINER_NAMES[$run_index]} --hostname ${MQTT_AUTO_BROKER_ALIASES[$run_index]} --network-alias ${MQTT_AUTO_BROKER_ALIASES[$run_index]}"
    container_name="${MQTT_AUTO_CONTAINER_NAMES[$run_index]}"
  fi

  # Build ablation env-var flags for loopfuzz containers.
  # If the host exports CHATAFL_NO_REFINEMENT / NO_FRONTIER / NO_ADAPTIVE
  # / NO_STATE_PROMPT / ABLATION_THRESHOLD / CHATAFL_HYPOTHESIS,
  # they are forwarded into the container via -e.
  # Docker's -e follows last-value-wins: if CHATAFL_HYPOTHESIS is passed
  # here, it overrides the hardcoded -e CHATAFL_HYPOTHESIS=1 below.
  ABLATION_FLAGS=""
  # Every container gets an identity and RNG seed derived from the immutable
  # group/run tuple.  The fuzzer already consumes these variables; generating
  # them here avoids millisecond/PID collisions across parallel groups.
  _IDENTITY_DIGEST="$(printf '%s' "${DOCIMAGE}|${FUZZER}|${OUTDIR}|${RUN_TS}|${i}" | sha256sum | cut -c1-32)"
  _CAMPAIGN_ID="lf-${_IDENTITY_DIGEST}"
  _RNG_HEX="$(printf '%s' "seed|${DOCIMAGE}|${FUZZER}|${OUTDIR}|${RUN_TS}|${i}" | sha256sum | cut -c1-16)"
  ABLATION_FLAGS+=" -e CHATAFL_CAMPAIGN_ID=${_CAMPAIGN_ID}"
  ABLATION_FLAGS+=" -e CHATAFL_RNG_SEED=0x${_RNG_HEX}"
  echo "[RUN_IDENTITY] arm=${OUTDIR} run=${i} campaign=${_CAMPAIGN_ID} rng=0x${_RNG_HEX}"
  [[ -n "${CHATAFL_HYPOTHESIS:-}" ]]       && ABLATION_FLAGS+=" -e CHATAFL_HYPOTHESIS=${CHATAFL_HYPOTHESIS}"
  [[ -n "${CHATAFL_NO_REFINEMENT}" ]]      && ABLATION_FLAGS+=" -e CHATAFL_NO_REFINEMENT=1"
  [[ -n "${CHATAFL_NO_FRONTIER}" ]]        && ABLATION_FLAGS+=" -e CHATAFL_NO_FRONTIER=1"
  [[ -n "${CHATAFL_NO_ESCAPE_AMP}" ]]      && ABLATION_FLAGS+=" -e CHATAFL_NO_ESCAPE_AMP=1"
  [[ -n "${CHATAFL_NO_LEXKILL}" ]]         && ABLATION_FLAGS+=" -e CHATAFL_NO_LEXKILL=1"
  [[ -n "${CHATAFL_NO_NESTIMB}" ]]         && ABLATION_FLAGS+=" -e CHATAFL_NO_NESTIMB=1"
  [[ -n "${CHATAFL_NO_TRANSPORTSAT}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_NO_TRANSPORTSAT=1"
  [[ -n "${CHATAFL_NO_TUNNELSWITCH}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_NO_TUNNELSWITCH=1"
  [[ -n "${CHATAFL_NO_ADAPTIVE}" ]]        && ABLATION_FLAGS+=" -e CHATAFL_NO_ADAPTIVE=1"
  [[ -n "${CHATAFL_NO_STATE_PROMPT}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_NO_STATE_PROMPT=1"
  [[ -n "${CHATAFL_NO_ADMISSION}" ]]       && ABLATION_FLAGS+=" -e CHATAFL_NO_ADMISSION=1"
  [[ -n "${CHATAFL_ADMISSION_LOG}" ]]      && ABLATION_FLAGS+=" -e CHATAFL_ADMISSION_LOG=${CHATAFL_ADMISSION_LOG}"
  [[ -n "${CHATAFL_ABLATION_THRESHOLD}" ]] && ABLATION_FLAGS+=" -e CHATAFL_ABLATION_THRESHOLD=${CHATAFL_ABLATION_THRESHOLD}"
  # Phase-2 factorial admission switches (expert #4/#5): native-retention
  # control arm and gate/provisional/shadow factor isolation.  Absence keeps
  # the fuzzer defaults (gate + provisional + shadow = arm D).
  [[ -n "${CHATAFL_SALVAGE:-}" ]]          && ABLATION_FLAGS+=" -e CHATAFL_SALVAGE=${CHATAFL_SALVAGE}"
  [[ -n "${CHATAFL_PLAINTEXT_WRAP:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_PLAINTEXT_WRAP=${CHATAFL_PLAINTEXT_WRAP}"
  [[ -n "${CHATAFL_ABLATION_THRESHOLD:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_ABLATION_THRESHOLD=${CHATAFL_ABLATION_THRESHOLD}"
  [[ -n "${CHATAFL_ADMISSION_MODE:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_ADMISSION_MODE=${CHATAFL_ADMISSION_MODE}"
  [[ -n "${CHATAFL_PROVISIONAL:-}" ]]      && ABLATION_FLAGS+=" -e CHATAFL_PROVISIONAL=${CHATAFL_PROVISIONAL}"
  [[ -n "${CHATAFL_SHADOW:-}" ]]           && ABLATION_FLAGS+=" -e CHATAFL_SHADOW=${CHATAFL_SHADOW}"
  [[ -n "${CHATAFL_EXECUTION_LOG:-}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_EXECUTION_LOG=${CHATAFL_EXECUTION_LOG}"
  [[ -n "${CHATAFL_SHADOW_BUDGET:-}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_SHADOW_BUDGET=${CHATAFL_SHADOW_BUDGET}"
  [[ -n "${CHATAFL_SHADOW_MAX:-}" ]]       && ABLATION_FLAGS+=" -e CHATAFL_SHADOW_MAX=${CHATAFL_SHADOW_MAX}"
  # P0-9 leave-one-out predicates + P0-21 unbiased shadow sampling (2026-10-29)
  [[ -n "${CHATAFL_ADMIT_NO_P:-}" ]]      && ABLATION_FLAGS+=" -e CHATAFL_ADMIT_NO_P=1"
  [[ -n "${CHATAFL_ADMIT_NO_U:-}" ]]      && ABLATION_FLAGS+=" -e CHATAFL_ADMIT_NO_U=1"
  [[ -n "${CHATAFL_ADMIT_NO_R:-}" ]]      && ABLATION_FLAGS+=" -e CHATAFL_ADMIT_NO_R=1"
  [[ -n "${CHATAFL_ADMIT_NO_GCODE:-}" ]]  && ABLATION_FLAGS+=" -e CHATAFL_ADMIT_NO_GCODE=1"
  [[ -n "${CHATAFL_ADMIT_NO_GSTATE:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_ADMIT_NO_GSTATE=1"
  [[ -n "${CHATAFL_SHADOW_SAMPLE:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_SHADOW_SAMPLE=${CHATAFL_SHADOW_SAMPLE}"
  [[ -n "${CHATAFL_SHADOW_RATE:-}" ]]     && ABLATION_FLAGS+=" -e CHATAFL_SHADOW_RATE=${CHATAFL_SHADOW_RATE}"
  [[ -n "${CHATAFL_SALVAGE_PROBE_GATE:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_SALVAGE_PROBE_GATE=${CHATAFL_SALVAGE_PROBE_GATE}"
  [[ -n "${CHATAFL_SALVAGE_OPPORTUNITY:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_SALVAGE_OPPORTUNITY=${CHATAFL_SALVAGE_OPPORTUNITY}"
  # CSV#8 U policy / CSV#7 matched ordinary cohort / scheduler warmup cap /
  # shrinkage pseudo-count (2026-11-02)
  [[ -n "${CHATAFL_U_POLICY:-}" ]]        && ABLATION_FLAGS+=" -e CHATAFL_U_POLICY=${CHATAFL_U_POLICY}"
  [[ -n "${CHATAFL_ORDINARY_BUDGET:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_ORDINARY_BUDGET=${CHATAFL_ORDINARY_BUDGET}"
  [[ -n "${CHATAFL_ORDINARY_RATE:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_ORDINARY_RATE=${CHATAFL_ORDINARY_RATE}"
  [[ -n "${CHATAFL_ORDINARY_EDF:-}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_ORDINARY_EDF=${CHATAFL_ORDINARY_EDF}"
  [[ -n "${CHATAFL_SCHEDULER_WARMUP_MAX:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_SCHEDULER_WARMUP_MAX=${CHATAFL_SCHEDULER_WARMUP_MAX}"
  [[ -n "${CHATAFL_CAL_SHRINK_PSEUDO:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_CAL_SHRINK_PSEUDO=${CHATAFL_CAL_SHRINK_PSEUDO}"
  # CSV#20 LLM component switches + CSV#18 trigger policies (2026-11-02)
  [[ -n "${CHATAFL_NO_GRAMMAR:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_NO_GRAMMAR=${CHATAFL_NO_GRAMMAR}"
  [[ -n "${CHATAFL_NO_ENRICH:-}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_NO_ENRICH=${CHATAFL_NO_ENRICH}"
  [[ -n "${CHATAFL_NO_PLATEAU:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_NO_PLATEAU=${CHATAFL_NO_PLATEAU}"
  [[ -n "${CHATAFL_TRIGGER_POLICY:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_TRIGGER_POLICY=${CHATAFL_TRIGGER_POLICY}"

  # Target-environment switches shared by ALL fuzzer containers (fairness:
  # environment arms must apply identically to loopfuzz/chatafl/cl1/cl2/aflnet,
  # unlike the loopfuzz-only ablation flags above).
  TARGET_ENV_FLAGS=""
  [[ -n "${KAMAILIO_TCP:-}" ]]             && TARGET_ENV_FLAGS+=" -e KAMAILIO_TCP=${KAMAILIO_TCP}"
  [[ -n "${SKIP_LOOPFUZZ_REBUILD:-}" ]]    && TARGET_ENV_FLAGS+=" -e SKIP_LOOPFUZZ_REBUILD=${SKIP_LOOPFUZZ_REBUILD}"
  # Phase-2 (#13): coverage_v4 replay controls consumed by the in-container
  # cov_script wrapper. COVERAGE_V4_RESET_COMMAND_JSON must be a validated
  # per-target reset argv (JSON array); until supplied, verified replay fails
  # fast instead of guessing.
  [[ -n "${COVERAGE_V4_RESET_COMMAND_JSON:-}" ]] && TARGET_ENV_FLAGS+=" -e COVERAGE_V4_RESET_COMMAND_JSON=${COVERAGE_V4_RESET_COMMAND_JSON}"
  [[ -n "${COVERAGE_V4_MODULE:-}" ]] && TARGET_ENV_FLAGS+=" -e COVERAGE_V4_MODULE=${COVERAGE_V4_MODULE}"
  if [[ -z "$PRODUCTION_IMAGE" ]]; then
    TARGET_ENV_FLAGS+=" -e COVERAGE_V4_LOOPFUZZ_REPLAYER=/tmp/coverage-v4-aflnet-replay"
  fi

  # Only LoopFuzz writes queue-checkpoints.jsonl. Keep its fixed-execution
  # replay strict; baseline fuzzers replay their native corpus in queue-mtime
  # order and the terminal marks those coordinates unverified. No exec IDs
  # are synthesized. An explicit operator setting still overrides this policy.
  if [[ -z "${COVERAGE_V4_REQUIRE_COORDINATES:-}" ]]; then
    if [[ "$FUZZER" == loopfuzz ]]; then
      COVERAGE_V4_REQUIRE_COORDINATES=1
    else
      COVERAGE_V4_REQUIRE_COORDINATES=0
    fi
  fi
  case "$COVERAGE_V4_REQUIRE_COORDINATES" in
    0|1) ;;
    *)
      printf "[ERROR] COVERAGE_V4_REQUIRE_COORDINATES must be 0 or 1, got: %s\n" "$COVERAGE_V4_REQUIRE_COORDINATES" >&2
      exit 2
      ;;
  esac
  TARGET_ENV_FLAGS+=" -e COVERAGE_V4_REQUIRE_COORDINATES=${COVERAGE_V4_REQUIRE_COORDINATES}"
  [[ -n "${COVERAGE_V4_SAMPLED_CHECKPOINTS:-}" ]]  && TARGET_ENV_FLAGS+=" -e COVERAGE_V4_SAMPLED_CHECKPOINTS=${COVERAGE_V4_SAMPLED_CHECKPOINTS}"
  # Smoke-only replay cap.  The cov_script wrapper rejects a cap without
  # COVERAGE_V4_SMOKE=1, and coverage_v4 records capped terminals incomplete.
  [[ -n "${COVERAGE_V4_SMOKE:-}" ]]            && TARGET_ENV_FLAGS+=" -e COVERAGE_V4_SMOKE=${COVERAGE_V4_SMOKE}"
  [[ -n "${COVERAGE_V4_MAX_REPLAY_INPUTS:-}" ]] && TARGET_ENV_FLAGS+=" -e COVERAGE_V4_MAX_REPLAY_INPUTS=${COVERAGE_V4_MAX_REPLAY_INPUTS}"

  # Evidence-controller v2 (paper §五/§七): calibration arm switch and
  # two-tier admission parameters.  Absence = fuzzer defaults (arm D,
  # γ=0.995, ε=0.1, provisional budget=64, TTL=30 s).
  [[ -n "${CHATAFL_CALIBRATION:-}" ]]          && ABLATION_FLAGS+=" -e CHATAFL_CALIBRATION=${CHATAFL_CALIBRATION}"
  [[ -n "${CHATAFL_CAL_GAMMA:-}" ]]            && ABLATION_FLAGS+=" -e CHATAFL_CAL_GAMMA=${CHATAFL_CAL_GAMMA}"
  [[ -n "${CHATAFL_CAL_EPSILON:-}" ]]          && ABLATION_FLAGS+=" -e CHATAFL_CAL_EPSILON=${CHATAFL_CAL_EPSILON}"
  [[ -n "${CHATAFL_CAL_REWARD_WINDOW:-}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_CAL_REWARD_WINDOW=${CHATAFL_CAL_REWARD_WINDOW}"
  [[ -n "${CHATAFL_PROVISIONAL_BUDGET:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_PROVISIONAL_BUDGET=${CHATAFL_PROVISIONAL_BUDGET}"
  [[ -n "${CHATAFL_PROVISIONAL_TTL_MS:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_PROVISIONAL_TTL_MS=${CHATAFL_PROVISIONAL_TTL_MS}"
  [[ -n "${CHATAFL_CHURN_CAP:-}" ]]              && ABLATION_FLAGS+=" -e CHATAFL_CHURN_CAP=${CHATAFL_CHURN_CAP}"
  [[ -n "${CHATAFL_SEED_RETRY_CAP:-}" ]]          && ABLATION_FLAGS+=" -e CHATAFL_SEED_RETRY_CAP=${CHATAFL_SEED_RETRY_CAP}"
  [[ -n "${CHATAFL_CODE_RETAIN:-}" ]]            && ABLATION_FLAGS+=" -e CHATAFL_CODE_RETAIN=${CHATAFL_CODE_RETAIN}"
  [[ -n "${CHATAFL_STATE_RETAIN:-}" ]]           && ABLATION_FLAGS+=" -e CHATAFL_STATE_RETAIN=${CHATAFL_STATE_RETAIN}"
  [[ -n "${CHATAFL_PROV_PREFIX_PROTECT:-}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_PROV_PREFIX_PROTECT=${CHATAFL_PROV_PREFIX_PROTECT}"
  [[ -n "${CHATAFL_CAMPAIGN_CALL_BUDGET:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_CAMPAIGN_CALL_BUDGET=${CHATAFL_CAMPAIGN_CALL_BUDGET}"
  [[ -n "${CHATAFL_CAMPAIGN_STOP_MODE:-}" ]]     && ABLATION_FLAGS+=" -e CHATAFL_CAMPAIGN_STOP_MODE=${CHATAFL_CAMPAIGN_STOP_MODE}"
  [[ -n "${CHATAFL_CAMPAIGN_DURATION_SEC:-}" ]]  && ABLATION_FLAGS+=" -e CHATAFL_CAMPAIGN_DURATION_SEC=${CHATAFL_CAMPAIGN_DURATION_SEC}"
  [[ -n "${CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC=${CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC}"
  [[ -n "${CHATAFL_MUTATION_CALL_BUDGET:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_MUTATION_CALL_BUDGET=${CHATAFL_MUTATION_CALL_BUDGET}"
  [[ -n "${CHATAFL_REQUEST_GATE:-}" ]]          && ABLATION_FLAGS+=" -e CHATAFL_REQUEST_GATE=${CHATAFL_REQUEST_GATE}"
  [[ -n "${CHATAFL_REQUEST_GATE_WINDOW:-}" ]]   && ABLATION_FLAGS+=" -e CHATAFL_REQUEST_GATE_WINDOW=${CHATAFL_REQUEST_GATE_WINDOW}"
  [[ -n "${CHATAFL_REQUEST_GATE_YIELD_FLOOR:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_REQUEST_GATE_YIELD_FLOOR=${CHATAFL_REQUEST_GATE_YIELD_FLOOR}"
  [[ -n "${CHATAFL_PV_EARLY_STOP_DUAL:-}" ]]    && ABLATION_FLAGS+=" -e CHATAFL_PV_EARLY_STOP_DUAL=${CHATAFL_PV_EARLY_STOP_DUAL}"
  [[ -n "${CHATAFL_PV_EARLY_STOP:-}" ]]         && ABLATION_FLAGS+=" -e CHATAFL_PV_EARLY_STOP=${CHATAFL_PV_EARLY_STOP}"
  [[ -n "${CHATAFL_Q1_NO_REFLOW:-}" ]]           && ABLATION_FLAGS+=" -e CHATAFL_Q1_NO_REFLOW=${CHATAFL_Q1_NO_REFLOW}"
  [[ -n "${CHATAFL_Q1_REFLOW:-}" ]]              && ABLATION_FLAGS+=" -e CHATAFL_Q1_REFLOW=${CHATAFL_Q1_REFLOW}"
  [[ -n "${CHATAFL_Q1_DIRECT_SERVICE:-}" ]]      && ABLATION_FLAGS+=" -e CHATAFL_Q1_DIRECT_SERVICE=${CHATAFL_Q1_DIRECT_SERVICE}"
  [[ -n "${CHATAFL_TEST_FORCE_CODE_RETAIN:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_TEST_FORCE_CODE_RETAIN=${CHATAFL_TEST_FORCE_CODE_RETAIN}"
  [[ -n "${CHATAFL_NO_LLM:-}" ]]                 && ABLATION_FLAGS+=" -e CHATAFL_NO_LLM=${CHATAFL_NO_LLM}"
  [[ -n "${CHATAFL_STATE_SELECT:-}" ]]           && ABLATION_FLAGS+=" -e CHATAFL_STATE_SELECT=${CHATAFL_STATE_SELECT}"
  [[ -n "${CHATAFL_PROVISIONAL_MAX_LIVE:-}" ]] && ABLATION_FLAGS+=" -e CHATAFL_PROVISIONAL_MAX_LIVE=${CHATAFL_PROVISIONAL_MAX_LIVE}"
  [[ -n "${CHATAFL_EVENT_LOG:-}" ]]            && ABLATION_FLAGS+=" -e CHATAFL_EVENT_LOG=${CHATAFL_EVENT_LOG}"
  [[ -n "${CHATAFL_GIT_COMMIT:-}" ]]           && ABLATION_FLAGS+=" -e CHATAFL_GIT_COMMIT=${CHATAFL_GIT_COMMIT}"
  [[ -n "${CHATAFL_TARGET_NAME:-}" ]]          && ABLATION_FLAGS+=" -e CHATAFL_TARGET_NAME=${CHATAFL_TARGET_NAME}"

  TOKEN_FLAGS=""
  [[ -n "${CHATAFL_MAX_TOKENS:-}" ]]       && TOKEN_FLAGS+=" -e CHATAFL_MAX_TOKENS=${CHATAFL_MAX_TOKENS}"
  [[ -n "${CHATAFL_LLM_TIMEOUT_MS:-}" ]]   && TOKEN_FLAGS+=" -e CHATAFL_LLM_TIMEOUT_MS=${CHATAFL_LLM_TIMEOUT_MS}"
  [[ -n "${CHATAFL_LLM_BASE:-}" ]]         && TOKEN_FLAGS+=" -e CHATAFL_LLM_BASE=${CHATAFL_LLM_BASE}"
  # P0-2: pin the container image identity (image id sha256; locally built
  # images have no RepoDigest). Resolved below, right before docker run.
  _IMG_ID="$(docker inspect --format "{{.Id}}" "${DOCIMAGE}" 2>/dev/null || true)"
  [[ -n "${_IMG_ID}" ]]                       && TOKEN_FLAGS+=" -e CHATAFL_IMAGE_DIGEST=${_IMG_ID}"
  [[ -n "${CHATAFL_EPISODE_ENERGY:-}" ]]   && TOKEN_FLAGS+=" -e CHATAFL_EPISODE_ENERGY=${CHATAFL_EPISODE_ENERGY}"
  [[ "${CHATAFL_LLM_TOTAL_CALL_CAP+x}" == x ]] && TOKEN_FLAGS+=" -e CHATAFL_LLM_TOTAL_CALL_CAP=${CHATAFL_LLM_TOTAL_CALL_CAP}"
  [[ -n "${CHATAFL_TOKEN_CAP:-}" ]]          && TOKEN_FLAGS+=" -e CHATAFL_TOKEN_CAP=${CHATAFL_TOKEN_CAP}"
  [[ -n "${CHATAFL_TOP_P:-}" ]]            && TOKEN_FLAGS+=" -e CHATAFL_TOP_P=${CHATAFL_TOP_P}"
  [[ -n "${CHATAFL_TOKEN_CAP:-}" ]]        && TOKEN_FLAGS+=" -e CHATAFL_TOKEN_CAP=${CHATAFL_TOKEN_CAP}"

  # LLM network robustness (2026-09-19): per-attempt curl timeouts and the
  # startup-phase budget, so a degraded endpoint degrades gracefully instead
  # of freezing the fuzzer at "Enriching test cases from LLM...".
  LLM_NET_FLAGS=""
  [[ -n "${CHATAFL_LLM_TIMEOUT:-}" ]]          && LLM_NET_FLAGS+=" -e CHATAFL_LLM_TIMEOUT=${CHATAFL_LLM_TIMEOUT}"
  [[ -n "${CHATAFL_LLM_CONNECT_TIMEOUT:-}" ]]  && LLM_NET_FLAGS+=" -e CHATAFL_LLM_CONNECT_TIMEOUT=${CHATAFL_LLM_CONNECT_TIMEOUT}"
  [[ -n "${CHATAFL_ENRICH_TIMEOUT:-}" ]]       && LLM_NET_FLAGS+=" -e CHATAFL_ENRICH_TIMEOUT=${CHATAFL_ENRICH_TIMEOUT}"

  MOCK_FLAGS=""
  MOCK_MOUNT=""
  MOCK_SETUP=""
  MOCK_CAPTURE=""
  if [[ "$FUZZER" == "loopfuzz" && "${CHATAFL_MOCK_LLM:-0}" == "1" ]]; then
    MOCK_SOURCE="${PROJECT_ROOT}/loopfuzz/llm_mock_v5.py"
    if [[ ! -f "$MOCK_SOURCE" ]]; then
      printf "\n${LOG_TAG}: [ERROR] Mock server source not found: %s\n" "$MOCK_SOURCE" >&2
      exit 2
    fi
    MOCK_PORT="${MOCK_PORT:-8099}"
    if [[ ! "$MOCK_PORT" =~ ^[0-9]+$ ]] || (( MOCK_PORT < 1 || MOCK_PORT > 65535 )); then
      printf "\n${LOG_TAG}: [ERROR] MOCK_PORT must be an integer in [1, 65535]\n" >&2
      exit 2
    fi
    # Prompt snippets can name transport or related protocols, so prompt-text
    # inference is ambiguous. Derive the response bank from this target image.
    # The image selected by run_dev.sh is the canonical target identity for
    # the mock response profile. Accept an explicit target name only when it
    # normalizes to that same image, so a stale shell variable cannot route an
    # HTTP forked-daapd run to another HTTP target's response bank.
    _mock_target="${DOCIMAGE}"
    _mock_target="${_mock_target##*/}"
    _mock_target="${_mock_target%%:*}"
    _mock_target="${_mock_target,,}"
    if [[ -n "${CHATAFL_TARGET_NAME:-}" ]]; then
      _requested_mock_target="${CHATAFL_TARGET_NAME##*/}"
      _requested_mock_target="${_requested_mock_target%%:*}"
      _requested_mock_target="${_requested_mock_target,,}"
      if [[ "${_requested_mock_target}" != "${_mock_target}" ]]; then
        printf "\n${LOG_TAG}: [ERROR] CHATAFL_TARGET_NAME=%s conflicts with target image %s\n" \
          "${CHATAFL_TARGET_NAME}" "${DOCIMAGE}" >&2
        exit 2
      fi
    fi
    case "$_mock_target" in
      lightftp|bftpd|proftpd|pure-ftpd) _target_mock_protocol=FTP ;;
      exim) _target_mock_protocol=SMTP ;;
      live555) _target_mock_protocol=RTSP ;;
      kamailio) _target_mock_protocol=SIP ;;
      forked-daapd) _target_mock_protocol=HTTP ;;
      lighttpd1) _target_mock_protocol=HTTP ;;
      *)
        printf "\n${LOG_TAG}: [ERROR] cannot map mock protocol for target image %s\n" "${DOCIMAGE}" >&2
        exit 2
        ;;
    esac
    if [[ -n "${MOCK_PROTOCOL:-}" ]]; then
      case "${MOCK_PROTOCOL}" in FTP|SMTP|RTSP|SIP|DAAP|HTTP) ;; *)
        printf "\n${LOG_TAG}: [ERROR] invalid MOCK_PROTOCOL=%s\n" "${MOCK_PROTOCOL}" >&2
        exit 2
        ;;
      esac
      if [[ "${MOCK_PROTOCOL}" != "${_target_mock_protocol}" ]]; then
        printf "\n${LOG_TAG}: [ERROR] MOCK_PROTOCOL=%s conflicts with target %s (expected %s)\n" \
          "${MOCK_PROTOCOL}" "${_mock_target}" "${_target_mock_protocol}" >&2
        exit 2
      fi
    fi
    _mock_protocol="${_target_mock_protocol}"
    # CHATAFL_NO_LLM must NOT be forced here: a nollm8 arm exports =1 and a
    # later duplicate -e flag would silently clobber it (reproduced
    # 2026-11-02: mock's hardcoded =0 left 195 live calls in nollm8).
    MOCK_FLAGS=" -e CHATAFL_MOCK_LLM=1 -e CHATAFL_NO_LLM=${CHATAFL_NO_LLM:-0} -e MOCK_PORT=${MOCK_PORT} -e MOCK_PROTOCOL=${_mock_protocol} -e MOCK_TARGET=${_mock_target} -e MOCK_LATENCY=${MOCK_LATENCY:-1} -e MOCK_ERROR_RATE=${MOCK_ERROR_RATE:-1.5} -e MOCK_SEED=${MOCK_SEED:-20261102} -e CHATAFL_LLM_BASE=http://127.0.0.1:${MOCK_PORT}/v1/chat/completions"
    printf "\n${LOG_TAG}: [MOCK] protocol pinned to %s for target %s\n" "${_mock_protocol}" "${_mock_target}"
    [[ -n "${MOCK_MODEL:-}" ]] && MOCK_FLAGS+=" -e MOCK_MODEL=${MOCK_MODEL}"
    [[ -n "${CHATAFL_MOCK_MIX:-}" ]] && MOCK_FLAGS+=" -e CHATAFL_MOCK_MIX=${CHATAFL_MOCK_MIX}"
    if [[ ! -s "${SCRIPT_DIR}/finalize_mock_archive.py" || ! -f "${SCRIPT_DIR}/finalize_mock_archive.py" ]]; then
      echo "[ERROR] execution snapshot is missing finalize_mock_archive.py" >&2
      exit 2
    fi
    MOCK_MOUNT="-v ${MOCK_SOURCE}:/tmp/llm_mock_v5.py:ro --mount type=bind,src=${SCRIPT_DIR}/finalize_mock_archive.py,dst=/tmp/finalize_mock_archive.py,readonly"
    # Each Docker network namespace gets its own loopback listener and can
    # therefore use the same port without host publication or cross-arm traffic.
    MOCK_SETUP="python3 /tmp/llm_mock_v5.py > /tmp/loopfuzz_mock.log 2>&1 & MOCK_PID=\$!; \
        MOCK_READY=0; for MOCK_TRY in \$(seq 1 60); do \
          if python3 -c 'import urllib.request; urllib.request.urlopen(\"http://127.0.0.1:${MOCK_PORT}/healthz\", timeout=1)' >/dev/null 2>&1; then MOCK_READY=1; break; fi; \
          sleep 0.5; \
        done; \
        if [ \$MOCK_READY -ne 1 ]; then echo '[MOCK] health check failed'; cat /tmp/loopfuzz_mock.log; exit 125; fi; \
        gcc -O1 -g -ffunction-sections -fdata-sections -Wno-unused-result -I /tmp/loopfuzz-src /tmp/loopfuzz-src/chat-llm.c /tmp/loopfuzz-src/llm_preflight.c -o /tmp/loopfuzz-llm-preflight -Wl,--gc-sections -lcurl -ljson-c -lpcre2-8 -lpthread -lm && /tmp/loopfuzz-llm-preflight || exit 125;"
    MOCK_CAPTURE="MOCK_FINALIZE_RC=0; \
        python3 -c 'import urllib.request; data=urllib.request.urlopen(\"http://127.0.0.1:${MOCK_PORT}/__mock__/stats\", timeout=3).read(); open(\"/tmp/loopfuzz_mock_stats.json\", \"wb\").write(data)' && \
        python3 /tmp/finalize_mock_archive.py '${WORKDIR}' '${OUTDIR}' /tmp/loopfuzz_mock_stats.json || MOCK_FINALIZE_RC=125; \
        if [ \$R -eq 0 ] && [ \$MOCK_FINALIZE_RC -ne 0 ]; then R=\$MOCK_FINALIZE_RC; fi; \
        kill \$MOCK_PID 2>/dev/null || true; wait \$MOCK_PID 2>/dev/null || true;"
  fi

  # Attack-channel flags (Stage 1-4, 2026-08-21): forward the CHATAFL_ATTACK_*
  # gates into the container when the operator exports them.  All default OFF
  # in the fuzzer, so absence here is the default path.
  ATTACK_FLAGS=""
  [[ -n "${CHATAFL_ATTACK_ORACLE:-}" ]]    && ATTACK_FLAGS+=" -e CHATAFL_ATTACK_ORACLE=${CHATAFL_ATTACK_ORACLE}"
  [[ -n "${CHATAFL_ATTACK_SEEDS:-}" ]]     && ATTACK_FLAGS+=" -e CHATAFL_ATTACK_SEEDS=${CHATAFL_ATTACK_SEEDS}"
  [[ -n "${CHATAFL_ATTACK_SEED_MAX:-}" ]]  && ATTACK_FLAGS+=" -e CHATAFL_ATTACK_SEED_MAX=${CHATAFL_ATTACK_SEED_MAX}"
  [[ -n "${CHATAFL_ATTACK_PROMPT:-}" ]]    && ATTACK_FLAGS+=" -e CHATAFL_ATTACK_PROMPT=${CHATAFL_ATTACK_PROMPT}"

  # E1/E2a (2026-08-25): oracle-evidence drain + hang evidence sidecar.
  # Forwarded on the same docker run line via ${ATTACK_FLAGS} below.
  [[ -n "${CHATAFL_ORACLE_DRAIN_MS:-}" ]] && ATTACK_FLAGS+=" -e CHATAFL_ORACLE_DRAIN_MS=${CHATAFL_ORACLE_DRAIN_MS}"
  [[ -n "${CHATAFL_ORACLE_DRAIN_SENSITIVE_ONLY:-}" ]] && ATTACK_FLAGS+=" -e CHATAFL_ORACLE_DRAIN_SENSITIVE_ONLY=${CHATAFL_ORACLE_DRAIN_SENSITIVE_ONLY}"
  [[ -n "${CHATAFL_HANG_EVIDENCE:-}" ]]   && ATTACK_FLAGS+=" -e CHATAFL_HANG_EVIDENCE=${CHATAFL_HANG_EVIDENCE}"

  # P0-1/P0-2 (2026-08-25, exploration side): deep-state sequence seeds +
  # havoc payload guard.  Both default ON in the fuzzer; forwarding the
  # explicit =0 forms lets A/B arms disable them without code changes.
  [[ -n "${CHATAFL_DEEP_STATE_EXPLORE:-}" ]] && ATTACK_FLAGS+=" -e CHATAFL_DEEP_STATE_EXPLORE=${CHATAFL_DEEP_STATE_EXPLORE}"
  [[ -n "${CHATAFL_DEEP_STATE_SEED_MAX:-}" ]] && ATTACK_FLAGS+=" -e CHATAFL_DEEP_STATE_SEED_MAX=${CHATAFL_DEEP_STATE_SEED_MAX}"
  [[ -n "${CHATAFL_PAYLOAD_GUARD:-}" ]] && ATTACK_FLAGS+=" -e CHATAFL_PAYLOAD_GUARD=${CHATAFL_PAYLOAD_GUARD}"

  # De-injection (2026-10-10): unified knowledge level — the single
  # control surface for all CVE-knowledge channels (see
  # LoopFuzz/knowledge-level.h).  Forward it so paper arms can pin
  # CHATAFL_KNOWLEDGE_LEVEL=1 (main) or =3 (L3 leakage upper bound,
  # needs an L3=1 build); absence = level 0 (all channels off).
  [[ -n "${CHATAFL_KNOWLEDGE_LEVEL:-}" ]] && ATTACK_FLAGS+=" -e CHATAFL_KNOWLEDGE_LEVEL=${CHATAFL_KNOWLEDGE_LEVEL}"

  # Per-container MQTT broker list: local broker + stable reference + multi-broker fleet
  MQTT_FLAGS=""
  if [[ -n "${MQTT_STABLE_ALIAS:-}" ]] && [[ -n "$MQTT_AUTO_NETWORK" ]]; then
    _brokers="tcp://127.0.0.1/1883,mosquitto@tcp://${MQTT_STABLE_ALIAS}/1883"
    # B3: Append multi-broker fleet endpoints when available
    if [[ -n "${MQTT_MULTI_ALIAS:-}" ]]; then
      _brokers="${_brokers},mosquitto@tcp://${MQTT_MULTI_ALIAS}/1883"
      _brokers="${_brokers},mosquitto-b@tcp://${MQTT_MULTI_ALIAS}/1884"
    fi
    # P0: Append heterogeneous broker endpoints
    if [[ -n "${HETERO_BROKER_SPECS:-}" ]]; then
      _brokers="${_brokers}${HETERO_BROKER_SPECS}"
    fi
    MQTT_FLAGS=" -e CHATAFL_MQTT_BROKERS=${_brokers}"
  elif [[ -n "${CHATAFL_MQTT_BROKERS:-}" ]]; then
    MQTT_FLAGS=" -e CHATAFL_MQTT_BROKERS=${CHATAFL_MQTT_BROKERS}"
  fi

  # Enable Grammar Hypothesis system only for loopfuzz
  if [[ -n "$PRODUCTION_IMAGE" ]]; then
    id=$(docker run --cpus=1 --memory="${FUZZER_MEMORY_CAP}" --memory-swap="${FUZZER_MEMORY_CAP}" \
      --name "${DOCIMAGE}-${FUZZER}-run${i}-${RUN_TS}" ${DIAG_PTRACE_FLAGS} \
      -e KEY="${KEY}" -e LLM_MODEL="${LLM_MODEL:-codex-auto-review}" \
      -e CHATAFL_TARGET_NAME="${DOCIMAGE}" -e INPUTS="${STATEAFL_INPUTS:-}" \
      -e CHATAFL_HYPOTHESIS="${CHATAFL_HYPOTHESIS:-1}" \
      ${ABLATION_FLAGS} ${TARGET_ENV_FLAGS} ${TOKEN_FLAGS} ${LLM_NET_FLAGS} \
      ${ATTACK_FLAGS} ${MQTT_FLAGS} ${MQTT_RUN_FLAGS} \
      -d --init "$PRODUCTION_IMAGE" /bin/bash -c \
      "sed -i 's/timeout -k 30s/timeout -k ${ABLATION_KILL_GRACE_SEC}s/g' ${WORKDIR}/run && cd ${WORKDIR} && run ${FUZZER} ${OUTDIR} '${OPTIONS}' ${TIMEOUT} ${SKIPCOUNT}")
  elif [[ "$FUZZER" == "loopfuzz" ]]; then
    # Volume挂载本地代码并在容器内重新编译
	    # --memory: 6g (6 groups × 6g + 6 × 0.25g brokers + 2g overhead ≈ 39.5 GB, safe with 44 GB host)
    # NOTE: 消融并行运行时6组×hetero broker fleet会引发kernel OOM，
    # NOTE(kill-grace): 镜像内 run 脚本用 `timeout -k 30s`。战役到期发
    # SIGTERM 时，若 afl-fuzz 正阻塞在一次在途 LLM 调用上（上限
    # CHATAFL_LLM_TIMEOUT_MS=300s），30s 宽限不够 → SIGKILL=137（曾被
    # 误标 oom_killed；20261031 批 2/18 即此机制：死亡时刻宿主内存 77%
    # 可用、无内核 OOM 记录、exit 恰在 132min 到期点）。下方 sed 默认把
    # 容器内 run 的宽限期提到 360s（≥ LLM 超时 + 余量）；快速 smoke 可用
    # ABLATION_KILL_GRACE_SEC 缩短；run_summary.py 复核 137 时须配
    # --timeout-min 区分 timeout_kill 与真 oom。
    id=$(docker run --cpus=1 --memory="${FUZZER_MEMORY_CAP}" --memory-swap="${FUZZER_MEMORY_CAP}" \
      --name "${DOCIMAGE}-${FUZZER}-run${i}-${RUN_TS}" \
      ${DIAG_PTRACE_FLAGS} \
      -e KEY="${KEY}" \
      -e LLM_MODEL="${LLM_MODEL:-codex-auto-review}" \
      -e CHATAFL_HYPOTHESIS=1 \
      -e CHATAFL_TARGET_NAME="${DOCIMAGE}" \
      -e CHATAFL_LOOPFUZZ_SOURCE_SHA256=runner-computed \
      ${ABLATION_FLAGS} \
      ${MOCK_FLAGS} \
      ${TARGET_ENV_FLAGS} \
      ${TOKEN_FLAGS} \
      ${LLM_NET_FLAGS} \
      ${ATTACK_FLAGS} \
      ${MQTT_FLAGS} \
      ${MQTT_RUN_FLAGS} \
      -v "${PROJECT_ROOT}/LoopFuzz:/tmp/loopfuzz-src:ro" \
      ${MOCK_MOUNT} \
      ${SUBJECT_MOUNT} \
      -d -it $DOCIMAGE /bin/bash -c "\
        ${SUBJECT_COPY}\
        ${MOCK_SETUP}\
        echo '[DEV] Copying and compiling updated code...' && \
        if [ "\${SKIP_LOOPFUZZ_REBUILD:-0}" = "1" ]; then \
          echo '[DEV] SKIP_LOOPFUZZ_REBUILD=1: using image-embedded binary; source fingerprint is unavailable'; \
          export CHATAFL_LOOPFUZZ_SOURCE_SHA256=unrecorded; \
        else \
          CHATAFL_LOOPFUZZ_SOURCE_SHA256=\$(find /tmp/loopfuzz-src -maxdepth 1 -type f \\( -name '*.c' -o -name '*.h' -o -name Makefile \\) -printf '%f\\n' | LC_ALL=C sort | while IFS= read -r f; do sha256sum "/tmp/loopfuzz-src/\$f"; done | sha256sum | awk '{print \$1}'); \
          export CHATAFL_LOOPFUZZ_SOURCE_SHA256; \
          if [ ! -d /home/ubuntu/loopfuzz ]; then cp -a /tmp/loopfuzz-src /home/ubuntu/loopfuzz; else cp -f /tmp/loopfuzz-src/*.c /tmp/loopfuzz-src/*.h /tmp/loopfuzz-src/Makefile /home/ubuntu/loopfuzz/; fi && \
          cd /home/ubuntu/loopfuzz && make clean && make -j\$(nproc); \
        fi && \
        echo '[DEV] Compilation complete, MD5: '\$(md5sum grammar-hypothesis.c | cut -d' ' -f1) && \
        sed -i 's/timeout -k 30s/timeout -k ${ABLATION_KILL_GRACE_SEC}s/g' ${WORKDIR}/run && \
        cd ${WORKDIR} && run ${FUZZER} ${OUTDIR} '${OPTIONS}' ${TIMEOUT} ${SKIPCOUNT}; R=\$?; ${MOCK_CAPTURE} exit \$R")
  elif [[ "$FUZZER" == "chatafl" ]]; then
    id=$(docker run --cpus=1 --memory="${FUZZER_MEMORY_CAP}" --memory-swap="${FUZZER_MEMORY_CAP}" \
      --name "${DOCIMAGE}-${FUZZER}-run${i}-${RUN_TS}" \
      ${DIAG_PTRACE_FLAGS} \
      -e KEY="${KEY}" \
      -e LLM_MODEL="${LLM_MODEL:-codex-auto-review}" \
      ${TARGET_ENV_FLAGS} \
      ${TOKEN_FLAGS} \
      ${LLM_NET_FLAGS} \
      ${MQTT_FLAGS} \
      ${MQTT_RUN_FLAGS} \
      -v "${PROJECT_ROOT}/ChatAFL:/tmp/chatafl-src:ro" \
      ${SUBJECT_MOUNT} \
      -d -it $DOCIMAGE /bin/bash -c "\
        ${SUBJECT_COPY}\
        cp -f /tmp/chatafl-src/*.c /tmp/chatafl-src/*.h /home/ubuntu/chatafl/ && \
        cd /home/ubuntu/chatafl && make clean && make -j\$(nproc) && \
        sed -i 's/timeout -k 30s/timeout -k ${ABLATION_KILL_GRACE_SEC}s/g' ${WORKDIR}/run && \
        cd ${WORKDIR} && run ${FUZZER} ${OUTDIR} '${OPTIONS}' ${TIMEOUT} ${SKIPCOUNT}; R=\$?; exit \$R")
  elif [[ "$FUZZER" == "chatafl-cl1" ]]; then
    id=$(docker run --cpus=1 --memory="${FUZZER_MEMORY_CAP}" --memory-swap="${FUZZER_MEMORY_CAP}" \
      --name "${DOCIMAGE}-${FUZZER}-run${i}-${RUN_TS}" \
      ${DIAG_PTRACE_FLAGS} \
      -e KEY="${KEY}" \
      -e LLM_MODEL="${LLM_MODEL:-codex-auto-review}" \
      ${TARGET_ENV_FLAGS} \
      ${MQTT_FLAGS} \
      ${MQTT_RUN_FLAGS} \
      ${LLM_NET_FLAGS} \
      -v "${PROJECT_ROOT}/ChatAFL-CL1:/tmp/chatafl-cl1-src:ro" \
      ${SUBJECT_MOUNT} \
      -d -it $DOCIMAGE /bin/bash -c "\
        ${SUBJECT_COPY}\
        cp -f /tmp/chatafl-cl1-src/*.c /tmp/chatafl-cl1-src/*.h /home/ubuntu/chatafl-cl1/ && \
        cd /home/ubuntu/chatafl-cl1 && make clean && make -j\$(nproc) && \
        sed -i 's/timeout -k 30s/timeout -k ${ABLATION_KILL_GRACE_SEC}s/g' ${WORKDIR}/run && \
        cd ${WORKDIR} && run ${FUZZER} ${OUTDIR} '${OPTIONS}' ${TIMEOUT} ${SKIPCOUNT}; R=\$?; exit \$R")
  elif [[ "$FUZZER" == "chatafl-cl2" ]]; then
    id=$(docker run --cpus=1 --memory="${FUZZER_MEMORY_CAP}" --memory-swap="${FUZZER_MEMORY_CAP}" \
      --name "${DOCIMAGE}-${FUZZER}-run${i}-${RUN_TS}" \
      ${DIAG_PTRACE_FLAGS} \
      -e KEY="${KEY}" \
      -e LLM_MODEL="${LLM_MODEL:-codex-auto-review}" \
      ${TARGET_ENV_FLAGS} \
      ${MQTT_FLAGS} \
      ${MQTT_RUN_FLAGS} \
      ${LLM_NET_FLAGS} \
      -v "${PROJECT_ROOT}/ChatAFL-CL2:/tmp/chatafl-cl2-src:ro" \
      ${SUBJECT_MOUNT} \
      -d -it $DOCIMAGE /bin/bash -c "\
        ${SUBJECT_COPY}\
        cp -f /tmp/chatafl-cl2-src/*.c /tmp/chatafl-cl2-src/*.h /home/ubuntu/chatafl-cl2/ && \
        cd /home/ubuntu/chatafl-cl2 && make clean && make -j\$(nproc) && \
        sed -i 's/timeout -k 30s/timeout -k ${ABLATION_KILL_GRACE_SEC}s/g' ${WORKDIR}/run && \
        cd ${WORKDIR} && run ${FUZZER} ${OUTDIR} '${OPTIONS}' ${TIMEOUT} ${SKIPCOUNT}; R=\$?; exit \$R")
  elif [[ "$FUZZER" == "stateafl" ]]; then
    # StateAFL：独立镜像（目标用其 afl-clang-fast 编译）+ 源码挂载重编译，无 LLM。
    # 启动命令格式与 loopfuzz 分支完全一致（cd ${WORKDIR} && run ...）。
    id=$(docker run --cpus=1 --memory="${FUZZER_MEMORY_CAP}" --memory-swap="${FUZZER_MEMORY_CAP}" \
      --name "${DOCIMAGE}-${FUZZER}-run${i}-${RUN_TS}" \
      ${DIAG_PTRACE_FLAGS} \
      -e INPUTS="${STATEAFL_INPUTS:-}" \
      ${TARGET_ENV_FLAGS} \
      ${MQTT_RUN_FLAGS} \
      -v "${PROJECT_ROOT}/stateafl:/tmp/stateafl-src:ro" \
      ${SUBJECT_MOUNT} \
      -d -it "$STATEAFL_IMAGE" /bin/bash -c "\
        ${SUBJECT_COPY}\
        echo '[DEV] Copying and compiling updated stateafl code...' && \
        if [ ! -d /home/ubuntu/stateafl ]; then cp -a /tmp/stateafl-src /home/ubuntu/stateafl; fi && \
        cp -f /tmp/stateafl-src/*.c /tmp/stateafl-src/*.h /tmp/stateafl-src/Makefile /home/ubuntu/stateafl/ 2>/dev/null || true && \
        cd /home/ubuntu/stateafl && make clean && make -j\$(nproc) && \
        # stateafl 的 afl-fuzz 在战役结束时偶发 139 退出(已知不稳定,见 2fe412778),
        # 保留 139→0 掩码;其余 fuzzer 的 139 是真实段错误,必须让 POSTRUN 看到。
        sed -i 's/timeout -k 30s/timeout -k ${ABLATION_KILL_GRACE_SEC}s/g' ${WORKDIR}/run && \
        cd ${WORKDIR} && run ${FUZZER} ${OUTDIR} '${OPTIONS}' ${TIMEOUT} ${SKIPCOUNT}; R=\$?; [ \$R -eq 139 ] && R=0; exit \$R")
  else
    # Paired-experiment seed injection (2026-11-07): LOOPFUZZ_SEEDS_DIR mounts
    # a host seed dir read-only and INPUTS overrides run.sh's -i corpus.
    PAIR_SEED_FLAGS=""
    if [[ "$FUZZER" == "loopfuzz" && -n "${LOOPFUZZ_SEEDS_DIR:-}" ]]; then
      PAIR_SEED_FLAGS=" -v ${LOOPFUZZ_SEEDS_DIR}:/tmp/pair-seeds:ro -e INPUTS=/tmp/pair-seeds"
    fi
    id=$(docker run --cpus=1 --memory="${FUZZER_MEMORY_CAP}" --memory-swap="${FUZZER_MEMORY_CAP}" --name "${DOCIMAGE}-${FUZZER}-run${i}-${RUN_TS}" ${DIAG_PTRACE_FLAGS} -e KEY="${KEY}" ${TARGET_ENV_FLAGS} ${TOKEN_FLAGS} ${LLM_NET_FLAGS} ${MQTT_FLAGS} ${MQTT_RUN_FLAGS} ${SUBJECT_MOUNT}${PAIR_SEED_FLAGS} -d -it $DOCIMAGE /bin/bash -c "${SUBJECT_COPY}sed -i 's/timeout -k 30s/timeout -k ${ABLATION_KILL_GRACE_SEC}s/g' ${WORKDIR}/run && \
        cd ${WORKDIR} && run ${FUZZER} ${OUTDIR} '${OPTIONS}' ${TIMEOUT} ${SKIPCOUNT}; R=\$?; exit \$R")
  fi
  require_container_id "$id" "fuzz container run #${i}"
  cids+=("$id")
  archive_names+=("$archive_name")
  append_result_manifest "$i" "$id" "$container_name"
  write_sample_status "$archive_name" \
    "container_id=${id}" \
    "status=running" \
    "reason=" \
    "started_at=$(date -Iseconds)"
  launch_watchdog "$id" "$archive_name"
  sleep 5
done

dlist="" #docker list
short_dlist=""
for id in ${cids[@]}; do
  dlist+=" ${id}"
  short_dlist+=" $(short_container_id "$id")"
done

#wait until all these dockers are stopped
printf "\n${LOG_TAG}: Fuzzing in progress ..."
printf "\n${LOG_TAG}: Waiting for the following containers to stop:${short_dlist}"
for id in ${cids[@]}; do
  printf "\n${LOG_TAG}: You can check logs by: docker logs -f %s" "$(short_container_id "$id")"
done
printf "\n${LOG_TAG}: You can stop all containers by: docker stop%s\n" "${short_dlist}"
if [ -n "${dlist}" ]; then
  docker wait ${dlist} > /dev/null
fi
wait
RUN_COMPLETED=1
mark_completed_samples
cleanup_watchdogs

if [[ "$FUZZER" == "loopfuzz" && "${CHATAFL_MOCK_LLM:-0}" == "1" ]]; then
  # Flat layout (2026-11-09): mock stats files sit at the result-root level
  # with the SAME run numbering as the tarballs — no mock_metrics/ subdir, so
  # mock and real-gateway result directories share an identical structure
  # (mock just has a few extra flat .mock-stats.json files).
  for run_index in "${!cids[@]}"; do
    id="${cids[$run_index]}"
    metric_path="${SAVETO}/${OUTDIR}_$((run_index + 1)).mock-stats.json"
    if docker cp "${id}:/tmp/loopfuzz_mock_stats.json" "$metric_path" >/dev/null 2>&1; then
      printf "\n${LOG_TAG}: [MOCK] metrics saved: %s\n" "$metric_path"
    else
      printf "\n${LOG_TAG}: [WARN] Mock metrics missing for run %d (container %s)\n" "$((run_index + 1))" "${id:0:12}"
    fi
  done
fi

collect_results_with_recovery
# Reconcile exit status with the collected archive after recovery.  This is
# deliberately after collection so exit 137/incomplete tarballs cannot remain
# labelled as completed.
finalize_sample_status
generate_run_summary "${SAVETO}"

# Retain fuzz containers (stopped) for post-mortem; opt-in removal.
for id in "${cids[@]}"; do
  keep_or_clean_container "$id"
done
print_kept_containers

# Now clean up MQTT infra (stable broker, hetero brokers, network)
cleanup_mqtt_resources

# Final safety net: if the network somehow survived, force-remove it
if [[ -n "${MQTT_AUTO_NETWORK:-}" ]] && docker network inspect "$MQTT_AUTO_NETWORK" >/dev/null 2>&1; then
  printf "${LOG_TAG}: [CLEANUP] Force-removing residual network %s\n" "$MQTT_AUTO_NETWORK"
  docker network rm "$MQTT_AUTO_NETWORK" >/dev/null 2>&1 || true
fi

printf "\n${LOG_TAG}: I am done!\n"
RUN_EXIT_STATUS=0
for archive_name in "${archive_names[@]}"; do
  if [[ "$(read_sample_status_value "$archive_name" status)" != "completed" ]]; then
    RUN_EXIT_STATUS=1
  fi
done
if [[ "$COLLECTION_STATUS" -ne 0 ]]; then
  RUN_EXIT_STATUS=1
fi
trap - EXIT INT TERM
exit "$RUN_EXIT_STATUS"
