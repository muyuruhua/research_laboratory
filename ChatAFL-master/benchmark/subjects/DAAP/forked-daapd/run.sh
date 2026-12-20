#!/bin/bash

FUZZER=$1     #fuzzer name (e.g., aflnet) -- this name must match the name of the fuzzer folder inside the Docker container
OUTDIR=$2     #name of the output folder
OPTIONS=$3    #all configured options -- to make it flexible, we only fix some options (e.g., -i, -o, -N) in this script
TIMEOUT=$4    #time for fuzzing
SKIPCOUNT=$5  #used for calculating cov over time. e.g., SKIPCOUNT=5 means we run gcovr after every 5 test cases

# forked-daapd exposes DAAP endpoints over an HTTP/1.x server.  ``DAAP`` is
# the benchmark directory/feature name, not an AFLNet parser name.  Enforce
# the wire parser at the target boundary as well as in the host launcher so a
# direct invocation cannot silently produce DAAP-misattributed archives.
_wire_protocol=""
read -r -a _option_tokens <<< "$OPTIONS"
for ((_i = 0; _i < ${#_option_tokens[@]}; _i++)); do
  case "${_option_tokens[$_i]}" in
    -P)
      if ((_i + 1 < ${#_option_tokens[@]})); then
        _wire_protocol="${_option_tokens[$((_i + 1))]}"
      fi
      break
      ;;
    -P*)
      _wire_protocol="${_option_tokens[$_i]#-P}"
      break
      ;;
  esac
done
if [[ "$_wire_protocol" != "HTTP" ]]; then
  echo "[ERROR] forked-daapd requires AFLNet wire protocol '-P HTTP' (got '${_wire_protocol:-missing}')" >&2
  exit 2
fi

strstr() {
  [ "${1#*$2*}" = "$1" ] && return 1
  return 0
}

POSTPROCESS_STATUS=0
record_postprocess_failure() {
  local step="$1" rc="$2"
  if [ "$rc" -ne 0 ]; then
    echo "[ERROR] ${step} failed (exit ${rc})" >&2
    [ "$POSTPROCESS_STATUS" -ne 0 ] || POSTPROCESS_STATUS=$rc
  fi
}

validate_loopfuzz_terminal() {
  [ "$FUZZER" = "loopfuzz" ] || return 0
  local output_dir="$1" terminal="" candidate count=0
  for candidate in "$output_dir/cov_over_time.csv.v4/terminal.json" \
                   "$output_dir/cov_over_time.csv.v5/terminal.json"; do
    if [ -e "$candidate" ]; then
      terminal="$candidate"
      count=$((count + 1))
    fi
  done
  [ "$count" -eq 1 ] && [ -s "$terminal" ] || {
    echo "[ERROR] expected exactly one non-empty LoopFuzz v4/v5 terminal under: $output_dir" >&2
    return 1
  }
  python3 -c 'import json,sys; p=sys.argv[1]; v=5 if "/cov_over_time.csv.v5/" in p else 4; s="loopfuzz-coverage-v5-sampled-checkpoints" if v == 5 else "loopfuzz-coverage-v4"; t=json.load(open(p)); sys.exit(0 if isinstance(t,dict) and t.get("schema_version")==s and t.get("coverage_complete") is True and t.get("acceptance")=="complete" else 1)' "$terminal" || {
    echo "[ERROR] LoopFuzz terminal is incomplete: $terminal" >&2
    return 1
  }
}

loopfuzz_retry_delay() {
  local status="$1" restarts="$2"
  case "$status" in
    0|137|143) return 1 ;;
    70)
      echo "[ERROR] LoopFuzz scheduler integrity failed (exit 70); stopping without retry" >&2
      return 1
      ;;
  esac
  if [ "$restarts" -ge 3 ]; then
    echo "[ERROR] LoopFuzz exited ${status}; retry limit (3) reached" >&2
    return 1
  fi
  LOOPFUZZ_RETRY_DELAY=$((2 << restarts))
  echo "[WARN] LoopFuzz exited ${status}; retry $((restarts + 1))/3 in ${LOOPFUZZ_RETRY_DELAY}s" >&2
  return 0
}

loopfuzz_has_resume_seed() {
  local source="$1/queue" seed
  # AFL prefers a non-empty _resume over queue when rename(queue, _resume) fails.
  if [ -d "$1/_resume" ] && [ ! -L "$1/_resume" ] &&
     [ -n "$(find "$1/_resume" -mindepth 1 -maxdepth 1 -print -quit)" ]; then
    source="$1/_resume"
  fi
  for seed in "$source"/id:*; do
    [ -f "$seed" ] && [ -s "$seed" ] && [ ! -L "$seed" ] && return 0
  done
  return 1
}

loopfuzz_seed_dir_has_file() {
  local seed
  for seed in "$1"/id:*; do
    [ -f "$seed" ] && [ -s "$seed" ] && [ ! -L "$seed" ] && return 0
  done
  return 1
}

loopfuzz_prepare_retry() {
  local output_dir="$1" backup_dir
  if { [ -e "$output_dir/_resume" ] || [ -L "$output_dir/_resume" ]; } &&
     { [ -L "$output_dir/_resume" ] || [ ! -d "$output_dir/_resume" ] ||
       ! loopfuzz_seed_dir_has_file "$output_dir/_resume"; } &&
     loopfuzz_seed_dir_has_file "$output_dir/queue"; then
    backup_dir="$(mktemp -d "${output_dir}.stale-resume.XXXXXX")" || return 1
    if ! mv -- "$output_dir/_resume" "$backup_dir/_resume"; then
      rmdir "$backup_dir" 2>/dev/null || true
      return 1
    fi
    echo "[WARN] preserved seedless _resume at $backup_dir; resuming queue" >&2
  fi
  if loopfuzz_has_resume_seed "$output_dir"; then
    LOOPFUZZ_SEED_ARG="-i-"
    return 0
  fi
  if [ -e "$output_dir" ] || [ -L "$output_dir" ]; then
    backup_dir="$(mktemp -d "${output_dir}.unresumable.XXXXXX")" || return 1
    if ! mv -- "$output_dir" "$backup_dir/output"; then
      rmdir "$backup_dir" 2>/dev/null || true
      return 1
    fi
    echo "[WARN] preserved seedless output at $backup_dir; restarting from inputs" >&2
  fi
  LOOPFUZZ_SEED_ARG="-i ${INPUTS}"
}

loopfuzz_attach_retry_backups() {
  local output_dir="$1" backup archive_dir="${1}/retry_backups"
  for backup in "${output_dir}".stale-resume.* "${output_dir}".unresumable.*; do
    [ -e "$backup" ] || [ -L "$backup" ] || continue
    if [ ! -d "$backup" ] || [ -L "$backup" ] ||
       [ -n "$(find "$backup" -type l -print -quit)" ]; then
      echo "[ERROR] retry backup cannot be archived safely: $backup" >&2
      return 1
    fi
    if [ ! -d "$output_dir" ] || [ -L "$output_dir" ] || [ -L "$archive_dir" ]; then
      echo "[ERROR] invalid retry archive destination: $archive_dir" >&2
      return 1
    fi
    mkdir -p "$archive_dir" || return 1
    [ ! -e "$archive_dir/${backup##*/}" ] || return 1
    mv -T -- "$backup" "$archive_dir/${backup##*/}" || return 1
  done
}

validate_loopfuzz_llm_cap() {
  [ "$FUZZER" = "loopfuzz" ] || return 0
  if [ "${CHATAFL_LLM_TOTAL_CALL_CAP+x}" != x ]; then
    if [ "${CHATAFL_MOCK_LLM:-0}" = 1 ] || [ "${CHATAFL_NO_LLM:-0}" = 1 ]; then
      return 0
    fi
    echo "[ERROR] live DAAP LoopFuzz requires CHATAFL_LLM_TOTAL_CALL_CAP" >&2
    return 2
  fi
  [[ "$CHATAFL_LLM_TOTAL_CALL_CAP" =~ ^[1-9][0-9]*$ ]] || {
    echo "[ERROR] CHATAFL_LLM_TOTAL_CALL_CAP must be a positive integer" >&2
    return 2
  }
}

loopfuzz_stop_grace_seconds() {
  local timeout_ms="${CHATAFL_LLM_TIMEOUT_MS:-120000}"
  if [[ ! "$timeout_ms" =~ ^[0-9]{1,6}$ ]]; then
    timeout_ms=120000
  else
    timeout_ms=$((10#$timeout_ms))
    if (( timeout_ms < 10000 || timeout_ms > 900000 )); then
      timeout_ms=120000
    fi
  fi
  printf '%s\n' "$(((timeout_ms + 999) / 1000 + 60))"
}

FUZZER_DIR="$FUZZER"
if [ "$FUZZER" = "loopfuzz" ]; then
  FUZZER_DIR="loopfuzz"
fi

#Network deamons needed by forked-daapd
sudo /etc/init.d/dbus start
sudo /etc/init.d/avahi-daemon start

sudo /etc/init.d/dbus status
if [ $? -ne 0 ]
then
  echo "Unable to run DBUS"
  exit 1
fi

sudo /etc/init.d/avahi-daemon status
if [ $? -ne 0 ]
then
  echo "Unable to run AVAHI daemon"
  exit 1
fi

#Commands for afl-based fuzzers (e.g., aflnet, aflnwe)
if strstr "$FUZZER" "afl" || strstr "$FUZZER" "llm" || [ "$FUZZER" = "loopfuzz" ]; then

  # Run fuzzer-specific commands (if any)
  if [ -e ${WORKDIR}/run-${FUZZER} ]; then
    source ${WORKDIR}/run-${FUZZER}
  fi

  TARGET_DIR=${TARGET_DIR:-"forked-daapd"}
  INPUTS=${INPUTS:-${WORKDIR}"/in-daap"}

  # StateAFL arm: forked-daapd's socket I/O happens inside libevent (not
  # instrumented by StateAFL's LLVM pass), so no protocol states can be
  # inferred from memory dumps; the threaded target also crashes the
  # unsynchronized tracer hooks. Disable the target-side tracer entirely
  # (see stateafl/llvm_mode kill switch) — this arm runs coverage-guided.
  if [ "$FUZZER" = "stateafl" ]; then
    export STATEAFL_DISABLE_TRACER=1
  fi

  #Step-1. Do Fuzzing
  #Move to fuzzing folder
  cd "$WORKDIR" || { echo "[ERROR] missing fuzz working directory" >&2; exit 2; }
  RESET_ARGS=()
  if [ "$FUZZER" = "loopfuzz" ]; then
    RESET_ARGS=(-c "bash /tmp/coverage-v4-src/fuzz_runtime/forked-daapd.sh")
    [ -f /tmp/coverage-v4-src/fuzz_runtime/forked-daapd.sh ] || { echo "missing live reset script" >&2; exit 2; }
    validate_loopfuzz_llm_cap || exit $?
    if [ "${CHATAFL_LLM_TOTAL_CALL_CAP+x}" = x ]; then
      # An empty-queue restart deletes OUTDIR; keep spent calls beside it.
      export CHATAFL_LLM_RESERVATIONS_PATH="${WORKDIR}/${OUTDIR}.llm-reservations.jsonl"
    fi
  fi

  # StateAFL on forked-daapd still hits an upstream AFLNet-lineage list-
  # management bug (amplified by the generic length-prefix parser) that can
  # abort afl-fuzz mid-campaign. Restart afl-fuzz in AFL resume mode (-i-)
  # until the campaign time is exhausted; the queue/IPSM state on disk is
  # preserved across restarts, so only wall-clock is lost.
  if [ "$FUZZER" = "stateafl" ]; then
    END_AT=$(( $(date +%s) + TIMEOUT ))
    FIRST=1
    while [ "$(date +%s)" -lt "$END_AT" ]; do
      REMAIN=$(( END_AT - $(date +%s) ))
      if [ "$FIRST" = "1" ]; then
        SEED_ARG="-i ${INPUTS}"; FIRST=0
      else
        SEED_ARG="-i-"
      fi
      timeout -k 30s --preserve-status $REMAIN /home/ubuntu/${FUZZER_DIR}/afl-fuzz -d ${SEED_ARG} -o $OUTDIR -N tcp://127.0.0.1/3689 $OPTIONS ${WORKDIR}/${TARGET_DIR}/src/forked-daapd -d 0 -c ${WORKDIR}/forked-daapd.conf -f
      [ "$STOP_ON_ERR" = "1" ] && break
      # a crashed fuzzer leaks its target child holding port 3689; clean up
      # so the resumed instance can bind again
      pkill -x forked-daapd 2>/dev/null
      sleep 2
    done
    STATUS=0
  else
    # forked-daapd loopfuzz: restart loop (same pattern as the stateafl branch
    # above). Under multi-container load the startup dry run can still lose
    # every seed to timeouts even with the fuzz_runtime pre-warm + pristine-db
    # restore (probabilistic race, 2026-11-24 batches: 2/36 and 11/36
    # containers); afl-fuzz then aborts with "All test cases time out". Retry
    # a few times, preserving the queue via -i-. Persistent resume failures
    # must not restart grammar discovery and spend LLM quota all campaign.
    END_AT=$(( $(date +%s) + TIMEOUT ))
    FIRST=1
    STATUS=0
    RESTARTS=0
    while [ "$(date +%s)" -lt "$END_AT" ]; do
      REMAIN=$(( END_AT - $(date +%s) ))
      if [ "$FIRST" != "1" ] && [ -n "${CHATAFL_LLM_RESERVATIONS_PATH:-}" ] &&
         [ ! -f "$CHATAFL_LLM_RESERVATIONS_PATH" ]; then
        echo "[ERROR] persistent LLM reservation ledger missing on retry; stopping" >&2
        STATUS=2
        break
      fi
      if [ "$FIRST" = "1" ]; then
        SEED_ARG="-i ${INPUTS}"; FIRST=0
      elif [ "$FUZZER" = "loopfuzz" ]; then
        if ! loopfuzz_prepare_retry "${WORKDIR}/${OUTDIR}"; then
          echo "[ERROR] could not preserve LoopFuzz output for retry" >&2
          STATUS=2
          break
        fi
        SEED_ARG="$LOOPFUZZ_SEED_ARG"
      elif [ "$FUZZER" != "loopfuzz" ] && [ -n "$(ls -A ${WORKDIR}/${OUTDIR}/queue 2>/dev/null)" ]; then
        SEED_ARG="-i-"
      else
        # Other fuzzers retain the original restart behavior.
        rm -rf "${WORKDIR}/${OUTDIR}"
        SEED_ARG="-i ${INPUTS}"
      fi
      STOP_GRACE=360
      [ "$FUZZER" != "loopfuzz" ] || STOP_GRACE="$(loopfuzz_stop_grace_seconds)"
      timeout -k "${STOP_GRACE}s" --preserve-status "$REMAIN" /home/ubuntu/${FUZZER_DIR}/afl-fuzz -d ${SEED_ARG} -o $OUTDIR -N tcp://127.0.0.1/3689 $OPTIONS "${RESET_ARGS[@]}" ${WORKDIR}/${TARGET_DIR}/src/forked-daapd -d 0 -c ${WORKDIR}/forked-daapd.conf -f
      STATUS=$?
      [ "$STATUS" = "0" ] && break
      if [ "$FUZZER" = "loopfuzz" ]; then
        # 70 is a scheduler integrity failure; other errors get at most
        # three retries. Leave other fuzzer arms' restart policy intact.
        if ! loopfuzz_retry_delay "$STATUS" "$RESTARTS" || [ "${STOP_ON_ERR:-0}" = "1" ]; then
          break
        fi
        RESTARTS=$((RESTARTS + 1))
        RETRY_DELAY=$LOOPFUZZ_RETRY_DELAY
      else
        # 143/137 are budget timeout signals for the original restart loop.
        [ "$STATUS" = "143" ] || [ "$STATUS" = "137" ] && break
        RETRY_DELAY=2
      fi
      pkill -x forked-daapd 2>/dev/null
      sleep "$RETRY_DELAY"
    done
  fi

  #Step-2. Collect code coverage over time
  #Move to gcov folder
  if cd "$WORKDIR"; then
    #The last argument passed to cov_script should be 0 if the fuzzer is afl/nwe and it should be 1 if the fuzzer is based on aflnet
    #0: the test case is a concatenated message sequence -- there is no message boundary
    #1: the test case is a structured file keeping several request messages
    if [ $FUZZER = "aflnwe" ]; then
      cov_script ${WORKDIR}/${OUTDIR}/ 3689 ${SKIPCOUNT} ${WORKDIR}/${OUTDIR}/cov_over_time.csv 0
    else
      cov_script ${WORKDIR}/${OUTDIR}/ 3689 ${SKIPCOUNT} ${WORKDIR}/${OUTDIR}/cov_over_time.csv 1
    fi > "${WORKDIR}/${OUTDIR}/coverage.log" 2>&1
    COVERAGE_STATUS=$?
    cat "${WORKDIR}/${OUTDIR}/coverage.log"
    record_postprocess_failure "coverage replay" "$COVERAGE_STATUS"
    validate_loopfuzz_terminal "${WORKDIR}/${OUTDIR}"
    TERMINAL_STATUS=$?
    record_postprocess_failure "coverage terminal validation" "$TERMINAL_STATUS"
  else
    COVERAGE_STATUS=$?
    record_postprocess_failure "coverage working-directory change" "$COVERAGE_STATUS"
  fi

  if cd "$WORKDIR/forked-daapd-gcov"; then
    gcovr -r . --html --html-details -o index.html
    GCOVR_STATUS=$?
    record_postprocess_failure "gcovr report" "$GCOVR_STATUS"
    mkdir -p "${WORKDIR}/${OUTDIR}/cov_html/"
    MKDIR_STATUS=$?
    record_postprocess_failure "coverage report directory creation" "$MKDIR_STATUS"
    cp *.html "${WORKDIR}/${OUTDIR}/cov_html/"
    COPY_STATUS=$?
    record_postprocess_failure "coverage report copy" "$COPY_STATUS"
  else
    GCOVR_STATUS=$?
    record_postprocess_failure "coverage report working-directory change" "$GCOVR_STATUS"
  fi

  #Step-3. Save the result to the ${WORKDIR} folder
  #Tar all results to a file
  if cd "$WORKDIR"; then
    if [ "$FUZZER" = "loopfuzz" ]; then
      loopfuzz_attach_retry_backups "${WORKDIR}/${OUTDIR}" || {
        echo "[ERROR] retry backups were not archived; retaining container" >&2
        exit 2
      }
    fi
    if [ -n "${CHATAFL_LLM_RESERVATIONS_PATH:-}" ]; then
      cp -f -- "$CHATAFL_LLM_RESERVATIONS_PATH" \
        "${WORKDIR}/${OUTDIR}/llm-calls.jsonl.reservations.jsonl"
      record_postprocess_failure "LLM reservation archive" "$?"
    fi
    tar -zcvf "${WORKDIR}/${OUTDIR}.tar.gz" "$OUTDIR"
    TAR_STATUS=$?
  else
    TAR_STATUS=$?
  fi
  record_postprocess_failure "result archive" "$TAR_STATUS"

  [ "$STATUS" -ne 0 ] || STATUS=$POSTPROCESS_STATUS
  exit "$STATUS"
fi
