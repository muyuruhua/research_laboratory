#!/usr/bin/env bash
# Shared matrix contract for the original ProFuzzBench campaign.
# Keep this file data-only so launchers and native adapters cannot silently
# drift on the required target/fuzzer set.

STANDARD_TARGETS=(
  lightftp bftpd proftpd pure-ftpd exim live555 kamailio forked-daapd lighttpd1
)
STANDARD_FUZZERS=(aflnet chatafl loopfuzz stateafl)
LEGACY_DOCKER_FUZZERS=(chatafl-cl1 chatafl-cl2)
MATRIX_TARGETS_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/matrix_targets.tsv"
MATRIX_FUZZERS_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/matrix_fuzzers.tsv"

matrix_contains() {
  local needle="$1" value
  shift
  for value in "$@"; do
    [[ "$value" == "$needle" ]] && return 0
  done
  return 1
}

matrix_is_standard_target() { matrix_contains "$1" "${STANDARD_TARGETS[@]}"; }
matrix_is_standard_fuzzer() { matrix_contains "$1" "${STANDARD_FUZZERS[@]}"; }

REGISTERED_TARGETS=()
while IFS='|' read -r _matrix_name _; do
  [[ -z "$_matrix_name" || "$_matrix_name" == \#* ]] || REGISTERED_TARGETS+=("$_matrix_name")
done < "$MATRIX_TARGETS_FILE"
REGISTERED_FUZZERS=()
while IFS='|' read -r _matrix_name _; do
  [[ -z "$_matrix_name" || "$_matrix_name" == \#* ]] || REGISTERED_FUZZERS+=("$_matrix_name")
done < "$MATRIX_FUZZERS_FILE"

matrix_is_registered_target() { matrix_contains "$1" "${REGISTERED_TARGETS[@]}"; }
matrix_is_registered_fuzzer() { matrix_contains "$1" "${REGISTERED_FUZZERS[@]}"; }

# Expand comma- or whitespace-separated selections against a backend's `all`
# set. Additional names are explicit-only compatibility targets; they are
# accepted individually but are not added by `all`. Results retain first-seen
# order and contain no duplicates.
matrix_expand_selection() {
  local kind="$1" raw="$2" source_name="$3" output_name="$4" item value
  shift 4
  local -n source="$source_name" output="$output_name"
  local -a items=()
  output=()
  read -r -a items <<< "${raw//,/ }"
  for item in "${items[@]}"; do
    [[ -n "$item" ]] || continue
    if [[ "$item" == all ]]; then
      for value in "${source[@]}"; do
        matrix_contains "$value" "${output[@]}" || output+=("$value")
      done
      continue
    fi
    matrix_contains "$item" "${source[@]}" || matrix_contains "$item" "$@" || {
      printf '[matrix] unsupported %s: %s\n' "$kind" "$item" >&2
      return 2
    }
    matrix_contains "$item" "${output[@]}" || output+=("$item")
  done
  ((${#output[@]})) || { printf '[matrix] empty %s selection\n' "$kind" >&2; return 2; }
}

# Return a declared target field. The pipe-delimited registry keeps values with
# spaces intact and is intentionally parsed without eval or shell sourcing.
matrix_target_value() {
  local wanted="$1" field="$2" name docker_protocol docker_options
  local native_subject native_protocol native_port native_options native_workpath
  local stateafl_options stateafl_inputs native_user native_home native_proot
  local native_path_prefix native_patch native_input_profile stateafl_disable_tracer
  case "$field" in
    docker_protocol|docker_options|native_subject|native_protocol|native_port|native_options|native_workpath|stateafl_options|stateafl_inputs|native_user|native_home|native_proot|native_path_prefix|native_patch|native_input_profile|stateafl_disable_tracer) ;;
    *) printf '[matrix] unknown target field: %s\n' "$field" >&2; return 2 ;;
  esac
  while IFS='|' read -r name docker_protocol docker_options native_subject \
      native_protocol native_port native_options native_workpath \
      stateafl_options stateafl_inputs native_user native_home native_proot \
      native_path_prefix native_patch native_input_profile stateafl_disable_tracer; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    if [[ "$name" == "$wanted" ]]; then
      printf '%s\n' "${!field}"
      return 0
    fi
  done < "$MATRIX_TARGETS_FILE"
  printf '[matrix] unknown target: %s\n' "$wanted" >&2
  return 1
}

matrix_fuzzer_value() {
  local wanted="$1" field="$2" name output_suffix docker_name capability
  case "$field" in output_suffix|docker_name|capability) ;; 
    *) printf '[matrix] unknown fuzzer field: %s\n' "$field" >&2; return 2 ;;
  esac
  while IFS='|' read -r name output_suffix docker_name capability; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    if [[ "$name" == "$wanted" ]]; then
      printf '%s\n' "${!field}"
      return 0
    fi
  done < "$MATRIX_FUZZERS_FILE"
  printf '[matrix] unknown fuzzer: %s\n' "$wanted" >&2
  return 1
}

matrix_validate_registry() {
  local name value field
  local -A seen_targets=() seen_fuzzers=()
  local -a required_target_fields=(docker_protocol docker_options native_subject native_protocol native_port native_options native_workpath native_user native_home native_proot native_patch native_input_profile stateafl_disable_tracer)
  while IFS='|' read -r name _; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    [[ -z "${seen_targets[$name]+x}" ]] || { printf '[matrix] duplicate target: %s\n' "$name" >&2; return 1; }
    seen_targets[$name]=1
    for field in "${required_target_fields[@]}"; do
      value="$(matrix_target_value "$name" "$field")" || return 1
      [[ -n "$value" ]] || { printf '[matrix] empty target field %s: %s\n' "$field" "$name" >&2; return 1; }
      [[ "$value" != "-" ]] || { printf '[matrix] missing target field %s: %s\n' "$field" "$name" >&2; return 1; }
    done
    value="$(matrix_target_value "$name" native_path_prefix)" || return 1
    [[ -n "$value" ]] || { printf '[matrix] empty native_path_prefix: %s\n' "$name" >&2; return 1; }
    if matrix_is_standard_target "$name"; then
      for field in stateafl_options stateafl_inputs; do
        value="$(matrix_target_value "$name" "$field")" || return 1
        [[ -n "$value" && "$value" != "-" ]] || { printf '[matrix] missing standard target field %s: %s\n' "$field" "$name" >&2; return 1; }
      done
    fi
  done < "$MATRIX_TARGETS_FILE"
  while IFS='|' read -r name _; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    [[ -z "${seen_fuzzers[$name]+x}" ]] || { printf '[matrix] duplicate fuzzer: %s\n' "$name" >&2; return 1; }
    seen_fuzzers[$name]=1
    for field in output_suffix docker_name capability; do
      value="$(matrix_fuzzer_value "$name" "$field")" || return 1
      [[ -n "$value" ]] || { printf '[matrix] empty fuzzer field %s: %s\n' "$field" "$name" >&2; return 1; }
    done
  done < "$MATRIX_FUZZERS_FILE"
  for name in "${STANDARD_TARGETS[@]}"; do [[ -n "${seen_targets[$name]+x}" ]] || { echo "[matrix] missing standard target: $name" >&2; return 1; }; done
  for name in "${STANDARD_FUZZERS[@]}"; do [[ -n "${seen_fuzzers[$name]+x}" ]] || { echo "[matrix] missing standard fuzzer: $name" >&2; return 1; }; done
}

matrix_validate_registry
