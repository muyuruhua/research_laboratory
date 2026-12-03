#!/bin/bash
set -euo pipefail

# run_summary.sh — Generate/rebuild run_summary.csv for results directories
#
# Usage:
#   ./run_summary.sh <results-dir>              → dedup + renumber + regenerate csv
#   ./run_summary.sh <results-dir> <min_min>    → dedup + filter short runs + renumber + regenerate csv
#   ./run_summary.sh <parent-dir>               → process all results dirs under parent
#   ./run_summary.sh <parent-dir> <min_min>     → process all + dedup + filter + renumber + regenerate
#
# Dedup rule: within the same target+fuzzer group, if two tarballs have identical
# MD5 checksums (byte-for-byte duplicates from merge), keep the first and remove
# the rest.
#
# Information-preservation contract (2026-10-10 revision):
#   * Filtered runs (< min_min) and deduped duplicates are MOVED, not deleted:
#       .excluded/<original-name>.tar.gz   (+ its .status sidecar)
#       .deduped/<original-name>.tar.gz    (+ its .status sidecar, map in .dedup_map.tsv)
#     An excluded-run ledger run_summary_excluded.csv is generated alongside
#     run_summary.csv so intention-to-run accounting keeps every record.
#   * Renumbering renames .sample_status/<name>.status sidecars together with
#     the archive (and rewrites their archive_name= line), so the regenerated
#     CSV keeps status / invalid_reason / exit_code / diagnostics_dir.
#   * .result_manifest.tsv rows are rewritten to the new archive names.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GET_RT_PY="$SCRIPT_DIR/scripts/get_rt.py"

log()  { echo "[$(date +%H:%M:%S)] $*"; }
warn() { echo "[$(date +%H:%M:%S)] WARN: $*" >&2; }
die()  { echo "[$(date +%H:%M:%S)] ERROR: $*" >&2; exit 1; }

resolve_results_dir() {
  local raw="$1"
  for candidate in "$raw" "benchmark/$raw" "../benchmark/$raw"; do
    if [[ -d "$candidate" ]]; then
      (cd "$candidate" && pwd) && return 0
    fi
  done
  die "results directory not found: $raw"
}

resolve_summary_py() {
  for candidate in "$SCRIPT_DIR/benchmark/scripts/analysis/run_summary.py"; do
    [[ -f "$candidate" ]] && { echo "$candidate"; return 0; }
  done
  die "cannot find run_summary.py"
}

is_direct_results_dir() {
  local dir="$1"
  [[ -d "$dir" ]] || return 1
  ls "$dir"/out-*.tar.gz >/dev/null 2>&1
}

get_fuzzer() {
  echo "$1" | sed -E 's/^out-.+-([a-z0-9_-]+)_[0-9]+\.tar\.gz$/\1/'
}

get_runtime_min() {
  python3 "$GET_RT_PY" "$1" 2>/dev/null || echo -2
}

# Move an archive (and its .sample_status sidecar) into a quarantine subdir.
# The sidecar keeps the ORIGINAL archive_name so the record stays auditable.
quarantine_run() {
  local dir="$1" fname="$2" qdir="$3"
  mkdir -p "$dir/$qdir"
  [[ ! -e "$dir/$qdir/$fname" ]] || die "quarantine destination already exists: $dir/$qdir/$fname"
  if [[ -f "$dir/.sample_status/$fname.status" ]]; then
    mkdir -p "$dir/$qdir/.sample_status"
    [[ ! -e "$dir/$qdir/.sample_status/$fname.status" ]] || die "quarantine sidecar already exists: $fname"
  fi
  mv -- "$dir/$fname" "$dir/$qdir/$fname"
  if [[ -f "$dir/.sample_status/$fname.status" ]]; then
    mv -- "$dir/.sample_status/$fname.status" "$dir/$qdir/.sample_status/$fname.status"
  fi
}

# Deduplicate tarballs by MD5 within the same fuzzer group.
# Keeps the first occurrence, quarantines subsequent duplicates.
dedup_dir() {
  local dir="$1"
  local dedup_count=0

  if [[ ! -f "$dir/.dedup_map.tsv" ]]; then
    printf 'md5\tkept\tquarantined\n' > "$dir/.dedup_map.tsv"
  fi
  declare -A seen_md5=()
  local f fname group md5 key
  while IFS= read -r -d '' f; do
    [[ -f "$f" ]] || continue
    fname=$(basename "$f")
    group="${fname%_*}"
    md5=$(md5sum --zero -- "$f" | cut -b 1-32)
    key="${group}:${md5}"
    if [[ -n "${seen_md5[$key]:-}" ]]; then
      log "  dedup: $fname = duplicate of ${seen_md5[$key]}"
      quarantine_run "$dir" "$fname" ".deduped"
      printf '%s\t%s\t%s\n' "$md5" "${seen_md5[$key]}" "$fname" >> "$dir/.dedup_map.tsv"
      dedup_count=$((dedup_count + 1))
    else
      seen_md5[$key]="$fname"
    fi
  done < <(printf '%s\0' "$dir"/out-*.tar.gz | sort -zV)

  [ "$dedup_count" -gt 0 ] && log "  dedup: quarantined $dedup_count duplicate(s) into .deduped/"
  return 0
}

# Filter by runtime + dedup + renumber + report
process_tarballs() {
  local dir="$1"
  local min_minutes="${2:-0}"
  log "Processing: $dir"

  # ── Step 1: Filter by runtime (quarantine, do not delete) ──
  local total_filtered=0
  if [[ "$min_minutes" -gt 0 ]]; then
    for f in "$dir"/out-*.tar.gz; do
      [[ -e "$f" ]] || continue
      local rt
      rt=$(get_runtime_min "$f")
      if [[ "$rt" -ge 0 && "$rt" -lt "$min_minutes" ]]; then
        log "  filter: $(basename "$f") (${rt}min < ${min_minutes}min) → .excluded/"
        quarantine_run "$dir" "$(basename "$f")" ".excluded"
        total_filtered=$((total_filtered + 1))
      elif [[ "$rt" -lt 0 ]]; then
        warn "  no runtime: $(basename "$f") (keeping)"
      fi
    done
  fi

  # ── Step 2: Dedup by MD5 (quarantine, do not delete) ──
  dedup_dir "$dir"

  # ── Step 3: Renumber per fuzzer (archives + status sidecars together) ──
  declare -A group_counts=()
  local total_kept=0
  local tmp_dir="" f fname prefix new_name group counter i
  local -a old_names=() new_names=()
  while IFS= read -r -d '' f; do
    [[ -f "$f" ]] || continue
    fname=$(basename "$f")
    prefix="${fname%_*}"
    group="$prefix"
    counter=$((${group_counts[$group]:-0} + 1))
    group_counts[$group]=$counter
    total_kept=$((total_kept + 1))
    new_name="${prefix}_${counter}.tar.gz"
    if [[ "$fname" != "$new_name" ]]; then
      [[ -n "$tmp_dir" ]] || tmp_dir=$(mktemp -d "$dir/.run_summary_renames.XXXXXX")
      mv -- "$f" "$tmp_dir/$fname"
      if [[ -f "$dir/.sample_status/$fname.status" ]]; then
        mv -- "$dir/.sample_status/$fname.status" "$tmp_dir/$fname.status"
      fi
      old_names+=("$fname")
      new_names+=("$new_name")
    fi
  done < <(printf '%s\0' "$dir"/out-*.tar.gz | sort -zV)

  if [[ -n "$tmp_dir" ]]; then
    for i in "${!old_names[@]}"; do
      fname="${old_names[$i]}"
      new_name="${new_names[$i]}"
      [[ ! -e "$dir/$new_name" ]] || die "rename destination already exists: $dir/$new_name"
      mv -- "$tmp_dir/$fname" "$dir/$new_name"
      if [[ -f "$tmp_dir/$fname.status" ]]; then
        [[ ! -e "$dir/.sample_status/$new_name.status" ]] || die "sidecar destination already exists: $new_name"
        sed -e "s|^archive_name=.*|archive_name=${new_name}|" \
          "$tmp_dir/$fname.status" > "$dir/.sample_status/$new_name.status"
        rm -f -- "$tmp_dir/$fname.status"
      else
        warn "  no status sidecar for $fname (renamed to $new_name)"
      fi
    done
  fi
  for group in "${!group_counts[@]}"; do
    log "  $(get_fuzzer "${group}_${group_counts[$group]}.tar.gz"): ${group_counts[$group]} runs"
  done

  # Keep surviving manifest rows and update archive names and run numbers.
  if [[ -f "$dir/.result_manifest.tsv" ]]; then
    printf '%s\0' "${old_names[@]}" > "$dir/.run_summary_map_$$.bin"
    printf '%s\0' "${new_names[@]}" >> "$dir/.run_summary_map_$$.bin"
    python3 - "$dir/.result_manifest.tsv" "$dir" "$dir/.run_summary_map_$$.bin" "${#old_names[@]}" <<'PY'
import csv, os, re, sys, tempfile
tsv, dirp, map_path, count = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
names = open(map_path, "rb").read().split(b"\0")
names = [name.decode() for name in names if name]
renamed = dict(zip(names[:count], names[count:]))
with open(tsv, newline="") as stream:
    rows = list(csv.reader(stream, delimiter="\t"))
if not rows:
    sys.exit(0)
header, body = rows[0], rows[1:]
try:
    arch_i = header.index("archive_name")
except ValueError:
    sys.exit(0)
run_i = next((i for i, h in enumerate(header) if h.strip() == "run"), None)
present = {f for f in os.listdir(dirp) if f.endswith(".tar.gz")}
out, dropped = [], 0
for row in body:
    if arch_i >= len(row):
        dropped += 1
        continue
    row[arch_i] = renamed.get(row[arch_i], row[arch_i])
    if row[arch_i] not in present:
        dropped += 1
        continue  # row refers to a quarantined/removed archive; ledger keeps it
    if run_i is not None and run_i < len(row):
        match = re.search(r"_(\d+)\.tar\.gz$", row[arch_i])
        if match:
            row[run_i] = str(int(match.group(1)))
    out.append(row)
fd, temp_path = tempfile.mkstemp(prefix=".result_manifest.", dir=dirp)
with os.fdopen(fd, "w", newline="") as f:
    w = csv.writer(f, delimiter="\t")
    w.writerow(header)
    w.writerows(out)
os.replace(temp_path, tsv)
if dropped:
    sys.stderr.write(f"[run_summary] manifest: dropped {dropped} row(s) without surviving archive (kept in sidecar ledgers)\n")
PY
    rm -f -- "$dir/.run_summary_map_$$.bin"
  fi
  [[ -z "$tmp_dir" ]] || rmdir -- "$tmp_dir"

  log "  result: kept=$total_kept filtered=$total_filtered (in .excluded/)"
}

# Generate the main summary plus the excluded-run ledger.
generate_summary() {
  local dir="$1"
  local summary_py="$2"
  python3 "$summary_py" "$dir" -o "$dir/run_summary.csv"
  log "  csv: $dir/run_summary.csv"
  if [[ -d "$dir/.excluded" ]]; then
    python3 "$summary_py" "$dir/.excluded" -o "$dir/run_summary_excluded.csv"
    log "  excluded ledger: $dir/run_summary_excluded.csv"
  fi
}

process_dir() {
  local dir="$1"
  local summary_py="$2"
  local min_minutes="${3:-0}"
  local status_file
  for status_file in "$dir"/.sample_status/*.status; do
    [[ -f "$status_file" ]] || continue
    if grep -qx 'status=awaiting_replay' "$status_file"; then
      log "Legacy snapshot pending replay in $dir; refreshing summary without changing archives"
      [[ -f "$dir/.dedup_map.tsv" ]] || printf 'md5\tkept\tquarantined\n' > "$dir/.dedup_map.tsv"
      generate_summary "$dir" "$summary_py"
      return
    fi
  done
  process_tarballs "$dir" "$min_minutes"
  generate_summary "$dir" "$summary_py"
}

# ── Main ──
if [[ $# -lt 1 ]]; then
  echo "Usage: ./run_summary.sh <results-dir-or-parent> [min_minutes]"
  echo "  <dir>           dedup + renumber + regenerate run_summary.csv"
  echo "  <dir> <min>     dedup + filter runs < min minutes + renumber + regenerate"
  echo "  Known fuzzers: aflnet chatafl loopfuzz"
  exit 1
fi

SUMMARY_PY="$(resolve_summary_py)"
RAW_DIR="$1"
MIN_MINUTES="${2:-0}"
[[ "$MIN_MINUTES" =~ ^[0-9]+$ ]] || die "invalid min_minutes: $MIN_MINUTES"
RESOLVED="$(resolve_results_dir "$RAW_DIR")"

if is_direct_results_dir "$RESOLVED"; then
  process_dir "$RESOLVED" "$SUMMARY_PY" "$MIN_MINUTES"
else
  log "Scanning parent: $RESOLVED"
  n=0
  for child in "$RESOLVED"/*/; do
    child="${child%/}"
    is_direct_results_dir "$child" || continue
    n=$((n + 1))
    process_dir "$child" "$SUMMARY_PY" "$MIN_MINUTES"
  done
  [[ "$n" -eq 0 ]] && warn "no results dirs found under $RESOLVED"
  [[ "$n" -gt 0 ]] && log "Processed $n directories"
fi
