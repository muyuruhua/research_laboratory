#!/bin/bash

# merge_tar.sh — Merge result tarballs from multiple run directories
#
# Usage:
#   Mode 1 (original): merge_tar.sh <main_dir> <subdir1> [subdir2 ...]
#     Explicitly merge tarballs from subdirs into main_dir, renaming
#     sequentially to avoid conflicts.
#
#   Mode 2 (auto): merge_tar.sh --auto <parent_dir>
#     Scan parent_dir for all results-<target>_<timestamp> subdirectories,
#     group them by target name, merge into the earliest-timestamp directory
#     for each target, then archive the later directories under .merged_sources/.
#
# Information-preservation contract (2026-10-10 revision):
#   For every merged tarball out-<prefix>_<old>.tar.gz -> out-<prefix>_<new>.tar.gz
#   the merge also
#     * regenerates run_summary.csv from the merged archives and sidecars;
#     * copies .sample_status/<old>.status to <new>.status and rewrites its
#       archive_name= line (preserves status/reason/exit_code/container_id/
#       finished_at, the source of invalid_reason/exit_code/diagnostics_dir
#       for later CSV regeneration);
#     * appends .result_manifest.tsv rows with the archive_name/run columns
#       rewritten.
#   DRY_RUN=1 performs no mutation in either mode.
#
# Target-to-protocol mapping (for validation/reporting):
#   FTP:  lightftp, bftpd, proftpd, pure-ftpd
#   SMTP: exim
#   RTSP: live555
#   SIP:  kamailio
#   HTTP: forked-daapd, lighttpd1
#   MQTT: mosquitto

set -euo pipefail

# ── Protocol map (for display only; merging is name-based) ──────────
declare -A PROTO_MAP=(
    [lightftp]=FTP [bftpd]=FTP [proftpd]=FTP [pure-ftpd]=FTP
    [exim]=SMTP [live555]=RTSP [kamailio]=SIP [forked-daapd]=HTTP
    [lighttpd1]=HTTP [mosquitto]=MQTT
)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Helpers ─────────────────────────────────────────────────────────
log()  { echo "[$(date +%H:%M:%S)] $*"; }
warn() { echo "[$(date +%H:%M:%S)] ⚠ $*" >&2; }
die()  { echo "[$(date +%H:%M:%S)] ✗ $*" >&2; exit 1; }

# Rewrite a .status sidecar for a renamed archive: copy <src> to <dst>
# and replace the archive_name= line with the new name.
copy_status_sidecar() {
    local src_status="$1" dst_status="$2" new_name
    new_name=$(basename "$dst_status" .status)
    sed -e "s|^archive_name=.*|archive_name=${new_name}|" "$src_status" > "$dst_status"
}

# Append manifest rows with archive_name (and run number) rewritten.
# Usage: merge_manifest <src_dir> <dst_dir> <map_file>
# map_file lines: <old_basename>\t<new_basename>
merge_manifest() {
    local src_dir="$1" dst_dir="$2" map_file="$3"
    local src_tsv="$src_dir/.result_manifest.tsv" dst_tsv="$dst_dir/.result_manifest.tsv"
    [ -f "$src_tsv" ] || return 0
    if [ ! -f "$dst_tsv" ]; then
        head -n 1 "$src_tsv" > "$dst_tsv"
    fi
    python3 - "$src_tsv" "$dst_tsv" "$map_file" <<'PY'
import csv, sys
src, dst, map_file = sys.argv[1], sys.argv[2], sys.argv[3]
rename = {}
for line in open(map_file):
    line = line.rstrip("\n")
    if "\t" in line:
        old, new = line.split("\t", 1)
        rename[old] = new
def new_run(name):
    # out-<prefix>_<N>.tar.gz -> N
    import re
    m = re.search(r"_(\d+)\.tar\.gz$", name)
    return str(int(m.group(1))) if m else ""
with open(src, newline="") as f:
    rows = list(csv.reader(f, delimiter="\t"))
if not rows:
    sys.exit(0)
header, body = rows[0], rows[1:]
try:
    arch_i = header.index("archive_name")
except ValueError:
    arch_i = None
run_i = None
for i, h in enumerate(header):
    if h.strip() == "run":
        run_i = i
        break
with open(dst, "a", newline="") as f:
    w = csv.writer(f, delimiter="\t")
    for row in body:
        if arch_i is None or arch_i >= len(row) or row[arch_i] not in rename:
            continue
        new = rename[row[arch_i]]
        row[arch_i] = new
        if run_i is not None and run_i < len(row):
            row[run_i] = new_run(new)
        w.writerow(row)
PY
    log "  appended manifest rows from $(basename "$src_dir")"
}

# Extract the "max run number" for a given tarball prefix in a directory
# e.g., for out-proftpd-loopfuzz_3.tar.gz → prefix=out-proftpd-loopfuzz, num=3
scan_counters() {
    local dir="$1"
    declare -gA counter=()
    for f in "$dir"/*.tar.gz; do
        [ -e "$f" ] || continue
        local filename prefix num
        filename=$(basename "$f")
        if [[ ! "$filename" =~ ^(out-.+)_([0-9]+)\.tar\.gz$ ]]; then
            warn "invalid archive name: $filename (skipped)"
            continue
        fi
        prefix="${BASH_REMATCH[1]}"
        num="${BASH_REMATCH[2]}"
        if [[ -z "${counter[$prefix]:-}" || ${counter[$prefix]} -lt $num ]]; then
            counter[$prefix]=$num
        fi
    done
}

# Copy tarballs from src_dir into dst_dir with sequential renaming.
# Also migrates .sample_status sidecars and .result_manifest rows, and
# records the old->new mapping for manifest rewriting.
merge_into() {
    local src_dir="$1" dst_dir="$2"
    [ -d "$src_dir" ] || { warn "skip non-existent: $src_dir"; return 0; }
    [ "$src_dir" == "$dst_dir" ] && return 0

    scan_counters "$dst_dir"

    local map_file
    map_file=$(mktemp /tmp/merge_map.XXXXXX)

    local count=0
    for f in "$src_dir"/*.tar.gz; do
        [ -e "$f" ] || continue
        local filename prefix new_name
        filename=$(basename "$f")
        if [[ ! "$filename" =~ ^(out-.+)_([0-9]+)\.tar\.gz$ ]]; then
            warn "invalid archive name: $filename (skipped)"
            continue
        fi
        prefix="${BASH_REMATCH[1]}"
        if [[ -z "${counter[$prefix]:-}" ]]; then
            counter[$prefix]=0
        fi
        counter[$prefix]=$((counter[$prefix] + 1))
        new_name="${prefix}_${counter[$prefix]}.tar.gz"
        [ ! -e "$dst_dir/$new_name" ] || die "destination already exists: $dst_dir/$new_name"
        cp -- "$f" "$dst_dir/$new_name"
        cmp -s -- "$f" "$dst_dir/$new_name" || die "copy verification failed: $f"
        printf '%s\t%s\n' "$filename" "$new_name" >> "$map_file"
        # migrate status sidecar
        if [ -f "$src_dir/.sample_status/$filename.status" ]; then
            mkdir -p "$dst_dir/.sample_status"
            [ ! -e "$dst_dir/.sample_status/$new_name.status" ] ||
                die "status destination already exists: $new_name"
            copy_status_sidecar "$src_dir/.sample_status/$filename.status" \
                               "$dst_dir/.sample_status/$new_name.status"
        else
            warn "  no status sidecar for $filename (from $(basename "$src_dir"))"
        fi
        count=$((count + 1))
    done

    # migrate manifest rows (no-op when the source has no manifest)
    merge_manifest "$src_dir" "$dst_dir" "$map_file"

    # Keep the map until the merged summary and manifest are written.
    MERGE_MAP_FILES+=("$map_file")

    log "  merged $count tarballs from $(basename "$src_dir")"
}

auto_merge() {
    local parent="$1" d dname target sortkey month day ts m year
    local recognized=0 skipped=0 line main_dir src proto
    [ -d "$parent" ] || die "parent dir not found: $parent"
    log "Auto-merge mode: scanning $parent"

    declare -A target_dirs=()
    for d in "$parent"/results-*; do
        [ -d "$d" ] || continue
        dname=$(basename "$d")
        if [[ "$dname" =~ ^results-(.+)_timed-([0-9]{8}T[0-9]{6})-([0-9]+)$ ]]; then
            target="${BASH_REMATCH[1]}"
            sortkey="${BASH_REMATCH[2]}-${BASH_REMATCH[3]}"
        elif [[ "$dname" =~ ^results-(.+)_([0-9]{8}T[0-9]{6})$ ]]; then
            target="${BASH_REMATCH[1]}"
            sortkey="${BASH_REMATCH[2]}"
        elif [[ "$dname" =~ ^results-(.+)_(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-([0-9]{2})_([0-9]{2})-([0-9]{2})-([0-9]{2})$ ]]; then
            target="${BASH_REMATCH[1]}"
            month="${BASH_REMATCH[2]}"
            day="${BASH_REMATCH[3]}"
            ts="${BASH_REMATCH[4]}${BASH_REMATCH[5]}${BASH_REMATCH[6]}"
            case "$month" in
                Jan) m=01;; Feb) m=02;; Mar) m=03;; Apr) m=04;;
                May) m=05;; Jun) m=06;; Jul) m=07;; Aug) m=08;;
                Sep) m=09;; Oct) m=10;; Nov) m=11;; Dec) m=12;;
            esac
            year=$(date -r "$d" +%Y)
            sortkey="${year}${m}${day}T${ts}"
        else
            warn "unrecognized pattern: $dname (skipped)"
            skipped=$((skipped + 1))
            continue
        fi
        target_dirs["$target"]+="${sortkey}|${d}"$'\n'
        recognized=$((recognized + 1))
    done
    [ "$recognized" -gt 0 ] || die "no recognized results directories under $parent ($skipped skipped)"

    for target in "${!target_dirs[@]}"; do
        proto="${target%%_ablation_*}"
        proto="${PROTO_MAP[$proto]:-unknown}"
        log "=== Target: $target ($proto) ==="
        mapfile -t sorted < <(printf '%s' "${target_dirs[$target]}" | LC_ALL=C sort -t'|' -k1,1 -k2,2)
        main_dir="${sorted[0]#*|}"
        log "  main (earliest): $(basename "$main_dir")"
        others=()
        for line in "${sorted[@]:1}"; do
            src="${line#*|}"
            others+=("$src")
            log "  to merge: $(basename "$src")"
        done
        if [ "${#others[@]}" -eq 0 ]; then
            log "  only one dir, nothing to merge"
            continue
        fi
        if [ "${DRY_RUN:-0}" = 1 ]; then
            log "  [DRY RUN] would merge ${#others[@]} dir(s) into $(basename "$main_dir")"
            continue
        fi

        # Keep complete source directories, including diagnostics and quarantined runs.
        for src in "${others[@]}"; do
            [ ! -e "$parent/.merged_sources/$(basename "$src")" ] ||
                die "source archive already exists: $parent/.merged_sources/$(basename "$src")"
        done
        MERGE_MAP_FILES=()
        for src in "${others[@]}"; do
            merge_into "$src" "$main_dir"
        done
        python3 "$SCRIPT_DIR/benchmark/scripts/analysis/run_summary.py" \
            "$main_dir" -o "$main_dir/run_summary.csv"
        rm -f -- "${MERGE_MAP_FILES[@]}"
        mkdir -p "$parent/.merged_sources"
        for src in "${others[@]}"; do
            mv -- "$src" "$parent/.merged_sources/"
            log "  archived source: $(basename "$src")"
        done
        log "  result: ${#others[@]} source dir(s) merged into $(basename "$main_dir")"
    done
    log "Auto-merge done: $recognized recognized, $skipped skipped"
}

# ── Mode selection ────────────────────────────────────────────────
if [ "$#" -eq 0 ]; then
    die "Usage: $0 <main_dir> <subdir1> [...] | $0 --auto <parent_dir> | $0 <parent_dir>"
fi

if [ "$1" = "--auto" ]; then
    [ "$#" -eq 2 ] || die "Usage: $0 --auto <parent_dir>"
    auto_merge "$2"
elif [ "$#" -eq 1 ]; then
    auto_merge "$1"
else
    main_dir="$1"
    shift
    [ -d "$main_dir" ] || die "main dir not found: $main_dir"
    MERGE_MAP_FILES=()
    merged=0
    for src in "$@"; do
        [ -d "$src" ] || die "source dir not found: $src"
        [ "$src" = "$main_dir" ] && continue
        if [ "${DRY_RUN:-0}" = 1 ]; then
            log "  [DRY RUN] would merge $(basename "$src") into $(basename "$main_dir")"
            continue
        fi
        merge_into "$src" "$main_dir"
        merged=$((merged + 1))
    done
    if [ "$merged" -gt 0 ]; then
        python3 "$SCRIPT_DIR/benchmark/scripts/analysis/run_summary.py" \
            "$main_dir" -o "$main_dir/run_summary.csv"
    fi
    rm -f -- "${MERGE_MAP_FILES[@]}"
    log "Merge done: $merged source dir(s)"
fi
