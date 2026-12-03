#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <output-parent> <outdir> <fuzzer-exit-code>" >&2
  exit 2
fi

workdir="${CHATAFL_STAGED_WORKDIR:-/home/ubuntu/experiments}"
tmpdir="${CHATAFL_STAGED_TMPDIR:-/tmp}"
parent="$1"
outdir="$2"
fuzzer_exit="$3"
[[ "$parent" == "$workdir" || "$parent" == "$workdir/"* ]] || { echo "invalid output parent" >&2; exit 2; }
[[ "$outdir" =~ ^out-[A-Za-z0-9._-]+$ ]] || { echo "invalid outdir" >&2; exit 2; }
[[ "$fuzzer_exit" =~ ^[0-9]+$ ]] || { echo "invalid fuzzer exit code" >&2; exit 2; }
[[ -d "$parent/$outdir" && ! -L "$parent/$outdir" ]] || { echo "missing fuzzer output" >&2; exit 2; }

printf 'fuzzer_exit_code=%s\ncreated_at=%s\n' \
  "$fuzzer_exit" "$(date -Iseconds)" > "$parent/$outdir/staged-result.meta"
snapshot_archive="${tmpdir}/${outdir}.snapshot.tar.gz"
temporary="${snapshot_archive}.tmp"
rm -f -- "$temporary"
tar -czf "$temporary" -C "$parent" "$outdir"
mv -f -- "$temporary" "$snapshot_archive"
printf 'snapshot_ready=%s\n' "$outdir" > "${tmpdir}/${outdir}.snapshot.ready"
echo "[STAGED] snapshot ready: $snapshot_archive (fuzzer exit=$fuzzer_exit)"
exec tail -f /dev/null
