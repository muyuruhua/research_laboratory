#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 <outdir> <skipcount> <raw-sha256> <target>" >&2
  exit 2
fi

outdir="$1"
skipcount="$2"
expected_sha256="$3"
target="$4"
workdir="${CHATAFL_STAGED_WORKDIR:-/home/ubuntu/experiments}"
tmpdir="${CHATAFL_STAGED_TMPDIR:-/tmp}"
raw_archive="${tmpdir}/${outdir}.snapshot.tar.gz"
if [[ ! -s "$raw_archive" && -s "${tmpdir}/${outdir}.snapshot.tar" ]]; then
  raw_archive="${tmpdir}/${outdir}.snapshot.tar"
elif [[ ! -s "$raw_archive" && -s "${tmpdir}/${outdir}.raw.tar" ]]; then
  raw_archive="${tmpdir}/${outdir}.raw.tar"
fi

case "$target" in
  lightftp) parent="$workdir/LightFTP/Source/Release"; replay_dir="$workdir/LightFTP-gcov/Source/Release"; gcov_dir="$replay_dir"; gcov_root=".."; port=2200 ;;
  bftpd) parent="$workdir/bftpd"; replay_dir="$workdir/bftpd-gcov"; gcov_dir="$replay_dir"; gcov_root="."; port=21 ;;
  proftpd) parent="$workdir/proftpd"; replay_dir="$workdir/proftpd-gcov"; gcov_dir="$replay_dir"; gcov_root="."; port=21 ;;
  pure-ftpd) parent="$workdir/pure-ftpd"; replay_dir="$workdir/pure-ftpd-gcov"; gcov_dir="$replay_dir"; gcov_root="."; port=21 ;;
  exim) parent="$workdir/exim"; replay_dir="$workdir/exim-gcov"; gcov_dir="$replay_dir"; gcov_root="."; port=25 ;;
  live555) parent="$workdir/live/testProgs"; replay_dir="$workdir/live-gcov/testProgs"; gcov_dir="$replay_dir"; gcov_root=".."; port=8554 ;;
  kamailio) parent="$workdir/kamailio"; replay_dir="$workdir"; gcov_dir="$workdir/kamailio-gcov"; gcov_root="."; port=5060 ;;
  forked-daapd) parent="$workdir"; replay_dir="$workdir"; gcov_dir="$workdir/forked-daapd-gcov"; gcov_root="."; port=3689 ;;
  lighttpd1) parent="$workdir/lighttpd1"; replay_dir="$workdir/lighttpd1-gcov"; gcov_dir="$replay_dir"; gcov_root=".."; port=8080 ;;
  *) echo "unsupported staged target: $target" >&2; exit 2 ;;
esac
if [[ -n "${CHATAFL_TARGET_NAME:-}" && "$CHATAFL_TARGET_NAME" != "$target" ]]; then
  echo "staged target disagrees with container identity" >&2
  exit 2
fi

[[ "$outdir" =~ ^out-[A-Za-z0-9._-]+$ ]] || { echo "invalid outdir" >&2; exit 2; }
[[ "$skipcount" =~ ^[1-9][0-9]*$ ]] || { echo "invalid skipcount" >&2; exit 2; }
[[ "$expected_sha256" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid raw snapshot hash" >&2; exit 2; }
[[ -s "$raw_archive" ]] || { echo "container raw snapshot is missing" >&2; exit 2; }
actual_sha256="$(sha256sum "$raw_archive" | awk '{print $1}')"
[[ "$actual_sha256" == "$expected_sha256" ]] || { echo "raw snapshot hash mismatch" >&2; exit 2; }

python3 - "$raw_archive" "$outdir" <<'PY'
import pathlib
import sys
import tarfile

archive_path, expected_root = sys.argv[1:]
with tarfile.open(archive_path, "r:*") as archive:
    members = archive.getmembers()
    if not members:
        raise SystemExit("raw snapshot is empty")
    for member in members:
        path = pathlib.PurePosixPath(member.name)
        if (path.is_absolute() or ".." in path.parts or not path.parts or
                path.parts[0] != expected_root or
                not (member.isfile() or member.isdir())):
            raise SystemExit("raw snapshot contains an unsafe path")
PY

cd "$parent"
rm -rf -- "$outdir"
tar -xf "$raw_archive" -C "$parent"
[[ -s "$parent/$outdir/staged-result.meta" ]] || { echo "snapshot metadata is missing" >&2; exit 2; }

if [[ "$target" == exim ]]; then
  "$workdir/clean" || true
  killall exim 2>/dev/null || true
  cp "$workdir/exim-gcov/src/build-Linux-x86_64/exim" \
    "${CHATAFL_STAGED_EXIM_INSTALL_PATH:-/usr/exim/bin/exim}"
fi

csv="$parent/$outdir/cov_over_time.csv"
coverage_log="$parent/$outdir/coverage.log"
coverage_status=0
cd "$replay_dir"
"$workdir/cov_script" "$parent/$outdir/" "$port" "$skipcount" "$csv" 1 > "$coverage_log" 2>&1 || coverage_status=$?
cat "$coverage_log"
if [[ $coverage_status -ne 0 ]]; then
  echo "coverage replay failed (exit $coverage_status)" >&2
  exit "$coverage_status"
fi

python3 - "$parent/$outdir" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
terminals = [root / f"cov_over_time.csv.v{version}" / "terminal.json"
             for version in (4, 5)]
terminals = [path for path in terminals if path.is_file() and path.stat().st_size]
if len(terminals) != 1:
    raise SystemExit("expected exactly one non-empty LoopFuzz v4/v5 terminal")
terminal_path = terminals[0]
version = 5 if ".v5/" in terminal_path.as_posix() else 4
schema = ("loopfuzz-coverage-v5-sampled-checkpoints" if version == 5
          else "loopfuzz-coverage-v4")
with terminal_path.open() as stream:
    terminal = json.load(stream)
if (not isinstance(terminal, dict) or terminal.get("schema_version") != schema
        or terminal.get("coverage_complete") is not True
        or terminal.get("acceptance") != "complete"):
    raise SystemExit(f"LoopFuzz terminal is incomplete: {terminal_path}")
PY

if [[ "$target" == live555 ]]; then
  for directory in BasicUsageEnvironment liveMedia groupsock UsageEnvironment; do
    cp "$workdir/live-gcov/$directory/include/"*.hh "$workdir/live-gcov/$directory/"
  done
fi
gcovr_status=0
if (cd "$gcov_dir" && gcovr -r "$gcov_root" --html --html-details -o index.html); then
	:
else
	gcovr_status=$?
fi
if [[ $gcovr_status -ne 0 ]]; then
  echo "gcovr report failed (exit $gcovr_status)" >&2
  exit "$gcovr_status"
fi
mkdir -p "$parent/$outdir/cov_html"
cp "$gcov_dir"/*.html "$parent/$outdir/cov_html/"

audit_tmp="$parent/$outdir/coverage_audit.json.tmp"
audit_file="$parent/$outdir/coverage_audit.json"
python3 "$workdir/coverage_v4/coverage_v4.py" audit "$csv" > "$audit_tmp"
python3 -m json.tool "$audit_tmp" >/dev/null
mv -f "$audit_tmp" "$audit_file"
rm -f -- "$parent/$outdir/staged-result.meta"

formal_tmp="$workdir/${outdir}.tar.gz.stage2.tmp"
rm -f -- "$formal_tmp"
tar -czf "$formal_tmp" -C "$parent" "$outdir"
mv -f -- "$formal_tmp" "$workdir/${outdir}.tar.gz"
echo "[STAGED] replay and audit completed: $workdir/${outdir}.tar.gz"
