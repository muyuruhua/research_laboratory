#!/usr/bin/env python3
"""Finalize staged LoopFuzz snapshots without rerunning fuzzing."""

import argparse
import csv
from datetime import datetime, timezone
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
import time

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import reconcile_result_status as result_status  # noqa: E402

DEFAULT_FINALIZER = "/tmp/finalize_staged_result.sh"
OUTDIR_PATTERN = re.compile(r"^out-[A-Za-z0-9._-]+$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
STAGED_TARGETS = frozenset({
    "lightftp", "bftpd", "proftpd", "pure-ftpd", "exim", "live555",
    "kamailio", "forked-daapd", "lighttpd1",
})


class ReplayError(RuntimeError):
    pass


def parse_kv_status(path):
    values = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
    return values


def atomic_write_status(path, values):
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(f"{key}={value}\n" for key, value in values.items())
    fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_name, 0o644)
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def manifest_rows(path):
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        required = {"container_id", "fuzzer", "outdir", "archive_name"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ReplayError("result manifest is missing required columns")
        rows = list(reader)
    names = [row["archive_name"] for row in rows]
    if len(names) != len(set(names)):
        raise ReplayError("result manifest contains duplicate archive names")
    return rows


def raw_metadata_matches(raw_path, outdir, expected_exit):
    try:
        with tarfile.open(raw_path, "r:*") as archive:
            members = archive.getmembers()
            if not members:
                raise ReplayError("raw snapshot is empty")
            for member in members:
                member_path = PurePosixPath(member.name)
                if (member_path.is_absolute() or ".." in member_path.parts or
                        not member_path.parts or member_path.parts[0] != outdir):
                    raise ReplayError("raw snapshot contains an unsafe path")
            metadata = [member for member in members if member.isfile() and
                        member.name == f"{outdir}/staged-result.meta"]
            if len(metadata) != 1:
                raise ReplayError("raw snapshot has no unique staged-result.meta")
            stream = archive.extractfile(metadata[0])
            if stream is None:
                raise ReplayError("staged-result.meta cannot be read")
            fields = {}
            for line in io.TextIOWrapper(stream, encoding="utf-8"):
                if "=" in line:
                    key, value = line.rstrip("\n").split("=", 1)
                    fields[key] = value
            if fields.get("fuzzer_exit_code") != expected_exit:
                raise ReplayError("raw snapshot fuzzer exit code disagrees with status")
    except (OSError, tarfile.TarError, UnicodeError) as error:
        raise ReplayError(f"cannot read raw snapshot metadata: {error}") from error


def validate_formal_archive(archive_path, outdir):
    contract = SCRIPT_DIR / "archive_contract.sh"
    check = subprocess.run(
        ["bash", "-c",
         'source "$1" && archive_tar_is_structurally_complete "$2"',
         "archive-contract", str(contract), str(archive_path)],
        text=True, capture_output=True)
    if check.returncode:
        raise ReplayError("formal archive failed structural contract")

    try:
        acceptance = result_status.coverage_acceptance(archive_path)
        if acceptance != "complete":
            raise ReplayError(f"coverage terminal acceptance is {acceptance}")
        with tarfile.open(archive_path, "r:gz") as archive:
            coverage_members = [member for member in archive.getmembers()
                                if member.isfile() and
                                member.name == f"{outdir}/cov_over_time.csv"]
            if len(coverage_members) != 1:
                raise ReplayError("formal archive has no unique cov_over_time.csv")
            coverage_stream = archive.extractfile(coverage_members[0])
            if coverage_stream is None:
                raise ReplayError("cov_over_time.csv cannot be read")
            with io.TextIOWrapper(coverage_stream, encoding="utf-8") as text_stream:
                reader = csv.DictReader(text_stream)
                if not reader.fieldnames or not {"l_abs", "b_abs"}.issubset(reader.fieldnames):
                    raise ReplayError("coverage CSV is missing l_abs or b_abs")
                measured = False
                for coverage_row in reader:
                    try:
                        lines = int(coverage_row["l_abs"])
                        branches = int(coverage_row["b_abs"])
                    except (TypeError, ValueError):
                        continue
                    if lines >= 0 and branches >= 0:
                        measured = True
                if not measured:
                    raise ReplayError("coverage CSV has no numeric l_abs/b_abs row")
            audit_members = [member for member in archive.getmembers()
                             if member.isfile() and
                             member.name == f"{outdir}/coverage_audit.json"]
            if len(audit_members) != 1:
                raise ReplayError("formal archive has no unique coverage_audit.json")
            audit_stream = archive.extractfile(audit_members[0])
            if audit_stream is None:
                raise ReplayError("coverage_audit.json cannot be read")
            try:
                audit = json.load(audit_stream)
            except (UnicodeError, ValueError) as error:
                raise ReplayError("coverage_audit.json is invalid JSON") from error
            if not isinstance(audit, dict):
                raise ReplayError("coverage_audit.json must contain a JSON object")
    except ReplayError:
        raise
    except (OSError, tarfile.TarError, UnicodeError, ValueError, KeyError, TypeError) as error:
        raise ReplayError(f"formal archive audit validation failed: {error}") from error


def sample_status_path(results_dir, archive_name):
    return results_dir / ".sample_status" / f"{archive_name}.status"


def generate_run_summary(results_dir, rows):
    """Refresh the summary from published snapshots and formal archives."""
    timeout_values = set()
    for row in rows:
        archive = results_dir / row["archive_name"]
        values = parse_kv_status(sample_status_path(results_dir, row["archive_name"]))
        if not archive.is_file():
            return False
        if values.get("status") == "awaiting_replay":
            if values.get("snapshot_archive") != row["archive_name"]:
                return False
        elif (values.get("status") not in ("completed", "failed") or
              values.get("archive_files_complete") != "true" or
              values.get("coverage_acceptance") != "complete"):
            return False
        timeout_min = values.get("timeout_min", "")
        if timeout_min.isdigit():
            timeout_values.add(timeout_min)

    if not rows:
        return False
    summary_script = SCRIPT_DIR.parent / "analysis" / "run_summary.py"
    if not summary_script.is_file():
        raise ReplayError(f"run summary script is missing: {summary_script}")

    output_path = results_dir / "run_summary.csv"
    fd, temporary_name = tempfile.mkstemp(
        prefix="run_summary.csv.stage2.", suffix=".tmp", dir=results_dir)
    os.close(fd)
    temporary_path = Path(temporary_name)
    try:
        command = ["python3", str(summary_script), str(results_dir),
                   "--output", str(temporary_path)]
        if len(timeout_values) == 1:
            command.extend(["--timeout-min", next(iter(timeout_values))])
        completed = subprocess.run(command, text=True, capture_output=True)
        if completed.returncode or not temporary_path.is_file() or temporary_path.stat().st_size == 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            raise ReplayError("run summary generation failed" +
                              (f": {detail[-1000:]}" if detail else ""))
        os.chmod(temporary_path, 0o644)
        os.replace(temporary_path, output_path)
    finally:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass
    return True


def prepare_replay_container(container_id, outdir, staged_stopped):
    if not staged_stopped:
        return
    inspected = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", container_id],
        text=True, capture_output=True)
    if inspected.returncode or inspected.stdout.strip() not in ("true", "false"):
        raise ReplayError(f"cannot inspect staged container {container_id}")
    if inspected.stdout.strip() == "true":
        return

    with tempfile.TemporaryDirectory(prefix="loopfuzz-replay-marker-") as temporary:
        marker = Path(temporary) / "snapshot.ready"
        copied = subprocess.run(
            ["docker", "cp", f"{container_id}:/tmp/{outdir}.snapshot.ready", str(marker)],
            text=True, capture_output=True)
        if copied.returncode or not marker.is_file() or marker.read_text() != f"snapshot_ready={outdir}\n":
            raise ReplayError("stopped container has no valid replay marker; refusing to restart fuzzing")

    started = subprocess.run(["docker", "start", container_id], text=True, capture_output=True)
    if started.returncode:
        raise ReplayError(f"cannot start replay container {container_id}: {started.stderr.strip()}")
    for _ in range(20):
        ready = subprocess.run(["docker", "exec", container_id, "test", "-f",
                                f"/tmp/{outdir}.snapshot.ready"],
                               text=True, capture_output=True)
        if ready.returncode == 0:
            return
        time.sleep(0.25)
    stop_replay_container(container_id)
    raise ReplayError("replay container did not become ready")


def stop_replay_container(container_id):
    try:
        stopped = subprocess.run(["docker", "stop", "--time", "2", container_id],
                                 text=True, capture_output=True)
        if stopped.returncode:
            print(f"[replay] warning: could not stop {container_id}: {stopped.stderr.strip()}",
                  file=sys.stderr)
    except OSError as error:
        print(f"[replay] warning: could not stop {container_id}: {error}", file=sys.stderr)


def run_sample(results_dir, row, finalizer, clean_containers):
    archive_name = row["archive_name"]
    if Path(archive_name).name != archive_name or not archive_name.endswith(".tar.gz"):
        raise ReplayError(f"unsafe archive name in manifest: {archive_name!r}")
    image = row.get("image_name") or row.get("image")
    if row.get("fuzzer") != "loopfuzz" or image not in STAGED_TARGETS:
        raise ReplayError("awaiting replay entry is not a supported LoopFuzz target")
    outdir = row["outdir"]
    if not OUTDIR_PATTERN.fullmatch(outdir):
        raise ReplayError("invalid outdir in manifest")

    status_path = sample_status_path(results_dir, archive_name)
    values = parse_kv_status(status_path)
    if values.get("status") != "awaiting_replay":
        return "skipped"

    lock_path = status_path.with_suffix(status_path.suffix + ".replay.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "locked"

        # Re-read after locking so another invocation cannot race a status change.
        values = parse_kv_status(status_path)
        if values.get("status") != "awaiting_replay":
            return "skipped"
        return _run_locked_sample(results_dir, row, values, status_path,
                                  finalizer, clean_containers)


def _run_locked_sample(results_dir, row, values, status_path, finalizer, clean_containers):
    archive_name = row["archive_name"]
    outdir = row["outdir"]
    container_id = values.get("container_id", row.get("container_id", ""))
    snapshot_name = values.get("snapshot_archive") or values.get("raw_archive", "")
    snapshot_hash = values.get("snapshot_sha256") or values.get("raw_sha256", "")
    container_snapshot_hash = values.get("container_snapshot_sha256") or snapshot_hash
    fuzzer_exit = values.get("fuzzer_exit_code", "")
    oom_killed = values.get("oom_killed", "")
    skipcount = values.get("skipcount", "")
    staged_stopped = values.get("container_stopped") == "true"
    replay_attempted = False
    formal_published = False

    try:
        if not container_id or container_id != row.get("container_id"):
            raise ReplayError("container ID is missing or disagrees with manifest")
        expected_snapshot = archive_name
        previous_snapshot = f".forensics/{archive_name[:-7]}.tar"
        legacy_snapshot = f"{archive_name[:-7]}.raw.tar"
        if snapshot_name not in (expected_snapshot, previous_snapshot, legacy_snapshot):
            raise ReplayError("snapshot_archive is missing or disagrees with manifest")
        if not SHA256_PATTERN.fullmatch(snapshot_hash):
            raise ReplayError("snapshot_sha256 is missing or invalid")
        if not SHA256_PATTERN.fullmatch(container_snapshot_hash):
            raise ReplayError("container_snapshot_sha256 is missing or invalid")
        if not fuzzer_exit.isdigit():
            raise ReplayError("fuzzer_exit_code is missing or invalid")
        if oom_killed not in ("true", "false"):
            raise ReplayError("oom_killed is missing or invalid")
        if not skipcount.isdigit() or int(skipcount) < 1:
            raise ReplayError("skipcount is missing or invalid")

        raw_path = results_dir / snapshot_name
        backup_path = results_dir / ".forensics" / f"{archive_name}.pending"
        if snapshot_name == archive_name and backup_path.is_file():
            raw_path = backup_path
        if not raw_path.is_file() or raw_path.stat().st_size == 0:
            raise ReplayError(f"snapshot is missing: {snapshot_name}")
        digest = hashlib.sha256()
        with raw_path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != snapshot_hash:
            raise ReplayError("snapshot SHA256 does not match status")
        raw_metadata_matches(raw_path, outdir, fuzzer_exit)

        result_dir = results_dir.resolve()
        fd, temporary_name = tempfile.mkstemp(
            prefix=archive_name + ".stage2.", suffix=".tmp", dir=result_dir)
        os.close(fd)
        os.unlink(temporary_name)
        temporary_path = Path(temporary_name)
        try:
            prepare_replay_container(container_id, outdir, staged_stopped)
            replay_attempted = True
            command = ["docker", "exec", container_id, "bash", finalizer,
                       outdir, skipcount, container_snapshot_hash,
                       row.get("image_name") or row["image"]]
            completed = subprocess.run(command, text=True, capture_output=True)
            if completed.returncode:
                detail = completed.stderr.strip() or completed.stdout.strip()
                raise ReplayError(
                    f"container replay failed with exit {completed.returncode}" +
                    (f": {detail[-1000:]}" if detail else ""))
            remote_archive = f"/home/ubuntu/experiments/{outdir}.tar.gz"
            copied = subprocess.run(
                ["docker", "cp", f"{container_id}:{remote_archive}", str(temporary_path)],
                text=True, capture_output=True)
            if copied.returncode:
                detail = copied.stderr.strip() or copied.stdout.strip()
                raise ReplayError("cannot retrieve formal archive" +
                                  (f": {detail[-1000:]}" if detail else ""))
            validate_formal_archive(temporary_path, outdir)

            destination = result_dir / archive_name
            snapshot_stat = destination.stat()
            os.chmod(temporary_path, snapshot_stat.st_mode & 0o777)
            if (temporary_path.stat().st_uid != snapshot_stat.st_uid or
                    temporary_path.stat().st_gid != snapshot_stat.st_gid):
                os.chown(temporary_path, snapshot_stat.st_uid, snapshot_stat.st_gid)
            if snapshot_name == archive_name and not backup_path.exists():
                backup_path.parent.mkdir(parents=True, exist_ok=True)
                os.link(destination, backup_path)
            os.replace(temporary_path, destination)
            final_values = values.copy()
            final_values["archive_name"] = archive_name
            final_values["status"] = "completed" if fuzzer_exit == "0" and oom_killed == "false" else "failed"
            if final_values["status"] == "completed":
                final_values["reason"] = "completed"
            elif oom_killed == "true":
                final_values["reason"] = "oom_killed"
            else:
                final_values["reason"] = f"fuzzer_exit_code_{fuzzer_exit}"
            final_values["archive_files_complete"] = "true"
            final_values["coverage_acceptance"] = "complete"
            final_values["replay_completed_at"] = datetime.now(timezone.utc).isoformat()
            for key in ("snapshot_archive", "snapshot_sha256", "container_snapshot_sha256",
                        "raw_archive", "raw_sha256"):
                final_values.pop(key, None)
            final_values.pop("replay_last_error", None)
            final_values.pop("replay_last_attempt_at", None)
            try:
                atomic_write_status(status_path, final_values)
            except OSError:
                if snapshot_name == archive_name:
                    os.replace(backup_path, destination)
                raise
            formal_published = True
            if snapshot_name == archive_name:
                try:
                    backup_path.unlink(missing_ok=True)
                except OSError as error:
                    print(f"[replay] warning: could not remove temporary snapshot link: {error}",
                          file=sys.stderr)
            stop_replay_container(container_id)
            if clean_containers:
                try:
                    removed = subprocess.run(["docker", "rm", container_id],
                                             text=True, capture_output=True)
                    if removed.returncode:
                        print(f"[replay] warning: could not remove {container_id}", file=sys.stderr)
                except OSError as error:
                    print(f"[replay] warning: could not remove {container_id}: {error}",
                          file=sys.stderr)
            return final_values["status"]
        finally:
            if staged_stopped and replay_attempted and not formal_published:
                stop_replay_container(container_id)
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
    except (OSError, ReplayError, subprocess.SubprocessError) as error:
        values["status"] = "awaiting_replay"
        values["replay_last_error"] = str(error).replace("\n", " ")[:1500]
        values["replay_last_attempt_at"] = datetime.now(timezone.utc).isoformat()
        try:
            atomic_write_status(status_path, values)
        except OSError as status_error:
            print(f"[replay] {archive_name}: {error}; status update failed: {status_error}",
                  file=sys.stderr)
        else:
            print(f"[replay] {archive_name}: {error}; snapshot kept for retry", file=sys.stderr)
        return "failed"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Replay and audit staged LoopFuzz results")
    parser.add_argument("results_dir", type=Path)
    parser.add_argument("archive_name", nargs="*",
                        help="optional exact archive names from the result manifest")
    parser.add_argument("--finalizer", default=os.environ.get(
        "CHATAFL_STAGED_FINALIZER_CONTAINER_PATH", DEFAULT_FINALIZER))
    parser.add_argument("--clean-containers", action="store_true",
                        help="remove containers after successful formalization")
    args = parser.parse_args(argv)

    manifest = args.results_dir / ".result_manifest.tsv"
    if not args.results_dir.is_dir() or not manifest.is_file():
        parser.error("results directory or .result_manifest.tsv is missing")
    try:
        rows = manifest_rows(manifest)
    except (OSError, UnicodeError, ReplayError) as error:
        parser.error(str(error))
    selected = set(args.archive_name)
    known = {row["archive_name"] for row in rows}
    unknown = selected - known
    if unknown:
        parser.error("archive not found in manifest: " + ", ".join(sorted(unknown)))

    totals = {"completed": 0, "failed": 0, "skipped": 0, "locked": 0}
    for row in rows:
        archive_name = row["archive_name"]
        if selected and archive_name not in selected:
            continue
        status_path = sample_status_path(args.results_dir, archive_name)
        if parse_kv_status(status_path).get("status") != "awaiting_replay":
            totals["skipped"] += 1
            continue
        try:
            outcome = run_sample(args.results_dir, row, args.finalizer,
                                 args.clean_containers)
        except ReplayError as error:
            print(f"[replay] {archive_name}: {error}", file=sys.stderr)
            totals["failed"] += 1
            continue
        totals[outcome] = totals.get(outcome, 0) + 1
        if outcome in ("completed", "failed"):
            print(f"[replay] {archive_name}: {outcome}")

    try:
        if generate_run_summary(args.results_dir, rows):
            print(f"[replay] summary: {args.results_dir / 'run_summary.csv'}")
    except (OSError, ReplayError, subprocess.SubprocessError) as error:
        print(f"[replay] run summary: {error}", file=sys.stderr)
        totals["failed"] += 1

    print("[replay] " + " ".join(f"{key}={value}" for key, value in totals.items()))
    return 1 if totals["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
