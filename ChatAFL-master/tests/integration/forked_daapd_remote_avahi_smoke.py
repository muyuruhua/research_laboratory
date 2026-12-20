#!/usr/bin/env python3
"""Run the real native forked-daapd/Avahi smoke against installed image rootfs."""

import os
import re
import signal
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EXECUTOR = ROOT / "benchmark/scripts/execution/profuzzbench_exec_native_matrix.sh"


def fail(message, output=""):
    if output:
        print(output, file=sys.stderr)
    print(f"[forked-daapd-smoke] ERROR: {message}", file=sys.stderr)
    raise SystemExit(2)


def main():
    roots_value = os.environ.get("NATIVE_REMOTE_IMAGE_ROOTS")
    if not roots_value:
        fail("set NATIVE_REMOTE_IMAGE_ROOTS to the installed native rootfs bundle directory")
    roots = Path(roots_value).expanduser().resolve()
    for target in ("forked-daapd", "forked-daapd-stateafl"):
        rootfs = roots / target / "rootfs"
        if not rootfs.is_dir():
            fail(f"missing {target} rootfs: {rootfs}")
    for command in ("proot", "dbus-daemon", "dbus-send"):
        if shutil.which(command) is None:
            fail(f"required host command is unavailable: {command}")

    results_value = os.environ.get("RESULTS_ROOT")
    results_root = Path(results_value).expanduser() if results_value else Path(tempfile.mkdtemp(prefix="chatafl-avahi-smoke-"))
    if not results_root.is_absolute():
        results_root = ROOT / results_root
    results_root = results_root.resolve()
    timestamp = os.environ.get("TIMESTAMP", f"forked-avahi-smoke-{os.getpid()}")
    run_dir = results_root / f"results-forked-daapd_{timestamp}"
    if run_dir.exists():
        fail(f"result directory already exists: {run_dir}; choose another TIMESTAMP")

    env = os.environ.copy()
    env.update({
        "NATIVE_IMAGE_ROOTS": str(roots),
        "RESULTS_ROOT": str(results_root),
        "TIMESTAMP": timestamp,
    })
    env.setdefault("CHATAFL_MOCK_LLM", "1")
    env.setdefault("CHATAFL_LLM_TOTAL_CALL_CAP", "1")
    command = [str(EXECUTOR), "1", "15", "forked-daapd", "all"]
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    try:
        output, _ = process.communicate(timeout=240)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            output, _ = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            output, _ = process.communicate()
        fail("native forked-daapd startup exceeded 240 seconds", output)

    status_files = list((run_dir / ".sample_status").glob("*.status"))
    stats_files = list(run_dir.glob("out-forked-daapd-*_1/fuzzer_stats"))
    logs = list(run_dir.glob("native-forked-daapd-*-1.log"))
    avahi_logs = list(run_dir.glob("native-forked-daapd-*-1-avahi.log"))
    detail = "\n".join(path.read_text(errors="replace") for path in logs)
    avahi_detail = "\n".join(path.read_text(errors="replace") for path in avahi_logs)
    expected_fuzzers = {"aflnet", "chatafl", "loopfuzz", "stateafl"}
    problems = []
    if process.returncode != 0:
        problems.append(f"native matrix exited with status {process.returncode}")
    statuses = [
        dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
        for path in status_files
    ]
    if (len(status_files) != 4
            or {status.get("fuzzer") for status in statuses} != expected_fuzzers
            or any(status.get("status") != "completed" for status in statuses)):
        problems.append(f"expected four completed status files, found {len(status_files)}")
    counts = {}
    for path in stats_files:
        match = re.search(r"^execs_done\s*:\s*(\d+)\s*$", path.read_text(errors="replace"), re.MULTILINE)
        if match:
            fuzzer = path.parent.name.removeprefix("out-forked-daapd-").removesuffix("_1")
            counts[fuzzer] = int(match.group(1))
    if set(counts) != expected_fuzzers or any(count <= 0 for count in counts.values()):
        problems.append(f"expected four fuzzer_stats files with positive exec counts, found {len(stats_files)}")
    avahi_started = {
        path.name.removeprefix("native-forked-daapd-").removesuffix("-1-avahi.log")
        for path in avahi_logs
        if "Server startup complete." in path.read_text(errors="replace")
    }
    if avahi_started != expected_fuzzers:
        problems.append(f"expected four Avahi logs confirming server startup, found {len(avahi_logs)}")
    if "PROGRAM ABORT" in detail:
        problems.append("one or more fuzzer logs contain PROGRAM ABORT")
    if problems:
        fail("; ".join(problems), output + "\n" + detail + "\n" + avahi_detail)

    print(output, end="" if output.endswith("\n") else "\n")
    print(f"[forked-daapd-smoke] PASS: all four native fuzzer runs completed; results: {run_dir}")


if __name__ == "__main__":
    main()
