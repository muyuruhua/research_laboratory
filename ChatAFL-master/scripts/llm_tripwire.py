#!/usr/bin/env python3
"""Audit container LLM ledgers without executing inside the containers.

The optional state file makes successive invocations a rate tripwire. A
missing or unreadable ledger is unknown, never a zero-call observation.
"""

import argparse
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


LEDGER_PATH = "/home/ubuntu/experiments/out-forked-daapd-loopfuzz/llm-calls.jsonl"
STATE_VERSION = 1


def docker_command(*args):
    return subprocess.run(["docker", *args], capture_output=True, check=False, timeout=60)


def list_containers(name_regex, docker=docker_command):
    result = docker("ps", "-a", "--format", "{{.Names}}\t{{.Status}}")
    if result.returncode:
        raise ValueError("docker ps failed: " + result.stderr.decode(errors="replace").strip())
    containers = []
    for line in result.stdout.decode().splitlines():
        name, sep, status = line.partition("\t")
        if not sep:
            raise ValueError("docker ps returned an invalid container row")
        if name_regex.search(name):
            containers.append((name, status))
    return containers


def parse_ledger(payload):
    calls = tokens = 0
    last_attempt_ms = None
    for line_number, line in enumerate(payload.splitlines(), 1):
        try:
            row = json.loads(line)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"invalid ledger JSON at line {line_number}: {exc}") from exc
        attempted = row.get("outbound_attempted") if isinstance(row, dict) else None
        if not isinstance(attempted, bool):
            raise ValueError(f"missing boolean outbound_attempted at line {line_number}")
        if attempted:
            calls += 1
            for key in ("prompt_tokens", "completion_tokens"):
                value = row.get(key, 0)
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise ValueError(f"invalid {key} at line {line_number}")
                tokens += value
            timestamp = row.get("time_ms")
            if isinstance(timestamp, int) and not isinstance(timestamp, bool):
                last_attempt_ms = max(last_attempt_ms or timestamp, timestamp)
    return calls, tokens, last_attempt_ms


def read_container_ledger(name, ledger_path=LEDGER_PATH, docker=docker_command):
    result = docker("cp", f"{name}:{ledger_path}", "-")
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise ValueError("docker cp failed: " + detail[:300])
    try:
        with tarfile.open(fileobj=io.BytesIO(result.stdout), mode="r:") as archive:
            files = [member for member in archive if member.isfile()]
            if len(files) != 1 or Path(files[0].name).name != Path(ledger_path).name:
                raise ValueError("docker cp returned no unique ledger file")
            stream = archive.extractfile(files[0])
            if stream is None:
                raise ValueError("docker cp returned an unreadable ledger file")
            return parse_ledger(stream.read())
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ValueError(f"invalid docker cp archive: {exc}") from exc


def read_state(path):
    if path is None or not path.exists():
        return {}
    try:
        state = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read state file: {exc}") from exc
    if (not isinstance(state, dict) or state.get("version") != STATE_VERSION or
            not isinstance(state.get("containers"), dict)):
        raise ValueError("invalid state file schema")
    return state["containers"]


def write_state(path, containers):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".llm-tripwire-", delete=False)
    try:
        os.chmod(handle.name, 0o600)
        with handle:
            json.dump({"version": STATE_VERSION, "containers": containers}, handle, sort_keys=True)
            handle.write("\n")
        os.replace(handle.name, path)
    finally:
        if os.path.exists(handle.name):
            os.unlink(handle.name)


def sample(name_regex, state_path=None, threshold_per_hour=800, now=None,
           docker=docker_command):
    now = time.time() if now is None else now
    previous = read_state(state_path)
    containers = list_containers(name_regex, docker)
    rows = []
    next_state = previous.copy()
    known_total = 0
    partial_rate = 0.0
    complete_rate = bool(state_path and containers)
    unknown = []
    for name, status in containers:
        row = {"name": name, "container_status": status, "attempted": None,
               "reported_tokens": None, "delta_calls": None, "rate_per_hour": None}
        try:
            calls, tokens, last_attempt_ms = read_container_ledger(name, docker=docker)
            old = previous.get(name)
            if old is not None and (not isinstance(old, dict) or
                                    not isinstance(old.get("attempted"), int) or
                                    not isinstance(old.get("sample_time"), (int, float)) or
                                    calls < old["attempted"]):
                raise ValueError("ledger count regressed or state entry is invalid")
            row.update(attempted=calls, reported_tokens=tokens,
                       last_attempt_ms=last_attempt_ms)
            known_total += calls
            if state_path:
                if old is not None and now > old["sample_time"]:
                    delta = calls - old["attempted"]
                    rate = delta * 3600 / (now - old["sample_time"])
                    row.update(delta_calls=delta, rate_per_hour=rate)
                    partial_rate += rate
                else:
                    complete_rate = False
                next_state[name] = {"attempted": calls, "sample_time": now}
        except ValueError as exc:
            row["error"] = str(exc)
            unknown.append(name)
            complete_rate = False
        rows.append(row)
    if not containers:
        unknown.append("no matching containers")
    if state_path:
        write_state(state_path, next_state)
    alert = partial_rate > threshold_per_hour
    status = "alert" if alert else "unknown" if unknown else "ok" if complete_rate else "baseline"
    return {
        "sample_time_utc": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "status": status,
        "known_attempted": known_total,
        "total_attempted": None if unknown else known_total,
        "team_rate_per_hour": partial_rate if complete_rate else None,
        "partial_rate_per_hour": partial_rate if state_path else None,
        "threshold_per_hour": threshold_per_hour,
        "unknown_containers": unknown,
        "containers": rows,
        "http_403_count": None,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name-regex", default="ablation_",
                        help="regex selecting Docker container names (default: ablation_)")
    parser.add_argument("--state", type=Path,
                        help="persistent state file for rates across invocations")
    parser.add_argument("--threshold-per-hour", type=int, default=800)
    args = parser.parse_args(argv)
    try:
        report = sample(re.compile(args.name_regex), args.state, args.threshold_per_hour)
    except (OSError, ValueError, re.error, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"status": "unknown", "error": str(exc)}))
        return 3
    print(json.dumps(report, ensure_ascii=True))
    return 2 if report["status"] == "alert" else 3 if report["status"] == "unknown" else 0


if __name__ == "__main__":
    sys.exit(main())
