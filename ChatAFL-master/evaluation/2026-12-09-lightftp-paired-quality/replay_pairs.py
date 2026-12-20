#!/usr/bin/env python3
"""Replay paired seeds against the local LightFTP image, one FTP command at a time."""

from collections import Counter
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent
WRITER = Path("/tmp/seed_postprocess_paired")


def reply(reader):
    first = reader.readline().decode("latin1", "replace").rstrip("\r\n")
    lines = [first]
    if re.match(r"^\d{3}-", first):
        code = first[:3]
        for _ in range(50):
            line = reader.readline().decode("latin1", "replace").rstrip("\r\n")
            lines.append(line)
            if line.startswith(code + " "):
                break
    codes = re.findall(r"^\d{3}", lines[-1])
    return codes[0] if codes else None, lines


def replay(answer, container_name):
    with tempfile.TemporaryDirectory() as directory:
        raw = Path(directory) / "raw.txt"
        seed = Path(directory) / "seed.raw"
        raw.write_text(answer)
        subprocess.run([WRITER, raw, "FTP", seed],
                       capture_output=True, check=True)
        commands = [line.decode("latin1") for line in seed.read_bytes().split(b"\r\n")
                    if line]
    launch = subprocess.run([
        "docker", "run", "-d", "--rm", "--name", container_name,
        "--network", "host", "-w",
        "/home/ubuntu/experiments/LightFTP/Source/Release",
        "lightftp:latest", "./fftp", "fftp.conf", "2200",
    ], capture_output=True, text=True)
    if launch.returncode:
        return {"banner": None, "transcript": [], "error": launch.stderr.strip()}
    transcript = []
    try:
        for _ in range(30):
            try:
                conn = socket.create_connection(("127.0.0.1", 2200), timeout=1)
                break
            except ConnectionRefusedError:
                time.sleep(0.05)
        else:
            raise ConnectionRefusedError("LightFTP did not begin listening")
        with conn:
            conn.settimeout(3)
            reader = conn.makefile("rb")
            banner, _ = reply(reader)
            for command in commands:
                conn.sendall(command.encode("latin1") + b"\r\n")
                code, lines = reply(reader)
                transcript.append({"command": command, "status": code,
                                   "response": lines[-1]})
                if code == "221":
                    break
            reader.close()
    except (OSError, TimeoutError) as error:
        return {"banner": locals().get("banner"), "transcript": transcript,
                "error": str(error)}
    finally:
        subprocess.run(["docker", "stop", "-t", "0", container_name],
                       capture_output=True)
    return {"banner": banner, "transcript": transcript}


def main():
    pairs = json.loads((HERE / "archive_pairs.json").read_text())
    qwen = {row["request_id"]: row for row in map(json.loads,
            (HERE / "qwen_results.jsonl").read_text().splitlines())}
    rows = []
    for pair_index, pair in enumerate(pairs):
        for model, answer in (("gpt-4o-mini", pair["gpt_answer"]),
                              ("Qwen3-4B", qwen[pair["request_id"]]["answer"])):
            result = replay(answer, f"codex_seed_replay_{pair_index}_{model.replace('-', '')}")
            result.update(request_id=pair["request_id"], model=model)
            rows.append(result)
            codes = [item["status"] for item in result["transcript"]]
            print(model, pair["request_id"], "230", "230" in codes,
                  "221", "221" in codes, "5xx", sum(bool(code and code.startswith("5"))
                     for code in codes), "error", result.get("error", ""), flush=True)
    (HERE / "replay.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    for model in ("gpt-4o-mini", "Qwen3-4B"):
        subset = [row for row in rows if row["model"] == model]
        print(model, "sessions", len(subset), "login230",
              sum(any(item["status"] == "230" for item in row["transcript"])
                  for row in subset), "quit221",
              sum(any(item["status"] == "221" for item in row["transcript"])
                  for row in subset), "errors", Counter(row.get("error") for row in subset))


if __name__ == "__main__":
    main()
