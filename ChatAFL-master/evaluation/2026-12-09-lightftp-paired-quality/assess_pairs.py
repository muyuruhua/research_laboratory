#!/usr/bin/env python3
"""Assess paired lightftp responses with the same LoopFuzz seed writer."""

from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
WRITER = Path("/tmp/seed_postprocess_paired")
ARG_REQUIRED = {"CWD", "DELE", "EPRT", "HOST", "LANG", "MFMT", "MKD",
                "MODE", "OPTS", "PASS", "PORT", "PROT", "REST", "RETR",
                "RNFR", "RNTO", "SITE", "SIZE", "STOR", "TYPE", "USER",
                "XCRC", "XMD5", "XMKD"}


def is_subsequence(needle, haystack):
    it = iter(haystack)
    return all(any(line == wanted for line in it) for wanted in needle)


def assess(pair, answer):
    prompt = pair["request"]["messages"][-1]["content"]
    source = prompt.split("The following is one sequence of FTP client requests:\n", 1)[1]
    source = source.split("Please add", 1)[0]
    source_lines = [line.strip() for line in source.splitlines() if line.strip()]
    required_text = re.search(r"Please add (.*?) client requests", prompt, re.S).group(1)
    required = [word.strip().upper() for word in required_text.split(",")]
    with tempfile.TemporaryDirectory() as directory:
        raw = Path(directory) / "raw.txt"
        seed = Path(directory) / "seed.raw"
        raw.write_text(answer)
        process = subprocess.run([WRITER, raw, "FTP", seed],
                                 capture_output=True, text=True)
        wire = seed.read_bytes() if process.returncode == 0 and seed.exists() else b""
    lines = [line for line in wire.split(b"\r\n") if line]
    decoded = [line.decode("utf-8", "replace") for line in lines]
    trimmed = [line.strip() for line in decoded]
    verbs = [line.split(maxsplit=1)[0].upper() if line.split() else ""
             for line in trimmed]
    missing_args = [line for line, verb in zip(trimmed, verbs)
                    if verb in ARG_REQUIRED and len(line.split(maxsplit=1)) == 1]
    mfmt = [line for line, verb in zip(trimmed, verbs) if verb == "MFMT"]
    mfmt_valid = all(re.fullmatch(r"MFMT [0-9]{14} \S+", line) for line in mfmt)
    return {
        "request_id": pair["request_id"],
        "required_commands": required,
        "writer_exit": process.returncode,
        "raw_fence": "```" in answer,
        "raw_literal_crlf": "\\r\\n" in answer,
        "raw_trailing_space_lines": sum(bool(re.search(r"[ \t]+$", line))
                                         for line in answer.splitlines()),
        "wire_fence": b"```" in wire,
        "wire_literal_crlf": b"\\r\\n" in wire,
        "wire_internal_blank": b"\r\n\r\n" in wire.rstrip(b"\r\n"),
        "wire_trailing_space_lines": sum(line.endswith((b" ", b"\t")) for line in lines),
        "wire_line_count": len(lines),
        "source_subsequence": is_subsequence(source_lines, trimmed),
        "credential_values_preserved": trimmed[:2] == source_lines[:2],
        "credentials_byte_exact": decoded[:2] == source_lines[:2],
        "required_present": all(verb in verbs for verb in required),
        "missing_required_arguments": missing_args,
        "mfmt_lines": mfmt,
        "mfmt_rfc3659_syntax": mfmt_valid,
        "ends_quit": bool(verbs) and verbs[-1] == "QUIT",
        "first_lines": decoded[:5],
    }


def main():
    pairs = json.loads((HERE / "archive_pairs.json").read_text())
    qwen = {row["request_id"]: row for row in map(json.loads,
            (HERE / "qwen_results.jsonl").read_text().splitlines())}
    rows = []
    for pair in pairs:
        for model, answer in (("gpt-4o-mini", pair["gpt_answer"]),
                              ("Qwen3-4B", qwen[pair["request_id"]].get("answer", ""))):
            record = assess(pair, answer)
            record["model"] = model
            record["finish_reason"] = (pair["gpt_finish_reason"] if model == "gpt-4o-mini"
                                       else qwen[pair["request_id"]].get("finish_reason"))
            rows.append(record)
    (HERE / "assessment.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    for model in ("gpt-4o-mini", "Qwen3-4B"):
        subset = [row for row in rows if row["model"] == model]
        flags = ("writer_exit", "raw_fence", "raw_literal_crlf", "wire_fence",
                 "wire_literal_crlf", "wire_internal_blank", "source_subsequence",
                 "credential_values_preserved", "credentials_byte_exact",
                 "required_present", "mfmt_rfc3659_syntax", "ends_quit")
        print(model, len(subset),
              {key: (Counter(row[key] for row in subset) if key == "writer_exit"
                     else sum(bool(row[key]) for row in subset)) for key in flags})
        print("trailing lines", sum(row["wire_trailing_space_lines"] for row in subset),
              "cases", sum(row["wire_trailing_space_lines"] > 0 for row in subset),
              "missing-arg cases", sum(bool(row["missing_required_arguments"]) for row in subset),
              "mfmt invalid cases", sum(bool(row["mfmt_lines"]) and
                                        not row["mfmt_rfc3659_syntax"] for row in subset))


if __name__ == "__main__":
    main()
