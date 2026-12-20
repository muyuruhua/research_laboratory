#!/usr/bin/env python3
"""Compare the same requests under model-side decoding and system conditions."""

import json
from pathlib import Path
import time
import urllib.request

root = Path(__file__).resolve().parent
requests = json.loads((root / "qwen_requests.json").read_text())
conditions = {
    "greedy": {"temperature": 0},
    "format_system": {"temperature": 0.5, "system":
        "Return only wire-ready FTP commands. Use exactly one command per line. "
        "Never put spaces or tabs after a command line; every line must end "
        "immediately after its final command character. Preserve the existing "
        "USER and PASS values byte-for-byte."},
}
for condition, changes in conditions.items():
    with (root / (condition + ".jsonl")).open("w", buffering=1) as output:
        for index, row in enumerate(requests, 1):
            body = dict(row["request"])
            body["model"] = "Qwen3-4B"
            body["temperature"] = changes["temperature"]
            if "system" in changes:
                body["messages"] = [dict(message) for message in body["messages"]]
                body["messages"][0]["content"] = changes["system"]
            request = urllib.request.Request(
                "http://127.0.0.1:8000/v1/chat/completions",
                data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json"})
            started = time.monotonic()
            try:
                with urllib.request.urlopen(request, timeout=180) as response:
                    payload = json.load(response)
                answer = payload["choices"][0]["message"].get("content") or ""
                record = {"request_id": row["request_id"], "answer": answer,
                          "finish_reason": payload["choices"][0].get("finish_reason"),
                          "seconds": round(time.monotonic() - started, 2)}
            except Exception as error:
                record = {"request_id": row["request_id"], "error": str(error)}
            output.write(json.dumps(record) + "\n")
            print(condition, index, row["request_id"],
                  "trailing_lines", sum(line.endswith("  ") for line in
                                         record.get("answer", "").splitlines()),
                  "seconds", record.get("seconds"), flush=True)
