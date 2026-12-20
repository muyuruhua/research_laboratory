#!/usr/bin/env python3
"""Evaluate the disjoint 20-request holdout against the new 4B adapter."""

import json
from pathlib import Path
import time
import urllib.request

root = Path(__file__).resolve().parent
requests = json.loads((root / "qwen_requests.json").read_text())
with (root / "wire_lora_results.jsonl").open("w", buffering=1) as output:
    for index, row in enumerate(requests, 1):
        body = dict(row["request"])
        body["model"] = "Qwen3-4B"
        request = urllib.request.Request(
            "http://127.0.0.1:8004/v1/chat/completions",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"})
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=180) as response:
                payload = json.load(response)
            result = {"request_id": row["request_id"],
                      "model_served": payload.get("model"),
                      "answer": payload["choices"][0]["message"].get("content") or "",
                      "finish_reason": payload["choices"][0].get("finish_reason"),
                      "seconds": round(time.monotonic() - started, 2)}
        except Exception as error:
            result = {"request_id": row["request_id"], "error": str(error)}
        output.write(json.dumps(result) + "\n")
        print(index, row["request_id"],
              "trailing", sum(line.endswith(" ") for line in
                              result.get("answer", "").splitlines()),
              "finish", result.get("finish_reason", result.get("error")), flush=True)
