#!/usr/bin/env python3
"""Run the archived lightftp requests against the local remote Qwen service."""

import json
from pathlib import Path
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parent
URL = "http://127.0.0.1:8000/v1/chat/completions"
rows = json.loads((ROOT / "qwen_requests.json").read_text())
with (ROOT / "qwen_results.jsonl").open("w", buffering=1) as output:
    for index, row in enumerate(rows, 1):
        body = dict(row["request"])
        body["model"] = "Qwen3-4B"
        request = urllib.request.Request(
            URL, data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"})
        started = time.monotonic()
        result = {"request_id": row["request_id"]}
        try:
            with urllib.request.urlopen(request, timeout=180) as response:
                payload = json.load(response)
            choice = payload["choices"][0]
            result.update(model_served=payload.get("model"),
                          finish_reason=choice.get("finish_reason"),
                          answer=choice["message"].get("content") or "",
                          usage=payload.get("usage"))
        except (urllib.error.URLError, TimeoutError, KeyError, ValueError) as error:
            result["error"] = str(error)
        result["seconds"] = round(time.monotonic() - started, 2)
        output.write(json.dumps(result, ensure_ascii=False) + "\n")
        print(f"{index}/{len(rows)} {row['request_id']} "
              f"{result.get('finish_reason', result.get('error'))} "
              f"{result['seconds']}s", flush=True)
