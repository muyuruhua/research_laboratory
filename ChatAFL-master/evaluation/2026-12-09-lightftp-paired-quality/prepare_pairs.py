#!/usr/bin/env python3
"""Select archived lightftp gateway calls for an exact-prompt Qwen comparison."""

import json
from pathlib import Path
import tarfile


HERE = Path(__file__).resolve().parent
ARCHIVE = (HERE.parents[3] / "Key_Experiment/ablation_20261125/"
           "results-lightftp_ablation_q1a512_timed-20261122T164210-1080931/"
           "out-lightftp-loopfuzz_1.tar.gz")
PREFIX = "out-lightftp-loopfuzz/"


def main():
    with tarfile.open(ARCHIVE, "r:gz") as archive:
        calls = [json.loads(line) for line in archive.extractfile(
            PREFIX + "llm-calls.jsonl")]
        ids = [row["request_id"] for row in calls
               if row.get("status") == "ok" and row.get("channel") == "enrichment"]
        assert len(ids) >= 90, len(ids)
        # Ten calls for each of the two source seeds, spread across their 45 variants.
        positions = [round(i * 44 / 9) for i in range(10)]
        selected = [ids[i] for i in positions + [45 + i for i in positions]]
        pairs = []
        for request_id in selected:
            base = PREFIX + "llm-archive/" + request_id
            request = json.load(archive.extractfile(base + ".req"))
            response = json.load(archive.extractfile(base + ".resp"))
            choice = response["choices"][0]
            pairs.append({
                "request_id": request_id,
                "request": request,
                "gpt_model_served": response.get("model"),
                "gpt_finish_reason": choice.get("finish_reason"),
                "gpt_answer": choice["message"].get("content") or "",
            })
    (HERE / "archive_pairs.json").write_text(
        json.dumps(pairs, ensure_ascii=False, indent=2))
    (HERE / "qwen_requests.json").write_text(
        json.dumps([{"request_id": row["request_id"], "request": row["request"]}
                    for row in pairs], ensure_ascii=False))
    print("selected", len(pairs), "gateway pairs; models",
          sorted({row["gpt_model_served"] for row in pairs}))


if __name__ == "__main__":
    main()
