#!/usr/bin/env python3
"""Build model-only LoRA examples from disjoint historical gateway calls."""

import json
from pathlib import Path
import tarfile

from assess_pairs import assess
from prepare_pairs import ARCHIVE, PREFIX


HERE = Path(__file__).resolve().parent
heldout = {row["request_id"] for row in json.loads(
    (HERE / "archive_pairs.json").read_text())}

with tarfile.open(ARCHIVE, "r:gz") as archive:
    calls = [json.loads(line) for line in archive.extractfile(
        PREFIX + "llm-calls.jsonl")]
    ids = [row["request_id"] for row in calls
           if row.get("status") == "ok" and row.get("channel") == "enrichment"]
    rows = []
    rejected = []
    for request_id in ids:
        if request_id in heldout:
            continue
        base = PREFIX + "llm-archive/" + request_id
        request = json.load(archive.extractfile(base + ".req"))
        response = json.load(archive.extractfile(base + ".resp"))
        answer = response["choices"][0]["message"].get("content") or ""
        assessment = assess({"request_id": request_id, "request": request}, answer)
        sound = (assessment["source_subsequence"] and
                 assessment["credentials_byte_exact"] and
                 assessment["required_present"] and
                 not assessment["missing_required_arguments"] and
                 not assessment["raw_fence"] and
                 not assessment["wire_internal_blank"] and
                 assessment["ends_quit"] and
                 not assessment["wire_trailing_space_lines"])
        if not sound:
            rejected.append({"request_id": request_id, "assessment": assessment})
            continue
        rows.append({"request_id": request_id, "messages": request["messages"],
                     "answer": answer, "source": str(ARCHIVE)})

assert heldout.isdisjoint({row["request_id"] for row in rows})
(HERE / "model_train.jsonl").write_text("".join(
    json.dumps(row, ensure_ascii=False) + "\n" for row in rows))
(HERE / "model_train_rejected.json").write_text(json.dumps(rejected, indent=2))
print("heldout", len(heldout), "train", len(rows), "rejected", len(rejected))
