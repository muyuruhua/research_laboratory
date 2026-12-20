#!/usr/bin/env python3
"""Train an isolated 4B LoRA on genuine, disjoint gateway prompt/reply pairs."""

import json
import os
from pathlib import Path
import random

os.environ.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

import torch
from peft import LoraConfig, TaskType, get_peft_model
from transformers import AutoModelForCausalLM, AutoTokenizer


ROOT = Path(__file__).resolve().parent
MODEL_DIR = Path("/home/apulis-dev/userdata/models/Qwen3-4B")
ADAPTER_DIR = Path("/home/apulis-dev/userdata/models/Qwen3-4B-lightftp-wire-lora-20261209")
rows = [json.loads(line) for line in (ROOT / "model_train.jsonl").read_text().splitlines()]
assert len(rows) >= 60, len(rows)
assert not ADAPTER_DIR.exists(), f"Refusing to overwrite {ADAPTER_DIR}"

random.Random(20261209).shuffle(rows)
torch.manual_seed(20261209)
tokenizer = AutoTokenizer.from_pretrained(MODEL_DIR, local_files_only=True)
model = AutoModelForCausalLM.from_pretrained(
    MODEL_DIR, local_files_only=True, torch_dtype=torch.bfloat16).to("cuda:0")
model.config.use_cache = False
model.gradient_checkpointing_enable()
model = get_peft_model(model, LoraConfig(
    r=8, lora_alpha=16, lora_dropout=0.05, bias="none",
    task_type=TaskType.CAUSAL_LM,
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
))
model.train()
optimizer = torch.optim.AdamW(
    (param for param in model.parameters() if param.requires_grad), lr=1e-4)
print("train_rows", len(rows), "trainable_parameters",
      sum(param.numel() for param in model.parameters() if param.requires_grad), flush=True)

for epoch in range(2):
    total = 0.0
    optimizer.zero_grad(set_to_none=True)
    for index, row in enumerate(rows, 1):
        prefix = tokenizer.apply_chat_template(
            row["messages"], tokenize=True, add_generation_prompt=True,
            enable_thinking=False)
        suffix = tokenizer(row["answer"] + tokenizer.eos_token,
                           add_special_tokens=False)["input_ids"]
        token_ids = prefix + suffix
        assert len(token_ids) <= 2048, (row["request_id"], len(token_ids))
        input_ids = torch.tensor([token_ids], device="cuda:0")
        labels = torch.tensor([[-100] * len(prefix) + suffix], device="cuda:0")
        loss = model(input_ids=input_ids, labels=labels).loss / 4
        loss.backward()
        total += float(loss.detach()) * 4
        if index % 4 == 0 or index == len(rows):
            optimizer.step()
            optimizer.zero_grad(set_to_none=True)
        if index % 10 == 0 or index == len(rows):
            print("epoch", epoch + 1, "row", index, "loss", round(total / index, 5),
                  "gpu_gb", round(torch.cuda.max_memory_allocated() / 2**30, 2), flush=True)
    print("epoch", epoch + 1, "mean_loss", round(total / len(rows), 5), flush=True)

ADAPTER_DIR.mkdir(parents=True)
model.save_pretrained(ADAPTER_DIR)
(ADAPTER_DIR / "training_manifest.json").write_text(json.dumps({
    "base_model": str(MODEL_DIR),
    "train_request_ids": [row["request_id"] for row in rows],
    "heldout_count": 20,
    "epochs": 2,
    "learning_rate": 1e-4,
    "lora_rank": 8,
    "lora_alpha": 16,
    "seed": 20261209,
}, indent=2))
print("saved", ADAPTER_DIR, flush=True)
