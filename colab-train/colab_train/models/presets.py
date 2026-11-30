"""First-class training presets, script generators, and ctrain.yaml templates."""

from __future__ import annotations

import json
from typing import Any

PRESET_CATALOG: list[dict[str, Any]] = [
    {
        "id": "script-repo",
        "name": "Custom Python Script / Local Repo",
        "mode": "script_repo",
        "category": "PyTorch & Custom",
        "default_hardware": "A100",
        "auto_stop": True,
        "desc": "Sync a local Python script or full repository (PyTorch, RoomTrace, SOC Jev detectors), install requirements, stream logs/GPU metrics, and mirror /content/outputs to Drive.",
        "default_packages": [],
        "params": {
            "script_path": "",
            "sync_dir": "",
            "requirements_path": "",
            "script_args": "",
        },
    },
    {
        "id": "llm-unsloth-qlora",
        "name": "LLM Fine-Tune — Unsloth 4-bit QLoRA",
        "mode": "llm_preset",
        "category": "LLM Fine-Tuning",
        "default_hardware": "A100",
        "auto_stop": True,
        "desc": "Fast 2x memory-efficient 4-bit QLoRA supervised fine-tuning (Llama-3, Qwen-2.5, Mistral, Gemma) with live loss logging and LoRA adapter export to /content/outputs.",
        "default_packages": ["unsloth", "trl", "datasets", "accelerate", "peft", "bitsandbytes"],
        "params": {
            "base_model": "unsloth/Qwen2.5-7B-Instruct-bnb-4bit",
            "dataset": "yahma/alpaca-cleaned",
            "dataset_text_field": "text",
            "lora_r": 16,
            "lora_alpha": 16,
            "epochs": 1,
            "max_steps": 120,
            "batch_size": 2,
            "grad_accum": 4,
            "learning_rate": 2e-4,
            "max_seq_len": 2048,
            "load_in_4bit": True,
            "save_merged": False,
        },
    },
    {
        "id": "llm-hf-trl-lora",
        "name": "LLM Fine-Tune — HuggingFace TRL + PEFT",
        "mode": "llm_preset",
        "category": "LLM Fine-Tuning",
        "default_hardware": "A100",
        "auto_stop": True,
        "desc": "Standard HuggingFace Transformers + PEFT LoRA + TRL SFTTrainer supporting local JSONL/Parquet datasets or Hub repos with bf16/4-bit options.",
        "default_packages": ["transformers", "peft", "trl", "datasets", "accelerate", "bitsandbytes"],
        "params": {
            "base_model": "Qwen/Qwen2.5-3B-Instruct",
            "dataset": "yahma/alpaca-cleaned",
            "dataset_text_field": "text",
            "lora_r": 16,
            "lora_alpha": 32,
            "epochs": 1,
            "max_steps": 120,
            "batch_size": 2,
            "grad_accum": 4,
            "learning_rate": 2e-4,
            "max_seq_len": 2048,
            "load_in_4bit": True,
            "save_merged": False,
        },
    },
    {
        "id": "notebook-run",
        "name": "Jupyter Notebook (.ipynb) Runner",
        "mode": "notebook",
        "category": "Notebooks",
        "default_hardware": "L4",
        "auto_stop": True,
        "desc": "Execute any local or uploaded .ipynb notebook cell-by-cell on Colab, capturing the executed *_output.ipynb notebook and generated plots into artifacts & Drive.",
        "default_packages": [],
        "params": {
            "notebook_path": "",
            "sync_dir": "",
        },
    },
    {
        "id": "interactive-vm",
        "name": "Interactive GPU / TPU Sandbox",
        "mode": "interactive_vm",
        "category": "Interactive",
        "default_hardware": "A100",
        "auto_stop": False,
        "desc": "Provision any Colab GPU, TPU, or CPU VM with optional packages & workspace sync, then attach via 1-click Colab Web UI or `colab ssh` until you manually stop it.",
        "default_packages": [],
        "params": {
            "sync_dir": "",
            "startup_cmd": "",
        },
    },
]

PRESET_BY_ID: dict[str, dict[str, Any]] = {p["id"]: p for p in PRESET_CATALOG}


def generate_llm_training_script(preset_id: str, params: dict[str, Any]) -> str:
    """Render a clean, self-contained LoRA/QLoRA training script that logs metrics to /content/.ctrain/metrics.jsonl."""
    cfg = {
        "base_model": str(params.get("base_model") or "Qwen/Qwen2.5-3B-Instruct"),
        "dataset": str(params.get("dataset") or "yahma/alpaca-cleaned"),
        "dataset_text_field": str(params.get("dataset_text_field") or "text"),
        "lora_r": int(params.get("lora_r") or 16),
        "lora_alpha": int(params.get("lora_alpha") or 16),
        "epochs": float(params.get("epochs") or 1),
        "max_steps": int(params.get("max_steps") or -1),
        "batch_size": int(params.get("batch_size") or 2),
        "grad_accum": int(params.get("grad_accum") or 4),
        "learning_rate": float(params.get("learning_rate") or 2e-4),
        "max_seq_len": int(params.get("max_seq_len") or 2048),
        "load_in_4bit": bool(params.get("load_in_4bit", True)),
        "save_merged": bool(params.get("save_merged", False)),
    }
    cfg_json = json.dumps(cfg, indent=2)

    if preset_id == "llm-unsloth-qlora":
        return f'''#!/usr/bin/env python3
"""Auto-generated ColabTrain Unsloth QLoRA SFT training script."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

CFG = json.loads({cfg_json!r})
OUT_DIR = Path("/content/outputs/lora-adapter")
OUT_DIR.mkdir(parents=True, exist_ok=True)
METRICS_PATH = Path("/content/.ctrain/metrics.jsonl")
METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)


def emit_metric(payload: dict) -> None:
    row = {{"ts": datetime.now(timezone.utc).isoformat(), **payload}}
    with METRICS_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\\n")


def load_training_dataset(src: str):
    from datasets import load_dataset
    p = Path(src)
    if p.exists():
        ext = p.suffix.lower()
        fmt = "parquet" if ext == ".parquet" else "json"
        return load_dataset(fmt, data_files=str(p), split="train")
    return load_dataset(src, split="train")


def main() -> None:
    from unsloth import FastLanguageModel
    import inspect
    import torch
    from transformers import TrainerCallback
    from trl import SFTConfig, SFTTrainer

    print("[ctrain] Loading Unsloth model:", CFG["base_model"], flush=True)
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=CFG["base_model"],
        max_seq_length=CFG["max_seq_len"],
        dtype=None,
        load_in_4bit=CFG["load_in_4bit"],
        token=os.environ.get("HF_TOKEN") or None,
    )
    model = FastLanguageModel.get_peft_model(
        model,
        r=CFG["lora_r"],
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        lora_alpha=CFG["lora_alpha"],
        lora_dropout=0,
        bias="none",
        use_gradient_checkpointing="unsloth",
        random_state=42,
    )

    ds = load_training_dataset(CFG["dataset"])
    text_field = CFG["dataset_text_field"]
    if text_field not in ds.column_names:
        def _fmt(ex):
            if "instruction" in ex and "output" in ex:
                inp = ex.get("input") or ""
                return {{"text": f"### Instruction:\\n{{ex['instruction']}}\\n\\n{{inp}}\\n### Response:\\n{{ex['output']}}"}}
            return {{"text": json.dumps(ex, ensure_ascii=False)}}
        ds = ds.map(_fmt)
        text_field = "text"

    class CtrainCallback(TrainerCallback):
        def on_log(self, args, state, control, logs=None, **kwargs):
            if not logs:
                return
            sample = {{"step": state.global_step}}
            for k in ("loss", "eval_loss", "learning_rate", "epoch"):
                if k in logs and isinstance(logs[k], (int, float)):
                    sample["lr" if k == "learning_rate" else k] = float(logs[k])
            emit_metric(sample)
            print(f"[ctrain] step={{state.global_step}} logs={{logs}}", flush=True)

    use_bf16 = torch.cuda.is_available() and torch.cuda.is_bf16_supported()
    sft_cfg_params = dict(
        output_dir="/content/checkpoints",
        dataset_text_field=text_field,
        per_device_train_batch_size=CFG["batch_size"],
        gradient_accumulation_steps=CFG["grad_accum"],
        warmup_steps=5,
        num_train_epochs=CFG["epochs"],
        max_steps=CFG["max_steps"],
        learning_rate=CFG["learning_rate"],
        fp16=not use_bf16 and torch.cuda.is_available(),
        bf16=use_bf16,
        logging_steps=5,
        save_strategy="no",
        optim="adamw_8bit" if torch.cuda.is_available() else "adamw_torch",
        report_to="none",
    )
    cfg_sig = inspect.signature(SFTConfig.__init__).parameters
    if "max_length" in cfg_sig:
        sft_cfg_params["max_length"] = CFG["max_seq_len"]
    elif "max_seq_length" in cfg_sig:
        sft_cfg_params["max_seq_length"] = CFG["max_seq_len"]
    tr_sig = inspect.signature(SFTTrainer.__init__).parameters
    tok_kw = "processing_class" if "processing_class" in tr_sig else "tokenizer"
    trainer = SFTTrainer(
        model=model,
        **{{tok_kw: tokenizer}},
        train_dataset=ds,
        callbacks=[CtrainCallback()],
        args=SFTConfig(**sft_cfg_params),
    )
    print("[ctrain] Starting training...", flush=True)
    trainer.train()
    print("[ctrain] Saving LoRA adapter to", OUT_DIR, flush=True)
    model.save_pretrained(str(OUT_DIR))
    tokenizer.save_pretrained(str(OUT_DIR))
    if CFG["save_merged"]:
        merged_dir = Path("/content/outputs/merged-16bit")
        model.save_pretrained_merged(str(merged_dir), tokenizer, save_method="merged_16bit")
    (Path("/content/outputs/run_config.json")).write_text(json.dumps(CFG, indent=2), encoding="utf-8")
    print("[ctrain] TRAINING COMPLETE", flush=True)


if __name__ == "__main__":
    main()
'''

    return f'''#!/usr/bin/env python3
"""Auto-generated ColabTrain HuggingFace TRL + PEFT LoRA training script."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

CFG = json.loads({cfg_json!r})
OUT_DIR = Path("/content/outputs/lora-adapter")
OUT_DIR.mkdir(parents=True, exist_ok=True)
METRICS_PATH = Path("/content/.ctrain/metrics.jsonl")
METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)


def emit_metric(payload: dict) -> None:
    row = {{"ts": datetime.now(timezone.utc).isoformat(), **payload}}
    with METRICS_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\\n")


def load_training_dataset(src: str):
    from datasets import load_dataset
    p = Path(src)
    if p.exists():
        ext = p.suffix.lower()
        fmt = "parquet" if ext == ".parquet" else "json"
        return load_dataset(fmt, data_files=str(p), split="train")
    return load_dataset(src, split="train")


def main() -> None:
    import torch
    from peft import LoraConfig
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, TrainerCallback
    from trl import SFTConfig, SFTTrainer

    token = os.environ.get("HF_TOKEN") or None
    print("[ctrain] Loading HuggingFace model:", CFG["base_model"], flush=True)
    quant_cfg = None
    if CFG["load_in_4bit"] and torch.cuda.is_available():
        quant_cfg = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16,
            bnb_4bit_use_double_quant=True,
        )

    tokenizer = AutoTokenizer.from_pretrained(CFG["base_model"], token=token)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    model = AutoModelForCausalLM.from_pretrained(
        CFG["base_model"],
        quantization_config=quant_cfg,
        device_map="auto" if torch.cuda.is_available() else None,
        token=token,
    )

    ds = load_training_dataset(CFG["dataset"])
    text_field = CFG["dataset_text_field"]
    if text_field not in ds.column_names:
        def _fmt(ex):
            if "instruction" in ex and "output" in ex:
                inp = ex.get("input") or ""
                return {{"text": f"### Instruction:\\n{{ex['instruction']}}\\n\\n{{inp}}\\n### Response:\\n{{ex['output']}}"}}
            return {{"text": json.dumps(ex, ensure_ascii=False)}}
        ds = ds.map(_fmt)
        text_field = "text"

    peft_cfg = LoraConfig(
        r=CFG["lora_r"],
        lora_alpha=CFG["lora_alpha"],
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules="all-linear",
    )

    class CtrainCallback(TrainerCallback):
        def on_log(self, args, state, control, logs=None, **kwargs):
            if not logs:
                return
            sample = {{"step": state.global_step}}
            for k in ("loss", "eval_loss", "learning_rate", "epoch"):
                if k in logs and isinstance(logs[k], (int, float)):
                    sample["lr" if k == "learning_rate" else k] = float(logs[k])
            emit_metric(sample)
            print(f"[ctrain] step={{state.global_step}} logs={{logs}}", flush=True)

    use_bf16 = torch.cuda.is_available() and torch.cuda.is_bf16_supported()
    sft_args = SFTConfig(
        output_dir="/content/checkpoints",
        dataset_text_field=text_field,
        max_length=CFG["max_seq_len"],
        per_device_train_batch_size=CFG["batch_size"],
        gradient_accumulation_steps=CFG["grad_accum"],
        num_train_epochs=CFG["epochs"],
        max_steps=CFG["max_steps"],
        learning_rate=CFG["learning_rate"],
        bf16=use_bf16,
        fp16=not use_bf16 and torch.cuda.is_available(),
        logging_steps=5,
        save_strategy="no",
        report_to="none",
    )
    trainer = SFTTrainer(
        model=model,
        processing_class=tokenizer,
        train_dataset=ds,
        peft_config=peft_cfg,
        args=sft_args,
        callbacks=[CtrainCallback()],
    )
    print("[ctrain] Starting TRL SFT training...", flush=True)
    trainer.train()
    print("[ctrain] Saving LoRA adapter to", OUT_DIR, flush=True)
    trainer.model.save_pretrained(str(OUT_DIR))
    tokenizer.save_pretrained(str(OUT_DIR))
    if CFG["save_merged"]:
        merged_dir = Path("/content/outputs/merged-16bit")
        merged_model = trainer.model.merge_and_unload()
        merged_model.save_pretrained(str(merged_dir))
        tokenizer.save_pretrained(str(merged_dir))
    (Path("/content/outputs/run_config.json")).write_text(json.dumps(CFG, indent=2), encoding="utf-8")
    print("[ctrain] TRAINING COMPLETE", flush=True)


if __name__ == "__main__":
    main()
'''


SAMPLE_CTRAIN_YAML = """\
# ColabTrain recipe — launch with: ctrain run ctrain.yaml
name: my-training-run
mode: script_repo          # script_repo | llm_preset | notebook | interactive_vm
hardware: A100             # H100 | A100 | G4 | L4 | T4 | V6E1 | V5E1 | CPU
high_mem: false
auto_stop: true            # Release Colab VM automatically when run finishes
drive_sync: true           # Mirror /content/outputs -> /srv/gdrive/models/<job_id>/
script_path: train.py
sync_dir: .
requirements_path: requirements.txt
packages: []
script_args: "--epochs 10 --batch-size 64"
env:
  WANDB_DISABLED: "true"
"""
