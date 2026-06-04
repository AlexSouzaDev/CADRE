"""Structured JSON logging for all LLM calls and pipeline events."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from app.config import get_settings

settings = get_settings()


def _ensure_log_dir() -> Path:
    log_dir = Path(settings.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir


def _json_default(obj: Any) -> Any:
    if isinstance(obj, UUID):
        return str(obj)
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


def log_llm_call(
    *,
    run_id: str | UUID,
    agent_name: str,
    model: str,
    prompt: str,
    response: str,
    input_tokens: int,
    output_tokens: int,
    latency_ms: float,
) -> None:
    record = {
        "run_id": str(run_id),
        "agent_name": agent_name,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "model": model,
        "prompt_tokens": input_tokens,
        "completion_tokens": output_tokens,
        "latency_ms": latency_ms,
        "input_hash": hashlib.sha256(prompt.encode()).hexdigest()[:16],
        "output_hash": hashlib.sha256(response.encode()).hexdigest()[:16],
    }
    _write_log("llm_calls", record)

    if os.getenv("LOG_FULL_PROMPTS", "0") == "1":
        full_record = {**record, "prompt": prompt, "response": response}
        _write_log("llm_full", full_record)


def log_event(run_id: str | UUID, event_type: str, data: dict[str, Any]) -> None:
    record = {
        "run_id": str(run_id),
        "event_type": event_type,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        **data,
    }
    _write_log("events", record)


def _write_log(name: str, record: dict[str, Any]) -> None:
    log_dir = _ensure_log_dir()
    log_file = log_dir / f"{name}.jsonl"
    with open(log_file, "a") as f:
        f.write(json.dumps(record, default=_json_default) + "\n")
    logging.getLogger("siem").info(json.dumps(record, default=_json_default))
