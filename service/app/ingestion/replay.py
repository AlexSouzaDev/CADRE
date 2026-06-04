"""
Replay harness — streams historical dataset rows onto the Redis event bus
at a configurable rate, simulating a live SIEM feed.

Usage:
    python -m app.ingestion.replay --dataset cicids2017 --rate 100
    python -m app.ingestion.replay --dataset unsw_nb15 --rate 50 --limit 5000
"""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Optional
from uuid import UUID

import redis.asyncio as aioredis
import typer

from app.config import get_settings
from app.db.clickhouse import insert_events
from app.ingestion.normalize import READERS, read_cicids2017, read_unsw_nb15
from app.schemas import NormalizedEvent

settings = get_settings()

REDIS_STREAM = "siem:events"
DATA_DIR = Path(__file__).parent.parent.parent / "data"


def _json_default(obj):
    if isinstance(obj, UUID):
        return str(obj)
    raise TypeError(type(obj))


def _event_to_redis_fields(ev: NormalizedEvent) -> dict[str, str]:
    return {
        "event_id": str(ev.event_id),
        "timestamp": ev.timestamp.isoformat(),
        "source_ip": ev.source_ip,
        "dest_ip": ev.dest_ip,
        "source_port": str(ev.source_port or ""),
        "dest_port": str(ev.dest_port or ""),
        "event_action": ev.event_action,
        "protocol": ev.protocol or "",
        "bytes_sent": str(ev.bytes_sent or ""),
        "bytes_recv": str(ev.bytes_recv or ""),
        "label": ev.label or "",
        "dataset": ev.dataset,
    }


def _find_dataset_files(dataset: str) -> list[Path]:
    dataset_dir = DATA_DIR / dataset
    if not dataset_dir.exists():
        raise FileNotFoundError(
            f"Dataset directory not found: {dataset_dir}\n"
            f"Run: python -m app.data.download info {dataset}"
        )
    csv_files = sorted(dataset_dir.glob("*.csv"))
    log_files = sorted(dataset_dir.glob("*.log"))
    return csv_files + log_files


async def replay_dataset(
    dataset: str,
    rate: int,
    limit: int | None,
    persist_clickhouse: bool,
    stream: str = REDIS_STREAM,
) -> int:
    reader_fn = READERS.get(dataset)
    if reader_fn is None:
        raise ValueError(f"No reader for dataset '{dataset}'. Options: {list(READERS)}")

    files = _find_dataset_files(dataset)
    if not files:
        raise FileNotFoundError(f"No CSV/log files found in {DATA_DIR / dataset}")

    redis = aioredis.from_url(settings.redis_url)
    interval = 1.0 / rate
    count = 0

    typer.echo(f"[replay] dataset={dataset} rate={rate}/s files={len(files)}")
    if limit:
        typer.echo(f"[replay] limit={limit} events")

    persist_batch: list[NormalizedEvent] = []

    for file_path in files:
        typer.echo(f"[replay]  → {file_path.name}")
        if dataset == "hdfs":
            label_path = file_path.parent / "anomaly_label.csv"
            events = reader_fn(file_path, label_path)
        else:
            events = reader_fn(file_path)

        for ev in events:
            fields = _event_to_redis_fields(ev)
            await redis.xadd(stream, fields, maxlen=100_000, approximate=True)
            count += 1

            if persist_clickhouse:
                persist_batch.append(ev)
                if len(persist_batch) >= 1000:
                    insert_events(persist_batch)
                    persist_batch.clear()

            if count % (rate * 10) == 0:
                typer.echo(f"[replay]  published {count} events")

            if limit and count >= limit:
                break
            await asyncio.sleep(interval)

        if limit and count >= limit:
            break

    if persist_batch:
        insert_events(persist_batch)

    await redis.aclose()
    typer.echo(f"[replay] done — {count} events published to {stream}")
    return count


app_cli = typer.Typer(help="Replay dataset events onto Redis stream.")


@app_cli.command()
def run(
    dataset: str = typer.Option("cicids2017", help="Dataset name"),
    rate: int = typer.Option(100, help="Events per second"),
    limit: Optional[int] = typer.Option(None, help="Max events (None = all)"),
    clickhouse: bool = typer.Option(False, "--clickhouse/--no-clickhouse", help="Persist to ClickHouse"),
) -> None:
    """Stream a dataset onto the Redis event bus."""
    asyncio.run(replay_dataset(dataset, rate, limit, clickhouse))


if __name__ == "__main__":
    app_cli()
