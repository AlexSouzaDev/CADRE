"""ClickHouse client — raw event storage."""
from __future__ import annotations

from datetime import datetime
from functools import lru_cache
from typing import Iterable

from clickhouse_driver import Client

from app.config import get_settings
from app.schemas import NormalizedEvent

settings = get_settings()

DDL = """
CREATE TABLE IF NOT EXISTS siem.events (
    event_id     UUID,
    timestamp    DateTime('UTC'),
    source_ip    String,
    dest_ip      String,
    source_port  Nullable(Int32),
    dest_port    Nullable(Int32),
    event_action LowCardinality(String),
    protocol     Nullable(String),
    bytes_sent   Nullable(Int64),
    bytes_recv   Nullable(Int64),
    label        Nullable(String),
    dataset      LowCardinality(String),
    inserted_at  DateTime DEFAULT now()
) ENGINE = MergeTree()
ORDER BY (timestamp, source_ip, dest_ip)
PARTITION BY toYYYYMM(timestamp);
"""


@lru_cache
def get_client() -> Client:
    return Client(
        host=settings.clickhouse_host,
        port=settings.clickhouse_port,
        database=settings.clickhouse_db,
        user=settings.clickhouse_user,
        password=settings.clickhouse_password,
    )


def ensure_schema() -> None:
    client = get_client()
    client.execute("CREATE DATABASE IF NOT EXISTS siem")
    client.execute(DDL)


def insert_events(events: Iterable[NormalizedEvent], batch_size: int = 1000) -> int:
    ensure_schema()
    client = get_client()
    rows = []
    total = 0
    for ev in events:
        rows.append({
            "event_id": str(ev.event_id),
            "timestamp": ev.timestamp,
            "source_ip": ev.source_ip,
            "dest_ip": ev.dest_ip,
            "source_port": ev.source_port,
            "dest_port": ev.dest_port,
            "event_action": ev.event_action,
            "protocol": ev.protocol,
            "bytes_sent": ev.bytes_sent,
            "bytes_recv": ev.bytes_recv,
            "label": ev.label,
            "dataset": ev.dataset,
        })
        if len(rows) >= batch_size:
            client.execute("INSERT INTO siem.events VALUES", rows)
            total += len(rows)
            rows.clear()
    if rows:
        client.execute("INSERT INTO siem.events VALUES", rows)
        total += len(rows)
    return total
