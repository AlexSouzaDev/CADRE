"""
Dataset-specific readers that parse raw CSV rows into NormalizedEvent.

Each reader is a generator that yields NormalizedEvent objects.
Unknown/ambiguous formats fall through to the LLM parser.
"""
from __future__ import annotations

import csv
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator

from app.schemas import NormalizedEvent

# ── Shared helpers ────────────────────────────────────────────────────────────

_CICIDS2017_DATE_FMTS = [
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M",
    "%m/%d/%Y %H:%M",
]


def _parse_dt(s: str, fmts: list[str]) -> datetime:
    s = s.strip()
    for fmt in fmts:
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    # fallback: epoch 0
    return datetime.fromtimestamp(0, tz=timezone.utc)


def _safe_int(s: str) -> int | None:
    try:
        return int(float(s.strip()))
    except (ValueError, AttributeError):
        return None


def _safe_float(s: str) -> float | None:
    try:
        v = float(s.strip())
        return None if (v != v) else v  # NaN → None
    except (ValueError, AttributeError):
        return None


# ── CIC-IDS2017 reader ────────────────────────────────────────────────────────

CICIDS2017_LABEL_MAP: dict[str, str] = {
    "benign": "benign",
    "bot": "botnet",
    "ddos": "ddos",
    "dos goldeneye": "dos",
    "dos hulk": "dos",
    "dos slowhttptest": "dos",
    "dos slowloris": "dos",
    "ftppatator": "brute_force",
    "ftp-patator": "brute_force",
    "heartbleed": "exploit",
    "infiltration": "lateral_movement",
    "portscan": "port_scan",
    "sshpatator": "brute_force",
    "ssh-patator": "brute_force",
    "web attack  brute force": "brute_force",
    "web attack  sql injection": "injection",
    "web attack  xss": "xss",
}


def read_cicids2017(path: Path) -> Generator[NormalizedEvent, None, None]:
    """Yield NormalizedEvents from a CIC-IDS2017 CSV file."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            # Normalise header names (strip spaces)
            row = {k.strip(): v.strip() for k, v in row.items()}

            ts = _parse_dt(
                row.get("Timestamp", "01/01/1970 00:00:00"),
                _CICIDS2017_DATE_FMTS,
            )
            label_raw = row.get("Label", "").lower()
            label = CICIDS2017_LABEL_MAP.get(label_raw, label_raw)

            yield NormalizedEvent(
                timestamp=ts,
                source_ip=row.get(" Source IP", row.get("Source IP", "0.0.0.0")),
                dest_ip=row.get(" Destination IP", row.get("Destination IP", "0.0.0.0")),
                source_port=_safe_int(row.get(" Source Port", row.get("Source Port", ""))),
                dest_port=_safe_int(row.get(" Destination Port", row.get("Destination Port", ""))),
                event_action="network_flow",
                protocol=row.get("Protocol", None),
                bytes_sent=_safe_int(row.get(" Total Fwd Packets", row.get("Total Fwd Packets", ""))),
                bytes_recv=_safe_int(row.get(" Total Backward Packets", row.get("Total Backward Packets", ""))),
                label=label,
                raw=dict(row),
                dataset="cicids2017",
            )


# ── UNSW-NB15 reader ─────────────────────────────────────────────────────────

UNSW_NB15_LABEL_MAP: dict[str, str] = {
    "normal": "benign",
    "fuzzers": "fuzzing",
    "analysis": "recon",
    "backdoors": "backdoor",
    "dos": "dos",
    "exploits": "exploit",
    "generic": "generic_attack",
    "reconnaissance": "port_scan",
    "shellcode": "exploit",
    "worms": "worm",
}


def read_unsw_nb15(path: Path) -> Generator[NormalizedEvent, None, None]:
    """Yield NormalizedEvents from an UNSW-NB15 CSV file."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            row = {k.strip(): v.strip() for k, v in row.items()}

            ts_raw = row.get("stime", row.get("Stime", "0"))
            try:
                ts = datetime.fromtimestamp(float(ts_raw), tz=timezone.utc)
            except (ValueError, OSError):
                ts = datetime.fromtimestamp(0, tz=timezone.utc)

            label_raw = row.get("attack_cat", row.get("Attack_cat", "normal")).lower().strip()
            label = UNSW_NB15_LABEL_MAP.get(label_raw, label_raw)

            yield NormalizedEvent(
                timestamp=ts,
                source_ip=row.get("srcip", row.get("Srcip", "0.0.0.0")),
                dest_ip=row.get("dstip", row.get("Dstip", "0.0.0.0")),
                source_port=_safe_int(row.get("sport", row.get("Sport", ""))),
                dest_port=_safe_int(row.get("dsport", row.get("Dsport", ""))),
                event_action="network_flow",
                protocol=row.get("proto", row.get("Proto", None)),
                bytes_sent=_safe_int(row.get("sbytes", row.get("Sbytes", ""))),
                bytes_recv=_safe_int(row.get("dbytes", row.get("Dbytes", ""))),
                label=label,
                raw=dict(row),
                dataset="unsw_nb15",
            )


# ── HDFS log reader ───────────────────────────────────────────────────────────

_HDFS_LOG_RE = re.compile(
    r"(\d{6} \d{6}) \d+ (\w+) \S+: (.*)"
)


def read_hdfs(log_path: Path, label_path: Path | None = None) -> Generator[NormalizedEvent, None, None]:
    """Yield NormalizedEvents from HDFS.log (+ optional anomaly_label.csv)."""
    anomalies: set[str] = set()
    if label_path and label_path.exists():
        with open(label_path) as f:
            reader = csv.DictReader(f)
            for row in reader:
                if row.get("Label", "").lower() == "anomaly":
                    anomalies.add(row.get("BlockId", ""))

    with open(log_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = _HDFS_LOG_RE.match(line.strip())
            if not m:
                continue
            ts_raw, level, msg = m.groups()
            try:
                ts = datetime.strptime(ts_raw, "%y%m%d %H%M%S").replace(tzinfo=timezone.utc)
            except ValueError:
                ts = datetime.fromtimestamp(0, tz=timezone.utc)

            block_id_m = re.search(r"blk_[-\d]+", msg)
            block_id = block_id_m.group(0) if block_id_m else ""
            label = "anomaly" if block_id in anomalies else "benign"

            yield NormalizedEvent(
                timestamp=ts,
                source_ip="0.0.0.0",
                dest_ip="0.0.0.0",
                event_action=f"hdfs_log_{level.lower()}",
                label=label,
                raw={"level": level, "msg": msg, "block_id": block_id},
                dataset="hdfs",
            )


# ── Dispatch ──────────────────────────────────────────────────────────────────

READERS = {
    "cicids2017": read_cicids2017,
    "cicids2018": read_cicids2017,   # same format
    "unsw_nb15": read_unsw_nb15,
    "hdfs": read_hdfs,
}
