"""Unit tests for ingestion normalization (no network, no DB required)."""
from __future__ import annotations

import csv
import io
import tempfile
from datetime import timezone
from pathlib import Path

import pytest

from app.ingestion.normalize import read_cicids2017, read_unsw_nb15, read_hdfs
from app.schemas import NormalizedEvent


# ── CIC-IDS2017 ───────────────────────────────────────────────────────────────

CICIDS_HEADER = (
    " Source IP, Destination IP, Source Port, Destination Port,"
    "Protocol,Timestamp, Total Fwd Packets, Total Backward Packets,Label"
)

CICIDS_ROWS = [
    "192.168.1.1,10.0.0.1,54321,80,6,15/07/2017 09:47:00,100,50,BENIGN",
    "192.168.1.2,10.0.0.2,54322,22,6,15/07/2017 09:47:01,200,10,FTP-Patator",
    "192.168.1.3,10.0.0.3,54323,443,6,15/07/2017 09:47:02,50,5,PortScan",
]


def _make_cicids_csv() -> Path:
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False)
    tmp.write(CICIDS_HEADER + "\n")
    for row in CICIDS_ROWS:
        tmp.write(row + "\n")
    tmp.flush()
    return Path(tmp.name)


def test_cicids2017_row_count():
    path = _make_cicids_csv()
    events = list(read_cicids2017(path))
    assert len(events) == 3


def test_cicids2017_schema():
    path = _make_cicids_csv()
    ev = list(read_cicids2017(path))[0]
    assert isinstance(ev, NormalizedEvent)
    assert ev.dataset == "cicids2017"
    assert ev.event_action == "network_flow"
    assert ev.timestamp.tzinfo is not None
    assert ev.label == "benign"


def test_cicids2017_label_mapping():
    path = _make_cicids_csv()
    events = list(read_cicids2017(path))
    labels = [ev.label for ev in events]
    assert "benign" in labels
    assert "brute_force" in labels
    assert "port_scan" in labels


# ── UNSW-NB15 ────────────────────────────────────────────────────────────────

UNSW_HEADER = "srcip,dstip,sport,dsport,proto,sbytes,dbytes,stime,attack_cat"
UNSW_ROWS = [
    "192.168.1.10,10.0.0.10,12345,80,tcp,512,256,1421927856.0,Normal",
    "192.168.1.11,10.0.0.11,12346,22,tcp,1024,128,1421927857.0,DoS",
    "192.168.1.12,10.0.0.12,12347,443,tcp,256,64,1421927858.0,Reconnaissance",
]


def _make_unsw_csv() -> Path:
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False)
    tmp.write(UNSW_HEADER + "\n")
    for row in UNSW_ROWS:
        tmp.write(row + "\n")
    tmp.flush()
    return Path(tmp.name)


def test_unsw_nb15_row_count():
    path = _make_unsw_csv()
    events = list(read_unsw_nb15(path))
    assert len(events) == 3


def test_unsw_nb15_schema():
    path = _make_unsw_csv()
    ev = list(read_unsw_nb15(path))[0]
    assert isinstance(ev, NormalizedEvent)
    assert ev.dataset == "unsw_nb15"
    assert ev.label == "benign"
    assert ev.source_ip == "192.168.1.10"
    assert ev.dest_ip == "10.0.0.10"
    assert ev.bytes_sent == 512


def test_unsw_nb15_label_mapping():
    path = _make_unsw_csv()
    events = list(read_unsw_nb15(path))
    assert events[1].label == "dos"
    assert events[2].label == "port_scan"


# ── HDFS ─────────────────────────────────────────────────────────────────────

HDFS_LOG_LINES = """\
081109 203615 148 INFO dfs.DataNode$DataXceiver: Receiving block blk_-1608999572639373877 src: /10.250.19.102:54106 dest: /10.250.19.102:50010
081109 203615 148 INFO dfs.DataNode$PacketResponder: PacketResponder 1 for block blk_-1608999572639373877 terminating
081109 203616 148 WARN dfs.FSNamesystem: blk_1234 does not exist
"""

HDFS_LABEL_LINES = "BlockId,Label\nblk_1234,Anomaly\nblk_-1608999572639373877,Normal\n"


def _make_hdfs_files() -> tuple[Path, Path]:
    log_f = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
    log_f.write(HDFS_LOG_LINES)
    log_f.flush()

    label_f = tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False)
    label_f.write(HDFS_LABEL_LINES)
    label_f.flush()

    return Path(log_f.name), Path(label_f.name)


def test_hdfs_row_count():
    log_path, label_path = _make_hdfs_files()
    events = list(read_hdfs(log_path, label_path))
    assert len(events) == 3


def test_hdfs_label_from_anomaly_csv():
    log_path, label_path = _make_hdfs_files()
    events = list(read_hdfs(log_path, label_path))
    labels = {ev.raw.get("block_id"): ev.label for ev in events}
    assert labels.get("blk_1234") == "anomaly"
    assert labels.get("blk_-1608999572639373877") == "benign"


# ── Shared schema contract ────────────────────────────────────────────────────

def test_all_events_have_required_fields():
    """Every reader must produce events with timestamp, source_ip, dest_ip, dataset."""
    readers_and_paths = [
        (read_cicids2017, _make_cicids_csv()),
        (read_unsw_nb15, _make_unsw_csv()),
    ]
    for reader_fn, path in readers_and_paths:
        for ev in reader_fn(path):
            assert ev.timestamp is not None
            assert ev.source_ip != ""
            assert ev.dest_ip != ""
            assert ev.dataset != ""
