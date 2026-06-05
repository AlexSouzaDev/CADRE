"""
Tests for the unsupervised anomaly scoring module and its wiring into the
multi-agent detection path.
"""
from __future__ import annotations

from datetime import UTC, datetime

from app.ml.anomaly import (
    ML_CANDIDATE_THRESHOLD,
    ml_candidate_event_ids,
    score_events,
)
from app.schemas import NormalizedEvent


def _ev(i: int, bytes_sent: int, dest_port: int = 443) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=datetime(2017, 7, 15, 9, 0, i % 60, tzinfo=UTC),
        source_ip="192.168.1.5",
        dest_ip="10.0.0.5",
        source_port=50000 + i,
        dest_port=dest_port,
        event_action="network_flow",
        protocol="TCP",
        bytes_sent=bytes_sent,
        bytes_recv=200,
        dataset="synthetic",
    )


def test_score_events_returns_unit_interval():
    events = [_ev(i, bytes_sent=300 + i) for i in range(30)]
    scores = score_events(events)
    assert len(scores) == 30
    assert all(0.0 <= s <= 1.0 for s in scores.values())


def test_score_events_flags_outlier_highest():
    # 29 similar events + 1 extreme outlier; the outlier should score near the top.
    events = [_ev(i, bytes_sent=300) for i in range(29)]
    events.append(_ev(99, bytes_sent=10_000_000, dest_port=1))
    scores = score_events(events)
    outlier_id = str(events[-1].event_id)
    assert scores[outlier_id] == max(scores.values())
    assert scores[outlier_id] >= ML_CANDIDATE_THRESHOLD


def test_score_events_small_batch_all_zero():
    events = [_ev(i, bytes_sent=300) for i in range(1)]
    assert all(s == 0.0 for s in score_events(events).values())


def test_ml_candidates_suppressed_for_small_batches():
    scores = {"a": 0.99, "b": 0.95}
    # Below the minimum sample size, no ML candidates are raised.
    assert ml_candidate_event_ids(scores, n_events=3) == []


def test_ml_candidates_raised_for_large_batches():
    scores = {f"e{i}": 0.1 for i in range(30)}
    scores["e0"] = 0.99
    assert ml_candidate_event_ids(scores, n_events=30) == ["e0"]


def test_detection_node_raises_ml_candidate_without_sigma():
    """A large benign-looking batch with one anomaly should surface an ML candidate."""
    import json
    from unittest.mock import MagicMock, patch

    from app.agents.pipeline import node_detection, node_enrichment
    from app.schemas import AgentState

    # Moderate ports/bytes so no Sigma rule fires, plus one clear outlier.
    events = [_ev(i, bytes_sent=400, dest_port=8080) for i in range(40)]
    events.append(_ev(99, bytes_sent=5_000_000, dest_port=8080))
    state = AgentState(raw_events=events)
    state = node_enrichment(state)

    outlier_id = str(events[-1].event_id)
    mock_resp = MagicMock()
    mock_resp.content = [MagicMock(text=json.dumps({"confirmed": [{
        "sigma_rule_id": "ml-anomaly",
        "event_ids": [outlier_id],
        "confidence": "medium",
        "reasoning": "Anomalous transfer volume",
    }]}))]
    mock_resp.usage.input_tokens = 200
    mock_resp.usage.output_tokens = 60

    with patch("app.agents.pipeline.client") as mock_client:
        mock_client.messages.create.return_value = mock_resp
        state = node_detection(state)

    assert len(state.detections) == 1
    assert state.detections[0].attack_class == "anomaly"
    assert state.detections[0].ml_score is not None
