"""
Unit tests for the monolithic baseline.

Uses monkeypatching to avoid real API calls.
Verifies output conforms to the shared PipelineOutput schema.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from app.schemas import NormalizedEvent, PipelineOutput, Severity, ConfidenceLevel


def _make_events(n: int = 5) -> list[NormalizedEvent]:
    return [
        NormalizedEvent(
            timestamp=datetime(2017, 7, 15, 9, 47, i, tzinfo=timezone.utc),
            source_ip=f"192.168.1.{i}",
            dest_ip="10.0.0.1",
            source_port=50000 + i,
            dest_port=22,
            event_action="network_flow",
            protocol="TCP",
            bytes_sent=1000 * i,
            bytes_recv=200 * i,
            label="brute_force",
            dataset="cicids2017",
        )
        for i in range(1, n + 1)
    ]


_MOCK_RESPONSE_JSON = {
    "detections": [
        {
            "event_ids": [],  # filled dynamically
            "attack_class": "brute_force",
            "mitre_tactic": "Credential Access",
            "mitre_technique": "T1110",
            "confidence": "high",
            "llm_reasoning": "Repeated SSH login attempts from the same source.",
        }
    ],
    "incident": {
        "attack_chain": ["Reconnaissance", "Credential Access"],
        "affected_hosts": ["10.0.0.1"],
        "affected_ips": ["192.168.1.1", "192.168.1.2"],
        "severity": "high",
        "narrative": "SSH brute force attack detected from multiple source IPs.",
    },
    "proposed_actions": [
        {
            "action_type": "block_ip",
            "target": "192.168.1.1",
            "rationale": "Source of brute force attempts.",
        }
    ],
}


def _mock_anthropic_response(events: list[NormalizedEvent]) -> MagicMock:
    """Build a mock anthropic.messages.create response."""
    payload = dict(_MOCK_RESPONSE_JSON)
    payload["detections"][0]["event_ids"] = [str(ev.event_id) for ev in events]

    mock_resp = MagicMock()
    mock_resp.content = [MagicMock(text=json.dumps(payload))]
    mock_resp.usage.input_tokens = 512
    mock_resp.usage.output_tokens = 256
    return mock_resp


def test_monolith_output_schema():
    """Monolith must return a valid PipelineOutput with correct pipeline label."""
    events = _make_events()
    mock_resp = _mock_anthropic_response(events)

    with patch("app.agents.monolith.client") as mock_client:
        mock_client.messages.create.return_value = mock_resp
        from app.agents.monolith import run
        output = run(events, run_id="test-run-001")

    assert isinstance(output, PipelineOutput)
    assert output.pipeline == "monolith"
    assert len(output.detections) == 1
    assert output.incident is not None
    assert output.severity == Severity.HIGH
    assert len(output.proposed_actions) == 1
    assert output.total_input_tokens == 512
    assert output.total_output_tokens == 256
    assert output.latency_ms > 0


def test_monolith_empty_on_no_detections():
    """When the LLM returns no detections, output should have empty lists and no incident."""
    events = _make_events(3)
    empty_resp = MagicMock()
    empty_resp.content = [MagicMock(text=json.dumps({
        "detections": [],
        "incident": None,
        "proposed_actions": [],
    }))]
    empty_resp.usage.input_tokens = 100
    empty_resp.usage.output_tokens = 20

    with patch("app.agents.monolith.client") as mock_client:
        mock_client.messages.create.return_value = empty_resp
        from app.agents.monolith import run
        output = run(events)

    assert output.detections == []
    assert output.incident is None
    assert output.proposed_actions == []


def test_monolith_graceful_on_bad_json():
    """Malformed JSON response should return an empty PipelineOutput, not crash."""
    events = _make_events(2)
    bad_resp = MagicMock()
    bad_resp.content = [MagicMock(text="NOT JSON {{{")]
    bad_resp.usage.input_tokens = 50
    bad_resp.usage.output_tokens = 5

    with patch("app.agents.monolith.client") as mock_client:
        mock_client.messages.create.return_value = bad_resp
        from app.agents.monolith import run
        output = run(events)

    assert isinstance(output, PipelineOutput)
    assert output.detections == []
    assert "[parse error" in output.narrative


def test_monolith_detection_confidence_enum():
    """Confidence values must be valid ConfidenceLevel enum members."""
    events = _make_events()
    mock_resp = _mock_anthropic_response(events)

    with patch("app.agents.monolith.client") as mock_client:
        mock_client.messages.create.return_value = mock_resp
        from app.agents.monolith import run
        output = run(events)

    for det in output.detections:
        assert det.confidence in (ConfidenceLevel.LOW, ConfidenceLevel.MEDIUM, ConfidenceLevel.HIGH)
