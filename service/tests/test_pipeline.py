"""
Unit tests for the multi-agent LangGraph pipeline.

Tests each node independently and verifies the full pipeline
produces PipelineOutput conforming to the shared schema.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

from app.schemas import (
    AgentState,
    ConfidenceLevel,
    NormalizedEvent,
    PipelineOutput,
    Severity,
)


def _make_events(n: int = 10, dest_port: int = 22) -> list[NormalizedEvent]:
    return [
        NormalizedEvent(
            timestamp=datetime(2017, 7, 15, 9, 47, i, tzinfo=UTC),
            source_ip=f"192.168.1.{i % 10 + 1}",
            dest_ip="10.0.0.5",
            source_port=50000 + i,
            dest_port=dest_port,
            event_action="network_flow",
            protocol="TCP",
            bytes_sent=100 * i,
            bytes_recv=50 * i,
            label="brute_force",
            dataset="cicids2017",
        )
        for i in range(1, n + 1)
    ]


# ── Node: Enrichment ──────────────────────────────────────────────────────────

def test_enrichment_node_produces_one_per_event():
    from app.agents.pipeline import node_enrichment
    events = _make_events(5)
    state = AgentState(raw_events=events)
    state = node_enrichment(state)
    assert len(state.enrichments) == 5


def test_enrichment_private_ip_detection():
    from app.agents.pipeline import node_enrichment
    events = _make_events(3)
    state = AgentState(raw_events=events)
    state = node_enrichment(state)
    for enr in state.enrichments:
        # All source IPs are 192.168.x.x (private)
        assert enr.geo_country == "PRIVATE"


def test_enrichment_critical_port():
    from app.agents.pipeline import node_enrichment
    events = _make_events(3, dest_port=22)
    state = AgentState(raw_events=events)
    state = node_enrichment(state)
    for enr in state.enrichments:
        assert enr.asset_criticality == "high"


# ── Node: Detection ────────────────────────────────────────────────────────────

def _mock_detection_response(rule_ids: list[str], event_ids: list[str]) -> MagicMock:
    confirmed = [
        {
            "sigma_rule_id": rid,
            "event_ids": event_ids[:3],
            "confidence": "high",
            "reasoning": "Test reasoning",
        }
        for rid in rule_ids
    ]
    mock_resp = MagicMock()
    mock_resp.content = [MagicMock(text=json.dumps({"confirmed": confirmed}))]
    mock_resp.usage.input_tokens = 300
    mock_resp.usage.output_tokens = 100
    return mock_resp


def test_detection_node_no_rules_fire():
    """Events with no matching Sigma rules should produce no detections."""
    from app.agents.pipeline import node_detection, node_enrichment
    # Use port 9999 with moderate bytes — no Sigma rule matches
    events = [
        NormalizedEvent(
            timestamp=datetime(2017, 7, 15, 10, 0, i, tzinfo=UTC),
            source_ip="10.0.0.1",
            dest_ip="10.0.0.2",
            source_port=5000,
            dest_port=9999,
            event_action="network_flow",
            protocol="TCP",
            bytes_sent=1000,
            bytes_recv=500,
            dataset="cicids2017",
        )
        for i in range(3)
    ]
    state = AgentState(raw_events=events)
    state = node_enrichment(state)
    # No sigma rules fire → no LLM call needed → no detections
    state = node_detection(state)
    assert state.detections == []


def test_detection_node_sigma_fires_then_llm_confirms():
    """When Sigma rules fire, LLM confirmation should produce Detection objects."""
    from app.agents.pipeline import node_detection, node_enrichment
    events = _make_events(5, dest_port=22)  # SSH → sigma-ssh-bruteforce fires
    state = AgentState(raw_events=events)
    state = node_enrichment(state)

    event_ids = [str(ev.event_id) for ev in events]
    mock_resp = _mock_detection_response(["sigma-ssh-bruteforce"], event_ids)

    with patch("app.agents.pipeline.client") as mock_client:
        mock_client.messages.create.return_value = mock_resp
        state = node_detection(state)

    assert len(state.detections) == 1
    assert state.detections[0].attack_class == "brute_force"
    assert state.detections[0].confidence == ConfidenceLevel.HIGH


# ── Node: Correlation ──────────────────────────────────────────────────────────

def _state_with_detections() -> AgentState:
    from app.agents.pipeline import node_enrichment
    from app.schemas import ConfidenceLevel, Detection
    events = _make_events(5, dest_port=22)
    state = AgentState(raw_events=events)
    state = node_enrichment(state)
    # Manually inject a detection (bypass LLM)
    state.detections = [
        Detection(
            event_ids=[str(ev.event_id) for ev in events],
            attack_class="brute_force",
            mitre_tactic="Credential Access",
            mitre_technique="T1110",
            confidence=ConfidenceLevel.HIGH,
            sigma_rule_id="sigma-ssh-bruteforce",
        )
    ]
    return state


def _mock_correlation_response() -> MagicMock:
    mock_resp = MagicMock()
    mock_resp.content = [MagicMock(text=json.dumps({
        "attack_chain": ["Reconnaissance", "Credential Access"],
        "affected_hosts": ["10.0.0.5"],
        "affected_ips": ["192.168.1.1"],
        "time_start": "2017-07-15T09:47:01+00:00",
        "time_end": "2017-07-15T09:47:05+00:00",
    }))]
    mock_resp.usage.input_tokens = 200
    mock_resp.usage.output_tokens = 80
    return mock_resp


def test_correlation_node_creates_incident():
    from app.agents.pipeline import node_correlation
    state = _state_with_detections()
    with patch("app.agents.pipeline.client") as mock_client:
        mock_client.messages.create.return_value = _mock_correlation_response()
        state = node_correlation(state)
    assert state.incident is not None
    assert "Credential Access" in state.incident.attack_chain


# ── Node: Triage ──────────────────────────────────────────────────────────────

def test_triage_node_assigns_severity():
    from app.agents.pipeline import node_correlation, node_triage
    state = _state_with_detections()
    with patch("app.agents.pipeline.client") as mock_client:
        mock_client.messages.create.side_effect = [
            _mock_correlation_response(),
            MagicMock(
                content=[MagicMock(text=json.dumps({
                    "severity": "high",
                    "narrative": "SSH brute force detected from multiple sources.",
                }))],
                usage=MagicMock(input_tokens=150, output_tokens=60),
            ),
        ]
        state = node_correlation(state)
        state = node_triage(state)
    assert state.incident.severity == Severity.HIGH
    assert "brute force" in state.incident.narrative.lower()


# ── Node: Response Planner ────────────────────────────────────────────────────

def test_response_planner_proposes_actions():
    from app.agents.pipeline import node_correlation, node_response_plan, node_triage
    state = _state_with_detections()
    with patch("app.agents.pipeline.client") as mock_client:
        mock_client.messages.create.side_effect = [
            _mock_correlation_response(),
            MagicMock(
                content=[MagicMock(text=json.dumps({"severity": "high", "narrative": "test"}))],
                usage=MagicMock(input_tokens=100, output_tokens=40),
            ),
            MagicMock(
                content=[MagicMock(text=json.dumps({
                    "proposed_actions": [
                        {"action_type": "block_ip", "target": "192.168.1.1", "rationale": "attacker IP"}
                    ]
                }))],
                usage=MagicMock(input_tokens=100, output_tokens=40),
            ),
        ]
        state = node_correlation(state)
        state = node_triage(state)
        state = node_response_plan(state)
    assert len(state.proposed_actions) == 1
    assert state.proposed_actions[0].target == "192.168.1.1"


def test_response_planner_skips_on_low_severity():
    """Response planner should not propose actions for low/info severity."""
    from app.agents.pipeline import node_response_plan
    from app.schemas import Incident
    events = _make_events(3)
    state = _state_with_detections()
    state.incident = Incident(
        detection_ids=[det.detection_id for det in state.detections],
        attack_chain=["Reconnaissance"],
        affected_hosts=[],
        affected_ips=[],
        time_start=events[0].timestamp,
        time_end=events[-1].timestamp,
        severity=Severity.LOW,
        narrative="Low severity scan.",
    )
    # response_plan should return without LLM call when severity=low
    with patch("app.agents.pipeline.client") as mock_client:
        state = node_response_plan(state)
        mock_client.messages.create.assert_not_called()
    assert state.proposed_actions == []


# ── Full pipeline output schema ───────────────────────────────────────────────

def _mock_all_llm_calls(event_ids: list[str]):
    """Return a list of mock responses for a full pipeline run."""
    return [
        # detection
        MagicMock(
            content=[MagicMock(text=json.dumps({"confirmed": [{
                "sigma_rule_id": "sigma-ssh-bruteforce",
                "event_ids": event_ids[:3],
                "confidence": "high",
                "reasoning": "Repeated SSH attempts",
            }]}))],
            usage=MagicMock(input_tokens=300, output_tokens=100),
        ),
        # correlation
        MagicMock(
            content=[MagicMock(text=json.dumps({
                "attack_chain": ["Reconnaissance", "Credential Access"],
                "affected_hosts": ["10.0.0.5"],
                "affected_ips": ["192.168.1.1"],
                "time_start": "2017-07-15T09:47:01+00:00",
                "time_end": "2017-07-15T09:47:10+00:00",
            }))],
            usage=MagicMock(input_tokens=200, output_tokens=80),
        ),
        # triage
        MagicMock(
            content=[MagicMock(text=json.dumps({
                "severity": "high",
                "narrative": "Multi-stage SSH brute force attack detected.",
            }))],
            usage=MagicMock(input_tokens=150, output_tokens=60),
        ),
        # response plan
        MagicMock(
            content=[MagicMock(text=json.dumps({
                "proposed_actions": [
                    {"action_type": "block_ip", "target": "192.168.1.1", "rationale": "attacker"}
                ]
            }))],
            usage=MagicMock(input_tokens=100, output_tokens=40),
        ),
    ]


def test_full_pipeline_output_schema():
    """Full pipeline run must return valid PipelineOutput with multiagent label."""
    events = _make_events(10, dest_port=22)
    event_ids = [str(ev.event_id) for ev in events]

    with patch("app.agents.pipeline.client") as mock_client:
        mock_client.messages.create.side_effect = _mock_all_llm_calls(event_ids)
        from app.agents.pipeline import run
        output = run(events, run_id="test-multiagent-001")

    assert isinstance(output, PipelineOutput)
    assert output.pipeline == "multiagent"
    assert len(output.detections) == 1
    assert output.incident is not None
    assert output.severity == Severity.HIGH
    assert len(output.proposed_actions) == 1
    assert output.total_input_tokens > 0
    assert output.latency_ms > 0


def test_compiled_langgraph_graph_is_used():
    """run() must execute the compiled LangGraph graph, not the sequential fallback."""
    from app.agents.pipeline import _get_graph
    graph = _get_graph()
    assert graph is not None, "LangGraph graph unavailable — pipeline is on fallback path"
    # Compiled LangGraph graphs expose an invoke() method.
    assert hasattr(graph, "invoke")


def test_pipeline_early_exit_on_no_detection():
    """Pipeline must return empty output (no incident) when no Sigma rules fire."""
    # Events on unusual port with moderate bytes → no rules match
    events = [
        NormalizedEvent(
            timestamp=datetime(2017, 7, 15, 10, 0, i, tzinfo=UTC),
            source_ip="10.0.0.1",
            dest_ip="10.0.0.2",
            source_port=5000,
            dest_port=9999,
            event_action="network_flow",
            protocol="TCP",
            bytes_sent=1000,
            bytes_recv=500,
            dataset="cicids2017",
        )
        for i in range(3)
    ]
    with patch("app.agents.pipeline.client") as mock_client:
        from app.agents.pipeline import run
        output = run(events)
        mock_client.messages.create.assert_not_called()

    assert output.pipeline == "multiagent"
    assert output.detections == []
    assert output.incident is None
