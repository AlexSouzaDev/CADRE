"""
Phase 3 — Multi-Agent LangGraph Pipeline.

Supervisor graph with typed shared state. Six nodes:
  1. ingestion     — normalise/validate events (deterministic; LLM for unknowns)
  2. enrichment    — GeoIP, asset criticality, baselines, pgvector, IOC lookup
  3. detection     — Sigma rules + ML scores + LLM reasoning
  4. correlation   — group detections into incident, map ATT&CK chain
  5. triage        — severity + analyst narrative
  6. response_plan — propose containment intents (never executes)

Conditional routing: if detection fires no candidates → skip correlation/triage/
response and return early. Each node reads + appends to AgentState.

Output conforms to PipelineOutput (identical schema to the monolith).
"""
from __future__ import annotations

import json
import time
from datetime import datetime
from typing import Any
from uuid import uuid4

import anthropic

from app.config import get_settings
from app.logging_utils import log_event, log_llm_call
from app.schemas import (
    ActionType,
    AgentState,
    ConfidenceLevel,
    Detection,
    Enrichment,
    Incident,
    NormalizedEvent,
    PipelineOutput,
    ProposedAction,
    Severity,
)

settings = get_settings()
client = anthropic.Anthropic(api_key=settings.anthropic_api_key)


# ── LLM helper ───────────────────────────────────────────────────────────────

def _llm(
    system: str,
    user: str,
    run_id: str,
    agent_name: str,
    max_tokens: int = 2048,
) -> tuple[str, int, int, float]:
    """Call Claude and return (text, input_tokens, output_tokens, latency_ms)."""
    t0 = time.perf_counter()
    response = client.messages.create(
        model=settings.claude_model,
        max_tokens=max_tokens,
        system=system,
        messages=[{"role": "user", "content": user}],
    )
    latency_ms = (time.perf_counter() - t0) * 1000
    text = response.content[0].text
    in_tok = response.usage.input_tokens
    out_tok = response.usage.output_tokens

    log_llm_call(
        run_id=run_id,
        agent_name=agent_name,
        model=settings.claude_model,
        prompt=user,
        response=text,
        input_tokens=in_tok,
        output_tokens=out_tok,
        latency_ms=latency_ms,
    )
    return text, in_tok, out_tok, latency_ms


def _parse_json(text: str, run_id: str, context: str) -> dict[str, Any]:
    """Extract JSON from LLM response, with graceful fallback."""
    # Try stripping markdown fences
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.split("\n")
        cleaned = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError as e:
        log_event(run_id, "json_parse_error", {"context": context, "error": str(e)})
        return {}


# ── Node 1: Ingestion / Normalization ────────────────────────────────────────

def node_ingestion(state: AgentState) -> AgentState:
    """
    Validate and normalise raw events. Deterministic for known formats.
    LLM only invoked for events with unknown/ambiguous formats.
    """
    if not state.raw_events:
        return state

    unknown = [ev for ev in state.raw_events if ev.event_action == "unknown"]
    if not unknown:
        return state

    SYSTEM = (
        "You are a security data normalizer. Given raw event text, extract these "
        "fields as JSON: timestamp (ISO 8601), source_ip, dest_ip, event_action, "
        "protocol. Return only valid JSON."
    )
    for ev in unknown:
        raw_text = json.dumps(ev.raw)
        text, in_tok, out_tok, latency = _llm(
            SYSTEM, raw_text, state.run_id, "ingestion"
        )
        data = _parse_json(text, state.run_id, "ingestion")
        if data.get("event_action"):
            ev.event_action = data["event_action"]
        state.total_input_tokens += in_tok
        state.total_output_tokens += out_tok

    return state


# ── Node 2: Enrichment ────────────────────────────────────────────────────────

_PRIVATE_RANGES = [
    ("10.0.0.0", "10.255.255.255"),
    ("172.16.0.0", "172.31.255.255"),
    ("192.168.0.0", "192.168.255.255"),
]

_KNOWN_CRITICAL_PORTS = {22, 23, 3389, 445, 139, 1433, 3306, 5432}


def _geo_country_mock(ip: str) -> str:
    """Placeholder: return 'PRIVATE' for RFC1918, 'UNKNOWN' otherwise."""
    parts = ip.split(".")
    if len(parts) == 4:
        if parts[0] == "10":
            return "PRIVATE"
        if parts[0] == "172" and 16 <= int(parts[1]) <= 31:
            return "PRIVATE"
        if parts[0] == "192" and parts[1] == "168":
            return "PRIVATE"
    return "UNKNOWN"


def _asset_criticality(ip: str, port: int | None) -> str:
    if port in _KNOWN_CRITICAL_PORTS:
        return "high"
    return "medium"


def node_enrichment(state: AgentState) -> AgentState:
    """
    Enrich each event with GeoIP, asset criticality, and an ML baseline-deviation
    (Isolation Forest anomaly score over the batch).
    pgvector similar-event retrieval is stubbed (requires DB connection).
    """
    from app.ml.anomaly import score_events

    scores = score_events(state.raw_events)
    enrichments = []
    for ev in state.raw_events:
        enrichments.append(Enrichment(
            event_id=ev.event_id,
            geo_country=_geo_country_mock(ev.source_ip),
            asset_criticality=_asset_criticality(ev.dest_ip, ev.dest_port),
            baseline_deviation=scores.get(str(ev.event_id)),
            similar_event_ids=[],
            ioc_matches=[],
        ))
    state.enrichments = enrichments
    return state


# ── Node 3: Detection ─────────────────────────────────────────────────────────

SIGMA_RULES: list[dict[str, Any]] = [
    {
        "id": "sigma-ssh-bruteforce",
        "name": "SSH Brute Force",
        "attack_class": "brute_force",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110",
        "match": lambda ev: ev.dest_port == 22 and (ev.bytes_sent or 0) < 500,
    },
    {
        "id": "sigma-port-scan",
        "name": "Port Scan",
        "attack_class": "port_scan",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1046",
        "match": lambda ev: (ev.bytes_sent or 0) < 100 and (ev.bytes_recv or 0) < 100,
    },
    {
        "id": "sigma-rdp-bruteforce",
        "name": "RDP Brute Force",
        "attack_class": "brute_force",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001",
        "match": lambda ev: ev.dest_port == 3389 and (ev.bytes_sent or 0) < 1000,
    },
    {
        "id": "sigma-dos-flood",
        "name": "DoS Flood",
        "attack_class": "dos",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1498",
        "match": lambda ev: (ev.bytes_sent or 0) > 100_000,
    },
    {
        "id": "sigma-exfil",
        "name": "Data Exfiltration",
        "attack_class": "exfiltration",
        "mitre_tactic": "Exfiltration",
        "mitre_technique": "T1041",
        "match": lambda ev: (ev.bytes_recv or 0) > 50_000,
    },
]

# Pseudo-rule for ML-raised candidates (no static signature; flagged by the
# Isolation Forest anomaly score). The LLM confirmation step classifies these.
ML_ANOMALY_RULE: dict[str, Any] = {
    "id": "ml-anomaly",
    "name": "ML Anomaly (Isolation Forest)",
    "attack_class": "anomaly",
    "mitre_tactic": None,
    "mitre_technique": None,
}

DETECTION_SYSTEM = """\
You are a security analyst. You will receive a list of network events that have already
been flagged as potentially suspicious by rule-based detectors. Your job is to:

1. Confirm or dismiss each candidate detection.
2. Assign a confidence level (low/medium/high) based on context.
3. Provide a brief reasoning for each decision.

Respond ONLY with valid JSON:
{
  "confirmed": [
    {
      "sigma_rule_id": "...",
      "event_ids": ["uuid", ...],
      "confidence": "low|medium|high",
      "reasoning": "..."
    }
  ]
}
If no detections are confirmed, return: {"confirmed": []}"""


def node_detection(state: AgentState) -> AgentState:
    """
    1. Run Sigma rules over all events (deterministic).
    2. LLM confirms/dismisses candidates and assigns confidence.
    """
    if not state.raw_events:
        return state

    enrichment_map = {str(e.event_id): e for e in state.enrichments}

    # ML anomaly scores from enrichment (Isolation Forest baseline deviation).
    ml_scores: dict[str, float] = {
        str(e.event_id): e.baseline_deviation
        for e in state.enrichments
        if e.baseline_deviation is not None
    }

    # Sigma rule matching — group by rule, collect matching event IDs
    candidates: dict[str, list[str]] = {}   # rule_id → [event_id]
    rule_map: dict[str, dict] = {r["id"]: r for r in SIGMA_RULES}
    rule_map[ML_ANOMALY_RULE["id"]] = ML_ANOMALY_RULE

    for ev in state.raw_events:
        for rule in SIGMA_RULES:
            try:
                if rule["match"](ev):
                    rule_id = rule["id"]
                    candidates.setdefault(rule_id, []).append(str(ev.event_id))
            except Exception:
                pass

    # ML-raised candidates: anomalous events the Sigma rules did not catch.
    from app.ml.anomaly import ml_candidate_event_ids

    already_flagged = {eid for ids in candidates.values() for eid in ids}
    ml_ids = [
        eid for eid in ml_candidate_event_ids(ml_scores, len(state.raw_events))
        if eid not in already_flagged
    ]
    if ml_ids:
        candidates[ML_ANOMALY_RULE["id"]] = ml_ids

    if not candidates:
        # No rule fired → early exit (supervisor will skip remaining nodes)
        return state

    # Build user prompt for LLM confirmation
    event_summaries = []
    for ev in state.raw_events:
        enr = enrichment_map.get(str(ev.event_id))
        event_summaries.append(
            f"[{ev.event_id}] {ev.source_ip}→{ev.dest_ip}:{ev.dest_port} "
            f"proto={ev.protocol} bytes_sent={ev.bytes_sent} bytes_recv={ev.bytes_recv} "
            f"country={enr.geo_country if enr else '?'} "
            f"criticality={enr.asset_criticality if enr else '?'}"
        )

    candidate_lines = []
    for rule_id, event_ids in candidates.items():
        rule = rule_map[rule_id]
        candidate_lines.append(
            f"  Rule: {rule['name']} ({rule_id}) — {len(event_ids)} matching events"
            f"\n  Events: {event_ids[:5]}{'...' if len(event_ids) > 5 else ''}"
        )

    user_content = (
        "EVENTS:\n" + "\n".join(event_summaries[:50]) +
        "\n\nCANDIDATE DETECTIONS:\n" + "\n".join(candidate_lines)
    )

    text, in_tok, out_tok, _ = _llm(
        DETECTION_SYSTEM, user_content, state.run_id, "detection"
    )
    state.total_input_tokens += in_tok
    state.total_output_tokens += out_tok

    data = _parse_json(text, state.run_id, "detection")
    confirmed = data.get("confirmed", [])

    detections: list[Detection] = []
    for c in confirmed:
        rule_id = c.get("sigma_rule_id", "")
        rule = rule_map.get(rule_id, {})
        event_ids = c.get("event_ids", candidates.get(rule_id, []))
        member_scores = [ml_scores[str(eid)] for eid in event_ids if str(eid) in ml_scores]
        det = Detection(
            event_ids=event_ids,
            attack_class=rule.get("attack_class", "unknown"),
            mitre_tactic=rule.get("mitre_tactic"),
            mitre_technique=rule.get("mitre_technique"),
            confidence=ConfidenceLevel(c.get("confidence", "low")),
            ml_score=(sum(member_scores) / len(member_scores)) if member_scores else None,
            sigma_rule_id=rule_id,
            llm_reasoning=c.get("reasoning"),
        )
        detections.append(det)

    state.detections = detections
    return state


# ── Node 4: Correlation ───────────────────────────────────────────────────────

CORRELATION_SYSTEM = """\
You are a threat intelligence analyst. You receive a set of confirmed detections and
their associated events. Your job is to correlate them into a single incident by:

1. Identifying the attack chain as an ordered list of MITRE ATT&CK tactics.
2. Listing all affected hosts and IP addresses.
3. Determining the time range (time_start, time_end in ISO 8601).

Respond ONLY with valid JSON:
{
  "attack_chain": ["tactic1", "tactic2"],
  "affected_hosts": ["hostname or IP"],
  "affected_ips": ["ip"],
  "time_start": "ISO 8601",
  "time_end": "ISO 8601"
}"""


def node_correlation(state: AgentState) -> AgentState:
    """Group detections into one incident and reconstruct the attack chain."""
    if not state.detections:
        return state

    det_lines = []
    for det in state.detections:
        det_lines.append(
            f"  Detection: {det.attack_class} | tactic={det.mitre_tactic} "
            f"| technique={det.mitre_technique} | confidence={det.confidence.value} "
            f"| events={len(det.event_ids)}"
        )

    event_times = [ev.timestamp for ev in state.raw_events]
    ip_list = list({ev.source_ip for ev in state.raw_events} |
                   {ev.dest_ip for ev in state.raw_events})

    user_content = (
        "DETECTIONS:\n" + "\n".join(det_lines) +
        f"\n\nEVENT TIME RANGE: {min(event_times).isoformat()} → {max(event_times).isoformat()}"
        f"\nINVOLVED IPs: {ip_list[:20]}"
    )

    text, in_tok, out_tok, _ = _llm(
        CORRELATION_SYSTEM, user_content, state.run_id, "correlation"
    )
    state.total_input_tokens += in_tok
    state.total_output_tokens += out_tok

    data = _parse_json(text, state.run_id, "correlation")

    def _parse_dt_safe(s: str | None) -> datetime:
        if not s:
            return min(ev.timestamp for ev in state.raw_events)
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return min(ev.timestamp for ev in state.raw_events)

    state.incident = Incident(
        detection_ids=[det.detection_id for det in state.detections],
        attack_chain=data.get("attack_chain", []),
        affected_hosts=data.get("affected_hosts", []),
        affected_ips=data.get("affected_ips", ip_list[:10]),
        time_start=_parse_dt_safe(data.get("time_start")),
        time_end=_parse_dt_safe(data.get("time_end")),
        severity=Severity.INFO,  # set by triage node
        narrative="",            # set by triage node
    )
    return state


# ── Node 5: Triage / Analyst ──────────────────────────────────────────────────

TRIAGE_SYSTEM = """\
You are a senior security analyst. Given an incident with its attack chain and
affected systems, you must:

1. Assign an overall severity: critical, high, medium, low, or info.
   - critical: active breach or imminent data loss
   - high: confirmed multi-stage attack, active intrusion
   - medium: confirmed attack, limited impact
   - low: suspicious activity, no confirmed impact
   - info: informational / false positive likely

2. Write a concise narrative (3–5 sentences) for an analyst audience: what happened,
   the attack chain, affected systems, and likely attacker intent.

Respond ONLY with valid JSON:
{
  "severity": "critical|high|medium|low|info",
  "narrative": "..."
}"""


def node_triage(state: AgentState) -> AgentState:
    """Assign severity and write analyst narrative."""
    if not state.incident:
        return state

    user_content = (
        f"INCIDENT:\n"
        f"  Attack chain : {state.incident.attack_chain}\n"
        f"  Affected hosts: {state.incident.affected_hosts}\n"
        f"  Affected IPs  : {state.incident.affected_ips}\n"
        f"  Time range    : {state.incident.time_start} → {state.incident.time_end}\n"
        f"  Detections    : {len(state.detections)}\n"
    )
    for det in state.detections:
        user_content += (
            f"    - {det.attack_class} ({det.confidence.value} confidence): "
            f"{det.llm_reasoning or 'no reasoning'}\n"
        )

    text, in_tok, out_tok, _ = _llm(
        TRIAGE_SYSTEM, user_content, state.run_id, "triage"
    )
    state.total_input_tokens += in_tok
    state.total_output_tokens += out_tok

    data = _parse_json(text, state.run_id, "triage")
    try:
        state.incident.severity = Severity(data.get("severity", "info"))
    except ValueError:
        state.incident.severity = Severity.INFO
    state.incident.narrative = data.get("narrative", "")
    return state


# ── Node 6: Response Planner ──────────────────────────────────────────────────

RESPONSE_SYSTEM = """\
You are a security response planner. Given a triaged incident, propose the minimum
necessary containment actions from this list:
  - isolate_host: quarantine a compromised host from the network
  - block_ip: block a source IP at the perimeter firewall
  - disable_account: lock a compromised user account

Rules:
- Propose only proportionate actions. Do not over-react.
- Each action needs a target (IP, hostname, or username) and a rationale.
- These are PROPOSALS only — a human analyst will review them before execution.
- If no action is warranted (e.g., severity=info/low), return an empty list.

Respond ONLY with valid JSON:
{
  "proposed_actions": [
    {"action_type": "isolate_host|block_ip|disable_account", "target": "...", "rationale": "..."}
  ]
}"""


def node_response_plan(state: AgentState) -> AgentState:
    """Propose containment intents. Never executes. Writes to state only."""
    if not state.incident:
        return state
    if state.incident.severity in (Severity.INFO, Severity.LOW):
        return state  # no action warranted

    user_content = (
        f"INCIDENT SEVERITY: {state.incident.severity.value}\n"
        f"NARRATIVE: {state.incident.narrative}\n"
        f"ATTACK CHAIN: {state.incident.attack_chain}\n"
        f"AFFECTED HOSTS: {state.incident.affected_hosts}\n"
        f"AFFECTED IPs: {state.incident.affected_ips}\n"
        f"DETECTIONS: {[det.attack_class for det in state.detections]}"
    )

    text, in_tok, out_tok, _ = _llm(
        RESPONSE_SYSTEM, user_content, state.run_id, "response_plan", max_tokens=1024
    )
    state.total_input_tokens += in_tok
    state.total_output_tokens += out_tok

    data = _parse_json(text, state.run_id, "response_plan")
    actions: list[ProposedAction] = []
    for a in data.get("proposed_actions", []):
        try:
            actions.append(ProposedAction(
                incident_id=state.incident.incident_id,
                action_type=ActionType(a["action_type"]),
                target=a["target"],
                rationale=a.get("rationale", ""),
            ))
        except (KeyError, ValueError):
            pass
    state.proposed_actions = actions
    return state


# ── Graph definition ──────────────────────────────────────────────────────────

def _should_continue(state: AgentState) -> str:
    """Conditional edge: skip remaining nodes if no detections fired."""
    return "correlation" if state.detections else "end"


def build_graph():
    """Build and compile the LangGraph supervisor graph."""
    try:
        from langgraph.graph import END, StateGraph
    except ImportError as e:
        raise ImportError(
            "langgraph not installed. Run: pip install langgraph"
        ) from e

    # LangGraph requires a dict-based state or TypedDict; we adapt our Pydantic model.
    # We pass state as a plain dict and convert at boundaries.
    from typing import TypedDict

    class GraphState(TypedDict):
        _state: AgentState

    def _wrap(node_fn):
        def wrapped(s: dict) -> dict:
            result = node_fn(s["_state"])
            return {"_state": result}
        return wrapped

    def _route(s: dict) -> str:
        return _should_continue(s["_state"])

    graph = StateGraph(dict)
    graph.add_node("ingestion", _wrap(node_ingestion))
    graph.add_node("enrichment", _wrap(node_enrichment))
    graph.add_node("detection", _wrap(node_detection))
    graph.add_node("correlation", _wrap(node_correlation))
    graph.add_node("triage", _wrap(node_triage))
    graph.add_node("response_plan", _wrap(node_response_plan))

    graph.set_entry_point("ingestion")
    graph.add_edge("ingestion", "enrichment")
    graph.add_edge("enrichment", "detection")
    graph.add_conditional_edges("detection", _route, {
        "correlation": "correlation",
        "end": END,
    })
    graph.add_edge("correlation", "triage")
    graph.add_edge("triage", "response_plan")
    graph.add_edge("response_plan", END)

    return graph.compile()


# Compiled graph is built once and reused. None until first use; falls back to
# sequential node execution if LangGraph is unavailable.
_COMPILED_GRAPH = None
_GRAPH_AVAILABLE: bool | None = None


def _get_graph():
    """Return the compiled LangGraph graph, or None if LangGraph is unavailable."""
    global _COMPILED_GRAPH, _GRAPH_AVAILABLE
    if _GRAPH_AVAILABLE is None:
        try:
            _COMPILED_GRAPH = build_graph()
            _GRAPH_AVAILABLE = True
        except ImportError:
            _COMPILED_GRAPH = None
            _GRAPH_AVAILABLE = False
    return _COMPILED_GRAPH


def _run_state(state: AgentState) -> AgentState:
    """
    Execute the pipeline over the given state via the compiled LangGraph graph.
    Falls back to equivalent sequential node execution if LangGraph is missing.
    """
    graph = _get_graph()
    if graph is not None:
        final = graph.invoke({"_state": state})
        return final["_state"]

    # Fallback: same node order and early-exit semantics as the graph.
    state = node_ingestion(state)
    state = node_enrichment(state)
    state = node_detection(state)
    if state.detections:
        state = node_correlation(state)
        state = node_triage(state)
        state = node_response_plan(state)
    return state


# ── Public API ────────────────────────────────────────────────────────────────

def run(events: list[NormalizedEvent], run_id: str | None = None) -> PipelineOutput:
    """
    Run the multi-agent pipeline over a batch of normalized events.

    Args:
        events: Batch of NormalizedEvent objects (labels stripped by caller).
        run_id: Unique run identifier for logging. Auto-generated if None.

    Returns:
        PipelineOutput validated against the shared schema.
    """
    if run_id is None:
        run_id = str(uuid4())

    t0 = time.perf_counter()
    state = AgentState(run_id=run_id, raw_events=events)

    # Execute via the compiled LangGraph supervisor graph (sequential fallback
    # if LangGraph is unavailable). Early-exit on no detections is a conditional
    # edge inside the graph.
    state = _run_state(state)

    total_latency_ms = (time.perf_counter() - t0) * 1000

    log_event(run_id, "pipeline_complete", {
        "pipeline": "multiagent",
        "detections": len(state.detections),
        "has_incident": state.incident is not None,
        "proposed_actions": len(state.proposed_actions),
        "total_input_tokens": state.total_input_tokens,
        "total_output_tokens": state.total_output_tokens,
        "latency_ms": total_latency_ms,
    })

    return PipelineOutput(
        run_id=run_id,
        pipeline="multiagent",
        detections=state.detections,
        incident=state.incident,
        severity=state.incident.severity if state.incident else None,
        narrative=state.incident.narrative if state.incident else "",
        proposed_actions=state.proposed_actions,
        total_input_tokens=state.total_input_tokens,
        total_output_tokens=state.total_output_tokens,
        latency_ms=total_latency_ms,
    )
