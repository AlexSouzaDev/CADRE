"""
Phase 2 — Monolithic single-agent baseline.

A single Claude call that receives a batch of normalized events and produces
the full pipeline output (detect → correlate → triage → propose) in one shot.

This is the CONTROL for the research comparison. Do not tune it to lose.
It gets the same information as the multi-agent pipeline; it just processes
everything in one LLM call instead of specialized nodes.

Output must validate against PipelineOutput (the shared schema).
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from uuid import uuid4

import anthropic

from app.config import get_settings
from app.logging_utils import log_llm_call, log_event
from app.schemas import (
    ActionType,
    AgentState,
    ApprovalStatus,
    ConfidenceLevel,
    Detection,
    Incident,
    NormalizedEvent,
    PipelineOutput,
    ProposedAction,
    Severity,
)

settings = get_settings()
client = anthropic.Anthropic(api_key=settings.anthropic_api_key)

SYSTEM_PROMPT = """\
You are an expert security analyst and incident responder. You will be given a batch
of normalized network/security events. Your job is to:

1. DETECT: Identify which events indicate malicious activity. For each detection,
   classify the attack type and map it to a MITRE ATT&CK tactic/technique.

2. CORRELATE: Group related detections into a single incident. Reconstruct the
   attack chain as an ordered list of MITRE ATT&CK tactics.

3. TRIAGE: Assign overall severity (critical/high/medium/low/info) and write a
   concise analyst narrative explaining what happened, the attack chain, affected
   systems, and attacker intent.

4. PROPOSE RESPONSE: Suggest containment actions (isolate_host, block_ip,
   disable_account). Each action must include the target and a rationale.
   Propose only what is proportionate — do not over-react.

IMPORTANT RULES:
- If no malicious activity is detected, output empty detections and no incident.
- Be specific about which event IDs triggered each detection.
- Actions are proposals only — they will be reviewed by a human before execution.
- Respond ONLY with valid JSON matching the schema below. No prose outside JSON.

OUTPUT SCHEMA:
{
  "detections": [
    {
      "event_ids": ["uuid", ...],
      "attack_class": "string",
      "mitre_tactic": "string",
      "mitre_technique": "string",
      "confidence": "low|medium|high",
      "llm_reasoning": "string"
    }
  ],
  "incident": {
    "attack_chain": ["tactic1", "tactic2"],
    "affected_hosts": ["string"],
    "affected_ips": ["string"],
    "severity": "critical|high|medium|low|info",
    "narrative": "string"
  } | null,
  "proposed_actions": [
    {
      "action_type": "isolate_host|block_ip|disable_account",
      "target": "string",
      "rationale": "string"
    }
  ]
}"""


def _events_to_prompt(events: list[NormalizedEvent]) -> str:
    lines = [f"EVENTS ({len(events)} total):"]
    for ev in events:
        lines.append(
            f"  [{ev.event_id}] {ev.timestamp.isoformat()} "
            f"{ev.source_ip}:{ev.source_port or '?'} → "
            f"{ev.dest_ip}:{ev.dest_port or '?'} "
            f"proto={ev.protocol or '?'} "
            f"action={ev.event_action} "
            f"bytes_sent={ev.bytes_sent} bytes_recv={ev.bytes_recv}"
        )
    return "\n".join(lines)


def _parse_output(
    raw: str,
    events: list[NormalizedEvent],
    run_id: str,
) -> PipelineOutput:
    """Parse Claude's JSON output into a validated PipelineOutput."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        # Return empty output rather than crash; log the failure
        log_event(run_id, "parse_error", {"error": str(e), "raw_prefix": raw[:200]})
        return PipelineOutput(
            run_id=run_id,
            pipeline="monolith",
            detections=[],
            narrative="[parse error — no output produced]",
        )

    event_map = {str(ev.event_id): ev for ev in events}

    detections: list[Detection] = []
    for d in data.get("detections", []):
        det = Detection(
            event_ids=[ev_id for ev_id in d.get("event_ids", [])],
            attack_class=d.get("attack_class", "unknown"),
            mitre_tactic=d.get("mitre_tactic"),
            mitre_technique=d.get("mitre_technique"),
            confidence=ConfidenceLevel(d.get("confidence", "low")),
            llm_reasoning=d.get("llm_reasoning"),
        )
        detections.append(det)

    incident: Incident | None = None
    raw_inc = data.get("incident")
    if raw_inc and detections:
        ts_list = [ev.timestamp for ev in events]
        incident = Incident(
            detection_ids=[det.detection_id for det in detections],
            attack_chain=raw_inc.get("attack_chain", []),
            affected_hosts=raw_inc.get("affected_hosts", []),
            affected_ips=raw_inc.get("affected_ips", []),
            time_start=min(ts_list),
            time_end=max(ts_list),
            severity=Severity(raw_inc.get("severity", "info")),
            narrative=raw_inc.get("narrative", ""),
        )

    proposed_actions: list[ProposedAction] = []
    if incident:
        for a in data.get("proposed_actions", []):
            try:
                act = ProposedAction(
                    incident_id=incident.incident_id,
                    action_type=ActionType(a.get("action_type", "block_ip")),
                    target=a.get("target", ""),
                    rationale=a.get("rationale", ""),
                )
                proposed_actions.append(act)
            except Exception:
                pass  # skip malformed action proposals

    return PipelineOutput(
        run_id=run_id,
        pipeline="monolith",
        detections=detections,
        incident=incident,
        severity=incident.severity if incident else None,
        narrative=incident.narrative if incident else "",
        proposed_actions=proposed_actions,
    )


def run(events: list[NormalizedEvent], run_id: str | None = None) -> PipelineOutput:
    """
    Run the monolithic baseline over a batch of normalized events.

    Args:
        events: Batch of NormalizedEvent objects (labels stripped by caller).
        run_id: Unique run identifier for logging. Auto-generated if None.

    Returns:
        PipelineOutput validated against the shared schema.
    """
    if run_id is None:
        run_id = str(uuid4())

    user_content = _events_to_prompt(events)

    t0 = time.perf_counter()
    response = client.messages.create(
        model=settings.claude_model,
        max_tokens=4096,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_content}],
    )
    latency_ms = (time.perf_counter() - t0) * 1000

    raw_text = response.content[0].text
    input_tokens = response.usage.input_tokens
    output_tokens = response.usage.output_tokens

    log_llm_call(
        run_id=run_id,
        agent_name="monolith",
        model=settings.claude_model,
        prompt=user_content,
        response=raw_text,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        latency_ms=latency_ms,
    )

    output = _parse_output(raw_text, events, run_id)
    output.total_input_tokens = input_tokens
    output.total_output_tokens = output_tokens
    output.latency_ms = latency_ms
    return output
