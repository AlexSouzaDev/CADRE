"""
Shared Pydantic schemas used by BOTH the monolithic baseline and the multi-agent
pipeline. Output drift between the two variants is treated as a bug.
"""
from __future__ import annotations

import enum
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


# ── Normalized event (ECS-inspired) ─────────────────────────────────────────

class NormalizedEvent(BaseModel):
    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime
    source_ip: str
    dest_ip: str
    source_port: int | None = None
    dest_port: int | None = None
    event_action: str          # e.g. "network_flow", "auth_attempt"
    protocol: str | None = None
    bytes_sent: int | None = None
    bytes_recv: int | None = None
    label: str | None = None   # ground truth; withheld from agent input
    raw: dict[str, Any] = Field(default_factory=dict)
    dataset: str = ""


# ── Enrichment ───────────────────────────────────────────────────────────────

class Enrichment(BaseModel):
    event_id: UUID
    geo_country: str | None = None
    geo_city: str | None = None
    asset_criticality: str | None = None   # "high" | "medium" | "low"
    baseline_deviation: float | None = None
    similar_event_ids: list[UUID] = Field(default_factory=list)
    ioc_matches: list[str] = Field(default_factory=list)


# ── Detection ────────────────────────────────────────────────────────────────

class ConfidenceLevel(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Detection(BaseModel):
    detection_id: UUID = Field(default_factory=uuid4)
    event_ids: list[UUID]
    attack_class: str            # e.g. "brute_force", "port_scan", "dos"
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    confidence: ConfidenceLevel
    ml_score: float | None = None   # isolation forest / autoencoder score
    sigma_rule_id: str | None = None
    llm_reasoning: str | None = None


# ── Incident ─────────────────────────────────────────────────────────────────

class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Incident(BaseModel):
    incident_id: UUID = Field(default_factory=uuid4)
    detection_ids: list[UUID]
    attack_chain: list[str] = Field(default_factory=list)  # ordered MITRE tactics
    affected_hosts: list[str] = Field(default_factory=list)
    affected_ips: list[str] = Field(default_factory=list)
    time_start: datetime
    time_end: datetime
    severity: Severity
    narrative: str   # analyst-readable summary


# ── Proposed action ──────────────────────────────────────────────────────────

class ActionType(str, enum.Enum):
    ISOLATE_HOST = "isolate_host"
    BLOCK_IP = "block_ip"
    DISABLE_ACCOUNT = "disable_account"


class ApprovalStatus(str, enum.Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class ProposedAction(BaseModel):
    action_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    action_type: ActionType
    target: str                          # IP, hostname, or username
    rationale: str
    status: ApprovalStatus = ApprovalStatus.PENDING


# ── Execution result ─────────────────────────────────────────────────────────

class ExecutionResult(BaseModel):
    action_id: UUID
    success: bool
    sandbox_response: dict[str, Any] = Field(default_factory=dict)
    executed_at: datetime


# ── Top-level pipeline output (both variants must produce this) ──────────────

class PipelineOutput(BaseModel):
    run_id: str = Field(default_factory=lambda: str(uuid4()))
    pipeline: str                        # "monolith" or "multiagent"
    detections: list[Detection]
    incident: Incident | None = None
    severity: Severity | None = None
    narrative: str = ""
    proposed_actions: list[ProposedAction] = Field(default_factory=list)
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    latency_ms: float = 0.0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ── LangGraph shared state ───────────────────────────────────────────────────

class AgentState(BaseModel):
    """Typed state threaded through the LangGraph multi-agent pipeline."""
    run_id: str = Field(default_factory=lambda: str(uuid4()))
    raw_events: list[NormalizedEvent] = Field(default_factory=list)
    enrichments: list[Enrichment] = Field(default_factory=list)
    detections: list[Detection] = Field(default_factory=list)
    incident: Incident | None = None
    proposed_actions: list[ProposedAction] = Field(default_factory=list)
    approval: ApprovalStatus | None = None
    execution: list[ExecutionResult] = Field(default_factory=list)
    log: list[dict[str, Any]] = Field(default_factory=list)
    total_input_tokens: int = 0
    total_output_tokens: int = 0
