# Architecture — Multi-Agent SIEM

## 1. System Overview

The system ingests SIEM-style network/security logs, detects threats, correlates
them into incidents, and proposes gated response actions. It is built in two
variants for research comparison:

| Variant | Description |
|---|---|
| **Monolithic baseline** | Single Claude agent: one prompt handles detect → correlate → triage → propose in one call per event batch |
| **Multi-agent pipeline** | LangGraph supervisor graph: specialized nodes for each stage, sharing typed state |

Both variants consume identical inputs and produce outputs conforming to the same
Pydantic schema, enabling apples-to-apples evaluation.

---

## 2. Repository Layout

```
multiagent-siem/
├── README.md
├── BUILD.md
├── docs/
│   ├── 00-research-protocol.md
│   ├── architecture.md             ← this file
│   └── ethics.md
├── web/                            # Next.js App Router + tRPC
│   ├── package.json
│   ├── prisma/
│   │   └── schema.prisma
│   └── src/
│       ├── app/                    # App Router pages
│       ├── server/                 # tRPC routers
│       ├── lib/                    # shared utilities
│       └── agents/                 # thin HTTP client to Python service
├── service/                        # Python FastAPI: ML + agents
│   ├── pyproject.toml
│   └── app/
│       ├── main.py                 # FastAPI app entry
│       ├── config.py               # CLAUDE_MODEL pin + all settings
│       ├── ml/                     # Isolation Forest anomaly scoring
│       ├── agents/                 # LangGraph graphs (monolith + multi-agent)
│       ├── ingestion/              # dataset readers + replay harness
│       ├── eval/                   # evaluation harness
│       └── sandbox/                # mock firewall/EDR API
├── docker-compose.yml
└── .env.example
```

---

## 3. Technology Stack

| Layer | Choice | Rationale |
|---|---|---|
| LLM Orchestration | LangGraph + Anthropic Python SDK | Mature graph abstraction; native tool use; Python co-location with ML |
| Control Plane / UI | Next.js App Router + tRPC | Type-safe RPC; real-time approval dashboard |
| Queue / Event Bus | Redis + BullMQ (web) / arq (service) | Replay harness; async job processing |
| Relational + Semantic | PostgreSQL + pgvector | Incidents, approvals, run logs; embedding-based event retrieval |
| High-Volume Events | ClickHouse | Columnar storage for replay and aggregation of raw event streams |
| ML Models | scikit-learn (Isolation Forest) | Unsupervised anomaly scoring alongside Sigma rules + LLM detection |
| Sandbox | FastAPI mock endpoints | Stateful mock network for sandboxed execution |
| Containerization | Docker Compose | Reproducible local environment |

---

## 4. Data Flow

```
Datasets (CIC-IDS2017, UNSW-NB15, ...)
    │
    ▼
service/app/ingestion/
  Normalize to ECS-inspired schema → ClickHouse (raw events)
    │
    ▼
Replay Harness
  Streams events onto Redis bus at configurable rate
    │
    ├──────────────────────┬────────────────────────────
    ▼                      ▼
Monolithic Agent     Multi-Agent Pipeline (LangGraph)
(monolith.py)          Supervisor
                         │
                   ┌─────┴──────────────────────────┐
                   │                                │
              Ingestion/           Enrichment
              Normalization      (GeoIP, assets,
                                  pgvector, IOC)
                                      │
                                  Detection
                                (Sigma + ML + LLM)
                                      │
                                  Correlation
                                (incident, ATT&CK)
                                      │
                                  Triage/Analyst
                                (severity, narrative)
                                      │
                                  Response Planner
                                (structured intents)
    │                               │
    └──────────────┬─────────────────
                   ▼
          Shared Pydantic Output Schema
          { detections[], incident, severity,
            narrative, proposed_actions[] }
                   │
                   ▼
          Postgres: proposed_actions → status=pending
                   │
                   ▼
          Web Dashboard (tRPC) — Human Approval Gate
                   │
                  ┌┴──────────┐
                  │           │
              APPROVED     REJECTED
                  │
                  ▼
          Executor → Sandbox API
          (mock firewall/EDR only)
                  │
                  ▼
          Outcome logged to run log + Postgres
```

---

## 5. Multi-Agent State Schema

```python
class AgentState(TypedDict):
    raw_events: list[NormalizedEvent]
    enrichments: list[Enrichment]
    detections: list[Detection]
    incident: Incident | None
    proposed_actions: list[ProposedAction]
    approval: ApprovalStatus | None
    execution: ExecutionResult | None
    run_id: str
    log: list[LogEntry]
```

---

## 6. Approval Gate Design

The approval gate is a database-enforced, non-bypassable check with two
independent enforcement layers:

1. Response Planner writes `ProposedAction` rows with `status = 'pending'`.
2. Web dashboard (`approvalsRouter.listPending`) queries pending rows and
   presents them to the human operator.
3. Human approves or rejects via the tRPC API (`approvalsRouter.approve` /
   `reject`), which sets `status = 'approved'` or `'rejected'` in Postgres.
4. **Store layer** — `executor.execute_action_by_id()` re-loads the action by
   ID from Postgres (`postgres.fetch_proposed_action`) and reads the *persisted*
   status. A caller cannot bypass the gate with an in-memory "approved" object.
5. **Object layer** — `executor.execute_approved()` performs an unconditional
   `status == 'approved'` check immediately before the sandbox call.
6. There is no config flag, env var, or code path that skips either layer.

`tests/test_approval_gate.py` verifies both layers: a row whose persisted status
is not `approved` never results in a sandbox call, even if a caller holds an
approved copy of the object.

---

## 7. Logging Architecture

Every LLM call is logged as a structured JSON record:

```json
{
  "run_id": "...",
  "agent_name": "detection | correlation | triage | monolith",
  "timestamp_utc": "...",
  "model": "claude-opus-4-8",
  "prompt_tokens": 1234,
  "completion_tokens": 456,
  "latency_ms": 892,
  "input_hash": "sha256:...",
  "output_hash": "sha256:..."
}
```

Full prompt and response text are stored in the run log (Postgres `run_logs` table
or append-only JSONL file per run). This supports reproducibility audit.

---

## 8. Evaluation Architecture

The eval harness (`service/app/eval/`) runs both pipelines over the same held-out
replay slice and scores against dataset ground-truth labels. Results are written to
`results/` as CSV + JSON. The web dashboard renders comparison charts over tRPC.

See `docs/00-research-protocol.md` §4 for full metric definitions.
