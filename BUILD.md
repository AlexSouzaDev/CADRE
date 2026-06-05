# BUILD.md — Implementation Specification

This is the build specification for the Multi-Agent SIEM research project. It
defines the phases, the experimental design, the safety constraints, and the
reporting discipline. The research protocol (`docs/00-research-protocol.md`),
architecture (`docs/architecture.md`), and ethics statement (`docs/ethics.md`)
are companions to this document.

---

## 1. Goal

Compare a **monolithic single-agent** LLM baseline against a **multi-agent
LangGraph pipeline** on the full SIEM detection → correlation → triage →
response pipeline, with rigorous, reproducible, statistically tested evaluation.

Research question and hypotheses: see `docs/00-research-protocol.md` §1.

---

## 2. Build Phases

| Phase | Deliverable | Location |
|---|---|---|
| 0 | Research protocol, architecture, ethics | `docs/` |
| 1 | Shared schemas + ingestion/normalization + replay | `service/app/schemas.py`, `service/app/ingestion/` |
| 2 | Monolithic baseline (control) | `service/app/agents/monolith.py` |
| 3 | Multi-agent LangGraph pipeline (treatment) | `service/app/agents/pipeline.py` |
| 4 | ML anomaly scoring (Isolation Forest) | `service/app/ml/anomaly.py` |
| 5 | Sandbox + non-bypassable approval gate | `service/app/sandbox/`, `web/` |
| 6 | Evaluation harness + significance testing | `service/app/eval/` |
| 7 | Paper draft + results population | `docs/paper/`, `service/app/eval/populate_paper.py` |

Every phase ships with unit tests under `service/tests/`.

---

## 3. Shared Contract

Both variants MUST produce `PipelineOutput` (`service/app/schemas.py`). Output
drift between the two variants is treated as a bug — the evaluation depends on
apples-to-apples comparison. Both variants:

- Receive identical, **label-stripped** event batches per seed.
- Use the same pinned model (`CLAUDE_MODEL` in `service/app/config.py`).
- Log every LLM call (prompt hash, tokens, latency) via `app.logging_utils`.

---

## 4. Experimental Design (Control vs Treatment)

**Control — monolithic baseline (`monolith.py`).** A single Claude call performs
detect → correlate → triage → propose in one prompt. It is the experimental
control. It MUST NOT be deliberately weakened: it receives the same information
the multi-agent pipeline does (the same events, the same output schema). Do not
under-prompt or token-starve it to make the treatment look better.

**Treatment — multi-agent pipeline (`pipeline.py`).** A LangGraph supervisor
graph with specialized nodes (ingestion → enrichment → detection → correlation →
triage → response planner) over typed shared state, with a conditional early-exit
edge when no detection fires.

**Comparison.** Both run over identical held-out event streams across N ≥ 5
seeds. Metrics (detection, correlation, **response appropriateness**, cost) are
scored post-hoc against ground-truth labels and compared with a paired Wilcoxon
signed-rank test (α = 0.05) plus Cohen's d. See `docs/00-research-protocol.md`
§4–5 for definitions.

---

## 5. ML Scoring (Phase 4)

The detection path combines three signals: deterministic **Sigma rules**, an
unsupervised **Isolation Forest anomaly score** (`app/ml/anomaly.py`), and **LLM
confirmation**. The anomaly score is attached to each `Detection.ml_score` and
to `Enrichment.baseline_deviation`, and can independently raise detection
candidates that the static rules miss. A dependency-free statistical fallback is
used when scikit-learn is unavailable. Scoring is deterministic (fixed
`random_state`) for reproducibility.

---

## 6. Safety Constraints (non-negotiable)

1. **No real infrastructure.** Response actions execute ONLY against the mock
   sandbox (`service/app/sandbox/`). No real firewall, EDR, or directory service
   is ever contacted.
2. **Non-bypassable approval gate, two layers.** `execute_action_by_id` re-reads
   the persisted status from the store of record; `execute_approved` re-checks
   `status == 'approved'` immediately before the sandbox call. Neither layer can
   be disabled by config or environment variable.
3. **Gate test requirement.** Add a test proving that an unapproved action never
   reaches the sandbox — at both the store layer and the object layer. See
   `service/tests/test_approval_gate.py`.

---

## 7. Reproducibility Requirements

- `CLAUDE_MODEL` pinned in `service/app/config.py`.
- Dataset versions + SHA256 checksums recorded in `service/app/data/download.py`
  (use `make verify-data` to record them after first download).
- Random seeds fixed (0 … N-1) in the harness.
- Dependencies pinned in `service/requirements.lock`.
- `make reproduce` regenerates `results/summary.json` end-to-end; `make
  reproduce-mock` runs the same harness with mock pipelines (no API key).
- Paper numbers are pulled programmatically from the results JSON
  (`make populate-paper`) — never hand-copied.

---

## 8. Evaluation Outputs

`service/app/eval/` writes, per run:
- `results/results_<timestamp>.json` — full results incl. per-seed metrics and
  significance tests.
- `results/results_<timestamp>.csv` — flat per-seed rows.
- `results/summary.json` — latest run (overwritten each time), consumed by the
  paper and the web dashboard.

---

## 9. Honest Reporting

Results are reported as observed. If the monolithic baseline matches or
outperforms the multi-agent pipeline on any metric, that finding — including a
**null result** (H0 not rejected) — is reported explicitly and without
suppression. The cost trade-off (tokens, latency, USD) is always reported
alongside quality metrics; "multi-agent improves metric X at N× cost" is a valid
and publishable outcome. No metric is dropped from the paper because it is
unflattering.
