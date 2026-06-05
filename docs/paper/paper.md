# Multi-Agent Decomposition for SIEM Threat Detection and Response Automation

**Authors:** Alexandre DeSouza  
**Version:** DRAFT — numbers populated from `results/summary.json` via `make populate-paper`  
**Model:** `claude-opus-4-8` (pinned in `service/app/config.py`)  
**Datasets:** CIC-IDS2017, UNSW-NB15  
**Seeds:** 5  
**Code:** https://github.com/alexsouzadev/CADRE

---

## Abstract

We present a study comparing a **monolithic single-agent** large language model (LLM)
baseline against a **multi-agent LangGraph pipeline** for network intrusion detection,
incident correlation, and sandboxed response automation. Both systems ingest
identical SIEM-style event streams drawn from publicly available labeled datasets
(CIC-IDS2017, UNSW-NB15). We evaluate detection F1, incident correlation quality
(Jaccard similarity), response appropriateness, and operational cost (tokens,
latency, USD/1k events) using paired Wilcoxon signed-rank tests across five
independent random seeds. **[PLACEHOLDER: populate from results/summary.json
after running `make reproduce`]**

---

## 1. Introduction

Security Information and Event Management (SIEM) systems generate large volumes of
alerts that require rapid triage, correlation, and response. Recent work has explored
LLMs as autonomous SOC analysts (§2), but no prior study has systematically
compared monolithic versus multi-agent LLM architectures on the full detection-to-
response pipeline with rigorous statistical evaluation.

**Research question:** Does multi-agent decomposition (specialized nodes for
detection, correlation, triage, and response planning) improve accuracy and
correlation quality over a monolithic single-agent approach, and at what cost?

We answer this question by implementing both architectures, running them over
identical held-out event streams, and testing for statistically significant
differences.

---

## 2. Related Work

- **Network intrusion datasets.** CIC-IDS2017 [1] and UNSW-NB15 [2] are widely
  used labeled flow datasets for evaluating intrusion-detection systems; loghub
  [3] provides system-log corpora for sequence anomaly detection.
- **SIEM and alert correlation.** Classical alert-correlation work groups
  low-level alerts into multi-stage attack scenarios; we adopt the
  episode/incident framing for our correlation metric (§5.2).
- **LLM agents for security.** Recent work applies LLMs to autonomous
  penetration testing, vulnerability analysis, and SOC triage; we contribute a
  controlled monolithic-vs-multi-agent comparison on the full detect→respond
  pipeline with paired significance testing.
- **Multi-agent orchestration.** We build the treatment on LangGraph [4], a
  graph-based orchestration framework for stateful multi-actor LLM applications,
  using Anthropic's Claude models [5].

---

## 3. Threat Model

See `docs/00-research-protocol.md` §2 for the full threat model. In scope:
network reconnaissance (T1046), SSH/RDP brute force (T1110), DoS/DDoS (T1498),
lateral movement (T1021), and data exfiltration (T1048). Attacks are drawn from
labeled network flow datasets.

---

## 4. System Design

### 4.1 Shared Infrastructure

Both variants share:
- **Ingestion / normalization:** ECS-inspired schema (`service/app/ingestion/`)
- **Replay harness:** streams historical events at configurable rate via Redis
- **Pydantic output schema:** `PipelineOutput` in `service/app/schemas.py`
- **Structured logging:** every LLM call records prompt hash, tokens, latency
- **Approval gate:** human-in-the-loop required before sandbox execution

### 4.2 Monolithic Baseline (Control)

`service/app/agents/monolith.py` — a single Claude `claude-opus-4-8` call
per event batch performs detect → correlate → triage → propose in one prompt.
The system prompt instructs the model to output structured JSON matching
`PipelineOutput`. This serves as the experimental **control** (§4 of BUILD.md).

### 4.3 Multi-Agent Pipeline (Treatment)

`service/app/agents/pipeline.py` — a LangGraph supervisor graph with six
specialized nodes sharing typed `AgentState`:

| Node | Responsibility |
|---|---|
| Ingestion | Normalize events; LLM for unknown formats |
| Enrichment | GeoIP, asset criticality, similar-event retrieval |
| Detection | Sigma rules + ML scores + LLM confirmation |
| Correlation | Group into incident; map ATT&CK chain |
| Triage | Severity assignment + analyst narrative |
| Response Planner | Propose containment intents (never executes) |

Conditional edges: if no detections fire, the graph exits early, saving tokens.

### 4.4 Approval Gate and Sandbox

Proposed actions queue in Postgres with `status = 'pending'`. The web dashboard
presents them to a human operator; the executor reads only `status = 'approved'`
rows. This gate is enforced in the executor's `execute_approved()` function and
cannot be bypassed by any configuration flag or environment variable. See
`service/app/sandbox/executor.py` and `service/tests/test_approval_gate.py`.

---

## 5. Evaluation

### 5.1 Setup

- **Datasets:** CIC-IDS2017 (labeled network flows) and UNSW-NB15
- **Procedure:** Labels are held out; both pipelines receive identical unlabeled
  event batches per seed. Outputs are scored post-hoc against ground truth.
- **Seeds:** N = 5 independent random samples; report mean ± std
- **Statistical test:** Wilcoxon signed-rank (paired, non-parametric), α = 0.05
- **Effect size:** Cohen's d

### 5.2 Metrics

| Category | Metric |
|---|---|
| Detection | Precision, Recall, F1, ROC-AUC, MTTD |
| Correlation | Incident Jaccard similarity, ATT&CK chain accuracy |
| Response | Rubric-scored appropriateness (0–3) |
| Cost | Input tokens, output tokens, latency (ms), USD/1k events |

See `docs/00-research-protocol.md` §4 for full definitions.

---

## 6. Results

> **NOTE TO AUTHOR:** Run `make reproduce` to generate `results/summary.json`,
> then replace the placeholder table below with actual numbers.

### 6.1 Detection Quality

| Metric | Monolith (mean±std) | Multi-Agent (mean±std) | p-value | Cohen's d |
|---|---|---|---|---|
| F1 | **[F1_MONO]** | **[F1_MULTI]** | [P_F1] | [D_F1] |
| Precision | [PREC_MONO] | [PREC_MULTI] | — | — |
| Recall | [REC_MONO] | [REC_MULTI] | — | — |
| ROC-AUC | [AUC_MONO] | [AUC_MULTI] | — | — |
| MTTD (s) | [MTTD_MONO] | [MTTD_MULTI] | — | — |

### 6.2 Correlation Quality

| Metric | Monolith | Multi-Agent | p-value | Cohen's d |
|---|---|---|---|---|
| Incident Jaccard | [JAC_MONO] | [JAC_MULTI] | [P_JAC] | [D_JAC] |
| Chain Accuracy | [CHAIN_MONO] | [CHAIN_MULTI] | — | — |

### 6.3 Response Appropriateness

Rubric-scored 0–3 (protocol §4); higher is better.

| Metric | Monolith | Multi-Agent | p-value | Cohen's d |
|---|---|---|---|---|
| Appropriateness (0–3) | [APPROP_MONO] | [APPROP_MULTI] | [P_APPROP] | [D_APPROP] |

### 6.4 Cost

| Metric | Monolith | Multi-Agent | Ratio |
|---|---|---|---|
| Input tokens | [IT_MONO] | [IT_MULTI] | [IT_RATIO]× |
| Output tokens | [OT_MONO] | [OT_MULTI] | [OT_RATIO]× |
| Latency (ms) | [LAT_MONO] | [LAT_MULTI] | [LAT_RATIO]× |
| USD/1k events | [USD_MONO] | [USD_MULTI] | [USD_RATIO]× |

---

## 7. Discussion

**[Placeholder — fill after results are available]**

Expected finding: multi-agent improves correlation quality and MTTD at higher
token and latency cost. If multi-agent F1 is not significantly better than
monolith, that null result is reported honestly (§9 of BUILD.md).

The early-exit conditional edge (no detection → skip remaining nodes) substantially
reduces cost in benign-heavy event streams. This is a key architectural advantage
of the multi-agent approach for production deployment.

---

## 8. Limitations

1. **Datasets:** CIC-IDS2017 and UNSW-NB15 are from synthetic lab environments.
   Real-world traffic distributions differ.
2. **Enrichment:** GeoIP and IOC lookup are mocked. Real enrichment would affect
   detection quality.
3. **Response evaluation:** Rubric-scored appropriateness has subjectivity.
   Inter-rater reliability is reported where available.
4. **Cost:** Pricing reflects Anthropic API rates at time of experiment. Rates change.
5. **Single model:** Both variants use the same model (`claude-opus-4-8`).
   Testing with weaker models may show different relative performance.

---

## 9. Ethics

See `docs/ethics.md`. Response actions execute only against the mock sandbox.
Human approval is required and non-bypassable. All datasets are used under their
academic research licenses. Results are reported as observed without suppression.

---

## 10. Reproducibility

```bash
# 1. Clone the repository
git clone <repo>

# 2. Install dependencies
make install-dev

# 3. Download datasets (manual — see instructions)
make download-info

# 4. Set environment variables
cp .env.example .env
# Fill in: ANTHROPIC_API_KEY

# 5. Start infrastructure
make up

# 6. Run evaluation (regenerates results/summary.json)
make reproduce

# Or CI-safe mock run (no API key needed):
make reproduce-mock
```

Frozen configuration:
- **Model:** `claude-opus-4-8` (in `service/app/config.py:CLAUDE_MODEL`)
- **Seeds:** 0–4 (in `service/app/eval/harness.py:run_full_eval`)
- **CIC-IDS2017 version:** Monday–Friday flows (SHA256 in `service/app/data/download.py`)

---

## References

[1] Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward generating
    a new intrusion detection dataset and intrusion traffic characterization.
    ICISSP.

[2] Moustafa, N., & Slay, J. (2015). UNSW-NB15: A comprehensive data set for
    network intrusion detection systems. MilCIS.

[3] He, S., Zhu, J., He, P., & Lyu, M. R. (2020). Loghub: A large collection of
    system log datasets for AI-driven log analytics. arXiv:2008.06448.

[4] LangChain, Inc. (2024). LangGraph: Building stateful, multi-actor
    applications with LLMs. https://langchain-ai.github.io/langgraph/

[5] Anthropic (2025). The Claude model family (Claude Opus 4.8).
    https://www.anthropic.com/claude
