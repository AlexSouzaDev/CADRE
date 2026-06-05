# Ethics Statement

## Research Context

This project builds and evaluates an automated threat detection and response system
using large language models (LLMs) in a multi-agent architecture. The research is
conducted for academic publication and personal portfolio purposes.

---

## 1. No Execution Against Real Infrastructure

**Constraint (non-negotiable):** The response automation subsystem executes
exclusively against a sandboxed mock environment (`service/app/sandbox/`). The
sandbox exposes mock versions of firewall and EDR endpoints (`/isolate_host`,
`/block_ip`, `/disable_account`) that mutate a stateful in-memory network model
with no connection to any real system.

This constraint is enforced in code: the Executor only reads rows with
`status = 'approved'` from the approvals table, and targets only the sandbox
base URL defined in config. There is no flag, environment variable, or code path
that routes execution to a real system.

---

## 2. Human-in-the-Loop Approval Gate

No proposed response action is executed without explicit human approval through
the web dashboard. The approval gate is implemented as a database-level status
check, not a runtime flag, and is enforced in two independent code layers
(`execute_action_by_id` re-reads the persisted status from Postgres;
`execute_approved` re-checks it immediately before the sandbox call). A dedicated
test suite proves that unapproved actions never reach the sandbox.

The gate cannot be bypassed by:
- Setting an environment variable.
- Passing a config flag.
- Constructing an "approved" action object in memory (the executor re-loads the
  action by ID from the store of record and ignores caller-supplied status).

---

## 3. Dataset Licensing and Attribution

| Dataset | License | Citation |
|---|---|---|
| CIC-IDS2017 | Academic research | Sharafaldin, Lashkari & Ghorbani (2018), ICISSP |
| CSE-CIC-IDS2018 | Academic research | Sharafaldin et al. (2018) |
| UNSW-NB15 | Academic research | Moustafa & Slay (2015), MilCIS |
| HDFS / BGL (optional) | Apache 2.0 / research | He et al. (2020), loghub |

Datasets are downloaded to `service/data/` (gitignored) and are not redistributed.
Full citations appear in the paper.

---

## 4. Honest Reporting

Results are reported as observed. The evaluation harness uses held-out labels;
neither pipeline has access to ground truth at inference time. If the monolithic
baseline achieves comparable or superior performance on any metric, that finding
is reported explicitly. The baseline is not deliberately weakened (e.g., by
under-prompting or token-starving it).

The cost trade-off (tokens, latency, USD) is always reported alongside quality
metrics. A finding like "multi-agent improves F1 by X% at 3× token cost" is
treated as a valid and publishable result.

---

## 5. Data Minimization and Privacy

All datasets contain synthetic or anonymized network traffic captures. No
personally identifiable information (PII) is introduced into the system. IP
addresses in datasets are from RFC 5737 documentation ranges or are synthetic.

---

## 6. Model Use and Transparency

- The LLM model version is pinned (`CLAUDE_MODEL` in `service/app/config.py`)
  and reported in the paper.
- Every LLM call is logged with prompt, response, token counts, and latency.
  Logs are available for inspection and reproducibility audit.
- The system does not use the LLM for autonomous decision-making over real
  systems — it is used only for reasoning and structured output generation within
  the sandboxed evaluation loop.

---

## 7. Institutional Context

This research is conducted independently (personal/portfolio project). It does
not involve human subjects, does not collect personal data, and does not require
IRB review under standard exemption criteria. All external datasets are used under
their published academic licenses.
