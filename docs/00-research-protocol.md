# Research Protocol — Multi-Agent SIEM: Detection + Response Automation

## 1. Research Question

> *Does multi-agent decomposition improve detection accuracy, correlation quality,
> and response appropriateness over a monolithic LLM agent, and at what cost in
> latency and tokens?*

### Hypotheses

**H1 (Alternative):** A multi-agent pipeline (Ingestion → Enrichment → Detection →
Correlation → Triage → Response Planner) achieves statistically significantly higher
detection F1, superior incident correlation overlap, and higher rubric-rated response
appropriateness compared to a monolithic single-agent baseline operating over the same
event streams.

**H0 (Null):** There is no statistically significant difference in detection F1,
incident correlation overlap, or response appropriateness between the multi-agent and
monolithic single-agent systems operating over identical event streams.

**Secondary metric (cost):** The multi-agent system is expected to consume more tokens
and incur higher end-to-end latency. We report these trade-offs directly and without
suppression. An honest characterization of the accuracy-vs-cost trade-off is the
central contribution.

---

## 2. Threat Model

### In-Scope Attack Classes

| Class | MITRE ATT&CK Tactic | Representative Techniques |
|---|---|---|
| Network Reconnaissance | Reconnaissance (TA0043) | T1595 Active Scanning, T1046 Network Service Discovery |
| Brute Force | Credential Access (TA0006) | T1110 Brute Force (SSH, HTTP, FTP) |
| Denial of Service | Impact (TA0040) | T1498 Network DoS, T1499 Endpoint DoS |
| Lateral Movement | Lateral Movement (TA0008) | T1021 Remote Services, T1210 Exploitation of Remote Services |
| Data Exfiltration | Exfiltration (TA0010) | T1048 Exfiltration Over Alternative Protocol, T1041 Exfiltration Over C2 Channel |

### Out-of-Scope (for this study)

- Insider threat (requires behavioral baselines beyond this dataset scope)
- Supply chain attacks (no dataset coverage)
- Physical access vectors

### Adversary Assumptions

- External attacker with no prior authenticated access.
- Attacks may be multi-stage (recon → brute force → lateral movement → exfil).
- Attacker behavior is captured in network flow records and/or host logs.

---

## 3. Datasets

### Primary Datasets

#### CIC-IDS2017
- **Source:** Canadian Institute for Cybersecurity, University of New Brunswick.
- **URL:** https://www.unb.ca/cic/datasets/ids-2017.html
- **Format:** PCAP + pre-extracted CSV flows (CICFlowMeter features).
- **Labels:** Benign + 7 attack types (DoS, DDoS, Brute Force, Web Attacks, Infiltration, Botnet, Port Scan).
- **Size:** ~3 GB CSV.
- **License:** Research/academic use. Cite: Sharafaldin, Lashkari, Ghorbani (2018).
- **Download:** See `service/data/download.py`.

#### CSE-CIC-IDS2018
- **Source:** Canadian Institute for Cybersecurity.
- **URL:** https://www.unb.ca/cic/datasets/ids-2018.html
- **Format:** CSV flows.
- **Labels:** Brute Force, DoS, Web Attacks, Infiltration, Botnet, DDoS.
- **License:** Research/academic use.

#### UNSW-NB15
- **Source:** UNSW Canberra Cyber.
- **URL:** https://research.unsw.edu.au/projects/unsw-nb15-dataset
- **Format:** CSV (network packets with 49 features).
- **Labels:** 9 attack categories (Fuzzers, Analysis, Backdoors, DoS, Exploits,
  Generic, Reconnaissance, Shellcode, Worms) + Normal.
- **License:** Research/academic use. Cite: Moustafa & Slay (2015).

#### Optional: HDFS / BGL (Host/SOC Logs)
- **HDFS:** Hadoop Distributed File System log sequences.
  Source: https://github.com/logpai/loghub
- **BGL:** BlueGene/L supercomputer log.
  Source: https://github.com/logpai/loghub
- **Use:** Sequence anomaly detection; optional supplement.

### Ground Truth
Labels are used only in the evaluation harness (Phase 5). The agents receive
unlabeled events; labels are held out and compared post-hoc.

---

## 4. Metrics

### Detection Quality
| Metric | Definition |
|---|---|
| Precision | TP / (TP + FP) per attack class |
| Recall | TP / (TP + FN) per attack class |
| F1 | Harmonic mean of precision and recall |
| ROC-AUC | Area under ROC curve (binary: attack vs benign) |
| MTTD | Mean time (in replay-clock seconds) from first malicious event to first detection |

### Correlation Quality
- **Incident overlap (Jaccard similarity):** For each ground-truth attack episode
  (contiguous labeled window), compute J = |predicted ∩ ground truth| / |predicted ∪ ground truth|
  over constituent events.
- **Attack chain reconstruction score:** Binary per episode — did the system
  identify the correct MITRE ATT&CK tactic sequence?

### Response Quality
- **Rubric-scored appropriateness (0–3 per proposed action):**
  - 3: Correct action, correct target, proportionate.
  - 2: Correct action class, minor target/scope error.
  - 1: Plausible but over/under-reactive.
  - 0: Incorrect or dangerous.
- **Rating method:** LLM-judge (GPT-4 / Opus with fixed rubric, judge identity
  blinded to source system) + spot-check human rater for inter-rater reliability.

### Cost
| Metric | Unit |
|---|---|
| Input tokens per incident | tokens |
| Output tokens per incident | tokens |
| End-to-end latency | seconds |
| Estimated USD cost per 1k events | USD |

---

## 5. Statistical Rigor

- Evaluation runs over N independent replay seeds (N ≥ 5).
- Report mean ± standard deviation for all metrics.
- Significance test: **Wilcoxon signed-rank** (non-parametric, paired), since both
  systems process identical event streams per seed.
- Significance threshold: α = 0.05.
- Effect size: reported as Cohen's d where applicable.

---

## 6. Ethics Statement

1. **No live system access.** All response actions execute only against a stateful
   mock sandbox (`service/app/sandbox/`). No real firewall, EDR, directory service,
   or production system is touched at any point.

2. **Human-in-the-loop is mandatory.** An approval gate in the web dashboard must
   be passed before any executor action. This gate is non-bypassable by design and
   is covered by a test suite.

3. **Dataset licensing.** All datasets are used under their academic research
   licenses. They are not redistributed. Proper citation is included in the paper.

4. **Reproducibility.** The model version (`CLAUDE_MODEL`), dataset versions,
   random seeds, and all hyperparameters are pinned and documented. A
   `make reproduce` target regenerates the results table from raw data.

5. **Honest reporting.** Results are reported as observed. If the monolithic
   baseline matches or outperforms the multi-agent system on any metric, that
   finding is reported without suppression.

6. **Data minimization.** No PII is introduced. All datasets contain synthetic or
   anonymized network captures.

---

## 7. Reproducibility Checklist

- [ ] `CLAUDE_MODEL` pinned in `service/app/config.py`.
- [ ] Dataset versions and SHA256 checksums in `service/data/download.py`.
- [ ] All random seeds in `service/app/eval/config.py`.
- [ ] `make reproduce` runs end-to-end and regenerates `results/` artifacts.
- [ ] Paper numbers pulled directly from results JSON (no hand-copying).
