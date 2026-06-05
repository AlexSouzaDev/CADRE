# Multi-Agent SIEM: Detection + Response Automation

Research project comparing a **monolithic single-agent** LLM baseline against a
**multi-agent LangGraph pipeline** for SIEM threat detection, incident correlation,
and sandboxed response automation.

## Research Question

> Does multi-agent decomposition improve detection accuracy, correlation quality,
> and response appropriateness over a monolithic LLM agent, and at what cost in
> latency and tokens?

## Structure

```
├── docs/               Research protocol, architecture, ethics
├── service/            Python FastAPI: ML models + LangGraph agents
└── web/                Next.js dashboard + tRPC approval gate UI
```

## Quick Start

```bash
cp .env.example .env
# fill in ANTHROPIC_API_KEY and other secrets

make install-locked      # reproducible install from service/requirements.lock
docker-compose up -d

# dataset download instructions (manual registration for CIC-IDS2017/UNSW-NB15)
make download-info
# after downloading + extracting into service/data/<name>/:
make record-data         # pin SHA256 checksums
make verify-data         # confirm files + checksums

# stream a dataset onto the Redis event bus (optional live-feed demo)
cd service && python -m app.ingestion.replay --dataset cicids2017 --rate 100

# run the full evaluation (real LLM calls; regenerates results/summary.json)
make reproduce
# …or a CI-safe run with no API key / datasets:
make reproduce-mock

# populate the paper tables from results/summary.json
make populate-paper
```

See [BUILD.md](BUILD.md) for the full build specification and reproducibility
requirements.

## Safety Constraints

- Response actions execute **only** against the mock sandbox — never real systems.
- Human approval is required before any action; this gate is non-bypassable.
- All LLM calls are logged for reproducibility.

See [docs/ethics.md](docs/ethics.md) and [docs/00-research-protocol.md](docs/00-research-protocol.md).
