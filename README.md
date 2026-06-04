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

docker-compose up -d

# download datasets
cd service && python -m app.data.download

# run replay
python -m app.ingestion.replay --dataset cicids2017 --rate 100

# run evaluation
python -m app.eval.run --seeds 5
```

## Safety Constraints

- Response actions execute **only** against the mock sandbox — never real systems.
- Human approval is required before any action; this gate is non-bypassable.
- All LLM calls are logged for reproducibility.

See [docs/ethics.md](docs/ethics.md) and [docs/00-research-protocol.md](docs/00-research-protocol.md).
