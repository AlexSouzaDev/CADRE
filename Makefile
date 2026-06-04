# Makefile — Multi-Agent SIEM: Detection + Response Automation

.PHONY: reproduce test lint fmt install install-dev clean

# ── Reproducibility ───────────────────────────────────────────────────────────

reproduce: ## Regenerate results table from scratch (real LLM calls; datasets required)
	@echo "==> Running full evaluation (N=5 seeds, 500 events/seed)..."
	cd service && python -m app.eval.run \
		--seeds 5 \
		--events-per-seed 500 \
		--dataset cicids2017
	@echo "==> Results written to results/"
	@echo "==> To view: cat results/summary.json | python -m json.tool"

reproduce-mock: ## Regenerate results using mock pipelines (CI-safe, no API key needed)
	@echo "==> Running mock evaluation (N=5 seeds, 500 events/seed)..."
	cd service && python -m app.eval.run \
		--seeds 5 \
		--events-per-seed 500 \
		--mock
	@echo "==> Results written to results/"

# ── Tests ─────────────────────────────────────────────────────────────────────

test: ## Run full test suite
	cd service && PYTHONPATH=. python -m pytest tests/ -v

test-gate: ## Run only the approval gate tests (safety-critical)
	cd service && PYTHONPATH=. python -m pytest tests/test_approval_gate.py -v

test-ci: ## Run tests with coverage report
	cd service && PYTHONPATH=. python -m pytest tests/ --cov=app --cov-report=term-missing

# ── Code quality ──────────────────────────────────────────────────────────────

lint: ## Run ruff linter
	cd service && python -m ruff check app/ tests/

fmt: ## Format with ruff
	cd service && python -m ruff format app/ tests/

# ── Installation ──────────────────────────────────────────────────────────────

install: ## Install service dependencies
	cd service && pip install -e .

install-dev: ## Install service + dev dependencies
	cd service && pip install -e ".[dev]"

# ── Infrastructure ────────────────────────────────────────────────────────────

up: ## Start all Docker services
	docker-compose up -d

down: ## Stop all Docker services
	docker-compose down

logs: ## Tail service logs
	docker-compose logs -f service

# ── Dataset ───────────────────────────────────────────────────────────────────

download-info: ## Show dataset download instructions
	cd service && python -m app.data.download info all

verify-data: ## Verify downloaded datasets
	cd service && python -m app.data.download verify all

# ── Cleanup ───────────────────────────────────────────────────────────────────

clean: ## Remove build artifacts and caches
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	rm -rf service/.pytest_cache service/.ruff_cache service/.venv

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
