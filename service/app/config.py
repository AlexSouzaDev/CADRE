"""Central configuration. All secrets from env; model version pinned here."""
import os
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


# ── Model pin ────────────────────────────────────────────────────────────────
# Change this ONE constant to update the model across the entire service.
CLAUDE_MODEL = "claude-opus-4-8"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # LLM
    anthropic_api_key: str = ""
    claude_model: str = CLAUDE_MODEL

    # Postgres
    database_url: str = "postgresql://siem:siem@localhost:5432/siem"

    # ClickHouse
    clickhouse_host: str = "localhost"
    clickhouse_port: int = 9000
    clickhouse_db: str = "siem"
    clickhouse_user: str = "default"
    clickhouse_password: str = ""

    # Redis
    redis_url: str = "redis://localhost:6379/0"

    # Sandbox (mock only — never real infra)
    sandbox_base_url: str = "http://localhost:8001"

    # Replay
    replay_default_rate: int = 100  # events per second

    # Logging
    log_level: str = "INFO"
    log_dir: str = "logs"


@lru_cache
def get_settings() -> Settings:
    return Settings()
