"""FastAPI entry point for the SIEM service."""
from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings

settings = get_settings()
logging.basicConfig(level=settings.log_level, format="%(message)s")

app = FastAPI(
    title="Multi-Agent SIEM Service",
    version="0.1.0",
    description="LangGraph-based threat detection and response automation.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "model": settings.claude_model}
