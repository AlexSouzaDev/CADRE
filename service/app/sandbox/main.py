"""
Sandbox FastAPI application — mock firewall/EDR endpoints.

This server runs on port 8001 (separate from the main service on 8000).
It exposes stateful mock endpoints that simulate real security controls.
No real system is ever contacted. This is the ONLY allowed execution target.
"""
from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel

from app.sandbox.models import get_network

app = FastAPI(
    title="SIEM Sandbox",
    description=(
        "Mock firewall/EDR API for sandboxed execution. "
        "No real systems are connected. For research use only."
    ),
    version="0.1.0",
)


class TargetRequest(BaseModel):
    target: str
    reason: str = ""


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "type": "sandbox"}


@app.get("/state")
async def state() -> dict:
    """Return current sandbox network state (for verification in tests/eval)."""
    return get_network().get_state()


@app.post("/reset")
async def reset() -> dict:
    """Reset sandbox to initial state (for test isolation)."""
    import app.sandbox.models as m
    from app.sandbox.models import SandboxNetwork
    m._network = SandboxNetwork()
    return {"reset": True}


@app.post("/isolate_host")
async def isolate_host(req: TargetRequest) -> dict:
    """Isolate a host from the mock network."""
    return get_network().isolate_host(req.target)


@app.post("/block_ip")
async def block_ip(req: TargetRequest) -> dict:
    """Block a source IP in the mock firewall."""
    return get_network().block_ip(req.target)


@app.post("/disable_account")
async def disable_account(req: TargetRequest) -> dict:
    """Disable a user account in the mock directory."""
    return get_network().disable_account(req.target)


@app.get("/action_log")
async def action_log() -> list[dict]:
    """Return the full action audit log."""
    return get_network().action_log
