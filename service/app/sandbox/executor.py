"""
Sandboxed executor with non-bypassable approval gate.

SAFETY CONTRACT (enforced in code, not config):
  - The executor ONLY processes actions with status = 'approved'.
  - There is NO flag, environment variable, or code path that skips this check.
  - The check is performed inside execute_approved() itself, not by callers.
  - A test in tests/test_approval_gate.py proves unapproved actions never
    reach the sandbox.

To approve actions, the human operator must use the web dashboard (tRPC).
Direct writes to the DB (status != 'approved') are caught by the gate.
"""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

import httpx

from app.config import get_settings
from app.logging_utils import log_event
from app.schemas import ActionType, ApprovalStatus, ExecutionResult, ProposedAction

settings = get_settings()


class ApprovalGateViolation(Exception):
    """Raised when an attempt is made to execute a non-approved action."""


def _sandbox_url(action_type: ActionType) -> str:
    routes = {
        ActionType.ISOLATE_HOST: "/isolate_host",
        ActionType.BLOCK_IP: "/block_ip",
        ActionType.DISABLE_ACCOUNT: "/disable_account",
    }
    base = settings.sandbox_base_url.rstrip("/")
    return f"{base}{routes[action_type]}"


def execute_approved(
    action: ProposedAction,
    run_id: str,
) -> ExecutionResult:
    """
    Execute a single proposed action against the sandbox.

    THE APPROVAL CHECK HAPPENS HERE AND CANNOT BE SKIPPED.
    If action.status != ApprovalStatus.APPROVED, raises ApprovalGateViolation.
    This is the only code path to the sandbox.

    Args:
        action: The ProposedAction to execute.
        run_id: Run ID for logging.

    Returns:
        ExecutionResult with sandbox response and outcome.

    Raises:
        ApprovalGateViolation: Always, if status is not APPROVED.
    """
    # ── THE GATE ──────────────────────────────────────────────────────────────
    # This check is unconditional. It is not wrapped in try/except by this
    # function. It cannot be disabled via environment variable or config flag.
    if action.status != ApprovalStatus.APPROVED:
        raise ApprovalGateViolation(
            f"Action {action.action_id} has status '{action.status.value}', "
            f"not 'approved'. Execution refused."
        )
    # ── END GATE ──────────────────────────────────────────────────────────────

    url = _sandbox_url(action.action_type)
    payload = {"target": action.target, "reason": action.rationale}

    log_event(run_id, "executor_start", {
        "action_id": str(action.action_id),
        "action_type": action.action_type.value,
        "target": action.target,
        "sandbox_url": url,
    })

    try:
        response = httpx.post(url, json=payload, timeout=10.0)
        response.raise_for_status()
        sandbox_response = response.json()
        success = sandbox_response.get("success", False)
    except httpx.HTTPError as e:
        sandbox_response = {"error": str(e)}
        success = False

    result = ExecutionResult(
        action_id=action.action_id,
        success=success,
        sandbox_response=sandbox_response,
        executed_at=datetime.now(timezone.utc),
    )

    log_event(run_id, "executor_complete", {
        "action_id": str(action.action_id),
        "success": success,
        "sandbox_response": sandbox_response,
    })

    return result


def execute_approved_batch(
    actions: list[ProposedAction],
    run_id: str,
) -> list[ExecutionResult]:
    """
    Execute a list of approved actions sequentially.
    Any non-approved action in the batch raises ApprovalGateViolation
    before executing ANY action (fail-fast: all or nothing).
    """
    # Validate ALL actions before executing any — fail fast
    for action in actions:
        if action.status != ApprovalStatus.APPROVED:
            raise ApprovalGateViolation(
                f"Batch contains unapproved action {action.action_id} "
                f"(status='{action.status.value}'). Aborting entire batch."
            )

    results = []
    for action in actions:
        result = execute_approved(action, run_id)
        results.append(result)
    return results
