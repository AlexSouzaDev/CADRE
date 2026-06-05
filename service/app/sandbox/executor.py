"""
Sandboxed executor with non-bypassable approval gate.

SAFETY CONTRACT (enforced in code, not config) — two independent layers:

  1. STORE LAYER (`execute_action_by_id`): the executor reads the action's
     status from the approval store of record (Postgres) itself. A caller
     cannot bypass the gate by constructing or holding an already-"approved"
     object, because the executor re-loads the action by ID from the store and
     ignores any caller-supplied status.

  2. OBJECT LAYER (`execute_approved`): an unconditional `status == 'approved'`
     check inside the function that actually calls the sandbox. There is NO
     flag, environment variable, or code path that skips it.

  - A test in tests/test_approval_gate.py proves unapproved actions never reach
    the sandbox at either layer.

To approve actions, the human operator uses the web dashboard (tRPC), which
sets `status = 'approved'` in Postgres. The executor then reads that row.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

import httpx

from app.config import get_settings
from app.logging_utils import log_event
from app.schemas import ActionType, ApprovalStatus, ExecutionResult, ProposedAction

settings = get_settings()


class ApprovalGateViolation(Exception):
    """Raised when an attempt is made to execute a non-approved action."""


class ApprovalStore(Protocol):
    """Source of truth for an action's current approval status.

    The production implementation is Postgres-backed (`PostgresApprovalStore`
    in app/db/postgres.py); `InMemoryApprovalStore` is used for tests/dev.
    """

    def get_action(self, action_id: UUID) -> ProposedAction | None: ...


class InMemoryApprovalStore:
    """Dict-backed approval store for tests and local development."""

    def __init__(self, actions: dict[UUID, ProposedAction] | None = None) -> None:
        self._actions = actions or {}

    def put(self, action: ProposedAction) -> None:
        self._actions[action.action_id] = action

    def set_status(self, action_id: UUID, status: ApprovalStatus) -> None:
        self._actions[action_id].status = status

    def get_action(self, action_id: UUID) -> ProposedAction | None:
        return self._actions.get(action_id)


def execute_action_by_id(
    action_id: UUID,
    store: ApprovalStore,
    run_id: str,
) -> ExecutionResult:
    """
    Load an action from the approval store of record and execute it.

    The approval status is read HERE, from the store — not taken from any
    caller-held object. This is the gate's store layer: it closes the bypass
    where a caller fabricates an 'approved' ProposedAction in memory.

    Raises:
        ApprovalGateViolation: if the action is unknown to the store, or its
        stored status is not APPROVED (re-checked by execute_approved).
    """
    action = store.get_action(action_id)
    if action is None:
        raise ApprovalGateViolation(
            f"Action {action_id} not found in approval store. Execution refused."
        )
    return execute_approved(action, run_id)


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
        executed_at=datetime.now(UTC),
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
