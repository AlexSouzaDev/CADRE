"""
Tests for the non-bypassable approval gate.

BUILD.md requirement: "add a test proving [an unapproved action]
never reaches the executor."

These tests verify the SAFETY CONTRACT:
  - execute_approved() raises ApprovalGateViolation for any status != 'approved'
  - The sandbox is never contacted for unapproved actions
  - execute_approved_batch() rejects entire batches containing any unapproved action
  - APPROVED actions DO reach the sandbox (gate lets correct traffic through)
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from app.sandbox.executor import (
    ApprovalGateViolation,
    InMemoryApprovalStore,
    execute_action_by_id,
    execute_approved,
    execute_approved_batch,
)
from app.schemas import ActionType, ApprovalStatus, ProposedAction


def _make_action(status: ApprovalStatus, action_type=ActionType.BLOCK_IP) -> ProposedAction:
    return ProposedAction(
        incident_id=uuid4(),
        action_type=action_type,
        target="192.168.1.100",
        rationale="test",
        status=status,
    )


# ── Unapproved actions MUST NOT reach the sandbox ────────────────────────────

def test_pending_action_raises_gate_violation():
    """A PENDING action must never reach the sandbox."""
    action = _make_action(ApprovalStatus.PENDING)
    with patch("app.sandbox.executor.httpx.post") as mock_post:
        with pytest.raises(ApprovalGateViolation):
            execute_approved(action, run_id="test")
        mock_post.assert_not_called()


def test_rejected_action_raises_gate_violation():
    """A REJECTED action must never reach the sandbox."""
    action = _make_action(ApprovalStatus.REJECTED)
    with patch("app.sandbox.executor.httpx.post") as mock_post:
        with pytest.raises(ApprovalGateViolation):
            execute_approved(action, run_id="test")
        mock_post.assert_not_called()


def test_gate_violation_message_contains_status():
    """Gate violation message must state the actual status for audit clarity."""
    action = _make_action(ApprovalStatus.PENDING)
    with pytest.raises(ApprovalGateViolation) as exc_info:
        execute_approved(action, run_id="test")
    assert "pending" in str(exc_info.value).lower()


# ── APPROVED actions must reach the sandbox ──────────────────────────────────

def test_approved_action_reaches_sandbox():
    """An APPROVED action must be sent to the sandbox."""
    action = _make_action(ApprovalStatus.APPROVED)
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"success": True, "ip": "192.168.1.100", "blocked": True}
    mock_resp.raise_for_status.return_value = None

    with patch("app.sandbox.executor.httpx.post", return_value=mock_resp) as mock_post:
        result = execute_approved(action, run_id="test")
        mock_post.assert_called_once()
        assert result.success is True


def test_approved_action_correct_endpoint():
    """block_ip action must target /block_ip, not any other endpoint."""
    action = _make_action(ApprovalStatus.APPROVED, ActionType.BLOCK_IP)
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"success": True}
    mock_resp.raise_for_status.return_value = None

    with patch("app.sandbox.executor.httpx.post", return_value=mock_resp) as mock_post:
        execute_approved(action, run_id="test")
        call_url = mock_post.call_args[0][0]
        assert call_url.endswith("/block_ip")


def test_isolate_host_targets_correct_endpoint():
    action = _make_action(ApprovalStatus.APPROVED, ActionType.ISOLATE_HOST)
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"success": True}
    mock_resp.raise_for_status.return_value = None

    with patch("app.sandbox.executor.httpx.post", return_value=mock_resp) as mock_post:
        execute_approved(action, run_id="test")
        call_url = mock_post.call_args[0][0]
        assert call_url.endswith("/isolate_host")


# ── Store layer: status is read from the store, not the caller ───────────────

def test_store_layer_refuses_when_stored_status_pending():
    """
    Even if a caller holds an in-memory 'approved' copy, the store layer reads
    the persisted status (pending) and refuses — the bypass is closed.
    """
    action = _make_action(ApprovalStatus.PENDING)
    store = InMemoryApprovalStore()
    store.put(action)

    with patch("app.sandbox.executor.httpx.post") as mock_post:
        with pytest.raises(ApprovalGateViolation):
            execute_action_by_id(action.action_id, store, run_id="test")
        mock_post.assert_not_called()


def test_store_layer_executes_when_stored_status_approved():
    action = _make_action(ApprovalStatus.APPROVED)
    store = InMemoryApprovalStore()
    store.put(action)

    mock_resp = MagicMock()
    mock_resp.json.return_value = {"success": True}
    mock_resp.raise_for_status.return_value = None

    with patch("app.sandbox.executor.httpx.post", return_value=mock_resp) as mock_post:
        result = execute_action_by_id(action.action_id, store, run_id="test")
        mock_post.assert_called_once()
        assert result.success is True


def test_store_layer_unknown_action_raises():
    store = InMemoryApprovalStore()
    with pytest.raises(ApprovalGateViolation):
        execute_action_by_id(uuid4(), store, run_id="test")


# ── Batch executor ────────────────────────────────────────────────────────────

def test_batch_rejects_if_any_action_unapproved():
    """
    A batch containing even one unapproved action must be entirely rejected.
    The sandbox must not be contacted at all.
    """
    actions = [
        _make_action(ApprovalStatus.APPROVED),
        _make_action(ApprovalStatus.PENDING),   # ← this poisons the batch
        _make_action(ApprovalStatus.APPROVED),
    ]
    with patch("app.sandbox.executor.httpx.post") as mock_post:
        with pytest.raises(ApprovalGateViolation):
            execute_approved_batch(actions, run_id="test")
        mock_post.assert_not_called()


def test_batch_succeeds_when_all_approved():
    """A batch where all actions are APPROVED should execute all of them."""
    actions = [
        _make_action(ApprovalStatus.APPROVED, ActionType.BLOCK_IP),
        _make_action(ApprovalStatus.APPROVED, ActionType.ISOLATE_HOST),
    ]
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"success": True}
    mock_resp.raise_for_status.return_value = None

    with patch("app.sandbox.executor.httpx.post", return_value=mock_resp) as mock_post:
        results = execute_approved_batch(actions, run_id="test")
        assert len(results) == 2
        assert mock_post.call_count == 2


# ── Sandbox state mutation (in-memory mock) ───────────────────────────────────

def test_sandbox_block_ip_mutates_state():
    """Approved block_ip should mutate sandbox firewall state."""
    from app.sandbox.models import SandboxNetwork
    network = SandboxNetwork()

    assert "1.2.3.4" not in network.firewall.blocked_ips
    network.block_ip("1.2.3.4")
    assert "1.2.3.4" in network.firewall.blocked_ips


def test_sandbox_isolate_host_mutates_state():
    from app.sandbox.models import SandboxNetwork
    network = SandboxNetwork()

    assert not network.hosts["web-01"].isolated
    network.isolate_host("web-01")
    assert network.hosts["web-01"].isolated


def test_sandbox_disable_account_mutates_state():
    from app.sandbox.models import SandboxNetwork
    network = SandboxNetwork()

    assert "alice" not in network.directory.disabled_accounts
    network.disable_account("alice")
    assert "alice" in network.directory.disabled_accounts


def test_sandbox_unknown_host_returns_failure():
    from app.sandbox.models import SandboxNetwork
    network = SandboxNetwork()

    result = network.isolate_host("nonexistent-host")
    assert result["success"] is False
