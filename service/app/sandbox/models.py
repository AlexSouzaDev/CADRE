"""Stateful in-memory mock network model for the sandbox."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class MockHost:
    hostname: str
    ip: str
    isolated: bool = False
    isolated_at: datetime | None = None


@dataclass
class MockFirewall:
    blocked_ips: set[str] = field(default_factory=set)


@dataclass
class MockDirectory:
    disabled_accounts: dict[str, datetime] = field(default_factory=dict)


class SandboxNetwork:
    """Singleton stateful mock network — mutated by sandbox API endpoints."""

    def __init__(self) -> None:
        self.hosts: dict[str, MockHost] = {
            "web-01": MockHost("web-01", "10.0.0.1"),
            "db-01": MockHost("db-01", "10.0.0.2"),
            "auth-01": MockHost("auth-01", "10.0.0.3"),
            "workstation-a": MockHost("workstation-a", "10.0.1.10"),
            "workstation-b": MockHost("workstation-b", "10.0.1.11"),
        }
        self.firewall = MockFirewall()
        self.directory = MockDirectory()
        self.action_log: list[dict] = []

    def _log(self, action_type: str, target: str, result: str) -> None:
        self.action_log.append({
            "action_type": action_type,
            "target": target,
            "result": result,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    def isolate_host(self, target: str) -> dict:
        host = self.hosts.get(target)
        if not host:
            # Try by IP
            for h in self.hosts.values():
                if h.ip == target:
                    host = h
                    break
        if not host:
            self._log("isolate_host", target, "not_found")
            return {"success": False, "reason": f"Host '{target}' not found in sandbox"}
        host.isolated = True
        host.isolated_at = datetime.now(timezone.utc)
        self._log("isolate_host", target, "isolated")
        return {"success": True, "host": host.hostname, "isolated": True}

    def block_ip(self, target: str) -> dict:
        self.firewall.blocked_ips.add(target)
        self._log("block_ip", target, "blocked")
        return {"success": True, "ip": target, "blocked": True}

    def disable_account(self, target: str) -> dict:
        self.directory.disabled_accounts[target] = datetime.now(timezone.utc)
        self._log("disable_account", target, "disabled")
        return {"success": True, "account": target, "disabled": True}

    def get_state(self) -> dict:
        return {
            "hosts": {
                name: {"isolated": h.isolated, "ip": h.ip}
                for name, h in self.hosts.items()
            },
            "blocked_ips": list(self.firewall.blocked_ips),
            "disabled_accounts": list(self.directory.disabled_accounts.keys()),
            "action_count": len(self.action_log),
        }


# Module-level singleton — persists for the lifetime of the process
_network = SandboxNetwork()


def get_network() -> SandboxNetwork:
    return _network
