from __future__ import annotations

import json
from pathlib import Path

import pytest

from node_agent.services.system_management.firewall import FirewallManager


class RecordingRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[tuple[str, ...], bytes | None]] = []

    async def checked(self, argv, *, timeout=20, error_code="operation_failed", stdin=None):
        self.calls.append((tuple(argv), stdin))
        return object()


@pytest.mark.asyncio
async def test_recovery_restores_expired_iptables_snapshot_and_removes_record(tmp_path: Path, monkeypatch) -> None:
    manager = FirewallManager("iptables", runner=RecordingRunner(), rollback_root=tmp_path)
    path = tmp_path / "request-1.json"
    path.write_text(json.dumps({"backend": "iptables", "snapshot": "*filter\nCOMMIT\n", "token": "token", "expires_at": 1}), encoding="utf-8")
    monkeypatch.setattr("node_agent.services.system_management.firewall.time.time", lambda: 2)

    outcomes = await manager.recover_expired_rollbacks()

    assert outcomes == (("request-1", "restored"),)
    assert manager.runner.calls == [(("iptables-restore",), b"*filter\nCOMMIT\n")]
    assert not path.exists()


@pytest.mark.asyncio
async def test_recovery_keeps_snapshot_when_restore_fails(tmp_path: Path, monkeypatch) -> None:
    class FailingRunner(RecordingRunner):
        async def checked(self, argv, *, timeout=20, error_code="operation_failed", stdin=None):
            from node_agent.services.system_management.contracts import ManagementError
            raise ManagementError("rollback_failed", "restore failed")

    manager = FirewallManager("iptables", runner=FailingRunner(), rollback_root=tmp_path)
    path = tmp_path / "request-2.json"
    path.write_text(json.dumps({"backend": "iptables", "snapshot": "*filter\nCOMMIT\n", "token": "token", "expires_at": 1}), encoding="utf-8")
    monkeypatch.setattr("node_agent.services.system_management.firewall.time.time", lambda: 2)

    outcomes = await manager.recover_expired_rollbacks()

    assert outcomes == (("request-2", "rollback_failed"),)
    assert path.exists()


@pytest.mark.asyncio
async def test_recovery_resumes_not_yet_expired_snapshot(tmp_path: Path, monkeypatch) -> None:
    manager = FirewallManager("iptables", runner=RecordingRunner(), rollback_root=tmp_path)
    path = tmp_path / "request-3.json"
    path.write_text(json.dumps({"backend": "iptables", "snapshot": "*filter\nCOMMIT\n", "token": "token", "expires_at": 62}), encoding="utf-8")
    monkeypatch.setattr("node_agent.services.system_management.firewall.time.time", lambda: 2)

    outcomes = await manager.resume_rollbacks_after_restart()

    assert outcomes == (("request-3", "resumed"),)
    assert path.exists()
    for task in tuple(manager._rollback_tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_recovery_uses_remaining_time_instead_of_new_sixty_second_window(tmp_path: Path, monkeypatch) -> None:
    manager = FirewallManager("iptables", runner=RecordingRunner(), rollback_root=tmp_path)
    (tmp_path / "request-4.json").write_text(json.dumps({"backend": "iptables", "snapshot": "*filter\nCOMMIT\n", "token": "token", "expires_at": 3}), encoding="utf-8")
    monkeypatch.setattr("node_agent.services.system_management.firewall.time.time", lambda: 2)
    sleeps: list[int] = []

    async def fake_sleep(seconds: int) -> None:
        sleeps.append(seconds)

    monkeypatch.setattr("node_agent.services.system_management.firewall.asyncio.sleep", fake_sleep)
    await manager.resume_rollbacks_after_restart()
    await next(iter(manager._rollback_tasks))

    assert sleeps[0] == 1
