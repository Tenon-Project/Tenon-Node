from __future__ import annotations

import pytest

from node_agent.services.system_management.services import ServiceManager


class FakeRunner:
    def __init__(self) -> None:
        self.argv: list[tuple[str, ...]] = []

    async def checked(self, argv, **_kwargs):
        self.argv.append(tuple(argv))
        return type("Result", (), {"stdout": "PID\tStatus\tLabel\n123\t0\tcom.example.agent\n", "stderr": "", "returncode": 0})()


@pytest.mark.asyncio
async def test_launchd_uses_explicit_current_scope_and_fixed_target(monkeypatch) -> None:
    monkeypatch.setattr("node_agent.services.system_management.services.os.geteuid", lambda: 501, raising=False)
    monkeypatch.setattr("node_agent.services.system_management.services.os.getuid", lambda: 501, raising=False)
    manager = ServiceManager("launchd", runner=FakeRunner())

    result = await manager.operate("user:com.example.agent", "start")

    assert result.scope == "user"
    assert manager.runner.argv[0] == ("launchctl", "kickstart", "-k", "user/501/com.example.agent")


@pytest.mark.asyncio
async def test_launchd_rejects_cross_scope_operations(monkeypatch) -> None:
    monkeypatch.setattr("node_agent.services.system_management.services.os.geteuid", lambda: 501, raising=False)
    manager = ServiceManager("launchd", runner=FakeRunner())

    with pytest.raises(Exception, match="自身运行域"):
        await manager.operate("system:com.example.agent", "stop")


@pytest.mark.asyncio
async def test_launchd_exited_successfully_is_inactive(monkeypatch) -> None:
    monkeypatch.setattr("node_agent.services.system_management.services.os.geteuid", lambda: 501, raising=False)

    class InactiveRunner(FakeRunner):
        async def checked(self, argv, **_kwargs):
            self.argv.append(tuple(argv))
            return type("Result", (), {"stdout": "PID\tStatus\tLabel\n-\t0\tcom.example.agent\n", "stderr": "", "returncode": 0})()

    records = await ServiceManager("launchd", runner=InactiveRunner()).list()

    assert records[0].status == "inactive"
