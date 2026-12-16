from __future__ import annotations

import pytest

from node_agent.services.system_management.services import ServiceManager


class FakeRunner:
    def __init__(self) -> None:
        self.argv: list[tuple[str, ...]] = []

    async def run(self, argv, **_kwargs):
        self.argv.append(tuple(argv))
        return type("Result", (), {"returncode": 0, "stdout": "SERVICE_NAME: Spooler\n        STATE              : 4 EN_EXECUTION\n", "stderr": ""})()

    async def checked(self, argv, **_kwargs):
        self.argv.append(tuple(argv))
        return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()


@pytest.mark.asyncio
async def test_sc_fallback_uses_numeric_state_without_localized_text(monkeypatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "sc.exe" if name == "sc.exe" else None)
    runner = FakeRunner()
    manager = ServiceManager("windows_sc", runner=runner)

    result = await manager.operate("Spooler", "restart")

    assert result.status == "running"
    assert runner.argv[:2] == [("sc.exe", "stop", "Spooler"), ("sc.exe", "start", "Spooler")]
    assert runner.argv[2] == ("sc.exe", "query", "Spooler")


@pytest.mark.asyncio
async def test_sc_backend_does_not_use_partial_powershell_environment(monkeypatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else ("sc.exe" if name == "sc.exe" else None))
    runner = FakeRunner()

    await ServiceManager("windows_sc", runner=runner).operate("Spooler", "start")

    assert runner.argv[0] == ("sc.exe", "start", "Spooler")


@pytest.mark.asyncio
async def test_windows_service_list_switches_stdout_to_utf8(monkeypatch) -> None:
    """PS 5.1 的默认 GBK stdout 会让中文服务名/描述乱码，必须显式切 UTF-8。"""
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    runner = FakeRunner()

    await ServiceManager("windows_scm", runner=runner).list()

    script = runner.argv[0][-1]
    assert script.startswith("[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);")
    assert "Get-CimInstance Win32_Service" in script
