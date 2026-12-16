from __future__ import annotations

import base64

import pytest

from node_agent.services.system_management.contracts import FirewallRuleDraft, ManagementError
from node_agent.services.system_management.firewall import FirewallManager


class FakeRunner:
    def __init__(self, output: str = "[]") -> None:
        self.output = output
        self.argv: list[tuple[str, ...]] = []

    async def checked(self, argv, **_kwargs):
        self.argv.append(tuple(argv))
        return type("Result", (), {"stdout": self.output})()


class ErrorRunner(FakeRunner):
    async def checked(self, argv, **_kwargs):
        self.argv.append(tuple(argv))
        if len(self.argv) == 2:
            raise ManagementError("operation_failed", "平台管理操作失败", raw_summary="SM_FIREWALL_RULE_NOT_FOUND")
        return type("Result", (), {"stdout": self.output})()


@pytest.mark.asyncio
async def test_windows_defender_rules_are_mapped_from_powershell_json(monkeypatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    runner = FakeRunner('[{"Name":"sm-web","DisplayName":"Web","Enabled":"True","Direction":"Inbound","Action":"Allow","Protocol":"TCP","LocalPort":"443","Profile":"Any"}]')
    manager = FirewallManager("windows_defender", runner=runner)

    rules = await manager.list_rules()

    assert rules[0].rule_id == "sm-web"
    assert rules[0].direction == "in"
    assert rules[0].destination_ports == ("443",)


@pytest.mark.asyncio
async def test_windows_defender_rules_parse_powershell_5_1_enabled_enum(monkeypatch) -> None:
    """PS 5.1 将 Enabled 序列化为 1/2，不能把禁用规则误报为启用。"""
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    runner = FakeRunner(
        '[{"Name":"sm-on","DisplayName":"On","Enabled":1,"Direction":"Inbound","Action":"Allow","Protocol":"TCP","LocalPort":"443"},'
        '{"Name":"sm-off","DisplayName":"Off","Enabled":2,"Direction":"Inbound","Action":"Allow","Protocol":"TCP","LocalPort":"8443"}]'
    )
    manager = FirewallManager("windows_defender", runner=runner)

    rules = await manager.list_rules()

    by_id = {rule.rule_id: rule for rule in rules}
    assert by_id["sm-on"].enabled is True
    assert by_id["sm-off"].enabled is False


@pytest.mark.asyncio
async def test_windows_rules_batch_port_filters_and_parse_direction_action_enums(monkeypatch) -> None:
    """整机规则列表必须批量取 port filter（逐条查询实机 37s 超时）。"""
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    runner = FakeRunner(
        '[{"Name":"sm-in","DisplayName":"In","Enabled":1,"Direction":1,"Action":2,"Protocol":"TCP","LocalPort":"443"},'
        '{"Name":"sm-out","DisplayName":"Out","Enabled":2,"Direction":2,"Action":4,"Protocol":"Any","LocalPort":"Any"}]'
    )

    rules = await FirewallManager("windows_defender", runner=runner).list_rules()

    script = base64.b64decode(runner.argv[0][4]).decode("utf-16le")
    assert "Get-NetFirewallPortFilter -PolicyStore ActiveStore" in script
    assert "-AssociatedNetFirewallRule" not in script
    by_id = {rule.rule_id: rule for rule in rules}
    assert by_id["sm-in"].direction == "in" and by_id["sm-in"].action == "allow"
    assert by_id["sm-in"].enabled is True
    assert by_id["sm-out"].direction == "out" and by_id["sm-out"].action == "deny"
    assert by_id["sm-out"].enabled is False


@pytest.mark.asyncio
async def test_windows_restore_converts_enabled_enum_to_bool(monkeypatch) -> None:
    """快照恢复不能用 [bool]2（会得到 True）把禁用规则重新启用。"""
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    runner = FakeRunner()
    snapshot = '[{"Name":"sm-fw-off","DisplayName":"Off","Direction":"Inbound","Action":"Allow","Enabled":2,"Protocol":"6","LocalPort":"8443","RemoteAddress":"Any"}]'

    await FirewallManager("windows_defender", runner=runner)._restore(snapshot)

    script = base64.b64decode(runner.argv[0][4]).decode("utf-16le")
    assert "Enabled=(([string]$row.Enabled).ToLower() -eq 'true' -or [string]$row.Enabled -eq '1')" in script
    assert "Enabled=([bool]$row.Enabled)" not in script


@pytest.mark.asyncio
async def test_windows_powershell_scripts_switch_stdout_to_utf8(monkeypatch) -> None:
    """PowerShell 5.1 默认 GBK stdout 会让中文服务名/规则名变成乱码。"""
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    runner = FakeRunner("[]")

    await FirewallManager("windows_defender", runner=runner).list_rules()

    script = base64.b64decode(runner.argv[0][4]).decode("utf-16le")
    assert script.startswith("[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);")


@pytest.mark.asyncio
async def test_windows_defender_write_uses_encoded_json_not_raw_rule_text(monkeypatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    runner = FakeRunner()
    manager = FirewallManager("windows_defender", runner=runner)
    rule = FirewallRuleDraft.from_data({"name": "sm-web", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["443"], "source_addresses": ["10.0.0.0/24"]})

    preview, _ = await manager.apply(
        "d2719c75-d4d6-4d6b-8958-0af838b04b58",
        "create",
        rule,
        risk_confirmed=False,
    )

    command = runner.argv[-1]
    assert command[:4] == ("powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand")
    script = base64.b64decode(command[4]).decode("utf-16le")
    assert "New-NetFirewallRule @params" in script
    assert "10.0.0.0/24" not in script
    assert preview.changes["managed_rule_id"] == "sm-fw-d2719c75d4d64d6b89580af838b04b58"


@pytest.mark.asyncio
async def test_windows_defender_update_missing_rule_is_not_an_upsert(monkeypatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    manager = FirewallManager("windows_defender", runner=ErrorRunner())
    rule = FirewallRuleDraft.from_data({"name": "web", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["443"]})

    with pytest.raises(ManagementError) as exc_info:
        await manager.apply("d2719c75-d4d6-4d6b-8958-0af838b04b58", "update", rule, risk_confirmed=False, resource_id="sm-fw-missing")

    assert exc_info.value.code == "firewall_rule_not_found"


@pytest.mark.asyncio
async def test_windows_defender_reject_is_explicitly_refused() -> None:
    manager = FirewallManager("windows_defender", runner=FakeRunner())
    rule = FirewallRuleDraft.from_data({"name": "web", "direction": "in", "action": "reject", "protocol": "tcp", "destination_ports": ["443"]})

    with pytest.raises(ManagementError, match="不支持"):
        await manager._apply_rule("create", rule, rule_id="sm-fw-test")


@pytest.mark.asyncio
async def test_windows_restore_reconciles_snapshot_before_pruning_extra_rules(monkeypatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    runner = FakeRunner()
    snapshot = '[{"Name":"sm-fw-web","DisplayName":"Web","Direction":"Inbound","Action":"Allow","Enabled":true,"Protocol":"6","LocalPort":"443","RemoteAddress":"Any"}]'

    await FirewallManager("windows_defender", runner=runner)._restore(snapshot)

    script = base64.b64decode(runner.argv[0][4]).decode("utf-16le")
    assert script.index("foreach($row") < script.index("Get-NetFirewallRule -Name 'sm-fw-*'")
    assert "Remove-NetFirewallRule" not in script[:script.index("foreach($row")]


@pytest.mark.asyncio
async def test_windows_restore_empty_snapshot_only_prunes_managed_namespace(monkeypatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "powershell.exe" if name == "powershell" else None)
    runner = FakeRunner()

    await FirewallManager("windows_defender", runner=runner)._restore("[]")

    script = base64.b64decode(runner.argv[0][4]).decode("utf-16le")
    assert "Get-NetFirewallRule -Name 'sm-fw-*'" in script
    assert "Get-NetFirewallRule -Name '*'" not in script
