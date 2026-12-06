from __future__ import annotations

import pytest

from node_agent.services.system_management.contracts import FirewallRuleDraft, ManagementError, ManagementOperation


def test_firewall_rule_uses_strict_typed_fields() -> None:
    rule = FirewallRuleDraft.from_data({
        "name": "allow-panel", "direction": "in", "action": "allow", "protocol": "tcp",
        "source_addresses": ["192.168.1.0/24"], "destination_ports": ["443", "8000-8010"],
        "address_family": "ipv4", "persistent": True,
    })

    assert rule.destination_ports == ("443", "8000-8010")
    assert rule.source_addresses == ("192.168.1.0/24",)


@pytest.mark.parametrize("payload", [
    {"name": "allow", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["0"]},
    {"name": "allow", "direction": "in", "action": "allow", "protocol": "icmp", "destination_ports": ["443"]},
    {"name": "allow", "direction": "in", "action": "allow", "protocol": "tcp", "source_addresses": ["$(id)"]},
    {"name": "allow", "direction": "in", "action": "allow", "protocol": "tcp", "interfaces": ["eth0;id"]},
])
def test_firewall_rule_rejects_injection_and_invalid_network_values(payload: dict[str, object]) -> None:
    with pytest.raises(ManagementError, match="非法|不支持"):
        FirewallRuleDraft.from_data(payload)


def test_management_operation_rejects_unknown_field_before_execution() -> None:
    with pytest.raises(ManagementError, match="未知字段"):
        ManagementOperation.from_data({
            "request_id": "e84b2ed9-b8fb-41da-b054-1d54f3e10a6a", "domain": "service",
            "operation": "start", "resource_id": "nginx", "shell": "rm -rf /",
        })


def test_management_operation_rejects_non_boolean_risk_approval() -> None:
    with pytest.raises(ManagementError, match="布尔"):
        ManagementOperation.from_data({
            "request_id": "e84b2ed9-b8fb-41da-b054-1d54f3e10a6a", "domain": "firewall",
            "operation": "status", "risk_approved": "yes",
        })
