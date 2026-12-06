from __future__ import annotations

import json

import pytest

from node_agent.services.system_management.contracts import FirewallRuleDraft, ManagementError
from node_agent.services.system_management.firewall import FirewallManager


RULESET = {
    "nftables": [
        {"table": {"family": "inet", "name": "filter"}},
        {"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "prio": 0}},
        {"chain": {"family": "inet", "table": "filter", "name": "output", "type": "filter", "hook": "output", "prio": 0}},
    ]
}


class FakeRunner:
    def __init__(self) -> None:
        self.argv: list[tuple[str, ...]] = []

    async def checked(self, argv, **_kwargs):
        self.argv.append(tuple(argv))
        return type("Result", (), {"stdout": json.dumps(RULESET), "stderr": "", "returncode": 0})()


@pytest.mark.asyncio
async def test_nftables_create_uses_unique_json_discovered_chain() -> None:
    runner = FakeRunner()
    manager = FirewallManager("nftables", runner=runner)
    rule = FirewallRuleDraft.from_data({"name": "web", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["443"], "persistent": False})

    preview, _ = await manager.apply("d2719c75-d4d6-4d6b-8958-0af838b04b58", "create", rule, risk_confirmed=False)

    assert preview.changes["managed_rule_id"] == "sm-nft-d2719c75d4d64d6b89580af838b04b58"
    assert runner.argv[-1] == ("nft", "add", "rule", "inet", "filter", "input", "tcp", "dport", "443", "accept", "comment", "sm-nft-d2719c75d4d64d6b89580af838b04b58")


@pytest.mark.asyncio
async def test_nftables_refuses_persistent_rule_without_restore_mechanism() -> None:
    manager = FirewallManager("nftables", runner=FakeRunner())
    rule = FirewallRuleDraft.from_data({"name": "web", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["443"]})

    with pytest.raises(ManagementError, match="持久化"):
        await manager._apply_nft_rule("create", rule, "sm-nft-abc")


def test_nftables_managed_rule_direction_uses_base_chain_hook_not_chain_name() -> None:
    ruleset = {
        "nftables": [
            {"chain": {"family": "inet", "table": "filter", "name": "outbound-filter", "type": "filter", "hook": "output", "prio": 0}},
            {"rule": {"family": "inet", "table": "filter", "chain": "outbound-filter", "handle": 2, "comment": "sm-nft-test"}},
        ]
    }

    rules = FirewallManager._nft_managed_rules(json.dumps(ruleset))

    assert rules[0].direction == "out"
