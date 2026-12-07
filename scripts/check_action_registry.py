#!/usr/bin/env python3
"""校验 gRPC 声明式端点注册表与 protobuf 安全策略契约的一致性。"""
from __future__ import annotations

import argparse
from enum import Enum
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from node_agent.gen.tenon_proto.method_policy import METHOD_POLICIES
from node_agent.protocol.actions import get_all_actions
from node_agent.rpc.bootstrap import get_registered_methods


def check_grpc_registry() -> dict[str, object]:
    registered = get_registered_methods()
    expected = {
        fm: policy
        for fm, policy in METHOD_POLICIES.items()
        if policy.service.startswith("tenon.node.v1.")
    }
    missing = sorted(set(expected.keys()) - set(registered.keys()))
    extra = sorted(set(registered.keys()) - set(expected.keys()))
    policy_mismatches: list[str] = []
    for fm, spec in registered.items():
        pol = expected.get(fm)
        if pol is None:
            continue
        if spec.critical != pol.critical:
            policy_mismatches.append(f"{fm}: critical={spec.critical} != {pol.critical}")
        if (spec.safe_flag or "") != pol.safe_flag:
            policy_mismatches.append(f"{fm}: safe_flag={spec.safe_flag!r} != {pol.safe_flag!r}")
    return {
        "grpc_registered_methods": len(registered),
        "grpc_expected_methods": len(expected),
        "grpc_missing_methods": missing,
        "grpc_extra_methods": extra,
        "grpc_policy_mismatches": policy_mismatches,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--panel", required=False)
    parser.add_argument("--report-only", action="store_true")
    args = parser.parse_args()

    grpc_report = check_grpc_registry()
    node_actions = get_all_actions()
    missing_legacy: list[str] = []
    if args.panel:
        panel_root = Path(args.panel)
        sys.path.insert(0, str(panel_root))
        try:
            from apps.node_manager.protocol import get_all_actions as panel_get_all

            panel_actions = panel_get_all()
            for action, spec in panel_actions.items():
                direction = spec.direction.value if isinstance(spec.direction, Enum) else str(spec.direction)
                if direction in {"server_to_node", "bidirectional"} and action not in node_actions:
                    missing_legacy.append(action)
        except Exception as exc:
            report = {**grpc_report, "error": str(exc)}
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0 if args.report_only else 1

    ok = (
        not grpc_report["grpc_missing_methods"]
        and not grpc_report["grpc_extra_methods"]
        and not grpc_report["grpc_policy_mismatches"]
        and not missing_legacy
    )
    report = {
        "ok": ok,
        **grpc_report,
        "legacy_node_actions": len(node_actions),
        "missing_panel_to_node_actions": missing_legacy,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if args.report_only or ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
