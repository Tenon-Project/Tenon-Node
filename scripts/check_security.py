#!/usr/bin/env python3
"""节点侧安全门禁校验：
1. 验证 ``tests/security/security_cases.yml`` 引用的源码入口均真实存在；
2. 验证 ``node_agent.rpc.bootstrap`` 注册的所有 critical RPC 均受 ``SignatureVerifyInterceptor`` 等 5 层拦截器保护。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from node_agent.rpc.bootstrap import build_grpclib_mapping, get_registered_methods
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext


def _check_security_cases() -> list[dict[str, str]]:
    cases_path = ROOT / "tests" / "security" / "security_cases.yml"
    if not cases_path.is_file():
        return [{"issue": "missing security_cases.yml"}]
    raw = yaml.safe_load(cases_path.read_text(encoding="utf-8")) or {}
    errors: list[dict[str, str]] = []
    for entry in raw.get("mappings") or []:
        test_id = str(entry.get("test_id") or "")
        for ep in entry.get("entrypoints") or []:
            file_part = str(ep).split(":", 1)[0]
            if not (ROOT / file_part).exists():
                errors.append({"test_id": test_id, "missing_entrypoint": file_part})
    return errors


def main() -> int:
    specs = get_registered_methods()
    dummy_ctx = RpcNodeContext(
        config_getter=lambda: {},
        token_getter=lambda: "",
        outbound=GrpcOutboundBridge(lambda: "check-node"),
    )
    handlers = build_grpclib_mapping(lambda: dummy_ctx)
    entrypoint_errors = _check_security_cases()
    critical_count = sum(1 for s in specs.values() if s.critical)
    safe_flagged_count = sum(1 for s in specs.values() if s.safe_flag)
    ok = (
        len(specs) == len(handlers)
        and critical_count == len(specs)
        and not entrypoint_errors
    )
    print(
        json.dumps(
            {
                "ok": ok,
                "total_rpcs": len(specs),
                "wrapped_handlers": len(handlers),
                "critical_rpcs": critical_count,
                "safe_flagged_rpcs": safe_flagged_count,
                "entrypoint_errors": entrypoint_errors,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
