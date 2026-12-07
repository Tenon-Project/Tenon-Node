#!/usr/bin/env python3
"""架构门禁检查：
1. 校验 ``node_agent/rpc`` 内禁止动态反射调用（getattr/setattr/hasattr/__import__）；
2. 校验旧 WebSocket 传输层（action_dispatcher / multi_channel_client / websocket_client）已彻底移除；
3. 支持 ``dynamic-usage`` 全仓扫描与 ``all`` 架构校验。
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_FORBIDDEN_DYNAMIC_SYMBOLS = frozenset({"getattr", "setattr", "hasattr", "__import__"})
_DELETED_LEGACY_FILES = (
    "node_agent/transport/action_dispatcher.py",
    "node_agent/transport/multi_channel_client.py",
    "node_agent/transport/websocket_client.py",
)
_FORBIDDEN_LEGACY_IMPORTS = frozenset({
    "node_agent.transport.action_dispatcher",
    "node_agent.transport.multi_channel_client",
    "node_agent.transport.websocket_client",
})


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def dynamic_usage(*, scope_prefix: str = "") -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for path in sorted(ROOT.glob("**/*.py")):
        if any(part in {".venv", "__pycache__", ".git"} for part in path.parts):
            continue
        rel = path.relative_to(ROOT).as_posix()
        if scope_prefix and not rel.startswith(scope_prefix):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = dotted(node.func).rsplit(".", 1)[-1]
                if name in _FORBIDDEN_DYNAMIC_SYMBOLS:
                    findings.append({"path": rel, "line": node.lineno, "symbol": name})
    return findings


def legacy_ws_violations() -> list[dict[str, object]]:
    violations: list[dict[str, object]] = []
    for rel in _DELETED_LEGACY_FILES:
        if (ROOT / rel).exists():
            violations.append({"path": rel, "issue": "legacy_file_still_exists"})

    for path in sorted(ROOT.glob("**/*.py")):
        if any(part in {".venv", "__pycache__", ".git"} for part in path.parts):
            continue
        rel = path.relative_to(ROOT).as_posix()
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in _FORBIDDEN_LEGACY_IMPORTS:
                violations.append({"path": rel, "line": node.lineno, "issue": f"imports:{node.module}"})
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _FORBIDDEN_LEGACY_IMPORTS:
                        violations.append({"path": rel, "line": node.lineno, "issue": f"imports:{alias.name}"})
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("check", nargs="?", default="all", choices=["all", "dynamic-usage", "rpc-architecture"])
    parser.add_argument("--report-only", action="store_true")
    parser.add_argument("--scope", default="")
    args = parser.parse_args(argv)

    if args.check == "dynamic-usage":
        findings = dynamic_usage(scope_prefix=args.scope)
        print(json.dumps(findings, ensure_ascii=False, indent=2))
        return 0 if args.report_only or not findings else 1

    rpc_dynamic = dynamic_usage(scope_prefix="node_agent/rpc/")
    legacy = legacy_ws_violations()
    ok = not rpc_dynamic and not legacy
    report = {
        "ok": ok,
        "rpc_dynamic_usage": rpc_dynamic,
        "legacy_ws_violations": legacy,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if args.report_only or ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
