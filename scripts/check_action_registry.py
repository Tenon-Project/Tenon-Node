#!/usr/bin/env python3
from __future__ import annotations

import argparse
from enum import Enum
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from node_agent.protocol.actions import get_all_actions


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--panel", required=False)
    parser.add_argument("--report-only", action="store_true")
    args = parser.parse_args()
    node_actions = get_all_actions()
    missing = []
    if args.panel:
        panel_root = Path(args.panel)
        sys.path.insert(0, str(panel_root))
        try:
            from apps.node_manager.protocol import get_all_actions as panel_get_all
            panel_actions = panel_get_all()
            for action, spec in panel_actions.items():
                direction = spec.direction.value if isinstance(spec.direction, Enum) else str(spec.direction)
                if direction in {"server_to_node", "bidirectional"} and action not in node_actions:
                    missing.append(action)
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, ensure_ascii=False, indent=2))
            return 0 if args.report_only else 1
    print(json.dumps({"node_actions": len(node_actions), "missing_panel_to_node_actions": missing}, ensure_ascii=False, indent=2))
    return 0 if args.report_only or not missing else 1


if __name__ == "__main__":
    raise SystemExit(main())
