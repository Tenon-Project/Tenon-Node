#!/usr/bin/env python3
"""Read-only validation of a verified release against the node's actual host policy."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import re
import stat
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

_ROOT = Path(__file__).resolve().parents[1]
_PROTECTED_FLAGS = ("load_plugins", "docker_manager", "storage_manage", "storage_config")
_MAX_CONFIG_BYTES = 2 * 1024 * 1024


def _read_config(path: str) -> bytes:
    if not os.path.isabs(path):
        raise ValueError("absolute host configuration path required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022
            or info.st_nlink != 1
            or not 0 < info.st_size <= _MAX_CONFIG_BYTES
        ):
            raise ValueError("unsafe host configuration")
        raw = source.read(_MAX_CONFIG_BYTES + 1)
        if not 0 < len(raw) <= _MAX_CONFIG_BYTES:
            raise ValueError("host configuration size changed")
        return raw


def _load_pure_candidate_module(name: str, path: Path):
    # Load the two pure policy modules without importing plugin/RPC startup or
    # requiring the candidate's not-yet-installed runtime dependencies.
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError("candidate policy validator unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def validate(config_path: str, release_sha256: str, *, allow_missing_new_config: bool = False) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", release_sha256):
        raise ValueError("invalid verified release SHA-256")
    try:
        raw = _read_config(config_path)
    except FileNotFoundError:
        if allow_missing_new_config:
            return
        raise ValueError("existing host configuration required") from None
    parsed = tomllib.loads(raw.decode("utf-8"))
    safe = parsed.get("safe", {})
    if type(safe) is not dict or any(type(safe.get(k, False)) is not bool for k in _PROTECTED_FLAGS):
        raise ValueError("invalid protected host safe flags")
    section = parsed.get("managed_identity_policy")
    if section is not None and (type(section) is not dict or section.get("release_sha256") != release_sha256):
        raise ValueError("reviewed policy is not bound to the verified target source archive")
    if section is None and any(safe.get(key, False) for key in _PROTECTED_FLAGS):
        raise ValueError("managed identity policy required before enabling node runtime services")

    # The source archive has already passed its SHA-256 verification. Import
    # its actual validation logic, not the old installed node implementation.
    sys.path.insert(0, str(_ROOT))
    plugins = _ROOT / "node_agent" / "plugins"
    _load_pure_candidate_module("node_agent.plugins.managed_docker_identity", plugins / "managed_docker_identity.py")
    policy = _load_pure_candidate_module("node_agent.plugins.identity_policy", plugins / "identity_policy.py")
    policy.initialize_from_host_config(parsed, config_path=config_path)
    if hashlib.sha256(_read_config(config_path)).digest() != hashlib.sha256(raw).digest():
        raise ValueError("host configuration changed during preflight")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--release-sha256", required=True)
    parser.add_argument("--allow-missing-new-config", action="store_true")
    args = parser.parse_args()
    try:
        validate(args.config, args.release_sha256, allow_missing_new_config=args.allow_missing_new_config)
    except Exception:
        # Do not include paths or TOML values (the file may contain credentials).
        print("MANAGED_IDENTITY_PREFLIGHT_FAILED", file=sys.stderr)
        return 1
    print("MANAGED_IDENTITY_PREFLIGHT_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
