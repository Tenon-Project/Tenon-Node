"""节点受信宿主身份政策：独立管理员审查、摘要绑定、纯解析与不可变注册表。

没有政策的节点不应把未知受管容器当作普通容器。策略初始化须由
节点启动入口（而非插件/API）在打开受管运行时前完成。
"""
from __future__ import annotations
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, fields
from pathlib import Path

from node_agent.plugins.managed_docker_identity import ManagedDockerIdentityProfile
from utils.security import SecurityError

MAX_BYTES = 65536
_HEX = re.compile(r"[0-9a-f]{64}")
_OWNER = re.compile(r"[A-Za-z0-9_-]{1,100}")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_PREFIX = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}-")
_CONFIG_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_FIELDS = {f.name for f in fields(ManagedDockerIdentityProfile)}
_LABEL_FIELDS = ("owner_label", "job_label", "project_label", "execution_label", "generation_label")

@dataclass(frozen=True)
class ManagedIdentityPolicy:
    policy_sha256: str
    release_sha256: str
    docker_profiles: tuple[ManagedDockerIdentityProfile, ...]
    protected_workload_owners: frozenset[str]

    def profile_for_owner(self, owner: str) -> ManagedDockerIdentityProfile:
        if type(owner) is str:
            for profile in self.docker_profiles:
                if profile.owner == owner:
                    return profile
        raise SecurityError("managed Docker owner does not have a host identity profile")

    def recognizes(self, labels: object) -> ManagedDockerIdentityProfile | None:
        for profile in self.docker_profiles:
            if profile.identifies(labels):
                return profile
        return None

    def classify_for_operation(self, labels: object) -> ManagedDockerIdentityProfile | None:
        """Reject spoofed or incomplete reserved label sets instead of generic fallback."""
        if labels is None:
            return None
        if type(labels) is not dict:
            raise SecurityError("invalid Docker label mapping")
        reserved = [p for p in self.docker_profiles if any(getattr(p,k) in labels for k in _LABEL_FIELDS)]
        if not reserved:
            return None
        if len(reserved)!=1 or not reserved[0].identifies(labels):
            raise SecurityError("invalid reserved managed Docker identity labels")
        return reserved[0]

def _unique_pairs(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise SecurityError("duplicate identity policy key")
        result[k]=v
    return result

def _reject_constant(_):
    raise SecurityError("invalid identity policy JSON constant")

def parse_identity_policy(raw: bytes, *, expected_policy_sha256: str, expected_release_sha256: str) -> ManagedIdentityPolicy:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
        raise SecurityError("invalid identity policy byte length")
    if any(type(v) is not str or _HEX.fullmatch(v) is None for v in (expected_policy_sha256,expected_release_sha256)):
        raise SecurityError("invalid reviewed identity policy digest")
    actual=hashlib.sha256(raw).hexdigest()
    if actual!=expected_policy_sha256:
        raise SecurityError("identity policy digest differs from review")
    try:
        doc=json.loads(raw.decode("utf-8",errors="strict"),object_pairs_hook=_unique_pairs,parse_constant=_reject_constant)
    except (UnicodeError,json.JSONDecodeError,RecursionError) as exc:
        raise SecurityError("invalid identity policy JSON") from exc
    if (type(doc) is not dict or set(doc)!={"schema","release_sha256","docker_profiles","protected_workload_owners"}
        or type(doc["schema"]) is not int or doc["schema"]!=1 or doc["release_sha256"]!=expected_release_sha256):
        raise SecurityError("invalid identity policy schema or release binding")
    profiles=doc["docker_profiles"]; owners=doc["protected_workload_owners"]
    if type(profiles) is not list or type(owners) is not list or len(profiles)>64 or len(owners)>512:
        raise SecurityError("invalid identity policy list")
    if any(type(v) is not str or _OWNER.fullmatch(v) is None for v in owners) or len(set(owners))!=len(owners):
        raise SecurityError("invalid or duplicate protected workload owner")
    parsed=[]; seen_owners=set(); seen_labels=set(); seen_prefixes=set(); seen_capacity=set()
    for row in profiles:
        if type(row) is not dict or set(row)!=_FIELDS or any(type(v) is not str for v in row.values()):
            raise SecurityError("invalid managed Docker profile fields")
        if (_OWNER.fullmatch(row["owner"]) is None or _PREFIX.fullmatch(row["container_name_prefix"]) is None
                or _CONFIG_KEY.fullmatch(row["log_capacity_config_key"]) is None):
            raise SecurityError("invalid managed Docker profile identity")
        keys={row[k] for k in _LABEL_FIELDS}
        if len(keys)!=len(_LABEL_FIELDS) or any(_LABEL.fullmatch(k) is None for k in keys):
            raise SecurityError("invalid or repeated managed Docker label key")
        prefix=row["container_name_prefix"]
        if (row["owner"] in seen_owners or seen_labels & keys or row["log_capacity_config_key"] in seen_capacity
                or any(prefix.startswith(p) or p.startswith(prefix) for p in seen_prefixes)):
            raise SecurityError("overlapping managed Docker identity profile")
        seen_owners.add(row["owner"]);seen_labels.update(keys);seen_prefixes.add(prefix);seen_capacity.add(row["log_capacity_config_key"])
        parsed.append(ManagedDockerIdentityProfile(**row))
    return ManagedIdentityPolicy(actual,expected_release_sha256,tuple(parsed),frozenset(owners))

def read_reviewed_identity_policy(path: str, *, expected_policy_sha256: str, expected_release_sha256: str) -> ManagedIdentityPolicy:
    """Read exact reviewed bytes from an administrator-controlled regular file."""
    if type(path) is not str or not Path(path).is_absolute() or not hasattr(os,"O_NOFOLLOW") or not hasattr(os,"geteuid"):
        raise SecurityError("absolute protected identity policy path required")
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            info=os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0,os.geteuid()} or info.st_mode&0o022
                    or info.st_nlink!=1 or not 0<info.st_size<=MAX_BYTES):
                raise SecurityError("unsafe managed identity policy file")
            with os.fdopen(os.dup(fd),"rb") as src:
                raw=src.read(MAX_BYTES+1)
        finally:
            os.close(fd)
    except OSError as exc:
        raise SecurityError("managed identity policy unavailable") from exc
    return parse_identity_policy(raw,expected_policy_sha256=expected_policy_sha256,expected_release_sha256=expected_release_sha256)

_policy: ManagedIdentityPolicy | None = None

def install_reviewed_identity_policy(policy: ManagedIdentityPolicy) -> None:
    """Initialize once at host startup; not callable from an untrusted plugin."""
    global _policy
    if type(policy) is not ManagedIdentityPolicy:
        raise SecurityError("invalid host identity policy")
    if _policy is not None and _policy!=policy:
        raise SecurityError("managed identity policy cannot change while node is running")
    _policy=policy

def current_identity_policy() -> ManagedIdentityPolicy:
    if _policy is None:
        raise SecurityError("managed identity policy is not initialized")
    return _policy

def initialize_from_host_config(runtime_config: dict, *, config_path: str) -> None:
    """Read the administrator-configured policy once, before enabling node services."""
    section = runtime_config.get("managed_identity_policy")
    safe = runtime_config.get("safe") or {}
    if section is None:
        if any(safe.get(k) is True for k in ("load_plugins", "docker_manager", "storage_manage", "storage_config")):
            raise SecurityError("managed identity policy required before enabling node runtime services")
        return
    if type(section) is not dict or set(section) != {"policy_file", "policy_sha256", "release_sha256"}:
        raise SecurityError("invalid host managed identity configuration")
    try:
        with os.fdopen(os.open(config_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0,os.geteuid()}
                    or info.st_mode&0o022 or not 0<info.st_size<=2*1024*1024):
                raise SecurityError("unsafe host node configuration")
            try:
                import tomllib
            except ModuleNotFoundError:
                import tomli as tomllib
            actual = tomllib.load(source).get("managed_identity_policy")
    except SecurityError:
        raise
    except (OSError, ValueError) as exc:
        raise SecurityError("protected node managed identity configuration unavailable") from exc
    if actual != section:
        raise SecurityError("node managed identity configuration changed during initialization")
    install_reviewed_identity_policy(read_reviewed_identity_policy(section["policy_file"],
        expected_policy_sha256=section["policy_sha256"], expected_release_sha256=section["release_sha256"]))
