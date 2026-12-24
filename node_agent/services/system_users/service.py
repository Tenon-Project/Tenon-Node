"""节点侧系统用户管理服务。

本模块是节点上唯一允许调用 ``useradd`` / ``usermod`` / ``userdel`` /
``pkill`` 的边界。所有参数在执行前已经过 ``contracts`` 与 ``guards`` 的
白名单校验，命令一律以固定 argv 列表执行（无 shell）。

两个入口面：

* 管理面（Panel）：任意受管用户的完整生命周期 + 只读枚举；
* 插件面（Runtime Port）：仅本 owner 名下、带 ``temp:*`` 标签的临时用户。

平台差异收敛在 ``backends``：Linux（useradd 系）、macOS（dscl 系）、
Windows（net user 系）各有一个 ``PlatformBackend`` 实现，本模块只面向
后端方法名编程。macOS/Windows 的写路径需要提权运行（launchd root /
Administrator），权限不足由后端转 ``elevated_required``。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

# ``pwd``/``grp`` 只在 POSIX 存在：顶层 import 会让 Windows 节点一加载
# 本模块就 ModuleNotFoundError，炸掉的不只是本功能，还有连接即启动的
# GC 周期任务。下面的账户信息辅助函数按平台族短路，Windows 返回空视图；
# 账户存在性查询改由 WindowsBackend.account_exists（net user）承担。

from .contracts import (
    EXTERNAL_KEY_RE,
    REFERENCE_RE,
    RESERVED_PREFIXES,
    SystemUserError,
    SystemUserRecord,
    USERNAME_RE,
    UserCreateSpec,
    UserDeleteSpec,
    UserManageResult,
    UserQuery,
    UserQueryResult,
    UserUpdateSpec,
)
from .guards import (
    GuardPolicy,
    require_managed,
    require_protected_uid,
    validate_extra_groups,
    validate_shell,
    validate_tags,
    validate_username,
)
from . import backends as backend_mod
from . import registry
from .volumes import BoundedVolumeManager
from .quota import (
    QUOTA_MODE_AUTO,
    ProjectQuotaManager,
    QuotaCapability,
    QuotaDecision,
    decide,
    tree_size,
)

from utils.logger import logger
from utils.model import ManagedUserRecord

#: 系统用户名里的哈希长度（``sm-work-`` 与 ``smu-`` 共用）。
_HASH_LENGTH = 12
#: 受管用户的持久 home 根目录名。
MANAGED_HOME_DIRNAME = "managed_users"
#: 平台用户（``temp:platform``）用户名前缀。
PLATFORM_USER_PREFIX = "smu-"
#: 任务用户（``temp:job``）用户名前缀，与既有隔离契约一致。
JOB_USER_PREFIX = "sm-work-"
#: 单个受管用户配额上限（1 PiB），用于夹住 Panel 传来的异常值。
_MAX_QUOTA_BYTES = 1024 ** 5


@dataclass(frozen=True)
class ServiceConfig:
    """``[user_management]`` 配置节。"""

    gc_grace_hours: int = 72
    default_quota_mb: int = 0
    enforce_quota: str = QUOTA_MODE_AUTO
    usage_scan_interval_minutes: int = 30
    guard: GuardPolicy = GuardPolicy()

    @classmethod
    def from_config(cls, raw: object) -> "ServiceConfig":
        """从配置节构造，非法值回落默认。"""
        if not isinstance(raw, dict):
            return cls()
        return cls(
            gc_grace_hours=_bounded(raw.get("gc_grace_hours"), 72, 1, 24 * 365),
            default_quota_mb=_bounded(raw.get("default_quota_mb"), 0, 0, 1024 * 1024),
            enforce_quota=str(raw.get("enforce_quota") or QUOTA_MODE_AUTO).strip().lower(),
            usage_scan_interval_minutes=_bounded(raw.get("usage_scan_interval_minutes"), 30, 1, 1440),
            guard=GuardPolicy.from_config(raw),
        )


def _bounded(value: object, default: int, minimum: int, maximum: int) -> int:
    """把配置值限定在闭区间内；非法值回落默认。"""
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(minimum, min(maximum, value))


class SystemUserService:
    """系统用户管理的唯一执行入口。"""

    def __init__(
        self,
        *,
        config: ServiceConfig | None = None,
        data_root: Path | None = None,
        quota: ProjectQuotaManager | None = None,
    ) -> None:
        """绑定配置、受管 home 根与配额管理器。"""
        self._config = config or ServiceConfig()
        self._data_root = Path(data_root or Path.cwd().joinpath("data", "plugin_runtime"))
        self._quota = quota or ProjectQuotaManager()
        self._volumes = BoundedVolumeManager(self._data_root, backend_mod.platform_family())
        self._backend_cache: backend_mod.PlatformBackend | None = None

    # ---------------------------------------------------------------- 配置

    @property
    def config(self) -> ServiceConfig:
        """当前服务配置。"""
        return self._config

    def home_root(self, owner_plugin_id: str) -> Path:
        """返回某 owner 的受管用户 home 根目录。

        owner 为空表示管理员创建的用户，落在 ``managed_users/_panel`` 下，
        与插件 owner 目录并列但互不可见。
        """
        owner = str(owner_plugin_id or "").strip() or "_panel"
        if not EXACT_OWNER_RE.fullmatch(owner):
            raise SystemUserError("invalid_parameter", f"owner 标识非法: {owner!r}")
        return self._data_root.joinpath(MANAGED_HOME_DIRNAME, owner).resolve()

    # ---------------------------------------------------------------- 枚举

    def list_users(self, query: UserQuery) -> UserQueryResult:
        """按来源 / 标签 / 状态枚举用户并分页。"""
        self._backend_or_raise("查询用户")
        managed = {row.username: row for row in registry.list_records()}
        rows: list[SystemUserRecord] = []
        if query.source in {"all", "system"}:
            rows.extend(self._system_records(managed))
        if query.source in {"all", "managed"}:
            rows.extend(self._managed_records(managed, include_usage=query.include_usage))
        if query.source == "managed":
            rows = [row for row in rows if row.source == "managed"]
        filtered = self._filter(rows, query)
        filtered.sort(key=lambda item: (item.source != "managed", item.username))
        total = len(filtered)
        start = (query.page - 1) * query.page_size
        page_rows = filtered[start:start + query.page_size]
        return UserQueryResult(
            request_id=query.request_id,
            ok=True,
            users=tuple(row.to_data() for row in page_rows),
            total=total,
            page=query.page,
            page_size=query.page_size,
            quota_mode=self._config.enforce_quota,
            usage_scanned_at=time.time() if query.include_usage else None,
        )

    def usage_report(self) -> dict[str, dict[str, object]]:
        """返回全部受管用户的目录用量与配额判定。"""
        self._backend_or_raise("统计用量")
        output: dict[str, dict[str, object]] = {}
        for row in registry.list_records():
            home = Path(row.home_path) if row.home_path else None
            if home is None or not home.exists():
                output[row.username] = {
                    "used_bytes": 0,
                    "quota_bytes": int(row.quota_bytes or 0),
                    "enforced": bool(row.quota_enforced),
                }
                continue
            used = tree_size(home)
            output[row.username] = {
                "used_bytes": used,
                "quota_bytes": int(row.quota_bytes or 0),
                "enforced": bool(row.quota_enforced),
                "over_quota": bool(row.quota_bytes) and used > int(row.quota_bytes),
            }
        return output

    def _system_records(self, managed: dict[str, registry.ManagedUserRecord]) -> list[SystemUserRecord]:
        """枚举 ``/etc/passwd`` 中不属于受管用户的账户。"""
        rows: list[SystemUserRecord] = []
        for entry in _iter_passwd():
            if entry.pw_name in managed:
                continue
            rows.append(SystemUserRecord(
                username=entry.pw_name,
                uid=int(entry.pw_uid),
                gid=int(entry.pw_gid),
                group_name=_group_name(entry.pw_gid),
                shell=str(entry.pw_shell or ""),
                home=str(entry.pw_dir or ""),
                source="system",
            ))
        return rows

    def _managed_records(
        self,
        managed: dict[str, registry.ManagedUserRecord],
        *,
        include_usage: bool,
    ) -> list[SystemUserRecord]:
        """把注册表记录合并为视图，并在缺失系统账户时标注孤儿。"""
        rows: list[SystemUserRecord] = []
        usage = self.usage_report() if include_usage else {}
        # Windows 没有 pwd 视图，无法据此判定存在性；一律以注册表状态为准。
        can_verify = self._backend().provides_passwd
        for record in managed.values():
            entry = _passwd_entry(record.username)
            extra = registry.split_groups(record.extra_groups)
            used = None
            if include_usage:
                used = int(usage.get(record.username, {}).get("used_bytes") or 0)
            status = record.status
            if can_verify and entry is None and status != "failed":
                status = "orphan"
            rows.append(SystemUserRecord(
                username=record.username,
                uid=int(entry.pw_uid) if entry is not None else int(record.uid or 0),
                gid=int(entry.pw_gid) if entry is not None else int(record.gid or 0),
                group_name=record.group_name or "",
                shell=str(entry.pw_shell) if entry is not None else record.shell,
                home=str(entry.pw_dir) if entry is not None else (record.home_path or ""),
                extra_groups=extra,
                locked=bool(record.locked),
                source="managed",
                kind=record.kind,
                tags=registry.split_tags(record.tags),
                owner_plugin_id=str(record.owner_plugin_id or ""),
                external_key=str(record.external_key or ""),
                status=status,
                quota_bytes=int(record.quota_bytes or 0),
                quota_enforced=bool(record.quota_enforced),
                quota_used_bytes=used,
                active_refs=int(record.active_refs or 0),
                last_active_at=record.last_active_at,
                created_at=record.created_at,
                created_by=record.created_by,
                note=record.note or "",
            ))
        return rows

    @staticmethod
    def _filter(rows: list[SystemUserRecord], query: UserQuery) -> list[SystemUserRecord]:
        """按标签与状态筛选。"""
        output = rows
        if query.tags:
            wanted = set(query.tags)
            output = [row for row in output if wanted & set(row.tags)]
        if query.statuses:
            wanted = set(query.statuses)
            output = [row for row in output if row.status in wanted]
        return output

    # ---------------------------------------------------------------- 管理面

    @registry.serialized
    def create_user(self, request_id: str, spec: UserCreateSpec) -> UserManageResult:
        """创建管理员自建受管用户。"""
        started = time.monotonic()
        try:
            self._backend_or_raise("创建用户")
            self._recover_creations()
            platform = backend_mod.platform_family()
            username = validate_username(spec.username, self._config.guard, platform=platform)
            shell = validate_shell(spec.shell, self._config.guard)
            tags = validate_tags(spec.tags)
            extra_groups = validate_extra_groups(
                spec.extra_groups,
                self._config.guard,
                group_exists=_group_exists,
                platform=platform,
            )
            self._ensure_not_taken(username)
            home = self._admin_home(username) if spec.create_home else None
            detail = self._create_account(
                username=username,
                shell=shell,
                extra_groups=extra_groups,
                home=home,
                create_home=spec.create_home,
                comment=f"Managed by Tenon ({request_id})",
            )
            self._register(
                username=username,
                kind="general",
                tags=tags,
                extra_groups=extra_groups,
                owner_plugin_id="",
                external_key=None,
                home_path=home,
                shell=shell,
                created_by="panel",
                note=spec.note,
                detail=detail,
            )
            return UserManageResult(
                request_id=request_id,
                ok=True,
                operation="create",
                target=username,
                detail=detail,
                duration_ms=_elapsed_ms(started),
            )
        except SystemUserError as exc:
            return _failure(request_id, "create", spec.username, exc, started)

    @registry.serialized
    def update_user(self, request_id: str, spec: UserUpdateSpec) -> UserManageResult:
        """修改受管用户的 shell / 附加组 / 锁定 / 备注。"""
        started = time.monotonic()
        try:
            self._backend_or_raise("修改用户")
            platform = backend_mod.platform_family()
            record = self._managed_record(spec.username, action="修改")
            entry = _passwd_entry(record.username)
            if entry is None and self._backend().provides_passwd:
                raise SystemUserError("not_found", f"系统账户不存在: {record.username}")
            if entry is not None:
                require_protected_uid(int(entry.pw_uid), self._config.guard)
            changes: dict[str, object] = {}
            entry_home = str(entry.pw_dir or "") if entry is not None else ""
            quarantine = (entry_home or str(record.home_path or ""),)
            if spec.shell is not None:
                shell = validate_shell(spec.shell, self._config.guard)
                self._raise_if_failed(self._backend().modify_shell(record.username, shell), "修改 shell 失败")
                record.shell = shell
                changes["shell"] = shell
            if spec.extra_groups is not None:
                groups = validate_extra_groups(
                    spec.extra_groups,
                    self._config.guard,
                    group_exists=_group_exists,
                    platform=platform,
                )
                # Linux 整体覆写；macOS/Windows 无覆写语义时后端做增量。
                self._raise_if_failed(
                    self._backend().set_groups(record.username, groups, append=False),
                    "修改附加组失败",
                )
                record.extra_groups = registry.join_groups(groups)
                changes["extra_groups"] = list(groups)
            if spec.locked is not None:
                self._raise_if_failed(
                    self._backend().set_locked(
                        record.username, locked=spec.locked, restore_shell=record.shell or "",
                    ),
                    "锁定账户失败",
                )
                record.locked = spec.locked
                changes["locked"] = spec.locked
            if spec.note is not None:
                record.note = spec.note
                changes["note"] = spec.note
            # 只写变更列并持写锁：全字段落盘会把并发 ensure 写好的 refs/
            # active_refs 用旧快照覆盖回去。
            changed_fields = {
                "shell": ManagedUserRecord.shell,
                "extra_groups": ManagedUserRecord.extra_groups,
                "locked": ManagedUserRecord.locked,
                "note": ManagedUserRecord.note,
            }
            with registry.write_transaction():
                record.save(only=[changed_fields[name] for name in changes])
            return UserManageResult(
                request_id=request_id,
                ok=True,
                operation="update",
                target=record.username,
                detail={"changes": changes, "quarantine_candidates": list(quarantine)},
                duration_ms=_elapsed_ms(started),
            )
        except SystemUserError as exc:
            return _failure(request_id, "update", spec.username, exc, started)

    @registry.serialized
    def delete_user(self, request_id: str, spec: UserDeleteSpec) -> UserManageResult:
        """删除受管用户，可选删除其注册表登记的 home 目录。"""
        started = time.monotonic()
        try:
            self._backend_or_raise("删除用户")
            record = self._managed_record(spec.username, action="删除")
            entry = _passwd_entry(record.username)
            if entry is not None:
                require_protected_uid(int(entry.pw_uid), self._config.guard)
            record.status = "deleting"
            record.save(only=[ManagedUserRecord.status])
            self._kill_user_processes(record.username)
            # 系统侧账户可能已被手工删除；删除动作按幂等处理，注册表仍要清。
            # 目录删除不走平台命令的 -r：受管 home 在 data_root 下，按注册表
            # 路径由服务自己删，避免 passwd 篡改把删除范围引到别处。
            self._raise_if_failed(
                self._delete_account(record.username, record.group_name or ""), "删除系统账户失败", allow_missing=True,
            )
            removed_home = False
            if spec.remove_home and record.home_path:
                removed_home = self._remove_home(Path(record.home_path), record)
            with registry.write_transaction():
                registry.delete_record(record)
            return UserManageResult(
                request_id=request_id,
                ok=True,
                operation="delete",
                target=record.username,
                detail={"removed_home": removed_home},
                duration_ms=_elapsed_ms(started),
            )
        except SystemUserError as exc:
            return _failure(request_id, "delete", spec.username, exc, started)

    @registry.serialized
    def cleanup_users(self, request_id: str, usernames: tuple[str, ...], *, force: bool) -> UserManageResult:
        """批量清理受管用户，逐条返回结果。"""
        started = time.monotonic()
        self._backend_or_raise("批量清理")
        results: list[dict[str, object]] = []
        for username in usernames:
            try:
                record = registry.get_by_username(username)
                if record is None:
                    results.append({"username": username, "status": "not_found", "detail": "未在注册表内"})
                    continue
                if not force and int(record.active_refs or 0) > 0:
                    # 引用计数 > 0 表示仍有任务在使用该目录，非 force 必须拒绝，
                    # 否则会把正在跑的训练环境删掉。
                    results.append({
                        "username": username,
                        "status": "failed",
                        "detail": f"仍有 {int(record.active_refs)} 个引用，需要 force 才能清理",
                    })
                    continue
                entry = _passwd_entry(username)
                if entry is not None:
                    require_protected_uid(int(entry.pw_uid), self._config.guard)
                record.status = "deleting"
                record.save(only=[ManagedUserRecord.status])
                if force:
                    self._kill_user_processes(username)
                # Windows 无 pwd 视图时必须照常下发删除；账户可能已被手工删掉，
                # 按 allow_missing 幂等处理后再清注册表与 home。
                self._raise_if_failed(
                    self._delete_account(username, record.group_name or ""), "删除系统账户失败", allow_missing=True,
                )
                removed = False
                if record.home_path:
                    removed = self._remove_home(Path(record.home_path), record)
                with registry.write_transaction():
                    registry.delete_record(record)
                results.append({"username": username, "status": "cleaned", "detail": {"removed_home": removed}})
            except SystemUserError as exc:
                results.append({"username": username, "status": "failed", "detail": exc.message})
        ok = all(item["status"] in {"cleaned", "not_found"} for item in results)
        return UserManageResult(
            request_id=request_id,
            ok=ok,
            operation="cleanup",
            results=tuple(results),
            duration_ms=_elapsed_ms(started),
        )

    # ---------------------------------------------------------------- 插件面

    @registry.serialized
    def _restore_platform_account(self, record: ManagedUserRecord, owner: str, key: str) -> None:
        backend = self._backend()
        username = PLATFORM_USER_PREFIX + _hash12(f"{owner}:{key}")
        home = self._data_root / MANAGED_HOME_DIRNAME / owner / key / "home"
        if (
            not isinstance(backend, backend_mod.LinuxBackend)
            or record.kind != "platform" or "temp:platform" not in registry.split_tags(record.tags)
            or record.username != username or record.group_name not in ("", username)
            or record.active_refs or record.refs or self._account_has_processes(record)
            or Path(record.home_path) != home or home.resolve() != home
            or (home.exists() and not home.is_dir())
            or _passwd_entry(username) is not None
        ):
            raise SystemUserError("conflict", "临时用户正在恢复或回收，请稍后重试")
        require_protected_uid(record.uid, self._config.guard)
        require_protected_uid(record.gid, self._config.guard)
        import grp
        import pwd

        try:
            pwd.getpwuid(record.uid)
        except KeyError:
            pass
        else:
            raise SystemUserError("conflict", "原临时用户 UID 已占用")
        try:
            group = grp.getgrgid(record.gid)
        except KeyError:
            self._raise_if_failed(
                backend.run(("groupadd", "--gid", str(record.gid), username)), "恢复临时用户组失败",
            )
        else:
            if group.gr_name != username or group.gr_mem:
                raise SystemUserError("conflict", "原临时用户组已占用")
        self._raise_if_failed(backend.run((
            "useradd", "--no-create-home", "--no-user-group", "--uid", str(record.uid),
            "--gid", str(record.gid), "--home-dir", str(home), "--shell", "/usr/sbin/nologin", username,
        )), "恢复临时用户失败")
        entry = _passwd_entry(username)
        if entry is None or (entry.pw_uid, entry.pw_gid, entry.pw_dir) != (record.uid, record.gid, str(home)):
            raise SystemUserError("conflict", "临时用户身份不匹配")
        self._prepare_home(home, username, create_home=True, kind="platform")
        record.status = "idle"
        record.save(only=[ManagedUserRecord.status])

    def ensure_temporary_user(
        self,
        *,
        owner_plugin_id: str,
        external_key: str,
        quota_bytes: int = 0,
        acquire_ref: str = "",
    ) -> dict[str, object]:
        """幂等确保一个平台临时用户（``temp:platform``）并挂引用。"""
        self._backend_or_raise("创建临时用户")
        self._recover_creations()
        owner = _require_owner(owner_plugin_id)
        key = _require_external_key(external_key)
        ref = _require_reference(acquire_ref, allow_empty=True)
        if isinstance(quota_bytes, bool) or not isinstance(quota_bytes, int) or quota_bytes < 0:
            raise SystemUserError("invalid_parameter", "quota_bytes 必须是非负整数")
        effective_quota = quota_bytes or self._config.default_quota_mb * 1024 * 1024
        with registry.lifecycle_lock():
            existing = registry.get_by_owner_key(owner, key)
            if existing is not None:
                if existing.status == "orphan":
                    self._restore_platform_account(existing, owner, key)
                if existing.status not in {"active", "idle"}:
                    raise SystemUserError("conflict", "临时用户正在恢复或回收，请稍后重试")
                if effective_quota:
                    quota_state = self._apply_quota(Path(existing.home_path), effective_quota, action="更新临时用户配额")
                    existing.quota_bytes = effective_quota
                    existing.quota_enforced = quota_state.enforced
                    existing.save(only=[ManagedUserRecord.quota_bytes, ManagedUserRecord.quota_enforced])
                    self._prepare_home(Path(existing.home_path), existing.username, create_home=True, kind="platform")
                backend = self._backend()
                if isinstance(backend, backend_mod.MacOSBackend) and existing.group_name != existing.username:
                    group = backend.ensure_private_group(existing.username, minimum=self._config.guard.reserved_uid_min)
                    self._raise_if_failed(group, "恢复平台用户私有组失败")
                    self._raise_if_failed(backend.run(("dscl", ".", "-create", f"/Users/{existing.username}", "PrimaryGroupID", group.raw)), "恢复平台用户主组失败")
                    self._prepare_home(Path(existing.home_path), existing.username, create_home=True, kind="platform")
                    existing.gid = int(group.raw)
                    existing.group_name = existing.username
                    existing.save(only=[ManagedUserRecord.gid, ManagedUserRecord.group_name])
                registry.increment_refs(existing, ref)
                return self._temporary_view(existing)
            username = PLATFORM_USER_PREFIX + _hash12(f"{owner}:{key}")
            collision = registry.get_by_username(username)
            if collision is not None:
                # 哈希碰撞或换 owner 复用同名用户：宁可报错也不能把两个
                # owner 的数据指到同一个 home。
                raise SystemUserError("conflict", f"受管用户名冲突: {username}")
            self._ensure_not_taken(username)
            home = self.home_root(owner).joinpath(key, "home")
            if home.exists() or home.is_symlink():
                raise SystemUserError("conflict", "临时用户目录已存在，需先恢复或清理")
            if effective_quota and self._config.enforce_quota == "on":
                capability = self._quota.detect(home)
                if not capability.available:
                    capability = self._volume_capability(capability)
                decide(mode="on", quota_bytes=effective_quota, capability=capability, usage_bytes=None, action="创建临时用户")
            detail = self._create_account(
                username=username,
                shell="/usr/sbin/nologin",
                extra_groups=(),
                home=home,
                create_home=True,
                comment=f"Managed platform user for {owner}/{key}",
                kind="platform",
                owner_plugin_id=owner,
                external_key=key,
            )
            try:
                quota_state = self._apply_quota(home, effective_quota, action="创建临时用户")
                self._prepare_home(home, username, create_home=True, kind="platform")
            except SystemUserError:
                outcome = self._delete_account(username)
                if outcome.ok or self._backend().missing_account_marker(outcome.raw):
                    self._remove_created_home(home)
                    self._creation_intent(username).unlink(missing_ok=True)
                else:
                    recovery = self._register(
                        username=username, kind="platform", tags=("temp:platform",),
                        extra_groups=(), owner_plugin_id=owner, external_key=key,
                        home_path=home, shell="/usr/sbin/nologin", created_by=f"plugin:{owner}",
                        note="", detail=detail, status="orphan",
                    )
                raise
            record = self._register(
                username=username,
                kind="platform",
                tags=("temp:platform",),
                extra_groups=(),
                owner_plugin_id=owner,
                external_key=key,
                home_path=home,
                shell="/usr/sbin/nologin",
                created_by=f"plugin:{owner}",
                note="",
                detail=detail,
                quota_bytes=effective_quota,
                quota_enforced=quota_state.enforced,
            )
            registry.increment_refs(record, ref)
            return self._temporary_view(record)

    @registry.serialized
    def release_temporary_user(
        self,
        *,
        owner_plugin_id: str,
        external_key: str,
        ref: str = "",
    ) -> dict[str, object]:
        """释放临时用户引用；重复释放幂等。"""
        self._backend_or_raise("释放临时用户")
        owner = _require_owner(owner_plugin_id)
        key = _require_external_key(external_key)
        normalized_ref = _require_reference(ref, allow_empty=True)
        with registry.write_transaction():
            record = registry.get_by_owner_key(owner, key)
            if record is None:
                return {"username": "", "released": False, "active_refs": 0}
            remaining = registry.decrement_refs(record, normalized_ref)
            if normalized_ref:
                job = registry.get_by_username(JOB_USER_PREFIX + _hash12(normalized_ref))
                if job is not None and job.kind == "job" and job.status == "orphan" and job.owner_plugin_id == record.owner_plugin_id:
                    referenced = any(normalized_ref in registry.split_tags(row.refs) for row in registry.list_records(owner_plugin_id=owner) if row.kind == "platform")
                    if not referenced:
                        registry.delete_record(job)
            return {
                "username": record.username,
                "released": True,
                "active_refs": remaining,
                "status": record.status,
            }

    def list_temporary_users(self, *, owner_plugin_id: str) -> list[dict[str, object]]:
        """列出本 owner 名下的全部临时用户。"""
        self._backend_or_raise("列出临时用户")
        owner = _require_owner(owner_plugin_id)
        return [
            self._temporary_view(record)
            for record in registry.list_records(owner_plugin_id=owner)
            if _is_temporary(record)
        ]

    @registry.serialized
    def cleanup_temporary_user(
        self,
        *,
        owner_plugin_id: str,
        external_key: str,
        force: bool = False,
    ) -> dict[str, object]:
        """回收本 owner 的单个临时用户；``force`` 终止残留进程。"""
        self._backend_or_raise("清理临时用户")
        owner = _require_owner(owner_plugin_id)
        key = _require_external_key(external_key)
        if not isinstance(force, bool):
            raise SystemUserError("invalid_parameter", "force 必须是布尔值")
        with registry.write_transaction():
            record = registry.get_by_owner_key(owner, key)
            if record is None:
                return {"username": "", "status": "not_found"}
            if not _is_temporary(record):
                raise SystemUserError("permission_denied", "插件面只能清理临时用户")
            if not force and int(record.active_refs or 0) > 0:
                raise SystemUserError(
                    "conflict",
                    f"临时用户仍有 {int(record.active_refs)} 个引用，需要 force 才能清理",
                )
        entry = _passwd_entry(record.username)
        if entry is not None:
            require_protected_uid(int(entry.pw_uid), self._config.guard)
        record.status = "deleting"
        record.save(only=[ManagedUserRecord.status])
        if force:
            self._kill_user_processes(record.username)
        self._raise_if_failed(
            self._delete_account(record.username, record.group_name or ""), "删除系统账户失败", allow_missing=True,
        )
        removed = False
        if record.home_path:
            removed = self._remove_home(Path(record.home_path), record)
        with registry.write_transaction():
            registry.delete_record(record)
        return {"username": record.username, "status": "cleaned", "removed_home": removed}

    # ---------------------------------------------------------------- 任务用户

    @registry.serialized
    def ensure_job_user(self, workload_id: str, *, platform_group: str = "", owner_plugin_id: str = "") -> str:
        """确保单任务用户（``temp:job``）存在并返回用户名。

        ``platform_group`` 非空时把任务用户加入该组：双层隔离的桥——任务以
        独立用户降权运行，而持久 home 归平台用户（temp:platform）所有，任务
        用户只有加入平台私有组才能写缓存目录。
        """
        self._backend_or_raise("创建任务用户")
        normalized = str(workload_id or "").strip()
        owner = _require_owner(owner_plugin_id) if owner_plugin_id else ""
        if not normalized:
            raise SystemUserError("invalid_parameter", "任务用户隔离要求 workload_id")
        username = JOB_USER_PREFIX + _hash12(normalized)
        if platform_group:
            self._validate_platform_group(platform_group, owner_plugin_id=owner, workload_id=normalized)
        record = registry.get_by_username(username)
        if record is not None and (record.owner_plugin_id or "") != owner:
            raise SystemUserError("permission_denied", "任务用户不属于当前插件")
        if record is not None and (record.kind != "job" or record.external_key != f"job:{normalized}"):
            raise SystemUserError("conflict", "任务账户身份与工作负载不匹配")
        if record is not None and record.status not in {"active", "idle"}:
            raise SystemUserError("conflict", "任务用户正在回收或恢复")
        if record is not None and platform_group:
            previous_groups = registry.split_groups(record.extra_groups)
            if any(group.startswith(PLATFORM_USER_PREFIX) and group != platform_group for group in previous_groups):
                raise SystemUserError("conflict", "任务账户已绑定其他平台用户")
        if _passwd_entry(username) is not None:
            if owner and record is None:
                raise SystemUserError("conflict", "任务账户缺少归属记录，需先恢复")
            self._touch_job_record(username, normalized)
            if platform_group and (record is None or platform_group not in registry.split_groups(record.extra_groups)):
                self._raise_if_failed(
                    self._backend().set_groups(username, (platform_group,), append=True),
                    "任务用户加入平台组失败",
                )
                current = registry.get_by_username(username)
                if current is not None:
                    current.extra_groups = registry.join_groups((*registry.split_groups(current.extra_groups), platform_group))
                    current.save(only=[ManagedUserRecord.extra_groups])
            return username
        with registry.lifecycle_lock():
            existing = registry.get_by_username(username)
            if existing is None:
                self._ensure_not_taken(username)
                detail = self._create_account(
                    username=username,
                    shell="/usr/sbin/nologin",
                    extra_groups=(platform_group,) if platform_group else (),
                    home=None,
                    create_home=False,
                    comment=f"Managed workload {normalized}",
                    system_account=True,
                    kind="job",
                    owner_plugin_id=owner,
                    external_key=f"job:{normalized}",
                )
                self._register(
                    username=username,
                    kind="job",
                    tags=("temp:job",),
                    extra_groups=(platform_group,) if platform_group else (),
                    owner_plugin_id=owner,
                    external_key=f"job:{normalized}"[:160],
                    home_path=None,
                    shell="/usr/sbin/nologin",
                    created_by="node",
                    note="",
                    detail=detail,
                )
            else:
                if existing.status not in {"active", "idle"}:
                    raise SystemUserError("conflict", "任务用户正在回收或恢复")
                registry.touch_active(existing)
        current = registry.get_by_username(username)
        if platform_group and current is not None and platform_group not in registry.split_groups(current.extra_groups):
            self._raise_if_failed(
                self._backend().set_groups(username, (platform_group,), append=True),
                "任务用户加入平台组失败",
            )
            current.extra_groups = registry.join_groups((*registry.split_groups(current.extra_groups), platform_group))
            current.save(only=[ManagedUserRecord.extra_groups])
        return username

    def _validate_platform_group(self, group: str, *, owner_plugin_id: str = "", workload_id: str = "") -> ManagedUserRecord:
        """校验 platform_group 确实是本系统创建的平台用户的私有组。

        插件只传组名，节点必须自己核验归属：组名存在、形如 ``smu-``、且
        注册表里存在 kind=platform 的同名记录——三者缺一即拒绝，防止把任务
        用户塞进任意提权组。
        """
        name = str(group or "").strip()
        if not USERNAME_RE.fullmatch(name):
            raise SystemUserError("invalid_parameter", f"platform_group 非法: {name!r}")
        if not name.startswith(PLATFORM_USER_PREFIX):
            raise SystemUserError("permission_denied", "platform_group 只能是平台用户私有组")
        record = ManagedUserRecord.get_or_none((ManagedUserRecord.group_name == name) & (ManagedUserRecord.kind == "platform"))
        if record is None or record.status not in {"active", "idle"}:
            raise SystemUserError("permission_denied", f"platform_group 未登记为平台用户组: {name}")
        if owner_plugin_id and (record.owner_plugin_id != owner_plugin_id or workload_id not in registry.split_tags(record.refs)):
            raise SystemUserError("permission_denied", "平台用户组不属于当前插件及工作负载")
        if _group_exists(name) is False:
            raise SystemUserError("not_found", f"平台组不存在: {name}")
        return record

    @registry.serialized
    def validate_platform_home(
        self, group: str, home: Path, *, owner_plugin_id: str, workload_id: str,
    ) -> None:
        """将待挂载 HOME 严格绑定到本 owner、当前任务引用的注册平台用户。"""
        owner = _require_owner(owner_plugin_id)
        reference = _require_reference(workload_id, allow_empty=False)
        record = self._validate_platform_group(group, owner_plugin_id=owner, workload_id=reference)
        if not record.home_path or Path(record.home_path) != home or home.resolve() != home:
            raise SystemUserError("permission_denied", "HOME 不属于当前任务的平台用户")

    @registry.serialized
    def terminate_job_processes(self, workload_id: str, *, owner_plugin_id: str = "") -> None:
        """仅终止已登记且匹配工作负载的任务账户进程。"""
        normalized = _require_reference(workload_id, allow_empty=False)
        record = registry.get_by_username(JOB_USER_PREFIX + _hash12(normalized))
        if record is not None and (record.owner_plugin_id or "") != owner_plugin_id:
            raise SystemUserError("permission_denied", "任务用户不属于当前插件")
        if record is not None and (record.kind != "job" or record.external_key != f"job:{normalized}"):
            raise SystemUserError("conflict", "任务账户身份与工作负载不匹配")
        if record is not None and record.kind == "job" and record.external_key == f"job:{normalized}":
            self._kill_user_processes(record.username)

    @registry.serialized
    def cleanup_job_user(self, workload_id: str, *, owner_plugin_id: str = "") -> None:
        """删除单任务用户与其注册表记录（幂等）。"""
        self._backend_or_raise("删除任务用户")
        normalized = str(workload_id or "").strip()
        if not normalized:
            return
        username = JOB_USER_PREFIX + _hash12(normalized)
        with registry.write_transaction():
            record = registry.get_by_username(username)
        if record is not None and (record.owner_plugin_id or "") != owner_plugin_id:
            raise SystemUserError("permission_denied", "任务用户不属于当前插件")
        if record is not None and (record.kind != "job" or record.external_key != f"job:{normalized}"):
            raise SystemUserError("conflict", "任务账户身份与工作负载不匹配")
        if record is None and owner_plugin_id:
            return
        self._kill_user_processes(username)
        self._raise_if_failed(self._delete_account(username, record.group_name or "" if record else ""), "删除任务用户失败", allow_missing=True)
        if record is not None:
            with registry.write_transaction():
                referenced = any(normalized in registry.split_tags(row.refs) for row in registry.list_records(owner_plugin_id=record.owner_plugin_id) if row.kind == "platform")
                if referenced:
                    record.status = "orphan"
                    record.save(only=[ManagedUserRecord.status])
                else:
                    registry.delete_record(record)

    def _touch_job_record(self, username: str, workload_id: str) -> None:
        """为存量任务用户补注册表记录（迁移路径）。"""
        with registry.write_transaction():
            record = registry.get_by_username(username)
            if record is not None:
                registry.touch_active(record)
                return
            entry = _passwd_entry(username)
            self._register(
                username=username,
                kind="job",
                tags=("temp:job",),
                extra_groups=(),
                owner_plugin_id="",
                external_key=f"job:{workload_id}"[:160],
                home_path=None,
                shell=str(entry.pw_shell) if entry is not None else "/usr/sbin/nologin",
                created_by="node",
                note="存量任务用户收编",
                detail={"uid": int(entry.pw_uid)} if entry is not None else {},
            )

    # ---------------------------------------------------------------- 恢复与 GC

    @registry.serialized
    def reconcile(self) -> dict[str, object]:
        """启动恢复扫描：对齐注册表与 ``/etc/passwd``。

        两侧都可能漂移：注册表有而系统无（用户被手工删掉或 userdel 半途失败）、
        系统有而注册表无（进程崩溃在 useradd 之后、落库之前）。

        Windows 没有可枚举的 ``pwd`` 视图（``net user`` 输出受本地化影响），
        此时无法判定「注册表有而系统无」，直接跳过且不改任何状态——否则
        会把全部受管用户误标为 orphan。
        """
        backend = self._backend_or_raise("恢复扫描")
        self._recover_creations()
        if "enumerate" not in backend.capabilities:
            return {"orphaned_records": (), "adopted_accounts": (), "skipped": True}
        registered = registry.all_usernames()
        system_names = {
            entry.pw_name
            for entry in _iter_passwd()
            if entry.pw_name.startswith(RESERVED_PREFIXES)
        }
        orphans: list[str] = []
        missing: list[str] = []
        with registry.write_transaction():
            for record in registry.list_records():
                if _passwd_entry(record.username) is None:
                    if record.status != "failed":
                        record.status = "orphan"
                        record.save(only=[ManagedUserRecord.status])
                    missing.append(record.username)
            for username in sorted(system_names - registered):
                entry = _passwd_entry(username)
                if entry is None:
                    continue
                registry.create_record(
                    username=username,
                    uid=int(entry.pw_uid),
                    gid=int(entry.pw_gid),
                    group_name=_group_name(entry.pw_gid),
                    tags="",
                    owner_plugin_id=None,
                    external_key=None,
                    kind="general",
                    home_path=str(entry.pw_dir or ""),
                    extra_groups="",
                    shell=str(entry.pw_shell or ""),
                    status="orphan",
                    note="启动扫描收编",
                    created_at=time.time(),
                    created_by="system",
                )
                orphans.append(username)
        return {"orphaned_records": tuple(missing), "adopted_accounts": tuple(orphans)}

    @registry.serialized
    def collect_garbage(self, *, active_workloads: tuple[str, ...] = ()) -> dict[str, object]:
        """回收空闲超期的临时用户与其目录。"""
        self._backend_or_raise("垃圾回收")
        grace_seconds = self._config.gc_grace_hours * 3600
        now = time.time()
        reclaimed: list[str] = []
        skipped: list[str] = []
        active_ids = set(active_workloads)
        for snapshot in registry.list_records(statuses=("active", "idle", "orphan", "deleting")):
            record = registry.get_by_username(snapshot.username)
            if record is None:
                continue
            if not _is_temporary(record):
                continue
            if record.external_key and record.external_key.startswith("job:"):
                if record.external_key[len("job:"):] in active_ids:
                    skipped.append(record.username)
                    continue
            last_active = record.last_active_at or record.created_at or 0.0
            if now - last_active < grace_seconds:
                # 宽限期内一律跳过，无论 refs 是否为 0：刚释放的引用需要
                # 一段时间供下一次任务复用缓存。
                skipped.append(record.username)
                continue
            try:
                if self._account_has_processes(record):
                    skipped.append(record.username)
                    continue
                for ref in registry.split_tags(record.refs):
                    job = registry.get_by_username(JOB_USER_PREFIX + _hash12(ref))
                    if job is not None and job.kind == "job" and job.owner_plugin_id == record.owner_plugin_id and ref not in active_ids and not self._account_has_processes(job):
                        registry.decrement_refs(record, ref, at=last_active)
                if int(record.active_refs or 0) > 0:
                    skipped.append(record.username)
                    continue
                entry = _passwd_entry(record.username)
                if entry is not None and record.kind != "job":
                    require_protected_uid(int(entry.pw_uid), self._config.guard)
                record.status = "deleting"
                record.save(only=[ManagedUserRecord.status])
                self._raise_if_failed(self._delete_account(record.username, record.group_name or ""), "GC 删除账号失败", allow_missing=True)
                if record.home_path:
                    self._remove_home(Path(record.home_path), record)
                with registry.write_transaction():
                    referenced = record.kind == "job" and record.external_key and any(
                        record.external_key[len("job:"):] in registry.split_tags(row.refs)
                        for row in registry.list_records(owner_plugin_id=record.owner_plugin_id)
                        if row.kind == "platform"
                    )
                    if referenced:
                        record.status = "orphan"
                        record.save(only=[ManagedUserRecord.status])
                    else:
                        registry.delete_record(record)
                reclaimed.append(record.username)
            except SystemUserError as exc:
                # home 在受管根外（注册表被篡改或历史遗留）会永久跳过：
                # 这里必须留日志，否则磁盘占用会静默泄漏且无人可见。
                logger.warning(
                    f"受管用户 GC 跳过 {record.username}: {exc.code} {exc.message}"
                )
                skipped.append(record.username)
        return {"reclaimed": tuple(reclaimed), "skipped": tuple(skipped)}

    def _account_has_processes(self, record: registry.ManagedUserRecord) -> bool:
        """通过实际账户进程保护重启后尚未重新跟踪的任务。"""
        import psutil

        for process in psutil.process_iter():
            try:
                if backend_mod.platform_family() == "windows":
                    if process.username().split("\\")[-1].casefold() == record.username.casefold():
                        return True
                elif record.uid and process.uids().real == record.uid:
                    return True
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied:
                return True
        return False

    # ---------------------------------------------------------------- 内部

    def _managed_record(self, username: str, *, action: str) -> registry.ManagedUserRecord:
        """读取受管记录并强制「必须是受管用户」。"""
        text = str(username or "").strip()
        record = registry.get_by_username(text)
        require_managed(text, is_managed=lambda name: record is not None, action=action)
        assert record is not None
        return record

    def _ensure_not_taken(self, username: str) -> None:
        """拒绝与现有用户或组重名。"""
        if self._account_exists(username) or registry.get_by_username(username) is not None:
            raise SystemUserError("conflict", f"用户已存在: {username}")
        if _group_exists(username):
            raise SystemUserError("conflict", f"同名组已存在: {username}")

    def _account_exists(self, username: str) -> bool:
        """系统侧账户存在性；无 ``pwd`` 的平台改问平台后端。"""
        if _passwd_entry(username) is not None:
            return True
        if self._backend().provides_passwd:
            return False
        return self._backend().account_exists(username)

    def _admin_home(self, username: str) -> Path:
        """管理员自建用户的 home 路径。"""
        return self.home_root("").joinpath(username, "home")

    def _create_account(
        self,
        *,
        username: str,
        shell: str,
        extra_groups: tuple[str, ...],
        home: Path | None,
        create_home: bool,
        comment: str,
        system_account: bool = False,
        kind: str = "general",
        owner_plugin_id: str = "",
        external_key: str | None = None,
    ) -> dict[str, object]:
        """执行 useradd 并返回实际分配的 uid/gid。

        ``system_account=True`` 用于保持任务用户既有行为
        （``--system --no-create-home``），平台用户与管理员用户走普通段。
        ``kind`` 决定受管 home 的权限档（platform 0770 / 其他 0700）。
        """
        # 受管 home 在受管根下多层，部分平台命令不递归建父目录——统一由
        # 服务先把父链建出来。
        if home is not None and create_home and not system_account:
            home.parent.mkdir(parents=True, exist_ok=True)
        self._write_creation_intent(username, home=home, kind=kind, owner=owner_plugin_id, key=external_key, shell=shell)
        outcome = self._backend().create_user(
            username=username,
            shell=shell,
            comment=comment,
            home=str(home) if home is not None else None,
            create_home=create_home,
            system=system_account,
            extra_groups=extra_groups,
            uid_min=int(self._config.guard.reserved_uid_min),
        )
        if not outcome.ok and not outcome.recovery_required:
            self._creation_intent(username).unlink(missing_ok=True)
        self._raise_if_failed(outcome, "创建系统账户失败")
        entry = _passwd_entry(username)
        if entry is None and self._backend().provides_passwd:
            raise SystemUserError("operation_failed", f"创建命令执行后未查到账户: {username}")
        if home is not None:
            try:
                self._prepare_home(home, username, create_home=create_home, kind=kind)
            except SystemUserError:
                # 目录权限收紧失败时账户已建立，必须补偿删除，避免留下
                # 无注册表记录、权限未收紧的系统账户。
                self._raise_if_failed(
                    self._delete_account(username), "回滚系统账户失败", allow_missing=True,
                )
                raise
        # Windows 没有 UID/GID；返回 0 让注册表字段保持可序列化。
        uid = int(entry.pw_uid) if entry is not None else 0
        gid = int(entry.pw_gid) if entry is not None else 0
        resolved_home = str(home) if home is not None else (
            str(entry.pw_dir or "") if entry is not None else ""
        )
        return {
            "username": username,
            "uid": uid,
            "gid": gid,
            "home": resolved_home,
        }

    def _raise_if_failed(self, outcome: object, failure_message: str, *, allow_missing: bool = False) -> None:
        """把后端执行结果转成标准化错误；``allow_missing`` 容忍账户不存在。"""
        from .backends import CommandOutcome

        assert isinstance(outcome, CommandOutcome)
        if outcome.ok:
            return
        if allow_missing and self._backend().missing_account_marker(outcome.raw):
            return
        raw = outcome.raw
        if raw.startswith("elevated_required"):
            raise SystemUserError("elevated_required", f"{failure_message}: 需要以 root/Administrator 运行", raw_summary=raw)
        code = "permission_denied" if "permission denied" in raw.lower() else "operation_failed"
        raise SystemUserError(code, failure_message, raw_summary=raw)

    def _creation_intent(self, username: str) -> Path:
        """返回账户创建恢复日志的宿主路径。"""
        if not USERNAME_RE.fullmatch(username):
            raise SystemUserError("invalid_parameter", "恢复账户名非法")
        return self._data_root / ".user_recovery" / (username + ".json")

    def _write_creation_intent(self, username: str, *, home: Path | None, kind: str, owner: str, key: str | None, shell: str) -> None:
        """先持久记录创建归属，进程中断后仍可发现资源。"""
        target = self._creation_intent(username)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if target.parent.is_symlink() or target.is_symlink():
            raise SystemUserError("permission_denied", "账户恢复目录不能是链接")
        temporary = target.with_suffix(".new")
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump({"username": username, "home": str(home) if home is not None else None, "kind": kind, "owner": owner, "key": key, "shell": shell}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(target)

    def _recover_creations(self) -> None:
        """把未完成的账户创建恢复为可清理记录。"""
        directory = self._data_root / ".user_recovery"
        if not directory.exists():
            return
        if directory.is_symlink():
            raise SystemUserError("permission_denied", "账户恢复目录不能是链接")
        for marker in directory.glob("*.json"):
            if marker.is_symlink():
                raise SystemUserError("permission_denied", "账户恢复记录不能是链接")
            data = json.loads(marker.read_text())
            username = str(data["username"])
            if marker != self._creation_intent(username):
                raise SystemUserError("permission_denied", "账户恢复记录不匹配")
            existing = registry.get_by_username(username)
            if existing is None:
                home = Path(data["home"]) if data["home"] else None
                entry = _passwd_entry(username)
                with registry.write_transaction():
                    registry.create_record(
                        username=username, uid=int(entry.pw_uid) if entry else 0,
                        gid=int(entry.pw_gid) if entry else 0,
                        group_name=self._backend().private_group_name(username) if isinstance(self._backend(), backend_mod.WindowsBackend) else username,
                        owner_plugin_id=data["owner"] or None, external_key=data["key"], kind=data["kind"],
                        home_path=str(home) if home else None, shell=data["shell"], tags="temp:platform" if data["kind"] == "platform" else ("temp:job" if data["kind"] == "job" else ""),
                        status="orphan", created_at=time.time(), last_active_at=time.time(), created_by="recovery",
                    )
            marker.unlink()

    def _delete_account(self, username: str, group_name: str | None = None) -> backend_mod.CommandOutcome:
        """删除账户时仅回收明确属于本次创建或记录的私有组。"""
        backend = self._backend()
        if isinstance(backend, backend_mod.WindowsBackend):
            group = group_name if group_name is not None else (backend.private_group_name(username) if self._creation_intent(username).exists() else "")
            return backend.delete_user(username, group_name=group)
        return backend.delete_user(username)

    def _prepare_home(self, home: Path, username: str, *, create_home: bool, kind: str = "general") -> None:
        """创建并收紧受管 home 的权限与归属。

        受管 home 可能位于 ``data_root`` 下（不属于 useradd 的默认逻辑），
        因此必须显式创建、收紧权限并把属主交给该用户；否则同机其他用户
        可读到训练缓存与凭据。

        权限分两档：平台用户（``kind=platform``）为 ``0770``——其私有组要
        接纳任务用户（temp:job）写缓存，组内必须可写；其余（管理员自建等）
        ``0700``。两类都拒绝其他用户访问，不会放宽成 0755 那种跨用户泄漏。
        """
        try:
            if not home.is_dir():
                home.mkdir(parents=True, exist_ok=True)
            if not create_home:
                return
            entry = _passwd_entry(username)
            if entry is None:
                if self._backend().provides_passwd:
                    return
                # Windows 无 POSIX 权限模型：用 icacls 切断继承，只授权本人、
                # Administrators 与 SYSTEM，失败即回滚（不静默放宽）。
                self._raise_if_failed(
                    self._backend().harden_home(home, username, **({"group_name": self._backend().private_group_name(username)} if kind == "platform" and isinstance(self._backend(), backend_mod.WindowsBackend) else {})), "收紧受管目录权限失败",
                )
                return
            # 不能查注册表：调用点在 _register 之前，记录尚未落库。
            mode = 0o2770 if kind == "platform" else 0o700
            os.chmod(home, mode)
            _chown(home, int(entry.pw_uid), int(entry.pw_gid))
        except OSError as exc:
            raise SystemUserError("operation_failed", "准备受管目录失败", raw_summary=str(exc)) from exc

    def _register(
        self,
        *,
        username: str,
        kind: str,
        tags: tuple[str, ...],
        extra_groups: tuple[str, ...],
        owner_plugin_id: str,
        external_key: str | None,
        home_path: Path | None,
        shell: str,
        created_by: str,
        note: str,
        detail: dict[str, object],
        quota_bytes: int = 0,
        quota_enforced: bool = False,
        status: str = "active",
    ) -> registry.ManagedUserRecord:
        """写入注册表记录；失败时回滚刚创建的系统账户。"""
        uid = int(detail.get("uid") or 0)
        gid = int(detail.get("gid") or 0)
        try:
            with registry.write_transaction():
                record = registry.create_record(
                    username=username,
                    uid=uid,
                    gid=gid,
                    group_name=self._backend().private_group_name(username) if isinstance(self._backend(), backend_mod.WindowsBackend) else _group_name(gid),
                    tags=",".join(tags),
                    owner_plugin_id=owner_plugin_id or None,
                    external_key=external_key,
                    kind=kind,
                    home_path=str(home_path) if home_path is not None else None,
                    extra_groups=registry.join_groups(extra_groups),
                    shell=shell,
                    quota_bytes=int(quota_bytes),
                    quota_enforced=bool(quota_enforced),
                    active_refs=0,
                    refs="",
                    locked=False,
                    status=status,
                    note=note,
                    last_active_at=time.time(),
                    created_at=time.time(),
                    created_by=created_by,
                )
            self._creation_intent(username).unlink(missing_ok=True)
            return record
        except registry.IntegrityError as exc:
            # 并发 ensure 撞唯一约束：另一个线程已经建好同义记录。
            # 此时**不能**回滚系统账户——那条记录正指向它。直接复用既有
            # 记录，兑现 ensure 的幂等语义（否则插件会看到一次假失败）。
            existing = (
                registry.get_by_username(username)
                or (registry.get_by_owner_key(owner_plugin_id, external_key)
                    if owner_plugin_id and external_key else None)
            )
            if existing is not None:
                return existing
            self._raise_if_failed(self._delete_account(username), "回滚系统账户失败", allow_missing=True)
            if home_path is not None:
                self._remove_created_home(home_path)
            self._creation_intent(username).unlink(missing_ok=True)
            raise SystemUserError("operation_failed", "注册受管用户失败", raw_summary=str(exc)) from exc
        except registry.DatabaseError as exc:
            # 落库失败必须把系统账户一起撤掉，否则会留下无记录的影子用户。
            self._raise_if_failed(self._delete_account(username), "回滚系统账户失败", allow_missing=True)
            if home_path is not None:
                # 只删本次刚建的 home，不碰上层 <owner>/<external_key>：
                # 同名 key 可能被并发 ensure 的另一条记录持有。
                self._remove_created_home(home_path)
            self._creation_intent(username).unlink(missing_ok=True)
            raise SystemUserError("operation_failed", "注册受管用户失败", raw_summary=str(exc)) from exc

    def _remove_created_home(self, home: Path) -> None:
        """回滚时删除刚创建的 home，只在受管根内生效。"""
        resolved = home.resolve()
        try:
            roots = (self.home_root(""), self._data_root.joinpath(MANAGED_HOME_DIRNAME).resolve())
        except SystemUserError:
            return
        if not any(root == resolved or root in resolved.parents for root in roots):
            return
        self._volumes.release(resolved)
        shutil.rmtree(resolved)

    def _temporary_view(self, record: registry.ManagedUserRecord) -> dict[str, object]:
        """临时用户对插件可见的视图（不含内部字段）。"""
        return {
            "username": record.username,
            "uid": int(record.uid or 0),
            "group_name": record.group_name or record.username,
            "home_path": record.home_path or "",
            "quota_enforced": bool(record.quota_enforced),
            "quota_bytes": int(record.quota_bytes or 0),
            "active_refs": int(record.active_refs or 0),
            "status": record.status,
        }

    def _volume_capability(self, unavailable: QuotaCapability) -> QuotaCapability:
        if self._volumes.available():
            return QuotaCapability("bounded_volume", True)
        reason = self._volumes.mount_warning()
        return QuotaCapability("none", False, reason) if reason else unavailable

    def _apply_quota(self, home: Path, quota_bytes: int, *, action: str) -> QuotaDecision:
        """探测并应用 project quota，按模式决定失败语义。"""
        if quota_bytes <= 0:
            return decide(
                mode=self._config.enforce_quota,
                quota_bytes=0,
                capability=QuotaCapability("none", False, ""),
                usage_bytes=None,
                action=action,
            )
        # 上限来自 Panel，必须在本侧再夹一次：超大值会让 xfs_quota/setquota
        # 的 argv 超出预期范围，也可能掩盖误传单位（MB 当字节）。
        quota_bytes = min(int(quota_bytes), _MAX_QUOTA_BYTES)
        capability = self._quota.detect(home)
        if self._config.enforce_quota == "off":
            return decide(mode="off", quota_bytes=quota_bytes, capability=capability, usage_bytes=None, action=action)
        if capability.available:
            project_id = _project_id_for(home)
            applied = self._quota.apply(home, project_id=project_id, quota_bytes=quota_bytes)
            if not applied.available:
                capability = applied
        if not capability.available:
            capability = self._volume_capability(capability)
            if capability.available:
                self._volumes.apply(home, quota_bytes)
        return decide(
            mode=self._config.enforce_quota,
            quota_bytes=quota_bytes,
            capability=capability,
            usage_bytes=None,
            action=action,
        )

    @registry.serialized
    def enforce_workload_quota(self, path: Path, *, quota_bytes: int) -> dict[str, object]:
        """启动前为工作目录设置磁盘硬上限，不允许静默降级。"""
        if isinstance(quota_bytes, bool) or not isinstance(quota_bytes, int) or quota_bytes <= 0 or quota_bytes > _MAX_QUOTA_BYTES:
            raise SystemUserError("invalid_parameter", "工作目录配额必须是有效的正整数")
        resolved = path.resolve(strict=True)
        if path.is_symlink() or not resolved.is_dir() or self._data_root.resolve() not in resolved.parents:
            raise SystemUserError("permission_denied", "工作目录必须位于受管数据根内")
        capability = self._quota.apply(resolved, project_id=_project_id_for(resolved), quota_bytes=quota_bytes)
        if not capability.available:
            capability = self._volume_capability(capability)
            if capability.available:
                self._volumes.apply(resolved, quota_bytes)
        decision = decide(mode="on", quota_bytes=quota_bytes, capability=capability, usage_bytes=None, action="启动工作负载")
        return decision.to_data()

    @registry.serialized
    def release_workload_quota(self, root: Path) -> None:
        """在删除工作目录前卸载该目录下的受管容量卷。"""
        resolved = root.resolve()
        if self._data_root.resolve() not in resolved.parents:
            raise SystemUserError("permission_denied", "拒绝清理受管数据根外的配额")
        self._volumes.release(resolved)

    def _backend(self) -> backend_mod.PlatformBackend:
        """当前平台后端（缓存一次；平台在进程生命周期内不变）。"""
        if self._backend_cache is None:
            self._backend_cache = backend_mod.backend_for_platform()
        assert self._backend_cache is not None
        return self._backend_cache

    def _backend_or_raise(self, action: str) -> backend_mod.PlatformBackend:
        """入口守卫：平台未知（unknown）报 unsupported；其余返回后端。

        macOS/Windows 的权限不足由后端执行期转 ``elevated_required``，
        不在入口一刀切——入口只挡「平台根本没有后端」的情况。
        """
        return backend_mod.require_backend(action)

    def _kill_user_processes(self, username: str) -> None:
        """Linux 只允许停止本任务确定的 service；数字 UID 不能证明进程归属。"""
        if backend_mod.platform_family() == "linux":
            record = registry.get_by_username(username)
            backend = self._backend()
            if record is not None and record.kind == "job" and record.external_key and record.external_key.startswith("job:"):
                if not record.owner_plugin_id:
                    raise SystemUserError("permission_denied", "任务账户缺少插件归属，拒绝终止进程")
                backend.kill_owned_job_processes(
                    username, owner_plugin_id=str(record.owner_plugin_id),
                    workload_id=str(record.external_key).removeprefix("job:"),
                )
            else:
                # 通用账号不知道进程属于哪一个工作负载；存在同 UID 进程时失败关闭。
                backend.kill_user_processes(username)
            return
        try:
            self._backend().kill_user_processes(username)
        except SystemUserError:
            return

    def _assert_safe_home(self, home: Path, record: registry.ManagedUserRecord) -> None:
        """校验待删 home 落在受管根内且非根目录。"""
        resolved = home.resolve()
        if resolved == Path("/") or resolved.parent == resolved:
            raise SystemUserError("permission_denied", "拒绝删除根目录")
        roots = {
            self.home_root(record.owner_plugin_id or ""),
            self.home_root(""),
        }
        if not any(root == resolved or root in resolved.parents for root in roots):
            # 主机绝对路径只留本地日志：这条 message 会回传 Panel 并进入
            # 审计与前端展示，泄漏的是节点目录结构。
            logger.warning(f"拒绝删除受管根外的 home: {resolved}")
            raise SystemUserError("permission_denied", "home 路径不在受管根内，拒绝删除")

    def _remove_home(self, home: Path, record: registry.ManagedUserRecord) -> bool:
        """删除受管 home 目录，仅限注册表登记的受管根内路径。"""
        # 校验与删除必须用同一个规范路径：先 resolve 校验、再对原始路径
        # rmtree，等于校验了一个目标、删了另一个目标（符号链接可绕过）。
        resolved = home.resolve()
        self._assert_safe_home(resolved, record)
        if not resolved.exists():
            return False
        self._volumes.release(resolved)
        shutil.rmtree(resolved)
        # 平台用户的 home 是 ``<owner>/<external_key>/home``，删完 home 后
        # 若上层目录已空则一并清掉，避免残留空壳目录。
        parent = home.parent
        if record.external_key and parent.exists():
            try:
                if not any(parent.iterdir()):
                    parent.rmdir()
            except OSError:
                pass
        return True

#: owner 标识字符集，比 ``runtime_port._OWNER_RE`` 更严：不允许 ``..``。
EXACT_OWNER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")


def _hash12(seed: str) -> str:
    """生成 12 位稳定哈希后缀。"""
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:_HASH_LENGTH]


def _require_owner(owner_plugin_id: str) -> str:
    """校验 owner 标识。"""
    owner = str(owner_plugin_id or "").strip()
    if not EXACT_OWNER_RE.fullmatch(owner) or ".." in owner:
        raise SystemUserError("permission_denied", f"owner 标识非法: {owner!r}")
    return owner


def _require_external_key(external_key: str) -> str:
    """校验外部标识（同时用作目录名）。"""
    key = str(external_key or "").strip()
    if not EXTERNAL_KEY_RE.fullmatch(key) or key in {".", ".."} or ".." in key:
        raise SystemUserError("invalid_parameter", "external_key 非法")
    return key


def _require_reference(ref: str, *, allow_empty: bool) -> str:
    """校验引用去重键。"""
    text = str(ref or "").strip()
    if not text and allow_empty:
        return ""
    if not REFERENCE_RE.fullmatch(text):
        raise SystemUserError("invalid_parameter", "ref 含非法字符")
    return text


def _is_temporary(record: registry.ManagedUserRecord) -> bool:
    """判断记录是否带 ``temp:*`` 标签。"""
    return any(tag.startswith("temp:") for tag in registry.split_tags(record.tags))


def _project_id_for(path: Path) -> int:
    """由路径派生稳定的 project id（避免额外持久化映射）。"""
    digest = hashlib.sha256(str(path).encode("utf-8")).hexdigest()
    return 10000 + int(digest[:8], 16) % (2**31 - 10000)


def _iter_passwd() -> list:
    """遍历本地账户表；Windows 无 ``pwd``，返回空列表。"""
    if backend_mod.platform_family() == "windows":
        return []
    try:
        import pwd
    except ImportError:
        return []
    try:
        return list(pwd.getpwall())
    except (KeyError, OSError):
        return []


def _passwd_entry(username: str) -> object | None:
    """按用户名读取 passwd 条目；Windows 无 ``pwd``，返回 ``None``。"""
    if backend_mod.platform_family() == "windows":
        return None
    try:
        import pwd
    except ImportError:
        return None
    try:
        return pwd.getpwnam(username)
    except (KeyError, OSError):
        return None


def _group_name(gid: int) -> str:
    """把 gid 解析为组名；Windows 无 gid 概念，返回空串。"""
    if backend_mod.platform_family() == "windows":
        return ""
    try:
        import grp
    except ImportError:
        return ""
    try:
        return grp.getgrgid(int(gid)).gr_name
    except (KeyError, OSError, ValueError):
        return str(gid)


def _group_exists(name: str) -> bool:
    """判断组是否存在；Windows 走 ``net localgroup`` 后端查询。"""
    try:
        import grp
    except ImportError:
        backend = backend_mod.backend_for_platform()
        return backend is not None and backend.group_exists(name)
    try:
        grp.getgrnam(name)
    except (KeyError, OSError):
        return False
    return True


def _chown(path: Path, uid: int, gid: int) -> None:
    """改变路径属主；非 root 下会失败，由调用方容忍，Windows 无 POSIX 属主概念。"""
    if os.name == "nt":
        return
    try:
        os.chown(path, uid, gid)
    except OSError:
        return


def _elapsed_ms(started: float) -> int:
    """返回毫秒耗时。"""
    return int((time.monotonic() - started) * 1000)


def _failure(
    request_id: str,
    operation: str,
    target: str,
    exc: SystemUserError,
    started: float,
) -> UserManageResult:
    """把异常转换为失败结果。"""
    return UserManageResult(
        request_id=request_id,
        ok=False,
        operation=operation,
        target=target,
        error_code=exc.code,
        message=exc.message,
        duration_ms=_elapsed_ms(started),
    )


__all__ = [
    "JOB_USER_PREFIX",
    "MANAGED_HOME_DIRNAME",
    "PLATFORM_USER_PREFIX",
    "ServiceConfig",
    "SystemUserService",
]
