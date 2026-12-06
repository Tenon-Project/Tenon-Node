"""系统用户管理的严格 DTO 与输入校验。

调用方只能传递本模块的冻结 DTO；``service`` 永远不接收任意字典。所有
字段在此完成正则白名单与长度校验，越界值直接抛 ``SystemUserError``，
不会到达任何 ``useradd`` / ``usermod`` / ``userdel`` argv。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal


#: POSIX 用户名白名单。小写开头，最长 32，禁止大写与点号：
#: 大写用户名在大写不敏感的 LDAP/NIS 后端上与系统用户易混淆。
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
#: 插件传入的外部标识，只用作目录名，不允许任何路径分隔或点号序列。
EXTERNAL_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$")
#: 组名沿用与用户名相同的字符集，保留 ``sm-``/``smu-`` 前缀。
GROUP_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
#: Windows 本地组名规则：允许大写、空格与 ``.-_``，禁止 ``"/\[]:;|=,+*?<>``。
WINDOWS_GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
#: ``net user`` 用户名上限（Microsoft Learn: ``net user`` 的 UserName 最多 20 字符）。
WINDOWS_USERNAME_MAX = 20
#: Windows 保留设备名，不能作为账户名。
WINDOWS_RESERVED_NAMES = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})
#: 引用去重键（job_id 等）。
REFERENCE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
#: shell 必须是绝对路径，且只能取配置白名单内的值。
SHELL_RE = re.compile(r"^/[A-Za-z0-9_./-]{1,127}$")

#: 受管用户 kind。``platform`` 是 Panel 用户持久身份，``job`` 是单任务身份，
#: ``general`` 是管理员手工创建。
USER_KINDS = frozenset({"platform", "job", "general"})
#: 受管用户状态。``orphan`` 表示系统侧存在但注册表缺失或反之，等待 GC 裁决。
USER_STATUSES = frozenset({"ensuring", "active", "idle", "orphan", "failed", "deleting"})
#: 管理动作。只暴露这个闭集，不接受任意子命令。
MANAGE_OPERATIONS = frozenset({"create", "update", "delete", "cleanup"})
#: 列表来源筛选。
QUERY_SOURCES = frozenset({"all", "managed", "system"})

#: 系统自动创建的受管用户必须落在这个前缀下，管理员自建用户禁止使用。
RESERVED_PREFIXES = ("sm-", "smu-")
#: 永不接受写操作的内置账户。
BUILTIN_ACCOUNTS = frozenset({
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "nobody",
    "nogroup", "systemd-network", "systemd-resolve", "messagebus",
})
#: 提权组硬编码黑名单，与配置扩展取并集后生效。
PRIVILEGED_GROUPS = frozenset({
    "root", "sudo", "sudoers", "wheel", "adm", "admin", "admins",
    "systemd-journal", "docker", "lxd", "disk", "kmem",
})
#: Windows 内置提权组（比较时大小写不敏感；``administrators`` 为本地管理员组）。
WINDOWS_PRIVILEGED_GROUPS = frozenset({
    "administrators", "domain admins", "enterprise admins", "schema admins",
    "account operators", "backup operators", "server operators",
    "print operators", "hyper-v administrators", "remote desktop users",
    "docker-users", "distributed com users",
})


class SystemUserError(RuntimeError):
    """可安全返回给 Panel 的、带标准化错误码的用户管理错误。"""

    def __init__(self, code: str, message: str, *, raw_summary: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.raw_summary = raw_summary[:1024]


def _strict_dict(data: object, allowed: frozenset[str], label: str) -> dict[str, object]:
    """校验字典且拒绝未知字段。"""
    if not isinstance(data, dict):
        raise SystemUserError("invalid_parameter", f"{label} 必须是对象")
    unknown = set(data) - allowed
    if unknown:
        raise SystemUserError("invalid_parameter", f"{label} 包含未知字段: {sorted(unknown)}")
    return data


def _bounded_string(
    value: object,
    label: str,
    *,
    maximum: int,
    allow_empty: bool = False,
) -> str:
    """校验有界字符串。"""
    text = str(value or "").strip()
    if not text and not allow_empty:
        raise SystemUserError("invalid_parameter", f"{label} 不能为空")
    if len(text) > maximum:
        raise SystemUserError("invalid_parameter", f"{label} 超过 {maximum} 字符")
    return text


def _bounded_bool(value: object, label: str) -> bool:
    """校验布尔值；拒绝 0/1 之类的宽松真值。"""
    if not isinstance(value, bool):
        raise SystemUserError("invalid_parameter", f"{label} 必须是布尔值")
    return value


def _string_list(value: object, label: str, limit: int = 32) -> tuple[str, ...]:
    """校验有界去重字符串数组。"""
    if value in (None, []):
        return ()
    if not isinstance(value, (list, tuple)) or len(value) > limit:
        raise SystemUserError("invalid_parameter", f"{label} 必须是不超过 {limit} 项的数组")
    output: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise SystemUserError("invalid_parameter", f"{label} 元素必须是字符串")
        text = item.strip()
        if text and text not in output:
            output.append(text)
    return tuple(output)


def _bounded_int(value: object, label: str, *, minimum: int, maximum: int) -> int:
    """校验闭区间整数，拒绝布尔与浮点。"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise SystemUserError("invalid_parameter", f"{label} 必须是整数")
    if not minimum <= value <= maximum:
        raise SystemUserError("invalid_parameter", f"{label} 必须在 {minimum}..{maximum} 之间")
    return value


@dataclass(frozen=True)
class SystemUserRecord:
    """一个 OS 用户的只读视图（系统用户与受管用户共用）。"""

    username: str
    uid: int
    gid: int
    group_name: str
    shell: str
    home: str
    extra_groups: tuple[str, ...] = ()
    locked: bool = False
    source: Literal["system", "managed"] = "system"
    kind: str = ""
    tags: tuple[str, ...] = ()
    owner_plugin_id: str = ""
    external_key: str = ""
    status: str = ""
    quota_bytes: int = 0
    quota_enforced: bool = False
    quota_used_bytes: int | None = None
    active_refs: int = 0
    active_workloads: int = 0
    last_active_at: float | None = None
    created_at: float | None = None
    created_by: str = ""
    note: str = ""

    def to_data(self) -> dict[str, object]:
        """序列化为协议载荷。"""
        return {
            "username": self.username,
            "uid": self.uid,
            "gid": self.gid,
            "group_name": self.group_name,
            "shell": self.shell,
            "home": self.home,
            "extra_groups": list(self.extra_groups),
            "locked": self.locked,
            "source": self.source,
            "kind": self.kind,
            "tags": list(self.tags),
            "owner_plugin_id": self.owner_plugin_id,
            "external_key": self.external_key,
            "status": self.status,
            "quota_bytes": self.quota_bytes,
            "quota_enforced": self.quota_enforced,
            "quota_used_bytes": self.quota_used_bytes,
            "active_refs": self.active_refs,
            "active_workloads": self.active_workloads,
            "last_active_at": self.last_active_at,
            "created_at": self.created_at,
            "created_by": self.created_by,
            "note": self.note,
        }


@dataclass(frozen=True)
class UserQuery:
    """``node:system_user_query`` 的冻结请求。"""

    request_id: str
    source: str = "all"
    tags: tuple[str, ...] = ()
    statuses: tuple[str, ...] = ()
    include_usage: bool = False
    page: int = 1
    page_size: int = 100

    @classmethod
    def from_data(cls, data: object) -> "UserQuery":
        """从协议载荷构造，拒绝未知字段。"""
        fields = frozenset({
            "request_id", "source", "tags", "statuses", "include_usage", "page", "page_size",
        })
        value = _strict_dict(data, fields, "system_user_query")
        request_id = _bounded_string(value.get("request_id"), "request_id", maximum=128)
        if not EXTERNAL_KEY_RE.fullmatch(request_id):
            raise SystemUserError("invalid_parameter", "request_id 含非法字符")
        source = str(value.get("source") or "all").strip()
        if source not in QUERY_SOURCES:
            raise SystemUserError("invalid_parameter", "source 非法")
        statuses = _string_list(value.get("statuses"), "statuses", limit=8)
        if any(item not in USER_STATUSES for item in statuses):
            raise SystemUserError("invalid_parameter", "statuses 含非法状态")
        return cls(
            request_id=request_id,
            source=source,
            tags=_string_list(value.get("tags"), "tags", limit=16),
            statuses=statuses,
            include_usage=(
                _bounded_bool(value.get("include_usage", False), "include_usage")
                if "include_usage" in value else False
            ),
            page=_bounded_int(value.get("page", 1), "page", minimum=1, maximum=100000),
            page_size=_bounded_int(value.get("page_size", 100), "page_size", minimum=1, maximum=500),
        )


@dataclass(frozen=True)
class UserCreateSpec:
    """创建受管用户的冻结参数。"""

    username: str
    shell: str
    extra_groups: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    create_home: bool = True
    note: str = ""

    @classmethod
    def from_data(cls, data: object) -> "UserCreateSpec":
        """从协议载荷构造，拒绝未知字段。"""
        fields = frozenset({"username", "shell", "extra_groups", "tags", "create_home", "note"})
        value = _strict_dict(data, fields, "system_user_create")
        return cls(
            username=_bounded_string(value.get("username"), "username", maximum=32),
            shell=str(value.get("shell") or "/usr/sbin/nologin").strip(),
            extra_groups=_string_list(value.get("extra_groups"), "extra_groups", limit=16),
            tags=_string_list(value.get("tags"), "tags", limit=16),
            create_home=(
                _bounded_bool(value.get("create_home", True), "create_home")
                if "create_home" in value else True
            ),
            note=_bounded_string(value.get("note", ""), "note", maximum=256, allow_empty=True),
        )


@dataclass(frozen=True)
class UserUpdateSpec:
    """修改受管用户的冻结参数；``None`` 表示不修改该字段。"""

    username: str
    shell: str | None = None
    extra_groups: tuple[str, ...] | None = None
    locked: bool | None = None
    note: str | None = None

    @classmethod
    def from_data(cls, data: object) -> "UserUpdateSpec":
        """从协议载荷构造，至少要求一个可改字段。"""
        fields = frozenset({"username", "shell", "extra_groups", "locked", "note"})
        value = _strict_dict(data, fields, "system_user_update")
        shell = value.get("shell")
        if shell is not None:
            shell = _bounded_string(shell, "shell", maximum=128)
        extra_groups = value.get("extra_groups")
        if extra_groups is not None:
            extra_groups = _string_list(extra_groups, "extra_groups", limit=16)
        locked = value.get("locked")
        if locked is not None:
            locked = _bounded_bool(locked, "locked")
        note = value.get("note")
        if note is not None:
            note = _bounded_string(note, "note", maximum=256, allow_empty=True)
        if shell is None and extra_groups is None and locked is None and note is None:
            raise SystemUserError("invalid_parameter", "修改请求没有任何可改字段")
        return cls(
            username=_bounded_string(value.get("username"), "username", maximum=32),
            shell=shell,
            extra_groups=extra_groups,
            locked=locked,
            note=note,
        )


@dataclass(frozen=True)
class UserDeleteSpec:
    """删除受管用户的冻结参数。"""

    username: str
    remove_home: bool = False

    @classmethod
    def from_data(cls, data: object) -> "UserDeleteSpec":
        """从协议载荷构造，拒绝未知字段。"""
        fields = frozenset({"username", "remove_home"})
        value = _strict_dict(data, fields, "system_user_delete")
        return cls(
            username=_bounded_string(value.get("username"), "username", maximum=32),
            remove_home=(
                _bounded_bool(value.get("remove_home", False), "remove_home")
                if "remove_home" in value else False
            ),
        )


@dataclass(frozen=True)
class UserCleanupSpec:
    """批量清理受管用户的冻结参数。"""

    usernames: tuple[str, ...]
    force: bool = False

    @classmethod
    def from_data(cls, data: object) -> "UserCleanupSpec":
        """从协议载荷构造，限制批量规模。"""
        fields = frozenset({"usernames", "force"})
        value = _strict_dict(data, fields, "system_user_cleanup")
        usernames = _string_list(value.get("usernames"), "usernames", limit=64)
        if not usernames:
            raise SystemUserError("invalid_parameter", "usernames 不能为空")
        return cls(
            usernames=usernames,
            force=(
                _bounded_bool(value.get("force", False), "force")
                if "force" in value else False
            ),
        )


@dataclass(frozen=True)
class UserManageRequest:
    """``node:system_user_manage`` 的冻结请求，按 operation 携带一个 spec。"""

    request_id: str
    operation: str
    create: UserCreateSpec | None = None
    update: UserUpdateSpec | None = None
    delete: UserDeleteSpec | None = None
    cleanup: UserCleanupSpec | None = None

    @classmethod
    def from_data(cls, data: object) -> "UserManageRequest":
        """从协议载荷构造，校验 operation 与 spec 一一对应。"""
        if not isinstance(data, dict):
            raise SystemUserError("invalid_parameter", "system_user_manage 必须是对象")
        operation = str(data.get("operation") or "").strip()
        if operation not in MANAGE_OPERATIONS:
            raise SystemUserError("invalid_parameter", "operation 非法")
        allowed = {"request_id", "operation", operation}
        unknown = set(data) - allowed
        if unknown:
            raise SystemUserError("invalid_parameter", f"system_user_manage 包含未知字段: {sorted(unknown)}")
        if operation not in data:
            raise SystemUserError("invalid_parameter", f"{operation} 缺少参数对象")
        request_id = _bounded_string(data.get("request_id"), "request_id", maximum=128)
        if not EXTERNAL_KEY_RE.fullmatch(request_id):
            raise SystemUserError("invalid_parameter", "request_id 含非法字符")
        payload = data[operation]
        if operation == "create":
            return cls(request_id=request_id, operation=operation, create=UserCreateSpec.from_data(payload))
        if operation == "update":
            return cls(request_id=request_id, operation=operation, update=UserUpdateSpec.from_data(payload))
        if operation == "delete":
            return cls(request_id=request_id, operation=operation, delete=UserDeleteSpec.from_data(payload))
        return cls(request_id=request_id, operation=operation, cleanup=UserCleanupSpec.from_data(payload))


@dataclass(frozen=True)
class UserManageResult:
    """管理动作的逐条结果。"""

    request_id: str
    ok: bool
    operation: str
    target: str = ""
    detail: dict[str, object] = field(default_factory=dict)
    results: tuple[dict[str, object], ...] = ()
    error_code: str = ""
    message: str = ""
    duration_ms: int = 0

    def to_data(self) -> dict[str, object]:
        """序列化为协议载荷。"""
        return {
            "request_id": self.request_id,
            "ok": self.ok,
            "operation": self.operation,
            "target": self.target,
            "detail": self.detail,
            "results": [dict(item) for item in self.results],
            "error_code": self.error_code,
            "message": self.message,
            "duration_ms": self.duration_ms,
        }


@dataclass(frozen=True)
class UserQueryResult:
    """列表查询结果（已分页）。"""

    request_id: str
    ok: bool
    users: tuple[dict[str, object], ...] = ()
    total: int = 0
    page: int = 1
    page_size: int = 100
    quota_mode: str = ""
    usage_scanned_at: float | None = None
    error_code: str = ""
    message: str = ""

    def to_data(self) -> dict[str, object]:
        """序列化为协议载荷。"""
        return {
            "request_id": self.request_id,
            "ok": self.ok,
            "users": [dict(item) for item in self.users],
            "total": self.total,
            "page": self.page,
            "page_size": self.page_size,
            "quota_mode": self.quota_mode,
            "usage_scanned_at": self.usage_scanned_at,
            "error_code": self.error_code,
            "message": self.message,
        }


__all__ = [
    "BUILTIN_ACCOUNTS",
    "EXTERNAL_KEY_RE",
    "GROUP_NAME_RE",
    "MANAGE_OPERATIONS",
    "PRIVILEGED_GROUPS",
    "QUERY_SOURCES",
    "REFERENCE_RE",
    "RESERVED_PREFIXES",
    "SHELL_RE",
    "SystemUserError",
    "SystemUserRecord",
    "USER_KINDS",
    "USER_STATUSES",
    "USERNAME_RE",
    "UserCleanupSpec",
    "UserCreateSpec",
    "UserDeleteSpec",
    "UserManageRequest",
    "UserManageResult",
    "UserQuery",
    "UserQueryResult",
    "UserUpdateSpec",
    "WINDOWS_GROUP_NAME_RE",
    "WINDOWS_PRIVILEGED_GROUPS",
    "WINDOWS_RESERVED_NAMES",
    "WINDOWS_USERNAME_MAX",
]
