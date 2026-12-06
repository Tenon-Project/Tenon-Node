"""受管用户的写操作保护规则。

所有规则都在节点侧强制，不信任 Panel 传来的任何参数。任何一条不通过都
直接抛 ``SystemUserError``，调用方拿不到「部分放行」的语义。

注册表判定由调用方以 ``is_managed`` 回调注入：guards 只做纯校验，不碰
数据库，便于单测与在 ``service`` 内外复用。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .contracts import (
    BUILTIN_ACCOUNTS,
    GROUP_NAME_RE,
    PRIVILEGED_GROUPS,
    RESERVED_PREFIXES,
    SHELL_RE,
    SystemUserError,
    USERNAME_RE,
    WINDOWS_GROUP_NAME_RE,
    WINDOWS_PRIVILEGED_GROUPS,
    WINDOWS_RESERVED_NAMES,
    WINDOWS_USERNAME_MAX,
)


@dataclass(frozen=True)
class GuardPolicy:
    """保护规则的本地策略，来自 ``config.toml [user_management]``。"""

    reserved_uid_min: int = 1000
    allowed_shells: tuple[str, ...] = (
        "/usr/sbin/nologin",
        "/bin/bash",
        "/bin/sh",
        "/bin/zsh",
    )
    #: 额外的提权组黑名单（与内置黑名单取并集）。
    privileged_groups: tuple[str, ...] = ()
    #: 允许配置的附加组（空表示不做正向白名单，只做存在性与黑名单校验）。
    allowed_extra_groups: tuple[str, ...] = ()

    @classmethod
    def from_config(cls, raw: object) -> "GuardPolicy":
        """从配置节构造；非法条目静默回落默认值，避免污染启动。"""
        if not isinstance(raw, dict):
            return cls()
        reserved = raw.get("reserved_uid_min", 1000)
        if isinstance(reserved, bool) or not isinstance(reserved, int) or not 1 <= reserved <= 65535:
            reserved = 1000
        shells = _string_tuple(raw.get("allowed_shells"))
        privileged = _string_tuple(raw.get("privileged_groups"))
        allowed_groups = _string_tuple(raw.get("allowed_extra_groups"))
        return cls(
            reserved_uid_min=reserved,
            allowed_shells=shells or cls().allowed_shells,
            privileged_groups=privileged,
            allowed_extra_groups=allowed_groups,
        )

    def privileged_group_names(self) -> frozenset[str]:
        """返回内置与配置合并后的提权组黑名单。"""
        return PRIVILEGED_GROUPS | frozenset(self.privileged_groups)


def _string_tuple(value: object) -> tuple[str, ...]:
    """把配置值规范化为去重字符串元组。"""
    if not isinstance(value, (list, tuple)):
        return ()
    output: list[str] = []
    for item in value:
        if not isinstance(item, str):
            continue
        text = item.strip()
        if text and text not in output:
            output.append(text)
    return tuple(output)


def validate_username(username: str, policy: GuardPolicy, *, platform: str = "") -> str:
    """校验管理员自建用户名。

    保留前缀 ``sm-``/``smu-`` 只能由系统自动创建流程使用，管理员与插件
    都不能占用，否则注册表里「谁创建的」这一层归属会被绕过。

    ``platform="windows"`` 时额外执行 Windows 规则：``net user`` 用户名
    最多 20 字符，且不能是 ``con``/``nul``/``com1`` 等保留设备名。
    """
    text = str(username or "").strip()
    if not USERNAME_RE.fullmatch(text):
        raise SystemUserError("invalid_parameter", "用户名必须是小写字母或下划线开头的 1-32 位 [a-z0-9_-]")
    if platform == "windows":
        if len(text) > WINDOWS_USERNAME_MAX:
            raise SystemUserError("invalid_parameter", f"Windows 用户名最多 {WINDOWS_USERNAME_MAX} 字符")
        if text in WINDOWS_RESERVED_NAMES:
            raise SystemUserError("invalid_parameter", f"{text} 是 Windows 保留设备名")
        if text.endswith("."):
            raise SystemUserError("invalid_parameter", "Windows 用户名不能以点号结尾")
    if text in BUILTIN_ACCOUNTS:
        raise SystemUserError("invalid_parameter", f"用户名 {text} 为系统保留账户")
    if text.startswith(RESERVED_PREFIXES):
        raise SystemUserError("invalid_parameter", "sm-/smu- 前缀保留给系统自动创建的受管用户")
    return text


def validate_shell(shell: str, policy: GuardPolicy) -> str:
    """校验登录 shell 命中配置白名单。"""
    text = str(shell or "").strip()
    if not SHELL_RE.fullmatch(text):
        raise SystemUserError("invalid_parameter", "shell 必须是绝对路径")
    if text not in policy.allowed_shells:
        raise SystemUserError("invalid_parameter", f"shell 不在允许列表内: {text}")
    return text


def validate_group_name(name: str, policy: GuardPolicy, *, platform: str = "") -> str:
    """校验单个组名格式与提权黑名单。

    Windows 本地组名允许大写与空格（如 ``Remote Desktop Users``），因此
    使用独立字符集并把提权组黑名单比较改为大小写不敏感。
    """
    text = str(name or "").strip()
    if platform == "windows":
        if not WINDOWS_GROUP_NAME_RE.fullmatch(text):
            raise SystemUserError("invalid_parameter", f"Windows 组名非法: {text!r}")
        if text.endswith((".", " ")):
            raise SystemUserError("invalid_parameter", "Windows 组名不能以点号或空格结尾")
        lowered = text.lower()
        if lowered in WINDOWS_PRIVILEGED_GROUPS or lowered in {
            item.lower() for item in policy.privileged_group_names()
        }:
            raise SystemUserError("permission_denied", f"禁止加入提权组: {text}")
        return text
    if not GROUP_NAME_RE.fullmatch(text):
        raise SystemUserError("invalid_parameter", f"组名非法: {text!r}")
    if text in policy.privileged_group_names():
        raise SystemUserError("permission_denied", f"禁止加入提权组: {text}")
    return text


def validate_extra_groups(
    groups: tuple[str, ...],
    policy: GuardPolicy,
    *,
    group_exists: Callable[[str], bool],
    platform: str = "",
) -> tuple[str, ...]:
    """校验附加组全集：格式、提权黑名单、存在性与可选正向白名单。"""
    output: list[str] = []
    for group in groups:
        validated = validate_group_name(group, policy, platform=platform)
        if policy.allowed_extra_groups and validated not in policy.allowed_extra_groups:
            raise SystemUserError("invalid_parameter", f"附加组不在允许列表内: {validated}")
        if not group_exists(validated):
            raise SystemUserError("invalid_parameter", f"附加组不存在: {validated}")
        output.append(validated)
    return tuple(output)


def validate_tags(tags: tuple[str, ...]) -> tuple[str, ...]:
    """校验受控标签集合。

    标签参与生命周期决策（GC/配额/清理），因此只能是注册表枚举或
    ``custom:<name>`` 形式，不接受自由文本。
    """
    output: list[str] = []
    for tag in tags:
        text = str(tag or "").strip()
        if text in {"temp:platform", "temp:job", "service"}:
            output.append(text)
            continue
        if text.startswith("custom:") and GROUP_NAME_RE.fullmatch(text[len("custom:"):]):
            output.append(text)
            continue
        raise SystemUserError("invalid_parameter", f"不支持的标签: {text!r}")
    return tuple(output)


def require_managed(
    username: str,
    *,
    is_managed: Callable[[str], bool],
    action: str,
) -> None:
    """写操作前置条件：目标必须是注册表内的受管用户。

    系统原有用户（``/etc/passwd`` 里存在但不在注册表）只读可见，
    任何写操作一律拒绝——这是「不碰节点原有账户」的唯一防线。
    """
    if not is_managed(username):
        raise SystemUserError(
            "permission_denied",
            f"拒绝{action}非受管用户 {username}：只能管理本系统创建的账户",
        )


def require_protected_uid(uid: int, policy: GuardPolicy) -> None:
    """拒绝对 UID 低于边界的账户做任何写操作。"""
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < policy.reserved_uid_min:
        raise SystemUserError(
            "permission_denied",
            f"拒绝操作 UID 低于 {policy.reserved_uid_min} 的系统账户",
        )


__all__ = [
    "GuardPolicy",
    "require_managed",
    "require_protected_uid",
    "validate_extra_groups",
    "validate_group_name",
    "validate_shell",
    "validate_tags",
    "validate_username",
]
