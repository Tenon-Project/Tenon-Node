"""用户管理的平台命令后端。

三个平台各自的账户/组/进程管理命令集合：

* **Linux**：``useradd``/``usermod``/``userdel``/精确 systemd 任务单元；
* **macOS**：``dscl``（Directory Service 命令行）+ ``killall -U``——写路径
  需要节点以 root 运行（launchd 部署形态），权限不足报
  ``elevated_required``；
* **Windows**：``net user``/``net localgroup``/``taskkill``——需要
  Administrator，缺权限同样报 ``elevated_required``。

``service.py`` 只面向 :class:`PlatformBackend` 的方法名编程，平台差异全部
收敛在本模块。每个后端声明 ``capabilities``，入口守卫据此判定当前平台
到底支持哪些操作，而不是一刀切「不支持」。
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import string
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .contracts import SystemUserError

try:
    import grp
except ImportError:  # pragma: no cover - Windows 无 POSIX 组数据库
    grp = None
try:
    import pwd
except ImportError:  # pragma: no cover - Windows 无 POSIX 账户数据库
    pwd = None

#: 单条命令执行的超时。
_COMMAND_TIMEOUT = 20
#: 杀进程命令的超时。
_KILL_TIMEOUT = 10
#: 「账户不存在」类错误标记（英文 + 中文 Windows 本地化输出）。
_MISSING_ACCOUNT_MARKERS = (
    "does not exist", "not found", "no such user", "unknown user",
    "could not be found", "找不到",
)

#: 后端能力闭集。入口守卫按 ``action in capabilities`` 判定，
#: 不在集合内的动作报 ``unsupported``。
CAPABILITY_SET = frozenset({
    "enumerate",      # 枚举系统用户
    "create",         # 创建账户（含 home）
    "modify",         # shell/组/锁定
    "delete",         # 删除账户
    "kill_user",      # 终止某用户的进程
    "home_chown",     # 受管 home 的 chown/chmod
})


def platform_family() -> str:
    """返回平台族：``linux`` / ``macos`` / ``windows`` / 其他。"""
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform == "win32" or os.name == "nt":
        return "windows"
    return "unknown"


@dataclass(frozen=True)
class CommandOutcome:
    """一条平台命令的执行结果。"""

    ok: bool
    raw: str = ""
    recovery_required: bool = False

    @classmethod
    def failure(cls, raw: str, *, recovery_required: bool = False) -> "CommandOutcome":
        """构造失败结果。"""
        return cls(ok=False, raw=raw[:1024], recovery_required=recovery_required)


class PlatformBackend:
    """平台命令后端基类。"""

    #: 本平台可用的能力集合（``CAPABILITY_SET`` 子集）。
    capabilities: frozenset[str] = frozenset()
    #: 平台是否提供 ``pwd`` 结构的账户信息（Windows 无 UID/GID，不提供）。
    provides_passwd: bool = True

    def available(self, which: Callable[[str], str | None]) -> bool:
        """判定后端命令是否可用（二进制存在性）。"""
        raise NotImplementedError

    def run(self, argv: tuple[str, ...], *, timeout: int = _COMMAND_TIMEOUT) -> CommandOutcome:
        """执行固定 argv 命令（无 shell）。"""
        try:
            completed = subprocess.run(
                list(argv), capture_output=True, text=True, timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return CommandOutcome.failure(str(exc))
        raw = (completed.stderr or completed.stdout or "").strip()
        return CommandOutcome(ok=completed.returncode == 0, raw=raw)

    def group_exists(self, name: str) -> bool:
        """判断组是否存在；无 ``grp`` 的平台返回 False（子类覆写）。"""
        if grp is None:
            return False
        try:
            grp.getgrnam(name)
        except (KeyError, OSError):
            return False
        return True

    # ---- 生命周期 ----

    def create_user(
        self,
        *,
        username: str,
        shell: str,
        comment: str,
        home: str | None,
        create_home: bool,
        system: bool,
        extra_groups: tuple[str, ...],
        uid_min: int = 1000,
    ) -> CommandOutcome:
        """创建账户；``uid_min`` 供需要显式分配 UID 的平台确定下限。"""
        raise NotImplementedError

    def modify_shell(self, username: str, shell: str) -> CommandOutcome:
        """修改登录 shell。"""
        raise NotImplementedError

    def set_groups(self, username: str, groups: tuple[str, ...], *, append: bool) -> CommandOutcome:
        """整体覆写（或追加）附加组。"""
        raise NotImplementedError

    def set_locked(self, username: str, *, locked: bool, restore_shell: str = "") -> CommandOutcome:
        """锁定/解锁账户；``restore_shell`` 供用 shell 表达锁定语义的平台解锁时还原。"""
        raise NotImplementedError

    def delete_user(self, username: str) -> CommandOutcome:
        """删除账户（不删 home——目录由 service 按注册表路径删除）。"""
        raise NotImplementedError

    def harden_home(self, home: Path, username: str, *, group_name: str = "") -> CommandOutcome:
        """收紧受管 home 的 ACL（无 POSIX 权限模型的平台实现）。"""
        raise NotImplementedError

    @staticmethod
    def private_group_name(username: str) -> str:
        """返回账户所用私有组的确定性名称。"""
        return username

    def kill_user_processes(self, username: str) -> None:
        """终止该用户的全部进程（尽力而为）。"""
        raise NotImplementedError

    def account_exists(self, username: str) -> bool:
        """账户是否存在于系统（不等同于注册表）。"""
        raise NotImplementedError

    def missing_account_marker(self, raw: str) -> bool:
        """识别 stderr 中的「账户不存在」类错误（含中文本地化）。"""
        lowered = raw.lower()
        return any(marker in lowered for marker in _MISSING_ACCOUNT_MARKERS)

    def _compensated_failure(
        self, failure: CommandOutcome, cleanup: tuple[CommandOutcome, ...],
    ) -> CommandOutcome:
        """保留原始失败，并在补偿未完成时标记恢复责任。"""
        errors = tuple(result.raw for result in cleanup if not result.ok and not self.missing_account_marker(result.raw))
        if not errors:
            return failure
        return CommandOutcome.failure(
            failure.raw + "\nrollback_failed: " + "; ".join(errors), recovery_required=True,
        )


def _linux_process_uids(proc_root: Path = Path("/proc")) -> set[int]:
    """枚举宿主可见进程的全部 UID，包括容器 PID 命名空间中的进程。"""
    found: set[int] = set()
    try:
        processes = tuple(proc_root.iterdir())
        for process in processes:
            if not process.name.isdigit():
                continue
            try:
                lines = (process / "status").read_text(encoding="utf-8", errors="replace").splitlines()
            except (FileNotFoundError, ProcessLookupError):
                continue
            uid_line = next((line for line in lines if line.startswith("Uid:")), "")
            fields = uid_line.split()[1:]
            if len(fields) != 4:
                if not process.exists():
                    continue
                raise ValueError("missing process UID")
            found.update(int(field) for field in fields)
    except (OSError, ValueError) as exc:
        raise SystemUserError("conflict", "无法完整检查宿主进程 UID，拒绝账户变更") from exc
    return found


def _next_linux_job_uid(uid_min: int) -> int:
    """避开系统用户段、已有 passwd 账户及容器实际使用的 UID。"""
    if pwd is None:
        raise SystemUserError("unsupported", "Linux UID 数据库不可用")
    used = {int(entry.pw_uid) for entry in pwd.getpwall()} | _linux_process_uids()
    for uid in range(max(20000, int(uid_min)), 60000):
        if uid not in used:
            return uid
    raise SystemUserError("conflict", "没有可用的独立任务 UID")


class LinuxBackend(PlatformBackend):
    """useradd 系命令；受管用户所在的生产平台。"""

    capabilities = CAPABILITY_SET

    def available(self, which: Callable[[str], str | None]) -> bool:
        """useradd 存在即认为后端可用。"""
        return which("useradd") is not None

    def create_user(
        self,
        *,
        username: str,
        shell: str,
        comment: str,
        home: str | None,
        create_home: bool,
        system: bool,
        extra_groups: tuple[str, ...],
        uid_min: int = 1000,
    ) -> CommandOutcome:
        """useradd；home 父链由调用方先建好（useradd 不递归）。"""
        argv: list[str] = ["useradd"]
        if system:
            argv.extend(("--system", "--no-create-home", "--uid", str(_next_linux_job_uid(uid_min))))
        else:
            argv.append("--create-home" if create_home else "--no-create-home")
            if home is not None:
                argv.extend(("--home-dir", home))
        argv.extend(("--shell", shell, "--comment", comment[:128]))
        if extra_groups:
            argv.extend(("--groups", ",".join(extra_groups)))
        argv.append(username)
        return self.run(tuple(argv))

    def modify_shell(self, username: str, shell: str) -> CommandOutcome:
        """usermod --shell。"""
        return self.run(("usermod", "--shell", shell, username))

    def set_groups(self, username: str, groups: tuple[str, ...], *, append: bool) -> CommandOutcome:
        """usermod --groups 整体覆写，或 -aG 追加。"""
        if append:
            return self.run(("usermod", "--append", "--groups", ",".join(groups), username))
        return self.run(("usermod", "--groups", ",".join(groups), username))

    def set_locked(self, username: str, *, locked: bool, restore_shell: str = "") -> CommandOutcome:
        """usermod --lock / --unlock（Linux 锁定不改 shell）。"""
        del restore_shell
        return self.run(("usermod", "--lock" if locked else "--unlock", username))

    @staticmethod
    def _account_uid_in_use(username: str) -> bool:
        if pwd is None:
            raise SystemUserError("unsupported", "Linux UID 数据库不可用")
        try:
            uid = int(pwd.getpwnam(username).pw_uid)
        except KeyError:
            return False
        return uid in _linux_process_uids()

    def delete_user(self, username: str) -> CommandOutcome:
        """存在相同 UID 的进程时拒绝删除；绝不强制删除或发送全 UID 信号。"""
        if self._account_uid_in_use(username):
            return CommandOutcome.failure("账户 UID 仍被进程使用，拒绝删除")
        return self.run(("userdel", username), timeout=10)

    def kill_user_processes(self, username: str) -> None:
        """Linux 无法用数字 UID 证明进程归属；通用账户清理安全拒绝。"""
        if self._account_uid_in_use(username):
            raise SystemUserError("conflict", "账户 UID 仍被进程使用，不能按 UID 终止")

    def kill_owned_job_processes(self, username: str, *, owner_plugin_id: str, workload_id: str) -> None:
        """仅停止当前已登记任务派生、且 service 用户与 cgroup 均匹配的单元。"""
        expected = "sm-work-" + hashlib.sha256(workload_id.encode("utf-8")).hexdigest()[:12]
        if username != expected or not owner_plugin_id or not workload_id:
            raise SystemUserError("permission_denied", "任务账户与工作负载不匹配")
        key = hashlib.sha256(f"{owner_plugin_id}:{workload_id}".encode("utf-8")).hexdigest()[:24]
        prefix = f"sm-workload-{key}-"
        pattern = re.compile(re.escape(prefix) + r"[a-f0-9]{12}\.service")
        listed = self.run(("systemctl", "list-units", "--all", "--type=service", "--no-legend", "--plain", "--", prefix + "*.service"), timeout=_KILL_TIMEOUT)
        if not listed.ok:
            raise SystemUserError("operation_failed", "无法检查受管任务单元，拒绝按 UID 清理")
        for line in listed.raw.splitlines():
            fields = line.split()
            if not fields or not pattern.fullmatch(fields[0]):
                continue
            unit = fields[0]
            shown = self.run(("systemctl", "show", "--property=Id", "--property=User", "--property=ControlGroup", "--property=ActiveState", "--property=LoadState", "--", unit), timeout=_KILL_TIMEOUT)
            if not shown.ok:
                if "not found" in shown.raw.lower() or "not loaded" in shown.raw.lower():
                    continue
                raise SystemUserError("operation_failed", "无法核验任务单元归属")
            info = dict(row.split("=", 1) for row in shown.raw.splitlines() if "=" in row)
            if info.get("LoadState") == "not-found" or (
                info.get("ActiveState") in {"inactive", "failed"} and not info.get("ControlGroup")
            ):
                continue
            if info.get("Id") != unit or info.get("User") != username or info.get("ControlGroup") != f"/system.slice/{unit}":
                raise SystemUserError("permission_denied", "任务单元用户或 cgroup 与登记归属不匹配")
            stopped = self.run(("systemctl", "stop", "--", unit), timeout=_KILL_TIMEOUT)
            if not stopped.ok and "not loaded" not in stopped.raw.lower() and "not found" not in stopped.raw.lower():
                raise SystemUserError("operation_failed", "终止受管任务单元失败")

    def account_exists(self, username: str) -> bool:
        """id 命令探测（与既有隔离契约一致）。"""
        result = shutil.which("id")
        if result is None:
            if pwd is None:
                return False
            try:
                pwd.getpwnam(username)
            except (KeyError, OSError):
                return False
            return True
        probe = subprocess.run(
            [result, username], capture_output=True, text=True, timeout=5,
        )
        return probe.returncode == 0


class MacOSBackend(PlatformBackend):
    """dscl / dseditgroup / killall 后端；写路径需节点以 root 运行。

    macOS 的本地账户记录由 OpenDirectory 管理，``dscl`` 的 ``-create``
    按「记录路径 + 属性键」写入。创建时显式写入 UserShell、UniqueID、
    独立 PrimaryGroupID 与 NFSHomeDirectory，并追加 ``IsHidden 1``
    让服务账户不出现在登录窗口（该键属于 OpenDirectory 账户 schema，
    ``dscl`` man page 未枚举键名）。

    锁定语义：账户由工作负载直接 ``setuid`` 使用而不经过登录认证，
    macOS 没有与 Linux ``usermod -L`` 完全等价的本地命令，因此锁定 =
    把 UserShell 换成 ``/usr/bin/false``，解锁时还原注册表记录的 shell
    （不能硬编码 /bin/bash，否则会覆盖管理员配置的 zsh/nologin）。
    """

    capabilities = CAPABILITY_SET - {"set_locked"} | {"lock_via_shell"}

    def available(self, which: Callable[[str], str | None]) -> bool:
        """dscl 存在即认为后端可用。"""
        return which("dscl") is not None

    def _classify(self, outcome: CommandOutcome) -> CommandOutcome:
        """把 dscl 的权限错误标准化为 ``elevated_required``。"""
        if not outcome.ok and "eDSPermissionError" in outcome.raw:
            return CommandOutcome.failure("elevated_required: " + outcome.raw)
        return outcome

    def run(self, argv: tuple[str, ...], *, timeout: int = _COMMAND_TIMEOUT) -> CommandOutcome:
        """dscl 写路径需要 root；权限不足转 ``elevated_required``。"""
        return self._classify(super().run(argv, timeout=timeout))

    def create_user(
        self,
        *,
        username: str,
        shell: str,
        comment: str,
        home: str | None,
        create_home: bool,
        system: bool,
        extra_groups: tuple[str, ...],
        uid_min: int = 1000,
    ) -> CommandOutcome:
        """dscl 建记录 + 生成 UniqueID/PrimaryGroupID + 建目录。

        ``uid_min`` 来自节点保护策略（默认 1000）：macOS 原生账户从 501
        起，但受管账户必须分配在保护阈值之上，否则建号后会被自身的
        ``require_protected_uid`` 永久拒绝修改/删除/GC。
        """
        uid = self._next_uid(uid_min)
        if uid is None:
            return CommandOutcome.failure("无法分配 UniqueID")
        group_existed = self.group_exists(username)
        group = self.ensure_private_group(username, minimum=uid_min)
        if not group.ok:
            return group
        steps = (
            ("dscl", ".", "-create", f"/Users/{username}", "RealName", comment[:128]),
            ("dscl", ".", "-create", f"/Users/{username}", "UserShell", shell),
            ("dscl", ".", "-create", f"/Users/{username}", "UniqueID", str(uid)),
            ("dscl", ".", "-create", f"/Users/{username}", "PrimaryGroupID", group.raw),
            ("dscl", ".", "-create", f"/Users/{username}", "NFSHomeDirectory", home or f"/Users/{username}"),
        )
        for argv in steps:
            outcome = self.run(argv)
            if not outcome.ok:
                return self._rollback_creation(username, outcome, group_created=not group_existed)
        # IsHidden 只影响登录窗口展示；即使旧系统不认该键也不应让建号失败。
        self.run(("dscl", ".", "-create", f"/Users/{username}", "IsHidden", "1"))
        joined: list[str] = []
        for group in extra_groups:
            joined.append(group)
            outcome = self.run(("dseditgroup", "-o", "edit", "-a", username, "-t", "user", group))
            if not outcome.ok:
                return self._rollback_creation(username, outcome, group_created=not group_existed, extra_groups=tuple(joined))
        if create_home and home is not None:
            home_created = not (Path(home).exists() or Path(home).is_symlink())
            outcome = self.run(("/bin/mkdir", "-p", home))
            if not outcome.ok:
                return self._rollback_creation(username, outcome, group_created=not group_existed, extra_groups=tuple(joined), home=home if home_created else None)
            outcome = self.run(("/usr/sbin/chown", f"{username}:{username}", home))
            if not outcome.ok:
                return self._rollback_creation(username, outcome, group_created=not group_existed, extra_groups=tuple(joined), home=home if home_created else None)
        return CommandOutcome(ok=True)

    def _rollback_creation(
        self, username: str, failure: CommandOutcome, *, group_created: bool,
        extra_groups: tuple[str, ...] = (), home: str | None = None,
    ) -> CommandOutcome:
        """仅撤销本次新建的账户、组和空目录，保留不完整补偿的证据。"""
        cleanup = [self.run(("dseditgroup", "-o", "edit", "-d", username, "-t", "user", group)) for group in extra_groups]
        deleted = self.run(("dscl", ".", "-delete", f"/Users/{username}"))
        cleanup.append(deleted)
        if deleted.ok or self.missing_account_marker(deleted.raw):
            if group_created:
                cleanup.append(self.run(("dscl", ".", "-delete", f"/Groups/{username}")))
            if home is not None:
                cleanup.append(self.run(("/bin/rmdir", home)))
        return self._compensated_failure(failure, tuple(cleanup))

    def ensure_private_group(self, username: str, *, minimum: int = 1000) -> CommandOutcome:
        """创建与账户同名的独立组并返回其 GID。"""
        try:
            entry = grp.getgrnam(username) if grp is not None else None
        except (KeyError, OSError):
            entry = None
        if entry is not None:
            return CommandOutcome(ok=True, raw=str(entry.gr_gid))
        outcome = self.run(("dscl", ".", "-list", "/Groups", "PrimaryGroupID"))
        if not outcome.ok:
            return outcome
        used = {int(parts[-1]) for line in outcome.raw.splitlines() if len(parts := line.split()) >= 2 and parts[-1].isdigit()}
        gid = max(1000, minimum)
        while gid in used and gid < 65535:
            gid += 1
        if gid >= 65535:
            return CommandOutcome.failure("无法分配私有组 GID")
        for argv in (
            ("dscl", ".", "-create", f"/Groups/{username}", "PrimaryGroupID", str(gid)),
            ("dscl", ".", "-create", f"/Groups/{username}", "GroupMembership", username),
        ):
            outcome = self.run(argv)
            if not outcome.ok:
                cleanup = self.run(("dscl", ".", "-delete", f"/Groups/{username}"))
                return self._compensated_failure(outcome, (cleanup,))
        return CommandOutcome(ok=True, raw=str(gid))

    def missing_account_marker(self, raw: str) -> bool:
        """识别 OpenDirectory 的记录或路径缺失错误。"""
        return super().missing_account_marker(raw) or any(
            marker in raw.lower() for marker in ("edsrecordnotfound", "edsunknownnodename", "no such file or directory")
        )

    def modify_shell(self, username: str, shell: str) -> CommandOutcome:
        """dscl 改 UserShell。"""
        return self.run(("dscl", ".", "-create", f"/Users/{username}", "UserShell", shell))

    def set_groups(self, username: str, groups: tuple[str, ...], *, append: bool) -> CommandOutcome:
        """dseditgroup 逐组编辑（macOS 无整体覆写语义；append 与覆写都用增量）。"""
        for group in groups:
            outcome = self.run(("dseditgroup", "-o", "edit", "-a", username, "-t", "user", group))
            if not outcome.ok:
                return outcome
        return CommandOutcome(ok=True)

    def set_locked(self, username: str, *, locked: bool, restore_shell: str = "") -> CommandOutcome:
        """用 UserShell↔/usr/bin/false 表达锁定；解锁还原调用方给的 shell。"""
        if locked:
            return self.run(("dscl", ".", "-create", f"/Users/{username}", "UserShell", "/usr/bin/false"))
        target = restore_shell or "/bin/bash"
        return self.run(("dscl", ".", "-create", f"/Users/{username}", "UserShell", target))

    def delete_user(self, username: str) -> CommandOutcome:
        """dscl 删除记录。"""
        outcome = self.run(("dscl", ".", "-delete", f"/Users/{username}"), timeout=10)
        if outcome.ok or self.missing_account_marker(outcome.raw):
            group = self.run(("dscl", ".", "-delete", f"/Groups/{username}"), timeout=10)
            if not group.ok and not self.missing_account_marker(group.raw):
                return group
        return outcome

    def kill_user_processes(self, username: str) -> None:
        """killall -u（尽力而为）。"""
        killall = shutil.which("killall")
        if killall is None:
            return
        try:
            subprocess.run(
                [killall, "-u", username], capture_output=True, text=True, timeout=_KILL_TIMEOUT,
            )
        except (OSError, subprocess.SubprocessError):
            return

    def account_exists(self, username: str) -> bool:
        """dscl read 探测。"""
        if pwd is None:
            return False
        try:
            pwd.getpwnam(username)
        except (KeyError, OSError):
            return False
        return True

    def _next_uid(self, minimum: int = 1000) -> int | None:
        """从 ``max(501, minimum)`` 起取第一个空闲 UniqueID。

        macOS 原生账户从 501 起，但受管账户必须落在节点保护阈值之上，
        否则会被 ``require_protected_uid`` 拒绝后续所有写操作。
        """
        outcome = self.run(("dscl", ".", "-list", "/Users", "UniqueID"))
        if not outcome.ok:
            return None
        used: set[int] = set()
        for line in outcome.raw.splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[1].isdigit():
                used.add(int(fields[1]))
        candidate = max(501, minimum)
        while candidate < 65535:
            if candidate not in used:
                return candidate
            candidate += 1
        return None


def _generate_windows_password() -> str:
    """生成满足 Windows 复杂度策略的一次性口令。

    ``net user <name> /add`` 的语法要求密码位置参数（``{<Password> | *}``），
    省略会进入交互式提示。口令生成后不保存：账户只用于进程隔离，
    不需要任何登录凭据。
    """
    symbols = "-_.!@#"
    alphabet = string.ascii_letters + string.digits + symbols
    core = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice(symbols),
    ]
    core.extend(secrets.choice(alphabet) for _ in range(20))
    generator = secrets.SystemRandom()
    generator.shuffle(core)
    return "".join(core)


class WindowsBackend(PlatformBackend):
    """net user / net localgroup / taskkill；需要 Administrator。"""

    capabilities = CAPABILITY_SET - {"enumerate"}
    provides_passwd = False

    @staticmethod
    def private_group_name(username: str) -> str:
        """为共享 SAM 命名空间派生与账户不同名的私有组。"""
        return "smu-g-" + hashlib.sha256(username.encode("utf-8")).hexdigest()[:12]

    def available(self, which: Callable[[str], str | None]) -> bool:
        """net 存在即认为后端可用。"""
        return which("net") is not None

    def group_exists(self, name: str) -> bool:
        """``net localgroup <name>`` 查询（存在返回 0，不存在报 error 2）。"""
        return self.run(("net", "localgroup", name)).ok

    def _classify(self, outcome: CommandOutcome) -> CommandOutcome:
        """把 net 的权限错误标准化为 ``elevated_required``。"""
        if not outcome.ok and (
            "system error 5" in outcome.raw.lower()
            or "access is denied" in outcome.raw.lower()
        ):
            return CommandOutcome.failure("elevated_required: " + outcome.raw)
        return outcome

    def run(self, argv: tuple[str, ...], *, timeout: int = _COMMAND_TIMEOUT) -> CommandOutcome:
        """net 命令需要 Administrator；System error 5 转 elevated_required。"""
        return self._classify(super().run(argv, timeout=timeout))

    def create_user(
        self,
        *,
        username: str,
        shell: str,
        comment: str,
        home: str | None,
        create_home: bool,
        system: bool,
        extra_groups: tuple[str, ...],
        uid_min: int = 1000,
    ) -> CommandOutcome:
        """net user /add + localgroup + 建目录。

        Windows 账户没有「是否建 home/系统账户」概念；``shell`` 不落
        FullName（那是显示名），账户备注写进 ``/comment:``（上限 48 字符），
        home 目录先建好再作为 ``/homedir:`` 注册（Microsoft Learn 要求该
        路径必须已存在）。``net user`` 的 ``/add`` 语法要求密码位置参数，
        这里生成一次性随机口令，账户本身只用于进程隔离。
        """
        del uid_min
        private_group = self.private_group_name(username)
        if self.group_exists(private_group):
            return CommandOutcome.failure("私有组已存在，拒绝接管")
        home_created = home is not None and not (Path(home).exists() or Path(home).is_symlink())
        if home is not None:
            try:
                Path(home).mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                return CommandOutcome.failure(str(exc))
        argv = [
            "net", "user", username, _generate_windows_password(), "/add",
            "/passwordreq:yes", "/comment:" + comment[:48],
        ]
        if home is not None:
            argv.append("/homedir:" + home)
        outcome = self.run(tuple(argv))
        if not outcome.ok:
            return self._rollback_creation(username, outcome, user_created=False, group_created=False, home=home if home_created else None)
        outcome = self.run(("net", "localgroup", private_group, "/add"))
        if not outcome.ok:
            return self._rollback_creation(username, outcome, user_created=True, group_created=False, home=home if home_created else None)
        for group in (private_group, *extra_groups):
            outcome = self.run(("net", "localgroup", group, username, "/add"))
            if not outcome.ok:
                return self._rollback_creation(username, outcome, user_created=True, group_created=True, home=home if home_created else None)
        return CommandOutcome(ok=True)

    def _rollback_creation(
        self, username: str, failure: CommandOutcome, *, user_created: bool,
        group_created: bool, home: str | None,
    ) -> CommandOutcome:
        """撤销本次 Windows 建号副作用，绝不递归删除现有目录。"""
        cleanup: list[CommandOutcome] = []
        deleted = self.run(("net", "user", username, "/delete")) if user_created else CommandOutcome(ok=True)
        cleanup.append(deleted)
        if deleted.ok or self.missing_account_marker(deleted.raw):
            if group_created:
                cleanup.append(self.run(("net", "localgroup", self.private_group_name(username), "/delete")))
            if home is not None:
                try:
                    Path(home).rmdir()
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    cleanup.append(CommandOutcome.failure(str(exc)))
        return self._compensated_failure(failure, tuple(cleanup))

    def modify_shell(self, username: str, shell: str) -> CommandOutcome:
        """Windows 无登录 shell 概念；把 shell 意图写进 /usercomment: 便于审计。"""
        return self.run(("net", "user", username, "/usercomment:shell=" + shell[:40]))

    def set_groups(self, username: str, groups: tuple[str, ...], *, append: bool) -> CommandOutcome:
        """localgroup 增量加入（Windows 无整体覆写语义）。"""
        del append
        for group in groups:
            outcome = self.run(("net", "localgroup", group, username, "/add"))
            if not outcome.ok and not re.search(r"(?:error|错误)\s*1378\b", outcome.raw, re.IGNORECASE):
                return outcome
        return CommandOutcome(ok=True)

    def set_locked(self, username: str, *, locked: bool, restore_shell: str = "") -> CommandOutcome:
        """net user /active:no|yes。"""
        del restore_shell
        return self.run(("net", "user", username, "/active:" + ("no" if locked else "yes")))

    def delete_user(self, username: str, *, group_name: str = "") -> CommandOutcome:
        """删除账户，并仅清理调用方确认归属的私有组。"""
        if group_name and group_name != self.private_group_name(username):
            return CommandOutcome.failure("私有组与账户不匹配")
        outcome = self.run(("net", "user", username, "/delete"), timeout=10)
        if group_name and (outcome.ok or self.missing_account_marker(outcome.raw)):
            group = self.run(("net", "localgroup", group_name, "/delete"), timeout=10)
            if not group.ok and not self.missing_account_marker(group.raw):
                return self._compensated_failure(outcome if not outcome.ok else CommandOutcome.failure("私有组清理失败"), (group,))
        return outcome

    def harden_home(self, home: Path, username: str, *, group_name: str = "") -> CommandOutcome:
        """用 icacls 切断继承，仅授权账户本人 + Administrators + SYSTEM。

        等价于 POSIX 侧的 0700：其他标准用户不得读取该 home（训练缓存与
        凭据）。Administrators/SYSTEM 保留权限是节点进程管理与 GC 删除
        目录所必需。
        """
        if group_name and group_name != self.private_group_name(username):
            return CommandOutcome.failure("私有组与账户不匹配")
        grants = ("/grant:r", f"{group_name}:(OI)(CI)M") if group_name else ()
        return self.run((
            "icacls", str(home), "/inheritance:r",
            "/grant:r", f"{username}:(OI)(CI)F",
            *grants,
            "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
            "/grant:r", "*S-1-5-18:(OI)(CI)F",
        ))

    def missing_account_marker(self, raw: str) -> bool:
        """识别 Windows 账户和本地组不存在的本地化错误。"""
        return super().missing_account_marker(raw) or "不存在" in raw

    def kill_user_processes(self, username: str) -> None:
        """taskkill /FI 按 USERNAME 过滤（尽力而为）。"""
        taskkill = shutil.which("taskkill")
        if taskkill is None:
            return
        try:
            subprocess.run(
                [taskkill, "/F", "/FI", f"USERNAME eq {username}"],
                capture_output=True, text=True, timeout=_KILL_TIMEOUT,
            )
        except (OSError, subprocess.SubprocessError):
            return

    def account_exists(self, username: str) -> bool:
        """``net user <name>`` 探测；无法判定时抛 ``elevated_required``。"""
        outcome = self.run(("net", "user", username))
        if outcome.ok:
            return True
        if outcome.raw.startswith("elevated_required"):
            raise SystemUserError(
                "elevated_required", "无法查询 Windows 账户: 需要 Administrator 权限",
                raw_summary=outcome.raw,
            )
        return not (
            "error 2" in outcome.raw.lower()
            or self.missing_account_marker(outcome.raw)
        )


#: 平台族到后端的映射；unknown 平台没有后端（入口守卫拦截）。
_BACKENDS: dict[str, PlatformBackend] = {
    "linux": LinuxBackend(),
    "macos": MacOSBackend(),
    "windows": WindowsBackend(),
}


def backend_for_platform(family: str | None = None) -> PlatformBackend | None:
    """返回当前平台的后端；未知平台返回 ``None``。"""
    return _BACKENDS.get(family or platform_family())


def require_backend(action: str) -> PlatformBackend:
    """入口守卫：返回当前平台后端；不可用/不支持时抛标准化错误。

    与旧 ``require_posix`` 的区别：macOS/Windows 不再一刀切 unsupported，
    而是返回对应后端；真正不支持的平台（unknown）才报 ``unsupported``。
    """
    family = platform_family()
    backend = _BACKENDS.get(family)
    if backend is None:
        raise SystemUserError("unsupported", f"当前平台不支持系统用户管理（{family}/{action}）")
    return backend


__all__ = [
    "CAPABILITY_SET",
    "CommandOutcome",
    "LinuxBackend",
    "MacOSBackend",
    "PlatformBackend",
    "WindowsBackend",
    "backend_for_platform",
    "platform_family",
    "require_backend",
]
