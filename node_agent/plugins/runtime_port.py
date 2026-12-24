"""节点插件通用受控工作区、制品与进程运行时 Port。"""
from __future__ import annotations

import logging

import asyncio
import base64
import contextlib
import copy
import errno
import hashlib
import json
import os
import re
import shutil
import stat as stat_module
import tarfile
import signal as signal_module
import sys
import time
import tempfile
import zipfile
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

import aiohttp

from node_agent.protocol.actions import get_all_actions
from node_agent.plugins.device_runtime import (
    AccountResolver,
    DeviceAccessManager,
    PrivilegedRunner,
    enumerate_host_devices,
)
from node_agent.plugins.power_runtime import SystemPowerController
from node_agent.plugins.native_process import LaunchRequest, READY_PREFIX
from node_agent.plugins.runtime_capabilities import validate_runtime_capabilities
from node_agent.plugins.runtime_contracts import DeviceEnumerationResult
from node_agent.plugins.service_runtime import (
    ManagedServiceSupervisor,
    VerifiedArtifactLedger,
)
from node_agent.services.system_users import (
    ServiceConfig,
    SystemUserError,
    SystemUserService,
)
from node_agent.services.system_users.volumes import BoundedVolumeManager
from node_agent.security.network_policy import validate_trusted_download_url
from node_agent.security.tls import build_artifact_ssl_context
from utils.security import SecurityError, validate_sha256


_OWNER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_RESOURCE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SCOPES = frozenset({"workload", "cache", "retained"})


def _os_replace(source: Path, destination: Path) -> None:
    """``os.replace`` 的路径包装（类型收紧 + 统一入口便于测试打桩）。"""
    os.replace(source, destination)

_CRITICAL_RUNTIME_PERMISSIONS = frozenset({
    "runtime.device.access",
    "runtime.service",
    "runtime.system.power",
    "runtime.user.managed",
})


def _resolve_data_root(config_getter: Callable[[], dict[str, object]] | None) -> Path:
    """解析插件数据根目录：``plugin_runtime.data_root`` 优先，否则用默认值。

    必须是绝对路径：相对路径会被解析到进程工作目录，而节点不同启动方式
    （systemd / 手动 / 容器）工作目录不同，会让同一节点的数据落到不同位置。
    """
    default = Path.cwd().joinpath("data", "plugin_runtime")
    if config_getter is None:
        return default
    try:
        config = config_getter() or {}
    except Exception:  # noqa: BLE001 - 配置不可读时退回默认根
        return default
    runtime = config.get("plugin_runtime") if isinstance(config, dict) else None
    configured = ""
    if isinstance(runtime, dict):
        configured = str(runtime.get("data_root") or "").strip()
    if not configured:
        return default
    path = Path(configured)
    if not path.is_absolute():
        return default
    if ".." in path.parts:
        return default
    return path
_DOWNLOAD_CHUNK_BYTES = 1024 * 1024
# 制品下载的连接/读取停滞阈值（秒）。aiohttp 默认 total=300s 会把
# GB 级制品在低速链路上的正常下载误判成失败并抛空消息 TimeoutError，
# 上层只能看到「宿主能力调用失败」；这里取消总时长限制，仅保留建连与
# 单次读取停滞探测。
_DOWNLOAD_SOCK_CONNECT_SECONDS = 30
_DOWNLOAD_SOCK_READ_SECONDS = 120
# 默认下载上限与 Panel 侧制品契约对齐（plugin_sdk PLUGIN_TEMP_DOWNLOAD_MAX_BYTES
# = 4 GiB）：低于制品上限会导致 Panel 合法签发的 2–4 GiB 大制品在 Node 侧
# 被拒绝下载。
_DEFAULT_MAX_DOWNLOAD_BYTES = 4 * 1024 * 1024 * 1024
_MAX_TEXT_BYTES = 1024 * 1024
_ALLOWED_TEXT_MODES = frozenset({0o600, 0o640, 0o644})
_OUTPUT_CHUNK_BYTES = 8 * 1024
# run_process 失败时随返回值回传的 stderr 尾部长度（解码后字符数）：
# 全文已经 output 动作旁路回传，这里只保留尾部摘要供错误串直接携带，
# 让上层失败原因可定位（如 pip 缺包行）而非只有退出码。
_PROCESS_STDERR_TAIL_BYTES = 4096
_ALLOWED_SIGNALS = frozenset({"TERM", "KILL", "PAUSE", "RESUME"})
_TERMINATE_GRACE_SECONDS = 2
# 进程资源采样的最小间隔：宿主每次 probe 都会读取一次 /proc，过密的探测
# 会把统计噪声当成真实波动，也会放大节点开销。
_RESOURCE_SAMPLE_MIN_INTERVAL_SECONDS = 1.0


@dataclass(frozen=True)
class _TrackedProcess:
    """由当前插件运行时拥有的后台进程。"""

    workload_id: str
    process: asyncio.subprocess.Process
    monitor_task: asyncio.Task[None]
    native: bool = False
    systemd_unit: str = ""


@dataclass(frozen=True)
class _TerminalProcess:
    workload_id: str
    exit_code: int | None
    finished_at: float | None
    status: str


class NodePluginRuntimePort:
    """为单个节点插件提供 owner 隔离的通用运行时能力。"""

    def __init__(
        self,
        *,
        plugin_id: str,
        websocket: object,
        config_getter: Callable[[], dict[str, object]] | None,
        permissions: Sequence[str],
        capabilities: Sequence[str],
        root: Path | None = None,
        session: aiohttp.ClientSession | None = None,
        write_gate: Callable[[], None] | None = None,
        dev_root: Path = Path("/dev"),
        sysfs_root: Path = Path("/sys"),
        udev_rules_dir: Path = Path("/etc/udev/rules.d"),
        platform_name: str | None = None,
        privileged_runner: PrivilegedRunner | None = None,
        account_resolver: AccountResolver | None = None,
        euid_getter: Callable[[], int] | None = None,
        process_identity_reader: Callable[[int], int | None] | None = None,
        pid_alive_checker: Callable[[int], bool] | None = None,
        power_executor: Callable[[str], object] | None = None,
        wol_sender: Callable[[bytes, str, int], object] | None = None,
        wol_socket_factory: Callable[[], object] | None = None,
    ) -> None:
        """初始化插件运行时，并锁定 owner 根目录。"""
        owner = str(plugin_id or "").strip()
        if not _OWNER_RE.fullmatch(owner) or owner in {".", ".."} or ".." in owner:
            raise ValueError(f"非法节点插件 ID: {plugin_id!r}")
        base_root = (root or _resolve_data_root(config_getter)).resolve()
        from node_agent.services.system_users.backends import platform_family

        BoundedVolumeManager(base_root, platform_family()).restore_all()
        self._plugin_id = owner
        self._websocket = websocket
        self._config_getter = config_getter
        self._permissions = frozenset(str(item) for item in permissions)
        self._capabilities = frozenset(validate_runtime_capabilities(
            tuple(str(item) for item in capabilities),
            tuple(self._permissions),
        ))
        self._root = base_root.joinpath(owner).resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        # 宿主进程以 root 创建目录，插件子进程随后降权到沙箱用户运行。
        # 若不把目录交给沙箱用户，子进程连 venv 都创建不了（实测以 nobody
        # 运行时 python -m venv 报 EPERM，导致 pip 缺失、依赖安装必然失败）。
        self._chown_to_sandbox(self._root)
        self._host_state_dir = base_root.joinpath(".host_state", owner).resolve()
        self._dev_root = dev_root
        self._sysfs_root = sysfs_root
        self._platform_name = platform_name
        self._session = session
        # 数据目录切换期间由宿主注入闸门，写入前统一拒绝，避免迁移途中
        # 还有数据写进旧根导致"切根完成"结论失真。
        self._write_gate = write_gate
        #: 当前调用栈是否已持有写入租约（长耗时路径持锁期间避免重入）。
        self._holding_lease = False
        self._processes: dict[int, _TrackedProcess] = {}
        self._terminal_processes: dict[int, _TerminalProcess] = {}
        # 进程 CPU 差分基准：pid -> (累计 CPU 秒, 单调时钟时刻)，仅用于本地计算。
        self._process_cpu_samples: dict[int, tuple[float, float]] = {}
        self._artifact_ledger = VerifiedArtifactLedger(
            owner_root=self._root,
            host_state_dir=self._host_state_dir,
        )
        self._device_access = DeviceAccessManager(
            plugin_id=owner,
            host_state_dir=self._host_state_dir,
            config_getter=config_getter,
            dev_root=dev_root,
            sysfs_root=sysfs_root,
            udev_rules_dir=udev_rules_dir,
            platform_name=platform_name,
            euid_getter=euid_getter,
            privileged_runner=privileged_runner,
            account_resolver=account_resolver,
        )
        self._service_supervisor = ManagedServiceSupervisor(
            plugin_id=owner,
            owner_root=self._root,
            host_state_dir=self._host_state_dir,
            artifact_ledger=self._artifact_ledger,
            config_getter=config_getter,
            websocket=websocket,
            euid_getter=euid_getter,
            process_identity_reader=process_identity_reader,
            pid_alive_checker=pid_alive_checker,
        )
        self._power_controller = SystemPowerController(
            plugin_id=owner,
            host_state_dir=self._host_state_dir,
            config_getter=config_getter,
            power_executor=power_executor,
            wol_sender=wol_sender,
            wol_socket_factory=wol_socket_factory,
        )
        #: 系统用户服务惰性构建：只有真正调用临时用户方法时才读配置与建表。
        self._system_user_service: SystemUserService | None = None

    def active_workload_ids(self) -> tuple[str, ...]:
        """当前由本插件占用、仍在运行的工作负载 ID。

        供存储回收判定使用：被判为"仍在运行"的目录绝不能被 TTL 清理。
        已退出但尚未回收的进程不计入，否则退出后的工作区永远无法清理。
        """
        active: list[str] = []
        for tracked in self._processes.values():
            process = tracked.process
            if process.returncode is None:
                active.append(tracked.workload_id)
        active.extend(self._service_supervisor.active_workload_ids())
        return tuple(dict.fromkeys(active))

    def reload_data_root(self, new_root: Path) -> None:
        """刷新 owner 根目录，使后续写入落到指定根。

        参数语义是**插件 owner 根**（``<data_root>/<plugin_id>``），不是
        data_root——``self._root`` 本身就是 owner 根，再拼一次 plugin_id
        会得到 ``<data_root>/<plugin_id>/<plugin_id>``，所有写入路径整体
        多一层，且与迁移前的历史数据不连续。

        只更新路径绑定，不中断已在该目录上运行的工作负载：进程句柄指向旧的
        inode，强行切换会让它们的相对路径解析失败。
        """
        target = Path(new_root).resolve()
        if target == self._root:
            return
        target.mkdir(parents=True, exist_ok=True)
        self._chown_to_sandbox(target)
        self._root = target
        self._system_user_service = None
        self._host_state_dir = target.parent.joinpath(".host_state", self._plugin_id).resolve()
        self._artifact_ledger.update_roots(owner_root=target, host_state_dir=self._host_state_dir)
        self._device_access.update_host_state_dir(self._host_state_dir)
        self._service_supervisor.update_roots(owner_root=target, host_state_dir=self._host_state_dir)
        self._power_controller.update_host_state_dir(self._host_state_dir)

    def data_root_of(self) -> Path:
        """当前 owner 根的父目录，即 data_root。"""
        return self._root.parent

    def owner_root(self) -> Path:
        """当前 owner 根（``<data_root>/<plugin_id>``）。

        ``reload_data_root`` 的入参就是它；回滚与重载都必须存/传这一层，
        传 ``data_root_of()`` 会让根整体少一层目录。
        """
        return self._root

    def owner_id(self) -> str:
        """当前运行时的插件 owner 标识。"""
        return self._plugin_id

    def _write_allowed(self) -> None:
        """写入前的统一准入检查。

        **不依赖 ``write_gate`` 是否注入**：``write_gate`` 只是宿主提供的
        额外回调，租约才是真正的跨进程准入。任何落盘前都必须过这一关，
        否则"某处忘了注入回调"就等于该路径完全没有保护。

        已经持有租约的调用方（长耗时写路径）应改调 ``_write_notified``，
        否则会重复拿锁——Windows 上 ``msvcrt`` 只有排他锁，重入即自锁。
        """
        if not self._holding_lease:
            lease = self._write_lease()
            lease.acquire()
            lease.release()
        self._write_notified()

    def _write_notified(self) -> None:
        """只执行宿主回调（调用方已持有租约）。"""
        if self._write_gate is not None:
            self._write_gate()

    def _refuse_if_being_reclaimed(self, scope: str, resource_id: str) -> None:
        """目标资源目录已被 GC 圈定为待删时拒绝写入。

        共享租约只挡"切根"，不挡"回收这个目录"：GC 与写入方可以同时持有
        共享租约，GC 计量期间的真实写入会被随后的 ``rmtree`` 一起删掉
        （审查者实测：写入成功、读回成功，然后目录消失）。

        **只检查一次是不够的**：检查通过后、落盘完成前，回收方完全可能抢占
        并开始计量，再把刚写好的文件删掉（Codex 第 34 轮 34-E1 的可控复现）。
        因此写入方还要在目录里留一个 ``.writing`` 标记并保持到落盘结束，
        回收方在删除前复核它——双方各留痕、互相复核才构成真正互斥。

        用法：``with self._resource_write_guard(scope, id): ...落盘...``。

        Args:
            scope: 资源 scope（``workload`` / ``cache`` / ``retained``）。
            resource_id: 资源标识（目录名）。
        """
        try:
            from node_agent.services.system_storage.contracts import StorageError
            from node_agent.services.system_storage.data_root import RECLAIM_MARKER_NAME
        except ImportError:  # pragma: no cover - 旧部署兜底
            return
        # ``self._root`` 已经是 ``<data_root>/<owner>``，不能再拼 owner。
        resource_root = self._root / scope / resource_id
        if (resource_root / RECLAIM_MARKER_NAME).exists():
            raise StorageError(
                "RESOURCE_BEING_RECLAIMED",
                f"资源目录正在被回收，暂时不能写入: {scope}/{resource_id}",
            )

    @contextlib.contextmanager
    def _resource_write_guard(
        self, scope: str, resource_id: str, *, require_existing: bool = False,
    ) -> Iterator[None]:
        """在整个落盘期间持有资源级写标记，与 GC 真正互斥。

        进入时先拒绝已被回收的目录，再原子创建 ``.writing``；退出时删除。
        回收方在抢占后与删除前都会复核 ``.writing``，因此"检查通过后 GC 才
        抢占"这个窗口也被覆盖。

        创建失败（目录不可写、标记已存在）按"不能安全写入"处理——宁可拒绝，
        也不要在没有互斥保护的情况下落盘。

        Args:
            scope: 资源 scope。
            resource_id: 资源标识。
            require_existing: 为 True 时资源目录必须已存在；不存在则抛
                ``RESOURCE_NOT_FOUND`` 而不是把它创建出来。移动的**源侧**
                必须用这个模式：否则 guard 会把缺失的源"造出来"，随后
                ``os.replace`` 成功、目标内容却被删（35-03）。

        Yields:
            None: 进入受保护的写入区。
        """
        from node_agent.services.system_storage.contracts import StorageError
        from node_agent.services.system_storage.data_root import (
            WRITING_MARKER_NAME,
            release_resource_lock_file,
            resource_lock,
        )

        # 先做**完整校验**再碰文件系统：手工拼 ``self._root / scope / id``
        # 会绕过 ``_resolve`` 的 scope/ID 校验，越界输入会先把目录建出来
        # 才报错（Codex 第 35 轮 35-02）。
        resource_root = self._resolve(scope, resource_id, "")
        marker = resource_root / WRITING_MARKER_NAME
        if require_existing and not resource_root.is_dir():
            raise StorageError(
                "RESOURCE_NOT_FOUND",
                f"资源目录不存在: {scope}/{resource_id}",
            )
        try:
            # **不能先无条件 mkdir**：``require_existing=True`` 时上面的
            # ``is_dir()`` 在锁外，GC 完全可能在检查之后、mkdir 之前把目录
            # 删掉；随后 mkdir 把空目录"造"出来，调用方（move 的源侧）就会
            # 拿一个空源去 ``os.replace``，把目标里的真实内容换成空目录
            # （Codex 第 36 轮 BLOCKING-2 实证）。因此在锁内做存在性判定，
            # 缺失即抛 RESOURCE_NOT_FOUND，绝不重建。
            #
            # **整段（存在性判定 + 查 .reclaiming + 建 .writing）必须在资源
            # 锁内**：GC 的"建 .reclaiming + 复查 .writing"也用同一把锁。
            # 只做两次独立检查仍有 TOCTOU——双方各查一次对方都不在场却都
            # 通过，随后写入成功、目录被删（Codex 第 35 轮 35-01 / 35-04）。
            if require_existing:
                with resource_lock(resource_root, create=False) as existed:
                    if not existed:
                        raise StorageError(
                            "RESOURCE_NOT_FOUND",
                            f"资源目录不存在: {scope}/{resource_id}",
                        )
                    self._refuse_if_being_reclaimed(scope, resource_id)
                    marker_inode = self._create_writing_marker(
                        marker, scope, resource_id, resource_root,
                    )
            else:
                if not resource_root.is_dir():
                    resource_root.mkdir(parents=True, exist_ok=True)
                with resource_lock(resource_root):
                    self._refuse_if_being_reclaimed(scope, resource_id)
                    marker_inode = self._create_writing_marker(
                        marker, scope, resource_id, resource_root,
                    )
        except OSError as exc:
            raise StorageError(
                "RESOURCE_NOT_WRITABLE",
                f"无法建立资源互斥: {scope}/{resource_id}: {exc}",
            ) from exc
        try:
            yield
        finally:
            # 释放自己也只删**自己的**标记：比对 inode，避免把后来者的标记
            # 删掉（Codex 第 35 轮 35-04：先退出者删了后进者的标记）。
            self._release_writing_marker(marker, marker_inode, resource_root)

    def _create_writing_marker(
        self, marker: Path, scope: str, resource_id: str, resource_root: Path,
    ) -> int:
        """在资源锁内创建 ``.writing`` 标记并写入持有者 pid。

        ``O_EXCL`` 保证只有一个写入方创建成功；已存在时**在锁内**判活并
        接管失效标记（锁保证判活与删除之间没有第三方插入）。

        Args:
            marker: 标记路径。
            scope: 资源 scope（错误信息用）。
            resource_id: 资源标识（错误信息用）。
            resource_root: 资源目录（用于保护 mtime）。

        Returns:
            int: 本次创建出的标记 inode（释放时凭它校验所有权）。

        Raises:
            StorageError: 已有活写入方，或标记无法创建。
        """
        from node_agent.services.system_storage.contracts import StorageError
        from node_agent.services.system_storage.data_root import _preserve_dir_mtime

        # 标记不是内容：创建/删除它不得刷新目录 mtime，否则 GC 的 TTL 判定
        # 会被"刚刚写过标记"永久推迟。
        with _preserve_dir_mtime(resource_root):
            try:
                descriptor = os.open(str(marker), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                if not self._writing_marker_is_stale(marker):
                    raise StorageError(
                        "RESOURCE_BEING_WRITTEN",
                        f"资源目录正在被另一个写入方使用: {scope}/{resource_id}",
                    ) from None
                try:
                    marker.unlink()
                except OSError:
                    raise StorageError(
                        "RESOURCE_BEING_WRITTEN",
                        f"无法接管失效的写标记: {scope}/{resource_id}",
                    ) from None
                try:
                    descriptor = os.open(
                        str(marker), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600,
                    )
                except OSError as exc:
                    raise StorageError(
                        "RESOURCE_BEING_WRITTEN",
                        f"接管写标记时发生竞争: {scope}/{resource_id}: {exc}",
                    ) from exc
            except OSError as exc:
                raise StorageError(
                    "RESOURCE_NOT_WRITABLE",
                    f"无法在资源目录建立写标记: {scope}/{resource_id}: {exc}",
                ) from exc
            try:
                # **pid 必须在关闭 fd 之前写完**：内容为空时别的写入方会按
                # "失主"接管活标记（Codex 第 35 轮 35-04 实测：pid 尚未写入
                # 就被判死）。
                owned_inode = os.fstat(descriptor).st_ino
                os.write(descriptor, f"pid={os.getpid()}\n".encode())
                os.fsync(descriptor)
            finally:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        return owned_inode

    def _release_writing_marker(self, marker: Path, owned_inode: int, resource_root: Path) -> None:
        """释放自己的 ``.writing`` 标记（只删 inode 匹配的那个）。

        Args:
            marker: 标记路径。
            owned_inode: 自己创建时的 inode。
            resource_root: 资源目录（用于保护 mtime）。
        """
        from node_agent.services.system_storage.data_root import _preserve_dir_mtime

        with _preserve_dir_mtime(resource_root):
            try:
                current_inode = marker.stat().st_ino
            except OSError:
                return
            if current_inode != owned_inode:
                # 路径上已是别人的标记：绝不删。**但有一个例外**——整资源根
                # 移动会把标记连同目录一起 ``os.replace`` 到新位置，inode
                # 保持不变；而目标侧若已存在同标记，我们的重建会换掉 inode。
                # 判据只能是"内容里的 pid 是不是我们自己"：只有自己写的标记
                # 才允许清，别人的一律不动。
                try:
                    raw = marker.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    return
                owned = False
                for line in raw.splitlines():
                    key, _, value = line.partition("=")
                    if key.strip() == "pid" and value.strip() == str(os.getpid()):
                        owned = True
                        break
                if not owned:
                    return
            try:
                marker.unlink()
            except OSError:
                pass

    def _writing_marker_is_stale(self, marker: Path) -> bool:
        """``.writing`` 标记的持有进程是否已消失。

        与 ``data_root._reclaim_claim_is_stale`` 同一语义：读不到 pid 或内容
        损坏时按失主处理（残留的坏标记同样会让目录永久写不进、也回收不掉；
        而接管本身有 O_EXCL 兜底，最坏情况是两个写入方并发、第二个报错）。

        Args:
            marker: 写标记路径。

        Returns:
            bool: True 表示可以接管。
        """
        from node_agent.services.system_storage.data_root import claim_owner_is_dead

        try:
            raw = marker.read_text(encoding="utf-8")
        except FileNotFoundError:
            return True
        except UnicodeDecodeError:
            # 内容损坏按失主处理：坏标记同样会永久卡住资源。
            return True
        except OSError:
            return False
        pid_text = ""
        for line in raw.splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "pid":
                pid_text = value.strip()
        return claim_owner_is_dead(pid_text)

    def _write_lease(self):
        """返回一次写入租约上下文（供长耗时落盘覆盖全生命周期）。

        ``_write_allowed`` 只是瞬时检查；下载/解包这类跨越多个 IO 的操作需要
        持有租约，切根才会**等它完成**而不是在它中途开始复制。租约实现晚于
        Port 加载时退化为空上下文，避免旧部署因缺模块无法启动。
        """
        try:
            from node_agent.services.system_storage.gate import WriteLease
        except ImportError:  # pragma: no cover - 旧部署兜底
            return contextlib.nullcontext()
        return WriteLease()

    def _chown_to_sandbox(self, path: Path) -> None:
        """把 owner 根交给插件沙箱用户，使降权子进程可写。

        宿主进程通常以 root 创建目录；插件子进程随后以 ``plugin_runtime``
        的 ``sandbox_user`` 运行。不转移属主时子进程连 venv 都建不了
        （实测以 nobody 运行 ``python -m venv`` 报 EPERM）。

        非 POSIX、非 root、用户不存在等情况一律**静默跳过**：这些环境下
        目录本就由当前用户所有，继续 chown 只会让节点无法启动。
        """
        if os.name != "posix":
            return
        try:
            runtime = (self._config_getter() or {}).get("plugin_runtime") or {}
        except Exception:  # noqa: BLE001 - 配置不可读时保持现状
            return
        if not isinstance(runtime, dict):
            return
        user = str(runtime.get("sandbox_user") or "").strip()
        if not user:
            return
        if os.geteuid() != 0:
            # 非 root 无法改变属主，也无法把目录交给别人；保持创建者所有。
            return
        try:
            shutil.chown(path, user=user)
        except (LookupError, PermissionError, OSError):
            # 沙箱用户不存在时由进程启动阶段另行拒绝，这里不阻塞节点启动。
            return

    def resolve_path(self, scope: str, resource_id: str, relative_path: str = "") -> str:
        """解析 owner 隔离路径，并拒绝路径穿越。"""
        self._require_capability("workspace")
        target = self._resolve(scope, resource_id, relative_path)
        return str(target)

    def ensure_directory(self, scope: str, resource_id: str, relative_path: str = "") -> str:
        """创建 owner 隔离目录。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        self._write_allowed()
        # 与 GC 互斥：正被回收的目录里 mkdir 会和 rmtree 竞争（Codex 第 36
        # 轮 MAJOR-7 指出自查漏了它；它同样是落盘路径）。
        with self._resource_write_guard(scope, resource_id):
            target = self._resolve(scope, resource_id, relative_path)
            if not target.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            return str(target)

    def exists(self, scope: str, resource_id: str, relative_path: str = "") -> bool:
        """判断 owner 隔离路径是否存在。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        return self._resolve(scope, resource_id, relative_path).exists()

    def read_json(self, scope: str, resource_id: str, relative_path: str) -> dict[str, object]:
        """读取 owner 隔离目录中的 JSON 对象。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        target = self._resolve(scope, resource_id, relative_path)
        value = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("运行时 JSON 必须是对象")
        return {str(key): item for key, item in value.items()}

    def write_json(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
        payload: Mapping[str, object],
    ) -> None:
        """原子写入 owner 隔离目录中的 JSON 对象。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        self._write_allowed()
        with self._resource_write_guard(scope, resource_id):
            target = self._resolve(scope, resource_id, relative_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            temporary = target.with_name(f".{target.name}.tmp")
            temporary.write_text(
                json.dumps(dict(payload), ensure_ascii=False, sort_keys=True),
                encoding="utf-8",
            )
            os.replace(temporary, target)

    def read_text(self, scope: str, resource_id: str, relative_path: str) -> str:
        """读取 owner 隔离目录中的 UTF-8 文本文件（上限 1 MiB）。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        relative = self._validate_relative(relative_path)
        if not relative:
            raise ValueError("relative_path 不能为空")
        target = self._resolve_no_symlink(scope, resource_id, relative)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(target), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SecurityError(f"运行时路径不允许符号链接: {relative_path!r}") from exc
            raise
        try:
            st = os.fstat(fd)
            if stat_module.S_ISDIR(st.st_mode):
                raise IsADirectoryError(str(target))
            if not stat_module.S_ISREG(st.st_mode):
                raise SecurityError(f"运行时目标不是普通文件: {relative_path!r}")
            if st.st_size > _MAX_TEXT_BYTES:
                raise ValueError(f"文本文件超过大小限制 ({_MAX_TEXT_BYTES} 字节)")
            with os.fdopen(fd, "rb") as stream:
                fd = -1
                data = stream.read(_MAX_TEXT_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(data) > _MAX_TEXT_BYTES:
            raise ValueError(f"文本文件超过大小限制 ({_MAX_TEXT_BYTES} 字节)")
        return data.decode("utf-8")

    def write_text(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
        content: str,
        *,
        mode: int = 0o640,
    ) -> None:
        """原子写入 owner 隔离目录中的 UTF-8 文本文件（上限 1 MiB）。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        if not isinstance(content, str):
            raise ValueError("content 必须是字符串")
        encoded = content.encode("utf-8")
        if len(encoded) > _MAX_TEXT_BYTES:
            raise ValueError(f"文本内容超过大小限制 ({_MAX_TEXT_BYTES} 字节)")
        if isinstance(mode, bool) or not isinstance(mode, int) or mode not in _ALLOWED_TEXT_MODES:
            raise ValueError(f"不允许的文件权限位: {mode!r}")
        relative = self._validate_relative(relative_path)
        if not relative:
            raise ValueError("relative_path 不能为空")
        self._write_allowed()
        with self._resource_write_guard(scope, resource_id):
            target = self._resolve_no_symlink(scope, resource_id, relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{target.name}.",
                suffix=".tmp",
                dir=str(target.parent),
            )
            temporary = Path(temp_name)
            try:
                stream = os.fdopen(fd, "wb")
            except BaseException:
                os.close(fd)
                with contextlib.suppress(OSError):
                    temporary.unlink()
                raise
            try:
                with stream:
                    stream.write(encoded)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(temporary, mode)
                os.replace(temporary, target)
            except BaseException:
                with contextlib.suppress(OSError):
                    temporary.unlink()
                raise

    def remove(self, scope: str, resource_id: str, relative_path: str = "") -> None:
        """删除 owner 隔离路径。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        self._write_allowed()
        # 与 GC 互斥：目录正被回收时删除会与 rmtree 竞争（双重删除报错或
        # 删掉半边）。删除方同样必须让出并持有写标记。
        with self._resource_write_guard(scope, resource_id):
            target = self._resolve(scope, resource_id, relative_path)
            self._artifact_ledger.remove_prefix(target)
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            elif target.exists() or target.is_symlink():
                target.unlink()
        # 整个资源被删掉后，它的互斥锁文件也没有存在意义了。不清的话每个
        # 被删除过的资源都会在 scope 目录里永久留下一个 ``.mutex-<name>``
        # （子代理第 8 轮：GC 路径会清、remove/cleanup/move 路径不会）。
        from node_agent.services.system_storage.data_root import (
            release_resource_lock_file,
        )

        root = self._resolve(scope, resource_id, "")
        if not root.exists():
            release_resource_lock_file(root)

    def move(
        self,
        source_scope: str,
        source_id: str,
        source_relative: str,
        target_scope: str,
        target_id: str,
        target_relative: str,
    ) -> None:
        """在同一 owner 根内原子移动文件或目录。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        self._write_allowed()
        # 两侧都要保护：源在回收目录里会被中途删掉，目标在回收目录里会被
        # 随目录一起清掉。两个资源都要持有写标记。
        #
        # 同一资源时只取一次（否则 O_EXCL 会把第二次当成"另一个写入方"）；
        # 不同资源按字典序取，避免两个 move 交叉持有导致死锁。
        same = (source_scope, source_id) == (target_scope, target_id)
        first = (source_scope, source_id)
        second = (target_scope, target_id)
        if not same and second < first:
            first, second = second, first
        # 源侧要求目录已存在；目标侧允许创建。
        source_key = (source_scope, source_id)

        def _needs_existing(key: tuple[str, str]) -> bool:
            """源侧必须已存在；目标侧允许创建。"""
            return key == source_key

        with self._resource_write_guard(*first, require_existing=_needs_existing(first)):
            if same:
                self._move_locked(
                    source_scope, source_id, source_relative,
                    target_scope, target_id, target_relative,
                )
            else:
                with self._resource_write_guard(*second, require_existing=_needs_existing(second)):
                    self._move_locked(
                        source_scope, source_id, source_relative,
                        target_scope, target_id, target_relative,
                    )
        # 整个源资源被搬走后它的锁文件也应清掉（``remove`` 同理）。只清
        # 确实消失的那一侧，目标侧目录还在使用。
        from node_agent.services.system_storage.data_root import (
            release_resource_lock_file,
        )

        source_root = self._resolve(source_scope, source_id, "")
        if not source_root.exists():
            release_resource_lock_file(source_root)

    def _move_locked(
        self,
        source_scope: str,
        source_id: str,
        source_relative: str,
        target_scope: str,
        target_id: str,
        target_relative: str,
    ) -> None:
        """在已持有资源写标记的前提下执行实际移动。"""
        from node_agent.services.system_storage.contracts import StorageError
        from node_agent.services.system_storage.data_root import (
            RECLAIM_MARKER_NAME,
            WRITING_MARKER_NAME,
        )

        source = self._resolve(source_scope, source_id, source_relative)
        target = self._resolve(target_scope, target_id, target_relative)
        # **先确认源存在**再做任何破坏性动作：源缺失时若先删目标再
        # os.replace，会得到"移动报成功、目标内容却没了"的结果
        # （Codex 第 35 轮 35-03 实测：缺少的源被判成功、原目标被删）。
        if not source.exists() and not source.is_symlink():
            raise StorageError(
                "RESOURCE_NOT_FOUND",
                f"要移动的源不存在: {source_scope}/{source_id}/{source_relative}",
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        target_root = self._resolve(target_scope, target_id, "")
        # 目标就是我们自己的资源根时，下面的 ``rmtree`` 会把外层 target
        # guard 的 ``.writing`` 一起删掉——移动期间目标对 GC 没有任何"正在
        # 写入"痕迹（Codex 第 37 轮 B1：摘标记到 rename 之间真实 Port 可写）。
        #
        # 处理：标记**不删原文**，先复制内容到目标**父级**的暂存文件（父级
        # 不会被 rmtree 碰到），立刻删原文，rmtree + os.replace 之后再放回。
        # 窗口从"整个移动过程"缩到"unlink 暂存 → 放回"两步；期间若 GC 认领，
        # 它也会先建 .reclaiming（在锁内），而我们整段就在资源锁内——GC 会
        # 在锁上等待，不会中途删除。
        preserved: list[tuple[Path, Path, bytes]] = []
        if (
            target.exists()
            and target.is_dir()
            and not target.is_symlink()
            and target == target_root
        ):
            for marker_name in (WRITING_MARKER_NAME, RECLAIM_MARKER_NAME):
                marker = target / marker_name
                if not marker.exists():
                    continue
                try:
                    payload = marker.read_bytes()
                    staging = target.parent / (
                        f".{target.name}{marker_name}.staging.{os.getpid()}"
                    )
                    staging.write_bytes(payload)
                    marker.unlink()
                except OSError:
                    continue
                preserved.append((marker, staging, payload))
        if target.exists():
            # 目标已存在时直接删掉，不再走 remove()——那会再次尝试取写标记
            # 并因 O_EXCL 撞上我们自己。
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            else:
                target.unlink()
        # 源侧不用特殊处理：整资源根移动时 ``.writing`` 会被 ``os.replace``
        # 一并搬到目标，外层 source guard 的 ``finally`` 找不到原路径就跳过，
        # 但目标侧会在 target guard 退出时按"标记里的 pid 是自己"清掉
        # （见 ``_release_writing_marker``）。这一步是 Codex 第 36 轮实测的
        # ``cache/w4/.writing`` 永久残留的根因修复点。
        try:
            os.replace(source, target)
        except BaseException:
            for marker, staging, _payload in preserved:
                try:
                    target.mkdir(parents=True, exist_ok=True)
                    _os_replace(staging, marker)
                except OSError:
                    # 放不回去就直写内容（staging 失效时兜底）。
                    try:
                        marker.write_bytes(staging.read_bytes())
                    except OSError:
                        pass
                with contextlib.suppress(OSError):
                    staging.unlink()
            raise
        for marker, staging, payload in preserved:
            try:
                target.mkdir(parents=True, exist_ok=True)
                _os_replace(staging, marker)
            except OSError:
                try:
                    marker.write_bytes(payload)
                except OSError:
                    pass
            with contextlib.suppress(OSError):
                staging.unlink()
        self._artifact_ledger.relocate_prefix(source, target)

    async def download(
        self,
        *,
        scope: str,
        resource_id: str,
        relative_path: str,
        url: str,
        sha256: str,
        max_bytes: int = _DEFAULT_MAX_DOWNLOAD_BYTES,
    ) -> dict[str, object]:
        """下载并校验制品，目标始终位于 owner 根目录。"""
        self._require("runtime.artifact.download")
        self._require_capability("artifact.download")
        # 下载跨越多个 await，瞬时检查不足以保证"切根不在下载中途开始"。
        # 用租约覆盖整个下载 + 原子替换：切根必须等下载结束（或在排空超时
        # 后整次放弃），不会出现"复制时下载还在写"的中间态。
        # 租约获取的有限时等待在线程内执行，避免阻塞宿主事件循环。
        lease = self._write_lease()
        await asyncio.to_thread(lease.acquire)
        self._holding_lease = True
        try:
            self._write_notified()
            # **资源级互斥**：共享租约只挡切根，挡不住"GC 正在回收这个目录"。
            # 没有这一层时 GC 认领后进入计量、下载完成写入、rmtree 把文件
            # 一起删掉（子代理第 7 轮用真实 HTTP + 真实 WorkspaceReclaimer
            # 复现：download OK 后目录被删，DATA LOST）。低空间路径还会绕过
            # TTL，刚下完就被回收。
            with self._resource_write_guard(scope, resource_id):
                return await self._download_locked(
                    scope=scope,
                    resource_id=resource_id,
                    relative_path=relative_path,
                    url=url,
                    sha256=sha256,
                    max_bytes=max_bytes,
                )
        finally:
            self._holding_lease = False
            lease.release()

    async def _download_locked(
        self,
        *,
        scope: str,
        resource_id: str,
        relative_path: str,
        url: str,
        sha256: str,
        max_bytes: int,
    ) -> dict[str, object]:
        """``download`` 的实际实现（调用方已持有写入租约）。"""
        digest_expected = validate_sha256(sha256, "sha256")
        validated_url = validate_trusted_download_url(
            url,
            field="url",
            config_getter=self._config_getter,
        )
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise ValueError("max_bytes 必须是正整数")
        target = self._resolve(scope, resource_id, relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(f".{target.name}.tmp")
        owns_session = self._session is None
        if self._session is not None:
            session = self._session
        else:
            try:
                runtime_config = self._config_getter() if self._config_getter else {}
            except Exception:
                runtime_config = {}
            ssl_context = build_artifact_ssl_context(runtime_config or {})
            connector = aiohttp.TCPConnector(ssl=ssl_context) if ssl_context is not None else None
            # 大制品（GB 级 wheelhouse）在低速链路上可能远超 aiohttp 默认
            # total=300s；默认值会把「下载慢」误判成宿主能力失败（TimeoutError
            # 的空消息经 _write_host_error 落成通用文案）。总量不设上限，仅
            # 约束建连与单次读取停滞，避免真正的死连接永久挂住。
            session = aiohttp.ClientSession(
                connector=connector,
                timeout=aiohttp.ClientTimeout(
                    total=None,
                    sock_connect=_DOWNLOAD_SOCK_CONNECT_SECONDS,
                    sock_read=_DOWNLOAD_SOCK_READ_SECONDS,
                ),
            )
        hasher = hashlib.sha256()
        total = 0
        try:
            with contextlib.suppress(OSError):
                temporary.unlink()
            async with session.get(validated_url) as response:
                if response.status < 200 or response.status >= 300:
                    raise RuntimeError(f"制品下载失败: HTTP {response.status}")
                with temporary.open("wb") as stream:
                    while True:
                        chunk = await response.content.read(_DOWNLOAD_CHUNK_BYTES)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise RuntimeError(f"制品超过大小限制: {max_bytes}")
                        hasher.update(chunk)
                        stream.write(chunk)
            digest = hasher.hexdigest()
            if digest != digest_expected:
                raise SecurityError("制品 sha256 不匹配")
            os.replace(temporary, target)
            self._artifact_ledger.record_file(target, digest, source="download")
            return {"sha256": digest, "size_bytes": total, "path": str(target)}
        finally:
            with contextlib.suppress(OSError):
                temporary.unlink()
            if owns_session:
                await session.close()

    async def download_files(self, *, workload_id: str, directory: str, files: list) -> None:
        self._require("runtime.artifact.download")
        self._require_capability("artifact.download")
        from node_agent.services.workload_files import download_workload_files

        base = self._resolve("workload", workload_id, "")
        target = self._resolve("workload", workload_id, directory)
        if base not in target.parents:
            raise SecurityError("工作负载输入目录越界")
        # 批量下载同样跨越多个 await：租约覆盖整批，切根等待它完成。
        # 租约获取的有限时等待在线程内执行，避免阻塞宿主事件循环。
        lease = self._write_lease()
        await asyncio.to_thread(lease.acquire)
        self._holding_lease = True
        try:
            self._write_notified()
            # 与 download 同因：共享租约挡不住 GC 的单目录回收。
            with self._resource_write_guard("workload", workload_id):
                await self._check_storage_quota(files)
                await download_workload_files(
                    target, files, config_getter=self._config_getter,
                )
                for entry in files or []:
                    if isinstance(entry, dict) and entry.get("path") and entry.get("sha256"):
                        self._artifact_ledger.record_file(
                            target / str(entry["path"]),
                            str(entry["sha256"]),
                            source="download",
                        )
        finally:
            self._holding_lease = False
            lease.release()

    async def _check_storage_quota(self, files: list) -> None:
        """下载前按声明体积校验节点存储配额。

        不做这层检查时，配额只是界面上的一个数字：数据照样写满磁盘，等到
        写失败才发现，而节点常因此连带失联。
        """
        runtime_config = (self._config_getter() or {}).get("plugin_runtime") if self._config_getter else None
        if not isinstance(runtime_config, dict):
            return
        total = 0
        for entry in files or []:
            if isinstance(entry, dict):
                size = entry.get("size_bytes")
                if isinstance(size, int) and size > 0:
                    total += size
        if total <= 0:
            return
        from node_agent.services.system_storage.data_root import QuotaGuard

        guard = QuotaGuard(
            root=self._root.parent,
            quota_bytes=int(runtime_config.get("node_quota_gb") or 0) * 1024 ** 3,
            min_free_percent=int(runtime_config.get("min_free_percent") or 0),
        )
        decision = guard.check(total)
        if not decision.get("allowed"):
            raise SecurityError(
                f"节点存储配额不足（{decision.get('reason')}），已拒绝下载 {total} 字节"
            )

    async def upload_files(self, *, workload_id: str, directory: str, files: list) -> list[dict]:
        self._require("runtime.artifact.upload")
        self._require_capability("artifact.upload")
        from node_agent.services.workload_files import upload_workload_files

        self._resolve("workload", workload_id, "")
        base = self._root / "workload" / workload_id
        return await upload_workload_files(base, files, directory=directory, config_getter=self._config_getter)

    def extract_tar(
        self,
        *,
        source_scope: str,
        source_id: str,
        source_relative: str,
        target_scope: str,
        target_id: str,
        target_relative: str,
        allow_links: bool = False,
    ) -> None:
        """安全解包 tar 制品到 owner 隔离目录。"""
        self._require("runtime.workspace")
        self._require_capability("archive.extract")
        self._write_allowed()
        with self._resource_write_guard(target_scope, target_id):
            source = self._resolve(source_scope, source_id, source_relative)
            target = self._resolve(target_scope, target_id, target_relative)
            target.mkdir(parents=True, exist_ok=True)
            self._extract_tar_into(source, target, allow_links=allow_links)
            self._artifact_ledger.record_extracted_tree(source, target)

    @staticmethod
    def _sanitize_tar_members(members: list[tarfile.TarInfo]) -> list[tarfile.TarInfo]:
        """复刻 tarfile.data_filter 的成员清洗：剥离高位权限、去写位、清空属主。"""
        sanitized: list[tarfile.TarInfo] = []
        for member in members:
            if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
                raise SecurityError(f"归档包含不支持的成员类型: {member.name}")
            mode = member.mode
            if mode is not None:
                mode &= 0o755
                if member.isfile() or member.islnk():
                    if not mode & 0o100:
                        mode &= ~0o111
                    mode |= 0o600
                elif member.isdir():
                    # Python 3.10 的 extractall 会对目录执行 chmod(mode)，
                    # mode=None 会抛 TypeError；用原权限（最少 0700、最多 0755）代替。
                    mode = (mode & 0o755) | 0o700
                else:
                    mode = None
            # Python 3.10 的 TarInfo 没有 replace()，复制后逐字段改写。
            clone = copy.copy(member)
            clone.mode = mode
            clone.uid = None
            clone.gid = None
            clone.uname = None
            clone.gname = None
            sanitized.append(clone)
        return sanitized

    def _extract_tar_into(self, source: Path, target: Path, *, allow_links: bool) -> None:
        """把 tar 解包进已受写标记保护的目录。"""
        with tarfile.open(source, "r:*") as archive:
            members = archive.getmembers()
            for member in members:
                member_path = Path(member.name)
                if member_path.is_absolute() or any(part in {"", ".", ".."} for part in member_path.parts):
                    raise SecurityError(f"归档包含非法路径: {member.name}")
                destination = target.joinpath(member.name).resolve()
                if destination != target and target not in destination.parents:
                    raise SecurityError(f"归档路径越界: {member.name}")
                if member.issym() or member.islnk():
                    if not allow_links:
                        raise SecurityError(f"归档包含链接: {member.name}")
                    link_path = Path(member.linkname)
                    if link_path.is_absolute() or ".." in link_path.parts:
                        raise SecurityError(f"归档链接目标非法: {member.linkname}")
                    link_base = destination.parent if member.issym() else target
                    resolved_link = link_base.joinpath(link_path).resolve()
                    if resolved_link != target and target not in resolved_link.parents:
                        raise SecurityError(f"归档链接目标越界: {member.linkname}")
            extract_kwargs: dict[str, object] = {}
            if hasattr(tarfile, "data_filter"):
                extract_kwargs["filter"] = "data"
            else:
                # Python 3.10 等版本没有提取过滤器：用同语义的成员清洗替代，
                # 避免把归档里的属主/高位权限原样落到宿主文件系统。
                members = self._sanitize_tar_members(members)
            try:
                archive.extractall(target, members=members, **extract_kwargs)
            except Exception as exc:
                filter_error = getattr(tarfile, "FilterError", None)
                if filter_error is not None and isinstance(exc, filter_error):
                    raise SecurityError(f"归档安全过滤失败: {exc}") from exc
                raise

    def extract_zip(
        self, *, source_scope: str, source_id: str, source_relative: str,
        target_scope: str, target_id: str, target_relative: str,
    ) -> None:
        self._require("runtime.workspace")
        self._require_capability("archive.extract")
        self._write_allowed()
        with self._resource_write_guard(target_scope, target_id):
            source = self._resolve(source_scope, source_id, source_relative)
            target = self._resolve(target_scope, target_id, target_relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            staging = self._unpack_zip_to_staging(source, target.parent)
            try:
                if target.exists():
                    # 已持有写标记，不能再走 remove()（会重复取标记撞 O_EXCL）。
                    if target.is_dir() and not target.is_symlink():
                        shutil.rmtree(target)
                    else:
                        target.unlink()
                os.replace(staging, target)
                self._artifact_ledger.record_extracted_tree(source, target)
            finally:
                # 外层暂存空壳（staging 的父目录）必须清掉，否则资源目录里
                # 永久残留 tmpXXXX。os.replace 成功时它已成空目录。
                shutil.rmtree(staging.parent, ignore_errors=True)

    def _unpack_zip_to_staging(self, source: Path, staging_parent: Path) -> Path:
        """把 zip 校验并解包到临时暂存目录，返回 ``files`` 子目录。

        暂存目录建在 ``staging_parent`` 下，与最终目标同一文件系统，
        后续 ``os.replace`` 才是原子的。

        **失败时必须清理外层暂存目录**：原实现用 ``TemporaryDirectory``
        上下文自动清理，改用 ``mkdtemp`` 后不清理会在资源目录里永久留下
        空壳 ``tmpXXXX``（子代理第 3 轮实测成功/失败路径都残留）。

        Raises:
            SecurityError: 归档超限或包含非法成员。

        Returns:
            Path: 已解包完成的 ``files`` 目录。
        """
        temporary = Path(tempfile.mkdtemp(dir=staging_parent))
        try:
            with zipfile.ZipFile(source) as archive:
                entries = archive.infolist()
                if len(entries) > 20_000 or sum(item.file_size for item in entries) > 2 * 1024**3:
                    raise SecurityError("ZIP 归档超出解包限制")
                paths = set()
                staging = temporary / "files"
                staging.mkdir()
                for entry in entries:
                    name = entry.filename.rstrip("/")
                    if "\\" in name or any(part in {"", ".", ".."} for part in name.split("/")):
                        raise SecurityError("ZIP 文件路径非法")
                    relative = self._validate_relative(name)
                    mode = (entry.external_attr >> 16) & 0o170000
                    if mode not in {0, 0o100000, 0o040000} or relative in paths:
                        raise SecurityError("ZIP 归档包含链接、特殊文件或重复路径")
                    paths.add(relative)
                    destination = staging.joinpath(*relative.split("/"))
                    if entry.is_dir():
                        destination.mkdir(parents=True, exist_ok=True)
                    else:
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        with archive.open(entry) as data, destination.open("xb") as output:
                            shutil.copyfileobj(data, output, length=_DOWNLOAD_CHUNK_BYTES)
        except BaseException:
            shutil.rmtree(temporary, ignore_errors=True)
            raise
        return temporary / "files"

    def find_directories_containing(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
        candidates: Sequence[str],
    ) -> tuple[str, ...]:
        """查找包含指定相对文件的目录。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        root = self._resolve(scope, resource_id, relative_path)
        normalized = tuple(self._validate_relative(item) for item in candidates)
        matches: list[str] = []
        for directory in (root, *(path for path in root.iterdir() if path.is_dir())):
            if any(directory.joinpath(candidate).exists() for candidate in normalized):
                matches.append("" if directory == root else directory.relative_to(root).as_posix())
        return tuple(matches)

    def find_file_parent_directories(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
        suffix: str,
    ) -> tuple[str, ...]:
        """查找包含指定后缀文件的目录。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        if not suffix or "/" in suffix or "\\" in suffix:
            raise ValueError("suffix 非法")
        root = self._resolve(scope, resource_id, relative_path)
        directories = {path.parent for path in root.rglob(f"*{suffix}") if path.is_file()}
        return tuple(sorted(str(path) for path in directories))

    def host_executable(self, name: str) -> str:
        """解析宿主代理解释器；不开放任意系统命令查找。"""
        self._require("runtime.process")
        self._require_capability("process.exec")
        executable = str(name or "").strip()
        if executable in {"python", "python3"}:
            return sys.executable
        if not re.fullmatch(r"python3\.\d{1,2}", executable):
            raise PermissionError(f"宿主解释器未开放: {name}")
        if executable == f"python{sys.version_info.major}.{sys.version_info.minor}":
            return sys.executable
        for directory in (Path("/usr/bin"), Path("/usr/local/bin")):
            candidate = directory / executable
            if self._trusted_system_python(candidate):
                return str(candidate)
        raise FileNotFoundError(f"宿主未安装受信任的 {executable}")

    @staticmethod
    def _trusted_system_python(candidate: Path) -> bool:
        """仅接受固定系统目录中的版本化、管理员拥有的 Python。"""
        if os.name != "posix" or candidate.parent not in {Path("/usr/bin"), Path("/usr/local/bin")}:
            return False
        if not re.fullmatch(r"python3\.\d{1,2}", candidate.name):
            return False
        try:
            target = candidate.resolve(strict=True)
            if not target.is_file() or not os.access(target, os.X_OK):
                return False
            for path in {*candidate.parents, target, *target.parents}:
                info = path.stat()
                if info.st_uid != 0 or info.st_mode & (stat_module.S_IWGRP | stat_module.S_IWOTH):
                    return False
            return not bool(target.stat().st_mode & (stat_module.S_ISUID | stat_module.S_ISGID))
        except OSError:
            return False

    async def run_process(
        self,
        *,
        workload_id: str,
        argv: Sequence[str],
        cwd: str,
        env: Mapping[str, str],
        timeout_seconds: int,
        output_action: str,
        output_context: Mapping[str, object],
        output_summary: bool = False,
        output_projection: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        """在受控工作区执行一个有界进程并通过声明 action 回传输出。"""
        self._require("runtime.process")
        self._require_capability("process.exec")
        # 启动新进程会写入工作目录（日志、产物、venv 等），切根期间启动
        # 会把数据写进即将被替换的根。这里**不是**瞬时检查：整个进程
        # 生命周期内持有共享租约，切根必须等它结束（或有界超时后放弃）。
        # 租约获取可能有限时自旋等待（排它锁被持时 ≤5s），在线程内执行，
        # 避免阻塞宿主事件循环（与 start_process 同口径）。
        process_lease = self._write_lease()
        await asyncio.to_thread(process_lease.acquire)
        self._holding_lease = True
        try:
            return await self._run_process_locked(
                workload_id=workload_id,
                argv=argv,
                cwd=cwd,
                env=env,
                timeout_seconds=timeout_seconds,
                output_action=output_action,
                output_context=output_context,
                output_summary=output_summary,
                output_projection=output_projection,
            )
        finally:
            self._holding_lease = False
            process_lease.release()

    async def _run_process_locked(
        self,
        *,
        workload_id: str,
        argv: Sequence[str],
        cwd: str,
        env: Mapping[str, str],
        timeout_seconds: int,
        output_action: str,
        output_context: Mapping[str, object],
        output_summary: bool = False,
        output_projection: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        """``run_process`` 的实际实现（调用方已持有写入租约）。"""
        full_output_action = self._outbound_action(output_action)
        arguments = self._validate_argv(argv)
        self._validate_process_executable(arguments[0])
        working_directory = self._resolve("workload", workload_id, cwd)
        if not working_directory.is_dir():
            working_directory.mkdir(parents=True, exist_ok=True)
        process_env = self._validate_env(env)
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or timeout_seconds < 1:
            raise ValueError("timeout_seconds 必须是正整数")
        if not isinstance(output_summary, bool):
            raise ValueError("output_summary must be boolean")
        if output_projection is not None and not output_summary:
            raise ValueError("output projection requires summary mode")
        projection = None
        if output_projection is not None:
            # Read only files inside this owner workload. No filesystem paths or
            # arbitrary process text are returned to the remote caller.
            try:
                projection = await asyncio.to_thread(
                    self._build_output_projection, workload_id, output_projection)
            except Exception as exc:
                # A telemetry projection cannot block the authorized foreground
                # process. Fall back to numeric counters, never unfiltered text.
                logging.getLogger(__name__).warning("output projection unavailable: %s", type(exc).__name__)
        process = await asyncio.create_subprocess_exec(
            *arguments,
            cwd=str(working_directory),
            env=process_env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=(os.name != "nt"),
        )
        if output_summary:
            return await self._summarize_process_output(
                process, full_output_action, output_context, timeout_seconds, projection)
        timed_out = False
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout_seconds)
        except asyncio.TimeoutError:
            timed_out = True
            process.kill()
            stdout, stderr = await process.communicate()
        await self._emit_output(full_output_action, output_context, "stdout", stdout)
        await self._emit_output(full_output_action, output_context, "stderr", stderr)
        return {
            "pid": process.pid,
            "exit_code": process.returncode,
            "timed_out": timed_out,
            # 失败诊断明细：stderr 解码后的尾部。调用方在失败时拼入错误串，
            # 避免上层只看到退出码（stderr 全文另经 output 动作旁路回传）。
            "stderr_tail": stderr.decode("utf-8", errors="replace")[-_PROCESS_STDERR_TAIL_BYTES :],
        }

    def _build_output_projection(self, workload_id: str, spec: Mapping[str, object]):
        """Generic literal-prefix and local filename-catalog projection."""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        if (not isinstance(spec, Mapping)
                or set(spec) != {"relative_path", "suffix", "prefixes", "min_components", "allow_empty_prefixes"}):
            raise ValueError("invalid output projection")
        root = self._resolve_no_symlink("workload", workload_id, str(spec["relative_path"]))
        suffix = spec["suffix"]
        prefixes = spec["prefixes"]
        minimum = spec["min_components"]
        allow_empty = spec["allow_empty_prefixes"]
        if (not isinstance(suffix, str) or re.fullmatch(r"\.[A-Za-z0-9]{1,12}", suffix) is None
                or not isinstance(prefixes, (list, tuple)) or not 1 <= len(prefixes) <= 12
                or type(minimum) is not int or not 2 <= minimum <= 8
                or not isinstance(allow_empty, (list, tuple))
                or any(type(i) is not int or not 0 <= i < len(prefixes) for i in allow_empty)
                or any(not isinstance(value, str) or not 1 <= len(value) <= 80
                       or not value.isascii() or any(ord(c) < 32 or ord(c) > 126 for c in value)
                       for value in prefixes)):
            raise ValueError("invalid output projection catalog")
        catalog = {}
        # Count every entry, not just suffix matches; do not follow symbolic
        # links. Nested signed wheelhouse layouts are supported within a small
        # fixed depth and one total traversal budget. If exceeded, discard the
        # entire catalog rather than partially trusting an arbitrary listing.
        if os.name != "posix":
            # A platform without descriptor-relative no-follow traversal
            # retains numeric telemetry, never a potentially unsafe catalog.
            raise ValueError("secure output projection unavailable on platform")
        entries_seen = 0
        files = []
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

        def scan(descriptor: int, depth: int) -> None:
            nonlocal entries_seen
            with os.scandir(descriptor) as entries:
                for entry in entries:
                    entries_seen += 1
                    if entries_seen > 512:
                        raise ValueError("output projection catalog traversal limit")
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if depth >= 4:
                            raise ValueError("output projection catalog depth limit")
                        child = os.open(entry.name, flags, dir_fd=descriptor)
                        try:
                            scan(child, depth + 1)
                        finally:
                            os.close(child)
                    elif entry.name.endswith(suffix) and entry.is_file(follow_symlinks=False):
                        files.append(entry.name)

        # Re-open each segment from the trusted owner root with O_NOFOLLOW.
        # This also rejects a directory replaced with a symlink after the
        # initial resolve/check, including another workload of this owner.
        descriptor = os.open(self._root, flags)
        try:
            for component in root.relative_to(self._root).parts:
                child = os.open(component, flags, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
            scan(descriptor, 0)
        finally:
            os.close(descriptor)
        for filename in files:
            stem = filename[:-len(suffix)]
            pieces = stem.split("-")
            if (len(pieces) < minimum or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_]{0,63}", pieces[0]) is None
                    or re.fullmatch(r"[0-9][A-Za-z0-9._+]{0,47}", pieces[1]) is None
                    or len(filename) > 200 or re.fullmatch(r"[A-Za-z0-9_.+-]+", filename) is None):
                continue
            name = pieces[0].replace("_", "-")
            versioned = name + "-" + pieces[1]
            for alias in (filename, stem, pieces[0] + "-" + pieces[1], versioned):
                catalog[alias.casefold()] = versioned
            catalog[pieces[0].casefold()] = name
            catalog[name.casefold()] = name
        return tuple(prefixes), catalog, frozenset(allow_empty)

    @staticmethod
    def _project_output_line(line: bytes, projection):
        """Return only verified tokens, never the received line itself."""
        if projection is None or len(line) > 4096:
            return None
        prefixes, catalog, allow_empty = projection
        try:
            text = line.decode("ascii").strip()
        except UnicodeDecodeError:
            return None
        # Reject credential-shaped content, URLs and escape/control characters.
        if (any(ord(c) < 32 or ord(c) > 126 for c in text)
                or any(marker in text for marker in ("://", "?", "#", "@", "=", "\\"))):
            return None
        for index, prefix in enumerate(prefixes):
            if not text.startswith(prefix):
                continue
            tokens = []
            for word in text[len(prefix):].replace(",", " ").split():
                # Paths are discarded; only a catalog match can be emitted.
                candidate = word.rsplit("/", 1)[-1]
                verified = catalog.get(candidate.casefold())
                if verified is not None and verified not in tokens:
                    tokens.append(verified)
                    if len(tokens) == 64:
                        break
            return {"kind": index, "tokens": tokens} if tokens or index in allow_empty else None
        return None

    async def _summarize_process_output(
        self, process, action: str, context: Mapping[str, object], timeout_seconds: int,
        projection=None,
    ) -> dict[str, object]:
        """Opt-in live bounded foreground output counters; no raw content."""
        loop = asyncio.get_running_loop()
        started = loop.time()
        counters = {"stdout": 0, "stderr": 0}
        sequence = 0
        timed_out = False
        projected = []
        records_ready = asyncio.Event()
        skipped = 0

        def add_line(line: bytes) -> None:
            nonlocal skipped
            if not line or projection is None:
                return
            record = self._project_output_line(line, projection)
            if record is not None and len(projected) < 128 and sequence < 239:
                projected.append(record)
                if len(projected) >= 16:
                    records_ready.set()
            else:
                skipped = min(2**40, skipped + 1)

        async def drain(name, reader):
            nonlocal skipped
            pending = bytearray()
            oversized = False
            if reader is not None:
                while payload := await reader.read(_OUTPUT_CHUNK_BYTES):
                    counters[name] = min(2**40, counters[name] + len(payload))
                    if projection is None:
                        continue
                    # Bounded per-stream line assembly; handles arbitrary chunks
                    # and CR progress lines without publishing truncated prefixes.
                    for part in re.split(b"([\\r\\n])", payload):
                        if part in (b"\r", b"\n"):
                            if not oversized:
                                add_line(bytes(pending))
                            pending.clear()
                            oversized = False
                        elif not oversized:
                            if len(pending) + len(part) > 4096:
                                pending.clear()
                                oversized = True
                                skipped = min(2**40, skipped + 1)
                            else:
                                pending.extend(part)
                if pending and not oversized:
                    add_line(bytes(pending))

        tasks = [asyncio.create_task(drain("stdout", process.stdout)),
                 asyncio.create_task(drain("stderr", process.stderr)),
                 asyncio.create_task(process.wait())]
        completion = asyncio.gather(*tasks)

        def terminate() -> None:
            # A reaped child no longer owns this PID/PGID. In particular the
            # final telemetry report can outlive the child and be cancelled.
            # Do not signal a possibly unrelated reused process group. Still
            # running POSIX children were launched in their own session.
            if process.returncode is not None:
                return
            try:
                if os.name != "nt":
                    if os.getpgid(process.pid) != process.pid:
                        return
                    if hasattr(os, "waitid"):
                        # A child watcher may reap before transport returncode
                        # updates, so check child ownership/non-exit as well.
                        try:
                            if os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                                return
                        except ChildProcessError:
                            return
                    # No await between identity verification and signal.
                    if process.returncode is None:
                        os.killpg(process.pid, signal_module.SIGKILL)
                else:
                    process.kill()
            except ProcessLookupError:
                pass

        async def report(finished: bool):
            nonlocal sequence
            sequence += 1
            data = dict(context)
            records = tuple(projected[:16])
            del projected[:16]
            if len(projected) < 16:
                records_ready.clear()
            data.update(
                stream="stdout", seq=sequence,
                stdout_bytes=counters["stdout"], stderr_bytes=counters["stderr"],
                elapsed_seconds=min(3600, int(loop.time() - started)),
                finished=finished,
                exit_code=process.returncode if finished else None,
                timed_out=timed_out,
                records=list(records), skipped_lines=skipped,
            )
            try:
                await asyncio.wait_for(
                    self._websocket.websocket_send_json({"action": action, "data": data}),
                    timeout=2,
                )
            except Exception:
                pass

        try:
            while not completion.done():
                remaining = timeout_seconds - (loop.time() - started)
                if remaining <= 0:
                    timed_out = True
                    terminate()
                    break
                ready = asyncio.create_task(records_ready.wait())
                if sequence >= 239:
                    ready.cancel()
                try:
                    done, _ = await asyncio.wait(
                        (completion, ready) if sequence < 239 else (completion,),
                        timeout=min(15, remaining), return_when=asyncio.FIRST_COMPLETED)
                finally:
                    ready.cancel()
                    await asyncio.gather(ready, return_exceptions=True)
                if (completion not in done and sequence < 239
                        and loop.time() - started < timeout_seconds):
                    await report(False)
            try:
                await asyncio.wait_for(asyncio.shield(completion), timeout=5)
            except asyncio.TimeoutError:
                terminate()
                raise RuntimeError("foreground process pipes failed to close") from None
            # A burst before completion may queue several batches. Preserve
            # them without falsely claiming the process is still running.
            while len(projected) > 16 and sequence < 239:
                await report(True)
            if len(projected) > 16:
                skipped += len(projected) - 16
                del projected[16:]
            await report(True)
            return {"pid": process.pid, "exit_code": process.returncode,
                    "timed_out": timed_out, "stderr_tail": ""}
        except BaseException:
            terminate()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            with contextlib.suppress(BaseException):
                await completion
            with contextlib.suppress(Exception):
                await asyncio.wait_for(process.wait(), timeout=5)
            raise

    async def start_process(
        self,
        *,
        workload_id: str,
        argv: Sequence[str],
        cwd: str,
        env: Mapping[str, str],
        timeout_seconds: int,
        output_action: str,
        state_action: str,
        event_context: Mapping[str, object],
        isolation: Mapping[str, object],
        writable_directories: Sequence[str] = (),
    ) -> dict[str, object]:
        """在存储写租约和资源互斥内准备隔离目录并登记后台进程。"""
        self._require("runtime.process")
        self._require_capability("process.managed")
        self._require_capability("process.isolation")
        process_lease = self._write_lease()
        await asyncio.to_thread(process_lease.acquire)
        try:
            with self._resource_write_guard("workload", workload_id, require_existing=True):
                return await self._start_process_locked(
                    workload_id=workload_id, argv=argv, cwd=cwd, env=env,
                    timeout_seconds=timeout_seconds, output_action=output_action,
                    state_action=state_action, event_context=event_context,
                    isolation=isolation, writable_directories=writable_directories,
                )
        finally:
            process_lease.release()

    async def _start_process_locked(
        self,
        *,
        workload_id: str,
        argv: Sequence[str],
        cwd: str,
        env: Mapping[str, str],
        timeout_seconds: int,
        output_action: str,
        state_action: str,
        event_context: Mapping[str, object],
        isolation: Mapping[str, object],
        writable_directories: Sequence[str] = (),
    ) -> dict[str, object]:
        """启动 owner 管理的后台进程，并异步回传输出和终态。"""
        self._require("runtime.process")
        self._require_capability("process.managed")
        self._require_capability("process.isolation")
        full_output_action = self._outbound_action(output_action)
        full_state_action = self._outbound_action(state_action)
        arguments = self._validate_argv(argv)
        self._validate_process_executable(arguments[0])
        working_directory = self._resolve("workload", workload_id, cwd)
        if not working_directory.is_dir():
            raise FileNotFoundError(str(working_directory))
        process_env = self._restricted_env(env, isolation)
        writable = tuple(self._validate_relative(path) for path in writable_directories)
        if len(writable) > 16 or any(not name or "/" in name for name in writable):
            raise SecurityError("工作负载可写目录非法")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or timeout_seconds < 1:
            raise ValueError("timeout_seconds 必须是正整数")
        native_platform = self._platform_name or sys.platform
        native = native_platform in {"darwin", "macos", "win32", "windows"}
        systemd_unit = ""
        if native:
            process, process_id = await self._start_native_process(
                arguments, isolation, working_directory, workload_id, writable, process_env,
            )
        else:
            wrapped_arguments = await asyncio.to_thread(
                self._restricted_argv, arguments, isolation, working_directory, workload_id, writable,
            )
            if wrapped_arguments[0] == "systemd-run":
                native = True
                owner_key = hashlib.sha256(f"{self._plugin_id}:{workload_id}".encode()).hexdigest()[:24]
                systemd_unit = f"sm-workload-{owner_key}-{uuid.uuid4().hex[:12]}.service"
                separator = wrapped_arguments.index("--")
                writable_paths = [working_directory]
                if isolation.get("platform_group"):
                    home = Path(process_env.get("HOME") or "").resolve()
                    allowed = self._system_users.home_root(self._plugin_id)
                    if allowed not in home.parents:
                        raise SecurityError("managed process HOME is outside its owner")
                    writable_paths.append(home)
                read_write_property = "--property=ReadWritePaths=" + " ".join(self._systemd_path(path) for path in writable_paths)
                namespace = self._systemd_data_namespace_args(
                    arguments[0], workload_id, working_directory, writable_paths,
                    platform_group=str(isolation.get("platform_group") or ""),
                )
                command = (
                    *(argument for argument in wrapped_arguments[:separator] if not argument.startswith("--property=ReadWritePaths=")),
                    f"--unit={systemd_unit}", read_write_property, *namespace,
                    "--", *self._native_launcher_argv(),
                )
                # systemd 249 不接受 --setenv=NAME；启动器已通过私有 stdin
                # 收到过滤后的任务环境，无需把任务变量传给宿主 systemd-run。
                request = self._native_request(arguments, isolation, working_directory, workload_id, process_env)
                process, process_id = await self._start_launcher(command, request, workload_id, systemd_unit=systemd_unit)
            else:
                process = await asyncio.create_subprocess_exec(
                    *wrapped_arguments,
                    cwd=str(working_directory),
                    env=process_env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=True,
                    umask=0o007,
                )
                process_id = int(process.pid or 0)
        if process.pid is None:
            await self._terminate_process(process)
            raise RuntimeError("后台进程未返回 pid")
        self._terminal_processes.pop(process_id, None)
        monitor_task = asyncio.create_task(self._monitor_process(
            workload_id=workload_id,
            process=process,
            timeout_seconds=timeout_seconds,
            output_action=full_output_action,
            state_action=full_state_action,
            event_context=event_context,
            process_id=process_id,
            native=native,
            systemd_unit=systemd_unit,
        ))
        self._processes[process_id] = _TrackedProcess(
            workload_id=workload_id,
            process=process,
            monitor_task=monitor_task,
            native=native,
            systemd_unit=systemd_unit,
        )
        return {"pid": process_id, "started_at": time.time()}

    @staticmethod
    def _systemd_exact_directory(path: Path, trusted_root: Path) -> Path:
        """只接受受信根内真实目录，不把符号链接目标作为挂载源。"""
        try:
            relative = path.relative_to(trusted_root)
        except ValueError as exc:
            raise SecurityError("managed mount path outside its trusted root") from exc
        if not path.is_absolute() or not trusted_root.is_absolute() or ".." in relative.parts:
            raise SecurityError("invalid managed mount path")
        current = trusted_root
        for part in ("", *relative.parts):
            if part:
                current = current / part
            if current.is_symlink() or not current.is_dir():
                raise SecurityError("managed mount path must be a real directory")
        return path

    def _systemd_cache_bind_root(self, executable: str) -> Path | None:
        """定位执行器所属的唯一 cache 资源，只读挂载而非整个 cache。"""
        scope = self._root / "cache"
        argument = Path(executable)
        try:
            relative = argument.relative_to(scope)
        except ValueError:
            return None
        if len(relative.parts) < 2 or not _RESOURCE_RE.fullmatch(relative.parts[0]):
            raise SecurityError("managed cache executable path is invalid")
        resource = self._systemd_exact_directory(scope / relative.parts[0], self._root)
        target = argument.resolve(strict=True)
        if resource not in target.parents:
            raise SecurityError("managed cache executable escapes its resource")
        return resource

    def _systemd_data_namespace_args(
        self, executable: str, workload_id: str, cwd: Path, writable_paths: Sequence[Path],
        *, platform_group: str = "",
    ) -> tuple[str, ...]:
        """将私有节点数据根在 service 内遮蔽，只绑定本次任务需要的目录。

        宿主 data 常为 0700 且保存服务数据库；不能放宽 ACL 让任务读取它。
        保留原始绝对路径（如 venv 脚本的 shebang），用实例独立的 tmpfs 和 bind
        挂载提供最小访问面；挂载失败由 systemd 拒绝启动，不降级为开放目录。
        """
        runtime_root = self._root.parent
        node_data_root = (Path.cwd() / "data").resolve()
        mask_root = node_data_root if (
            runtime_root == node_data_root or node_data_root in runtime_root.parents
        ) else runtime_root
        if mask_root in {Path("/"), Path("/usr"), Path("/var"), Path("/tmp"), Path("/home"), Path.cwd()}:
            raise SecurityError("invalid private data namespace root")
        self._systemd_exact_directory(runtime_root, mask_root)

        # 任务只能绑定自身 workdir；另一个任务或 owner 即使路径存在也不能绑定。
        workload_root = self._systemd_exact_directory(self._root / "workload" / workload_id, self._root)
        workspace_root = self._systemd_exact_directory(cwd, workload_root)
        readonly: list[Path] = []
        writable: list[Path] = [workspace_root]
        # 嵌套工作目录仍可读取当前任务的 workspace/inputs 等同级内容，
        # 但只有该 cwd 可写；父 workspace 不会变成可写或暴露其他任务。
        full_workspace = workload_root / "workspace"
        if full_workspace in cwd.parents:
            readonly.append(self._systemd_exact_directory(full_workspace, workload_root))
        if (
            len(writable_paths) > 2 or not writable_paths or writable_paths[0] != cwd
            or bool(platform_group) != (len(writable_paths) == 2)
        ):
            raise SecurityError("invalid managed mount paths")
        if len(writable_paths) == 2:
            home_root = self._system_users.home_root(self._plugin_id)
            home = writable_paths[1]
            if home_root not in home.parents:
                raise SecurityError("managed process HOME is outside its owner")
            self._systemd_exact_directory(home_root, runtime_root)
            home = self._systemd_exact_directory(home, home_root)
            try:
                self._system_users.validate_platform_home(
                    platform_group, home, owner_plugin_id=self._plugin_id, workload_id=workload_id,
                )
            except SystemUserError as exc:
                raise SecurityError(str(exc)) from exc
            writable.append(home)
        cache = self._systemd_cache_bind_root(executable)
        if cache is not None:
            readonly.append(cache)
        paths = [mask_root, *writable, *readonly]
        if any(mask_root not in path.parents for path in [*writable, *readonly]):
            raise SecurityError("managed mount path outside private data namespace")
        # systemd 的 bind/临时文件系统属性把冒号解释为源/目标/选项分隔符。
        if any(":" in str(path) or "%" in str(path) for path in paths):
            raise SecurityError("invalid managed systemd namespace path")
        output = [
            "--property=TemporaryFileSystem=" + self._systemd_path(mask_root) + ":ro,mode=0711",
            "--property=BindPaths=" + " ".join(self._systemd_path(path) for path in writable),
        ]
        if readonly:
            output.append("--property=BindReadOnlyPaths=" + " ".join(self._systemd_path(path) for path in readonly))
        return tuple(output)

    async def _start_native_process(
        self,
        argv: tuple[str, ...],
        isolation: Mapping[str, object],
        cwd: Path,
        workload_id: str,
        writable: tuple[str, ...],
        env: dict[str, str],
    ) -> tuple[asyncio.subprocess.Process, int]:
        """等待原生账户启动器完成降权与资源隔离后返回真实任务 PID。"""
        request = self._native_request(argv, isolation, cwd, workload_id, env)
        username = await asyncio.to_thread(
            self._prepare_native_workload, isolation, cwd, workload_id, writable,
        )
        if username != request.username:
            raise SecurityError("native job account identity mismatch")
        return await self._start_launcher(self._native_launcher_argv(), request, workload_id)

    def _native_request(
        self, argv: tuple[str, ...], isolation: Mapping[str, object], cwd: Path,
        workload_id: str, env: dict[str, str],
    ) -> LaunchRequest:
        """构造内部启动协议，资源参数在外部副作用前完成验证。"""
        memory_mb = isolation.get("memory_limit_mb")
        if isinstance(memory_mb, bool) or not isinstance(memory_mb, int):
            raise SecurityError("invalid managed process memory limit")
        return LaunchRequest.from_data({
            "username": self._workload_username(workload_id), "argv": list(argv), "cwd": str(cwd), "env": env,
            "cpu_percent": isolation.get("cpu_limit_percent"),
            "memory_bytes": memory_mb * 1024**2,
            "pids_limit": isolation.get("pids_limit"),
        })

    @staticmethod
    def _native_launcher_argv() -> tuple[str, ...]:
        """兼容源码与冻结包的受信启动器入口。"""
        launcher = Path(__file__).with_name("native_process.py").resolve()
        return (
            (sys.executable, "--native-workload")
            if getattr(sys, "frozen", False)
            else (sys.executable, "-I", str(launcher))
        )

    async def _start_launcher(
        self, launcher_argv: tuple[str, ...], request: LaunchRequest, workload_id: str,
        *, env: dict[str, str] | None = None, systemd_unit: str = "",
    ) -> tuple[asyncio.subprocess.Process, int]:
        """等待受信启动器确认真实任务启动，失败则收回启动资源。"""
        process = await asyncio.create_subprocess_exec(
            *launcher_argv,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, start_new_session=(os.name != "nt"),
            env=env,
        )
        try:
            if process.stdin is None or process.stderr is None:
                raise RuntimeError("native launcher pipes are unavailable")
            process.stdin.write(json.dumps(request.to_data(), ensure_ascii=True).encode("utf-8") + b"\n")
            await process.stdin.drain()
            process.stdin.close()
            frame = await asyncio.wait_for(process.stderr.readline(), timeout=20)
            text = frame.decode("ascii", errors="replace").strip()
            if not text.startswith(READY_PREFIX) or not text[len(READY_PREFIX):].isdigit():
                failure = re.fullmatch(r"SM_PROCESS_FAILED:(permission_denied|operation_failed|invalid_parameter|internal_error):(-?\d{1,10})", text)
                if failure:
                    raise SecurityError(f"native account isolation startup failed ({failure[1]}, system error {failure[2]})")
                raise SecurityError("native account isolation startup failed")
            process_id = int(text[len(READY_PREFIX):])
            if process_id < 1:
                raise SecurityError("native launcher returned an invalid process id")
            return process, process_id
        except BaseException:
            try:
                if systemd_unit:
                    await self._control_systemd(systemd_unit)
            finally:
                try:
                    await self._terminate_process(process)
                finally:
                    await asyncio.to_thread(self._system_users.terminate_job_processes, workload_id, owner_plugin_id=self._plugin_id)
            raise

    def _prepare_native_workload(
        self,
        isolation: Mapping[str, object],
        cwd: Path,
        workload_id: str,
        writable: tuple[str, ...],
    ) -> str:
        """在创建进程前应用目录配额并授权本任务账户。"""
        if isolation.get("mode") != "restricted":
            raise SecurityError("managed process requires restricted isolation mode")
        if not isinstance(isolation.get("run_as_user"), str) or not str(isolation["run_as_user"]).strip():
            raise SecurityError("managed process requires an account policy")
        disk = isolation.get("disk_limit_mb")
        if isinstance(disk, bool) or not isinstance(disk, int) or disk < 128:
            raise SecurityError("invalid managed process disk limit")
        username = self._ensure_workload_user(
            str(isolation.get("run_as_user") or ""), workload_id,
            platform_group=str(isolation.get("platform_group") or ""),
        )
        self._system_users.enforce_workload_quota(cwd, quota_bytes=disk * 1024**2)
        if os.name == "nt":
            from node_agent.services.system_users.backends import require_backend

            outcome = require_backend("启动隔离任务").harden_home(cwd, username)
            if not outcome.ok:
                raise SecurityError("managed process directory ACL failed")
        else:
            self._protect_workload_directories(workload_id, cwd, username)
            for name in writable:
                target = cwd / name
                target.mkdir(mode=0o700, exist_ok=True)
                if target.is_symlink():
                    raise SecurityError("工作负载可写目录不能是链接")
                shutil.chown(target, user=username, group=username)
        return username

    async def signal_process(self, workload_id: str, pid: int, signal_name: str) -> dict[str, object]:
        """向 owner 管理的后台进程发送受限信号。"""
        self._require("runtime.process")
        self._require_capability("process.managed")
        normalized_signal = str(signal_name or "").upper()
        if normalized_signal not in _ALLOWED_SIGNALS:
            raise ValueError(f"不支持的信号: {signal_name}")
        tracked = self._owned_process(workload_id, pid)
        if tracked.systemd_unit and normalized_signal in {"PAUSE", "RESUME"}:
            await self._control_systemd(tracked.systemd_unit, "SIGSTOP" if normalized_signal == "PAUSE" else "SIGCONT")
        elif tracked.systemd_unit and normalized_signal == "KILL":
            await self._control_systemd(tracked.systemd_unit, "SIGKILL")
            await self._terminate_tracked_process(tracked)
        elif normalized_signal == "TERM":
            await self._terminate_tracked_process(tracked)
        elif normalized_signal == "KILL" and os.name == "nt":
            await self._terminate_tracked_process(tracked)
        elif normalized_signal == "KILL":
            self._send_os_signal(pid, signal_module.SIGKILL)
        elif os.name == "nt":
            await asyncio.to_thread(self._suspend_windows_job, pid, normalized_signal == "PAUSE")
        elif normalized_signal == "PAUSE":
            self._send_os_signal(pid, signal_module.SIGSTOP)
        else:
            self._send_os_signal(pid, signal_module.SIGCONT)
        if normalized_signal == "KILL" and tracked.native:
            await asyncio.to_thread(self._system_users.terminate_job_processes, workload_id, owner_plugin_id=self._plugin_id)
        return {"pid": int(pid), "signal": normalized_signal}

    @staticmethod
    def _suspend_windows_job(pid: int, suspended: bool) -> None:
        """暂停或恢复受控任务的现有进程树。"""
        import psutil

        parent = psutil.Process(pid)
        for process in (*parent.children(recursive=True), parent):
            try:
                process.suspend() if suspended else process.resume()
            except psutil.NoSuchProcess:
                continue

    async def probe_process(self, workload_id: str, pid: int) -> dict[str, object]:
        """探测 owner 管理的后台进程状态与资源用量。

        资源字段（``cpu_usage_pct`` / ``memory_used_bytes`` /
        ``memory_limit_bytes``）为可选增强信息：平台不提供 psutil、进程已退出
        或采样失败时统一返回 ``None``，绝不影响 ``status`` / ``exit_code`` 的
        权威结论。
        """
        self._require("runtime.process")
        self._require_capability("process.managed")
        tracked = self._processes.get(int(pid))
        if tracked is not None:
            if tracked.workload_id != str(workload_id):
                raise PermissionError("进程不属于当前工作负载")
            terminal = self._terminal_processes.get(int(pid))
            running = tracked.process.returncode is None or not tracked.monitor_task.done()
            result = {
                "pid": int(pid),
                "status": "running" if running else terminal.status if terminal is not None else self._status_from_exit(tracked.process.returncode),
                "exit_code": None if running else tracked.process.returncode,
                "finished_at": terminal.finished_at if terminal is not None and terminal.workload_id == str(workload_id) else None,
            }
            result.update(await asyncio.to_thread(self._sample_process_resources, int(pid)) if running else {
                "cpu_usage_pct": None,
                "memory_used_bytes": None,
                "memory_limit_bytes": None,
            })
            return result
        terminal = self._terminal_processes.get(int(pid))
        if terminal is not None:
            if terminal.workload_id != str(workload_id):
                raise PermissionError("进程不属于当前工作负载")
            return {
                "pid": int(pid),
                "status": terminal.status,
                "exit_code": terminal.exit_code,
                "finished_at": terminal.finished_at,
                "cpu_usage_pct": None,
                "memory_used_bytes": None,
                "memory_limit_bytes": None,
            }
        running = await asyncio.to_thread(self._pid_is_running, int(pid))
        return {
            "pid": int(pid),
            "status": "running" if running else "lost",
            "exit_code": None,
            # 非本运行时拥有的进程不采集资源，避免越权读取其他工作负载。
            "cpu_usage_pct": None,
            "memory_used_bytes": None,
            "memory_limit_bytes": None,
        }

    async def cleanup_workload(
        self,
        workload_id: str,
        retain_paths: Sequence[str] = (),
    ) -> dict[str, object]:
        """终止工作负载进程、保留指定目录并清理 owner 工作区。"""
        self._require("runtime.workspace")
        self._require_capability("workspace")
        normalized_id = str(workload_id or "").strip()
        for process_id, tracked in tuple(self._processes.items()):
            if tracked.workload_id != normalized_id:
                continue
            await self._terminate_tracked_process(tracked)
            tracked.monitor_task.cancel()
            self._processes.pop(process_id, None)
            # 丢弃 CPU 差分基准，避免同一 PID 被新工作负载复用时给出错误速率。
            self._process_cpu_samples.pop(process_id, None)
        for process_id, terminal in tuple(self._terminal_processes.items()):
            if terminal.workload_id == normalized_id:
                self._terminal_processes.pop(process_id, None)
                self._process_cpu_samples.pop(process_id, None)
        workload_root = self._resolve("workload", normalized_id, "")
        retained: list[str] = []
        if workload_root.exists():
            # 清理会把产物 move 到 retained（写入）并删除工作区。切根期间搬
            # 产物会让它们留在旧根、新根看不到。终止进程始终允许，只有落盘
            # 这一步需要准入——否则迁移期间卡住的清理永远做不完。
            self._write_allowed()
            # **两侧都要进资源互斥**：只挡切根挡不住 GC。工作区被 GC 认领后
            # 进入计量，清理把产物搬走、工作区删掉，GC 再 rmtree 残留；反过来
            # retained 目录被 GC 回收，刚搬进去的产物会立刻消失（子代理第 8
            # 轮指出 cleanup 是唯一没有资源互斥的落盘路径）。
            #
            # 锁顺序与 ``move()`` 一致：按 ``(scope, id)`` 字典序，retained 在
            # workload 之前，避免两条路径交叉持有导致死锁。没有要保留的产物
            # 时只取 workload 一侧——否则会给每次清理都造一个空的
            # ``retained/<id>`` 目录。
            from node_agent.services.system_storage.contracts import StorageError

            with contextlib.ExitStack() as stack:
                if retain_paths:
                    stack.enter_context(self._resource_write_guard("retained", normalized_id))
                    retained_root = self._resolve("retained", normalized_id, "")
                    if os.name == "posix":
                        descriptor = os.open(retained_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                        try:
                            os.fchown(descriptor, os.geteuid(), os.getegid())
                            os.fchmod(descriptor, 0o700)
                        finally:
                            os.close(descriptor)
                    else:
                        from node_agent.services.system_users.backends import require_backend

                        outcome = require_backend("保留产物").harden_home(retained_root, "*S-1-5-18")
                        if not outcome.ok:
                            raise SecurityError("retained directory ACL failed")
                try:
                    stack.enter_context(
                        self._resource_write_guard(
                            "workload", normalized_id, require_existing=True,
                        )
                    )
                except StorageError as exc:
                    if exc.code != "RESOURCE_NOT_FOUND":
                        raise
                    # 检查到入锁之间被 GC 删掉了：清理目标已不存在，按成功处理。
                    await asyncio.to_thread(self._cleanup_workload_user, normalized_id)
                    return {
                        "workload_id": normalized_id,
                        "retained_paths": tuple(retained),
                    }
                for relative_path in retain_paths:
                    normalized_path = self._validate_relative(relative_path)
                    source = self._resolve("workload", normalized_id, normalized_path)
                    if not source.exists():
                        continue
                    target = self._resolve("retained", normalized_id, normalized_path)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if target.exists():
                        if target.is_dir():
                            shutil.rmtree(target)
                        else:
                            target.unlink()
                    shutil.move(str(source), str(target))
                    self._artifact_ledger.relocate_prefix(source, target)
                    retained.append(normalized_path)
                await asyncio.to_thread(self._system_users.release_workload_quota, workload_root)
                self._artifact_ledger.remove_prefix(workload_root)
                shutil.rmtree(workload_root)
        await asyncio.to_thread(self._cleanup_workload_user, normalized_id)
        if not workload_root.exists():
            from node_agent.services.system_storage.data_root import (
                release_resource_lock_file,
            )

            release_resource_lock_file(workload_root)
        return {"workload_id": normalized_id, "retained_paths": tuple(retained)}

    async def enumerate_devices(self) -> DeviceEnumerationResult:
        """只读枚举节点串口（ttyS/ttyUSB/ttyACM 含 by-id 映射）与 USB 设备。"""
        self._require("runtime.device.read")
        self._require_capability("device.enumerate")
        return await asyncio.to_thread(
            enumerate_host_devices,
            dev_root=self._dev_root,
            sysfs_root=self._sysfs_root,
            platform_name=self._platform_name,
        )

    async def grant_device_access(
        self,
        *,
        vendor_id: str = "",
        product_id: str = "",
        serial: str = "",
        by_id_path: str = "",
        user: str = "nut",
        group: str = "nut",
        mode: str = "0660",
    ) -> dict[str, object]:
        """为已枚举设备生成 owner 前缀 udev 规则（仅允许授权给受限用户）。"""
        self._require("runtime.device.access")
        self._require_capability("device.access")
        return await self._device_access.grant(
            vendor_id=vendor_id,
            product_id=product_id,
            serial=serial,
            by_id_path=by_id_path,
            user=user,
            group=group,
            mode=mode,
        )

    async def revoke_device_access(self, rule_id: str) -> dict[str, object]:
        """回收当前 owner 登记的 udev 规则并 reload。"""
        self._require("runtime.device.access")
        self._require_capability("device.access")
        return await self._device_access.revoke(rule_id)

    async def list_device_access(self) -> list[dict[str, object]]:
        """列出当前 owner 登记的设备授权规则。"""
        self._require("runtime.device.access")
        self._require_capability("device.access")
        return self._device_access.list_rules()

    async def start_managed_service(
        self,
        *,
        service_id: str,
        scope: str,
        resource_id: str,
        argv: Sequence[str],
        cwd: str = "",
        env: Mapping[str, str] | None = None,
        env_allowlist: Sequence[str] | None = None,
        run_as_user: str = "",
        expected_sha256: str = "",
        restart_policy: str = "on_failure",
        max_restarts: int = 5,
        backoff_initial_seconds: float = 1.0,
        backoff_max_seconds: float = 60.0,
        backoff_multiplier: float = 2.0,
        reset_uptime_seconds: float = 60.0,
        state_action: str = "",
        event_context: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        """启动 owner 绑定的长驻托管进程（必须通过 artifact.download sha256 校验）。"""
        self._require("runtime.service")
        self._require_capability("service.managed")
        return await self._service_supervisor.start(
            service_id=service_id,
            scope=scope,
            resource_id=resource_id,
            argv=argv,
            cwd=cwd,
            env=env,
            env_allowlist=env_allowlist,
            run_as_user=run_as_user,
            expected_sha256=expected_sha256,
            restart_policy=restart_policy,
            max_restarts=max_restarts,
            backoff_initial_seconds=backoff_initial_seconds,
            backoff_max_seconds=backoff_max_seconds,
            backoff_multiplier=backoff_multiplier,
            reset_uptime_seconds=reset_uptime_seconds,
            state_action=state_action,
            event_context=event_context,
        )

    async def stop_managed_service(self, service_id: str) -> dict[str, object]:
        """停止并清理 owner 管理的托管服务。"""
        self._require("runtime.service")
        self._require_capability("service.managed")
        return await self._service_supervisor.stop(service_id)

    async def probe_managed_service(self, service_id: str) -> dict[str, object]:
        """探测托管服务状态（含防 PID 复用校验）。"""
        self._require("runtime.service")
        self._require_capability("service.managed")
        return await self._service_supervisor.probe(service_id)

    async def list_managed_services(self) -> list[dict[str, object]]:
        """列出当前 owner 登记的所有托管服务状态。"""
        self._require("runtime.service")
        self._require_capability("service.managed")
        return self._service_supervisor.list_services()

    async def recover_managed_services(self) -> list[dict[str, object]]:
        """Agent 重启后恢复或接管此前运行中的托管服务。"""
        self._require("runtime.service")
        self._require_capability("service.managed")
        return await self._service_supervisor.recover()

    async def shutdown_system(
        self,
        *,
        idempotency_key: str,
        delay_seconds: int = 0,
        reason: str = "",
        operation: str = "shutdown",
    ) -> dict[str, object]:
        """通过受控系统操作执行或调度延时关机。"""
        self._require("runtime.system.power")
        self._require_capability("system.power")
        return await self._power_controller.shutdown(
            idempotency_key=idempotency_key,
            delay_seconds=delay_seconds,
            reason=reason,
            operation=operation,
        )

    async def cancel_system_shutdown(self, *, idempotency_key: str = "") -> dict[str, object]:
        """取消待执行的延时关机。"""
        self._require("runtime.system.power")
        self._require_capability("system.power")
        return await self._power_controller.cancel_shutdown(idempotency_key=idempotency_key)

    async def get_system_power_status(self) -> dict[str, object]:
        """查询当前 owner 的本地关机执行状态记录。"""
        self._require("runtime.system.power")
        self._require_capability("system.power")
        return self._power_controller.get_status()

    async def send_wol_magic_packet(
        self,
        *,
        mac_address: str,
        broadcast_address: str = "255.255.255.255",
        port: int = 9,
        interface_ip: str = "",
    ) -> dict[str, object]:
        """构造并发送标准 102 字节网络唤醒魔术包。"""
        self._require("runtime.system.power")
        self._require_capability("system.power")
        return await self._power_controller.send_wol_magic_packet(
            mac_address=mac_address,
            broadcast_address=broadcast_address,
            port=port,
            interface_ip=interface_ip,
        )

    async def close(self, *, stop_managed_services: bool = True) -> None:
        """关闭 Port 自有资源。"""
        for process_id, tracked in tuple(self._processes.items()):
            with contextlib.suppress(Exception):
                await self._terminate_tracked_process(tracked)
            tracked.monitor_task.cancel()
            self._processes.pop(process_id, None)
        self._terminal_processes.clear()
        await self._service_supervisor.close(stop_processes=stop_managed_services)
        await self._power_controller.close()

    def _resolve(self, scope: str, resource_id: str, relative_path: str) -> Path:
        normalized_scope = str(scope or "").strip()
        if normalized_scope not in _SCOPES:
            raise ValueError(f"运行时 scope 非法: {scope!r}")
        normalized_id = str(resource_id or "").strip()
        if not _RESOURCE_RE.fullmatch(normalized_id) or normalized_id in {".", ".."} or ".." in normalized_id:
            raise SecurityError(f"运行时资源 ID 非法: {resource_id!r}")
        relative = self._validate_relative(relative_path)
        base = self._root.joinpath(normalized_scope, normalized_id).resolve()
        target = base.joinpath(relative).resolve() if relative else base
        if target != self._root and self._root not in target.parents:
            raise SecurityError(f"运行时路径越界: {relative_path!r}")
        return target

    def _resolve_no_symlink(self, scope: str, resource_id: str, relative: str) -> Path:
        """解析工作区相对路径并拒绝任何符号链接跳转。"""
        target = self._resolve(scope, resource_id, relative)
        normalized_scope = str(scope or "").strip()
        normalized_id = str(resource_id or "").strip()
        scope_dir = self._root.joinpath(normalized_scope)
        raw_base = scope_dir.joinpath(normalized_id)
        if scope_dir.is_symlink() or raw_base.is_symlink():
            raise SecurityError(f"运行时路径不允许符号链接: {relative!r}")
        base = raw_base.resolve()
        if base not in target.parents:
            raise SecurityError(f"运行时路径越界: {relative!r}")
        current = base.joinpath(relative)
        while current != base:
            if current.is_symlink():
                raise SecurityError(f"运行时路径不允许符号链接: {relative!r}")
            current = current.parent
        return target

    @staticmethod
    def _validate_relative(value: str) -> str:
        """校验相对路径。"""
        text = str(value or "").strip()
        if not text:
            return ""
        path = Path(text)
        if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
            raise SecurityError(f"运行时相对路径非法: {value!r}")
        # Windows 上 ``C:foo``（盘符相对）、``/foo``、``\\foo`` 都不是
        # ``is_absolute()``，但拼接后可能落到磁盘工作目录或当前盘根；
        # 这些语义在 POSIX 上也不应作为相对路径接受。
        pure = PureWindowsPath(text)
        if pure.drive or pure.root or ":" in text:
            raise SecurityError(f"运行时相对路径非法: {value!r}")
        return path.as_posix()

    def _require(self, permission: str) -> None:
        """校验插件运行时权限。"""
        if permission in _CRITICAL_RUNTIME_PERMISSIONS:
            if permission not in self._permissions:
                raise PermissionError(f"节点插件 {self._plugin_id} 缺少关键权限: {permission}")
            return
        if permission not in self._permissions and "runtime.*" not in self._permissions and "*" not in self._permissions:
            raise PermissionError(f"节点插件 {self._plugin_id} 缺少权限: {permission}")

    def _safe_enabled(self, key: str, default: bool) -> bool:
        """读取宿主通用安全配置。"""
        if self._config_getter is None:
            return default
        try:
            config = self._config_getter() or {}
        except Exception:
            return default
        safe = config.get("safe") if isinstance(config, dict) else None
        return bool(safe.get(key, default)) if isinstance(safe, dict) else default

    def _require_capability(self, capability: str) -> None:
        """校验插件 manifest 已申领中性运行时能力。"""
        if capability not in self._capabilities:
            raise PermissionError(f"节点插件 {self._plugin_id} 未声明运行时能力: {capability}")

    def _outbound_action(self, short_name: str) -> str:
        """校验插件回传 action 已声明且归当前 owner。"""
        full_action = f"plugin:{self._plugin_id}:{str(short_name or '').strip()}"
        spec = get_all_actions().get(full_action)
        if (
            spec is None
            or spec.owner_plugin_id != self._plugin_id
            or spec.direction not in {"node_to_panel", "bidirectional"}
        ):
            raise PermissionError(f"节点插件 {self._plugin_id} 未声明回传 action: {short_name}")
        return full_action

    def _validate_process_executable(self, executable: str) -> None:
        """只允许当前解释器或 owner 根目录内的可执行文件。"""
        target = Path(str(executable or "")).expanduser().resolve()
        interpreter = Path(sys.executable).resolve()
        if target == interpreter:
            return
        requested = Path(str(executable or ""))
        if self._trusted_system_python(requested):
            return
        if target == self._root or self._root in target.parents:
            return
        raise PermissionError(f"插件进程可执行文件不在受控范围: {executable}")

    @staticmethod
    def _validate_argv(argv: Sequence[str]) -> tuple[str, ...]:
        """校验 direct argv。"""
        arguments = tuple(str(item) for item in argv)
        if not arguments or any(not item or "\x00" in item for item in arguments):
            raise ValueError("argv 非法")
        return arguments

    @staticmethod
    def _validate_env(env: Mapping[str, str]) -> dict[str, str]:
        """校验子进程环境变量。"""
        output = os.environ.copy()
        for key, value in env.items():
            name = str(key or "")
            if not _ENV_KEY_RE.fullmatch(name):
                raise ValueError(f"环境变量名非法: {key!r}")
            text = str(value)
            if "\x00" in text:
                raise ValueError(f"环境变量值非法: {name}")
            output[name] = text
        return output

    async def _emit_output(
        self,
        full_action: str,
        context: Mapping[str, object],
        stream: str,
        payload: bytes,
    ) -> None:
        """分块回传进程输出。"""
        for sequence, offset in enumerate(range(0, len(payload), _OUTPUT_CHUNK_BYTES)):
            chunk = payload[offset:offset + _OUTPUT_CHUNK_BYTES]
            data = dict(context)
            data.update({
                "stream": stream,
                "seq": sequence,
                "bytes_b64": base64.b64encode(chunk).decode("ascii"),
            })
            await self._websocket.websocket_send_json({"action": full_action, "data": data})

    async def _stream_process_output(self, process, action, context) -> None:
        async def forward(stream, reader):
            sequence = 0
            while chunk := await reader.read(_OUTPUT_CHUNK_BYTES):
                data = dict(context)
                data.update(stream=stream, seq=sequence, bytes_b64=base64.b64encode(chunk).decode("ascii"))
                try:
                    await asyncio.wait_for(
                        self._websocket.websocket_send_json({"action": action, "data": data}), timeout=10,
                    )
                except Exception as exc:
                    if sequence == 0 or sequence % 128 == 0:
                        logging.getLogger(__name__).warning("进程输出传递失败 stream=%s error=%s", stream, type(exc).__name__)
                sequence += 1

        tasks = [asyncio.create_task(forward(name, reader)) for name, reader in (
            ("stdout", process.stdout), ("stderr", process.stderr),
        ) if reader is not None]
        try:
            await asyncio.gather(process.wait(), *tasks)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _monitor_process(
        self,
        *,
        workload_id: str,
        process: asyncio.subprocess.Process,
        timeout_seconds: int,
        output_action: str,
        state_action: str,
        event_context: Mapping[str, object],
        process_id: int | None = None,
        native: bool = False,
        systemd_unit: str = "",
    ) -> None:
        """监控后台进程并回传输出和终态。"""
        timed_out = False
        finished_at = None
        tracked_pid = process_id if process_id is not None else process.pid
        try:
            try:
                await asyncio.wait_for(
                    self._stream_process_output(process, output_action, event_context),
                    timeout=timeout_seconds,
                )
            except asyncio.TimeoutError:
                timed_out = True
                if systemd_unit:
                    await self._control_systemd(systemd_unit)
                await self._terminate_process(process)
                if native:
                    await asyncio.to_thread(self._system_users.terminate_job_processes, workload_id, owner_plugin_id=self._plugin_id)
            finished_at = time.time()
            data = dict(event_context)
            data.update({
                "workload_id": workload_id,
                "pid": tracked_pid,
                "status": "timeout" if timed_out else self._status_from_exit(process.returncode),
                "exit_code": process.returncode,
                "finished_at": finished_at,
            })
            await self._websocket.websocket_send_json({"action": state_action, "data": data})
        finally:
            try:
                if systemd_unit:
                    await self._control_systemd(systemd_unit)
            finally:
                try:
                    if native:
                        await asyncio.to_thread(self._system_users.terminate_job_processes, workload_id, owner_plugin_id=self._plugin_id)
                finally:
                    if tracked_pid is not None:
                        process_id = int(tracked_pid)
                        self._terminal_processes[process_id] = _TerminalProcess(
                            workload_id, process.returncode, finished_at,
                            "timeout" if timed_out else self._status_from_exit(process.returncode),
                        )
                        while len(self._terminal_processes) > 1024:
                            self._terminal_processes.pop(next(iter(self._terminal_processes)))
                        self._processes.pop(process_id, None)
                        self._process_cpu_samples.pop(process_id, None)

    def _owned_process(self, workload_id: str, pid: int) -> _TrackedProcess:
        """返回属于当前工作负载的进程。"""
        tracked = self._processes.get(int(pid))
        if tracked is None:
            raise ProcessLookupError(pid)
        if tracked.workload_id != str(workload_id):
            raise PermissionError("进程不属于当前工作负载")
        return tracked

    async def _terminate_process(self, process: asyncio.subprocess.Process) -> None:
        """优雅终止进程组，超时后强制终止。"""
        if process.returncode is not None:
            return
        with contextlib.suppress(ProcessLookupError, OSError):
            if os.name == "nt":
                process.terminate()
            else:
                os.killpg(os.getpgid(process.pid), signal_module.SIGTERM)
        try:
            await asyncio.wait_for(process.wait(), timeout=_TERMINATE_GRACE_SECONDS)
            return
        except asyncio.TimeoutError:
            pass
        with contextlib.suppress(ProcessLookupError, OSError):
            if os.name == "nt":
                process.kill()
            else:
                os.killpg(os.getpgid(process.pid), signal_module.SIGKILL)
        with contextlib.suppress(Exception):
            await process.wait()

    async def _terminate_tracked_process(self, tracked: _TrackedProcess) -> None:
        """终止启动器后按任务账户清除脱离进程组的进程。"""
        try:
            if tracked.systemd_unit:
                await self._control_systemd(tracked.systemd_unit)
            await self._terminate_process(tracked.process)
        finally:
            if tracked.native:
                await asyncio.to_thread(self._system_users.terminate_job_processes, tracked.workload_id, owner_plugin_id=self._plugin_id)

    @staticmethod
    async def _control_systemd(unit: str, signal_name: str = "") -> None:
        """仅停止或发送信号到本启动器派生的瞬时服务。"""
        if not re.fullmatch(r"sm-workload-[a-f0-9]{24}-[a-f0-9]{12}\.service", unit):
            raise SecurityError("invalid managed systemd unit")
        if signal_name and signal_name not in {"SIGKILL", "SIGSTOP", "SIGCONT"}:
            raise SecurityError("invalid managed systemd signal")
        arguments = ("kill", "--kill-whom=all", f"--signal={signal_name}") if signal_name else ("stop",)
        process = await asyncio.create_subprocess_exec(
            "systemctl", *arguments, "--", unit,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            await asyncio.wait_for(process.communicate(), timeout=10)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
            raise RuntimeError("managed systemd cleanup timed out") from None
        if process.returncode not in {0, 5}:
            raise RuntimeError("managed systemd cleanup failed")

    @staticmethod
    def _systemd_path(path: Path) -> str:
        """为 systemd 的路径列表编码单个绝对路径。"""
        value = str(path)
        if any(character in value for character in ("\n", "\r", "\0")):
            raise SecurityError("invalid managed systemd path")
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

    @staticmethod
    def _send_os_signal(pid: int, signal_value: signal_module.Signals) -> None:
        """向进程组发送信号。"""
        if os.name == "nt":
            os.kill(pid, signal_value)
            return
        try:
            os.killpg(os.getpgid(pid), signal_value)
        except OSError:
            os.kill(pid, signal_value)

    @staticmethod
    def _pid_is_running(pid: int) -> bool:
        """检查系统进程是否仍存在。"""
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    @staticmethod
    def _status_from_exit(exit_code: int | None) -> str:
        """把退出码转换为通用状态。"""
        if exit_code is None:
            return "running"
        return "completed" if exit_code == 0 else "failed"

    def _sample_process_resources(self, pid: int) -> dict[str, object]:
        """采样本运行时拥有的进程 CPU 与内存用量。

        返回三个可选字段；psutil 不可用、进程已退出或无权限读取时统一为
        ``None``。CPU 使用率按两次 probe 之间的实际 CPU 时间差计算，因此首次
        采样返回 ``None``，第二次开始才有意义的值。
        """
        empty = {
            "cpu_usage_pct": None,
            "memory_used_bytes": None,
            "memory_limit_bytes": None,
        }
        try:
            import psutil
        except Exception:
            return empty
        try:
            process = psutil.Process(int(pid))
            with process.oneshot():
                times = process.cpu_times()
                memory_info = process.memory_info()
        except Exception:
            return empty

        now = time.monotonic()
        cpu_seconds = float(times.user) + float(times.system)
        cpu_usage_pct = None
        previous = self._process_cpu_samples.get(int(pid))
        if previous is not None:
            previous_cpu, previous_ts = previous
            elapsed = now - previous_ts
            delta_cpu = cpu_seconds - previous_cpu
            # 进程重启或时钟回退会得到负差值，此时跳过本次而不是报假值。
            if elapsed >= _RESOURCE_SAMPLE_MIN_INTERVAL_SECONDS and delta_cpu >= 0:
                cpu_usage_pct = delta_cpu / elapsed * 100.0
        self._process_cpu_samples[int(pid)] = (cpu_seconds, now)

        memory_used = int(memory_info.rss) if memory_info is not None else None
        return {
            "cpu_usage_pct": cpu_usage_pct,
            "memory_used_bytes": memory_used,
            "memory_limit_bytes": self._process_memory_limit(),
        }

    @staticmethod
    def _process_memory_limit() -> int | None:
        """返回进程可用内存上限。

        优先读取当前 cgroup 的 ``MemoryMax``（systemd-run 隔离会设置它），
        读不到时回落到宿主机物理内存总量，供上报端换算百分比。
        """
        for path in (
            "/sys/fs/cgroup/memory.max",
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
        ):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    raw = handle.read().strip()
            except OSError:
                continue
            if not raw or raw == "max":
                continue
            try:
                value = int(raw)
            except ValueError:
                continue
            # cgroup v1 用接近 i64 上限的值表示"无限制"。
            if value <= 0 or value >= 1 << 60:
                continue
            return value
        try:
            import psutil

            return int(psutil.virtual_memory().total)
        except Exception:
            return None

    def _restricted_env(
        self,
        env: Mapping[str, str],
        isolation: Mapping[str, object],
    ) -> dict[str, str]:
        """按隔离声明过滤环境变量。"""
        raw_allowlist = isolation.get("env_allowlist")
        if not isinstance(raw_allowlist, (list, tuple)):
            raise ValueError("isolation.env_allowlist 必须是数组")
        allowlist = {str(item) for item in raw_allowlist}
        source = self._validate_env(env)
        output = {key: value for key, value in source.items() if key in allowlist}
        if os.name == "nt":
            system_root = os.environ.get("SystemRoot") or "C:\\Windows"
            output["SystemRoot"] = system_root
            output.setdefault("PATH", str(Path(system_root) / "System32"))
        else:
            output.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
        return output

    def _restricted_argv(
        self,
        argv: tuple[str, ...],
        isolation: Mapping[str, object],
        cwd: Path,
        workload_id: str,
        writable_directories: tuple[str, ...] = (),
    ) -> tuple[str, ...]:
        """把 direct argv 包装为宿主受控隔离执行。"""
        if str(isolation.get("mode") or "") != "restricted":
            raise SecurityError("managed process requires restricted isolation mode")
        self._native_request(argv, isolation, cwd, workload_id, {})
        raw_disk_limit = isolation.get("disk_limit_mb")
        if isinstance(raw_disk_limit, bool) or not isinstance(raw_disk_limit, int) or not 128 <= raw_disk_limit <= 1024**3:
            raise SecurityError("invalid managed process disk limit")
        run_as_user = str(isolation.get("run_as_user") or "").strip()
        cpu_percent = int(isolation.get("cpu_limit_percent") or 0)
        memory_mb = int(isolation.get("memory_limit_mb") or 0)
        pids_limit = int(isolation.get("pids_limit") or 0)
        disk_limit_mb = int(isolation.get("disk_limit_mb") or 0)
        allow_fallback = isolation.get("allow_insecure_fallback", False)
        if not run_as_user or cpu_percent < 1 or memory_mb < 128 or pids_limit < 16 or disk_limit_mb < 128:
            raise SecurityError("invalid managed process isolation limits")
        if not isinstance(allow_fallback, bool):
            raise ValueError("isolation.allow_insecure_fallback 必须是布尔值")
        platform_group = str(isolation.get("platform_group") or "").strip()
        workload_user = self._ensure_workload_user(run_as_user, workload_id, platform_group=platform_group)
        self._system_users.enforce_workload_quota(cwd, quota_bytes=disk_limit_mb * 1024**2)
        for name in writable_directories:
            target = cwd / name
            target.mkdir(mode=0o700, exist_ok=True)
            if target.is_symlink():
                raise SecurityError("工作负载可写目录不能是链接")
            shutil.chown(target, user=workload_user, group=workload_user)
        # 数据准备由受信宿主完成，目录初始归宿主用户所有；在降权启动前只把
        # 当前 workload 的工作目录交给其独立用户，避免扩大到共享缓存或其他任务。
        self._protect_workload_directories(workload_id, cwd, workload_user)
        if shutil.which("systemd-run"):
            properties = (
                f"--uid={workload_user}",
                f"--gid={workload_user}",
                f"--property=CPUQuota={cpu_percent}%",
                f"--property=MemoryMax={memory_mb}M",
                f"--property=TasksMax={pids_limit}",
                "--property=IOAccounting=yes",
                "--property=PrivateTmp=yes",
                "--property=ProtectSystem=strict",
                f"--property=ReadWritePaths={self._systemd_path(cwd)}",
                "--property=UMask=0007",
                "--property=KillMode=control-group",
                "--property=TimeoutStopSec=2s",
                "--property=NoNewPrivileges=yes",
            )
            return (
                "systemd-run",
                "--pipe", "--wait", "--collect", "--service-type=exec",
                "--quiet",
                *properties,
                "--working-directory",
                str(cwd),
                "--",
                *argv,
            )
        if allow_fallback and shutil.which("setpriv"):
            return (
                "setpriv",
                "--reuid",
                workload_user,
                "--regid",
                workload_user,
                "--init-groups",
                # process_env 已由 _restricted_env 严格白名单化；setpriv 的
                # --reset-env 会再次把 HOME 重写为无家目录隔离用户的系统值，
                # 破坏 Runtime Port 为 Job 提供的私有配置/临时目录。
                "--",
                *argv,
            )
        raise SecurityError("restricted isolation requires systemd-run")

    @staticmethod
    def _workload_username(workload_id: str) -> str:
        """按 workload_id 派生稳定的任务用户名。"""
        safe_prefix = hashlib.sha256(workload_id.encode("utf-8")).hexdigest()[:12]
        return f"sm-work-{safe_prefix}"

    def _protect_workload_directories(self, workload_id: str, cwd: Path, username: str) -> None:
        """按目录句柄收紧任务根与工作目录，拒绝链接替换。"""
        root = self._resolve("workload", workload_id, "")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        descriptors: list[int] = []
        try:
            descriptor = os.open(root, flags)
            descriptors.append(descriptor)
            shutil.chown(descriptor, user=username, group=username)
            os.fchmod(descriptor, 0o700)
            for part in cwd.relative_to(root).parts:
                descriptor = os.open(part, flags, dir_fd=descriptor)
                descriptors.append(descriptor)
            shutil.chown(descriptor, user=username, group=username)
            os.fchmod(descriptor, 0o700)
        finally:
            for descriptor in reversed(descriptors):
                os.close(descriptor)

    def _ensure_workload_user(self, base_user: str, workload_id: str, *, platform_group: str = "") -> str:
        """创建或复用工作负载独立系统用户。

        用户名与 ``useradd`` 参数保持既有契约（``sm-work-<hash12>``、
        ``--system --no-create-home``），只是把执行权交给
        ``SystemUserService``，使任务用户一并进入受管注册表，便于 GC 与
        列表展示。
        """
        del base_user
        if not workload_id:
            raise SecurityError("workload user isolation requires workload_id")
        try:
            return self._system_users.ensure_job_user(workload_id, platform_group=platform_group, owner_plugin_id=self._plugin_id)
        except SystemUserError as exc:
            raise SecurityError(str(exc)) from exc

    def _cleanup_workload_user(self, workload_id: str) -> None:
        """清理工作负载独立系统用户。"""
        if not workload_id:
            return
        try:
            self._system_users.cleanup_job_user(workload_id, owner_plugin_id=self._plugin_id)
        except SystemUserError:
            # 清理是尽力而为：userdel 失败时留下孤儿由 GC 兜底。
            return

    @property
    def _system_users(self) -> SystemUserService:
        """当前节点共享的系统用户服务（按 owner 根与配置惰性构建）。"""
        service = self._system_user_service
        if service is not None:
            return service
        config: dict[str, object] = {}
        if self._config_getter is not None:
            try:
                config = self._config_getter() or {}
            except Exception:  # noqa: BLE001 - 配置不可读时退回默认
                config = {}
        raw = config.get("user_management") if isinstance(config, dict) else None
        service = SystemUserService(
            config=ServiceConfig.from_config(raw),
            data_root=self._root.parent,
        )
        self._system_user_service = service
        return service

    async def ensure_temporary_user(
        self,
        external_key: str,
        *,
        quota_bytes: int = 0,
        acquire_ref: str = "",
    ) -> dict[str, object]:
        """幂等确保本 owner 的临时用户并挂一个引用。"""
        self._require("runtime.user.managed")
        self._require_capability("user.managed")
        try:
            return await asyncio.to_thread(
                self._system_users.ensure_temporary_user,
                owner_plugin_id=self._plugin_id,
                external_key=external_key,
                quota_bytes=quota_bytes,
                acquire_ref=acquire_ref,
            )
        except SystemUserError as exc:
            raise self._user_error(exc) from exc

    async def release_temporary_user(
        self,
        external_key: str,
        *,
        ref: str = "",
    ) -> dict[str, object]:
        """释放临时用户引用；重复释放幂等。"""
        self._require("runtime.user.managed")
        self._require_capability("user.managed")
        try:
            return await asyncio.to_thread(
                self._system_users.release_temporary_user,
                owner_plugin_id=self._plugin_id,
                external_key=external_key,
                ref=ref,
            )
        except SystemUserError as exc:
            raise self._user_error(exc) from exc

    async def list_temporary_users(self) -> list[dict[str, object]]:
        """列出本 owner 名下的临时用户。"""
        self._require("runtime.user.managed")
        self._require_capability("user.managed")
        try:
            return await asyncio.to_thread(
                self._system_users.list_temporary_users,
                owner_plugin_id=self._plugin_id,
            )
        except SystemUserError as exc:
            raise self._user_error(exc) from exc

    async def cleanup_temporary_user(
        self,
        external_key: str,
        *,
        force: bool = False,
    ) -> dict[str, object]:
        """回收本 owner 的单个临时用户；``force`` 终止残留进程。"""
        self._require("runtime.user.managed")
        self._require_capability("user.managed")
        try:
            return await asyncio.to_thread(
                self._system_users.cleanup_temporary_user,
                owner_plugin_id=self._plugin_id,
                external_key=external_key,
                force=force,
            )
        except SystemUserError as exc:
            raise self._user_error(exc) from exc

    @staticmethod
    def _user_error(exc: SystemUserError) -> Exception:
        """把用户管理错误映射为运行时异常类型。

        ``permission_denied``/``conflict`` 属于调用方违规，保留 ``PermissionError``
        与 ``ValueError`` 语义；其余按运行时失败处理，便于插件侧按类型分支。
        """
        if exc.code in {"permission_denied", "unsupported"}:
            return PermissionError(exc.message)
        if exc.code in {"invalid_parameter", "conflict", "quota_unsupported"}:
            return ValueError(exc.message)
        return RuntimeError(exc.message)
