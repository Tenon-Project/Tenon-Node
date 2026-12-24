"""节点插件隔离工作进程入口，仅通过 JSON 行协议访问宿主能力。"""
from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import errno
import inspect
import json
import os
import re
import sys
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path

from node_agent.plugins.error_detail import PLUGIN_ERROR_DETAIL_LIMIT
from node_agent.plugins.runtime_contracts import DeviceEnumerationResult


_PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class _ProtocolClient:
    """工作进程到宿主的同步 JSON 行协议客户端。"""

    def __init__(self, input_stream: object, output_stream: object) -> None:
        """绑定已保存的标准输入输出流。"""
        self._input = input_stream
        self._output = output_stream
        self._lock = threading.Lock()
        self._call_sequence = 0

    def write(self, message: Mapping[str, object]) -> None:
        """原子写出一条协议消息。"""
        encoded = json.dumps(
            dict(message),
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
        with self._lock:
            self._output.write(encoded + "\n")
            self._output.flush()

    def host_call(self, message_type: str, payload: Mapping[str, object]) -> object:
        """向宿主发起一个同步能力调用并等待严格响应。"""
        self._call_sequence += 1
        call_id = f"call-{self._call_sequence}"
        self.write({"type": message_type, "call_id": call_id, **dict(payload)})
        line = self._input.readline()
        if not line:
            raise RuntimeError("插件宿主连接已关闭")
        response = json.loads(line)
        if not isinstance(response, dict):
            raise RuntimeError("插件宿主响应非法")
        if response.get("type") != "host_response" or response.get("call_id") != call_id:
            raise RuntimeError("插件宿主响应关联失败")
        if response.get("ok") is not True:
            raise RuntimeError(str(response.get("error") or "插件宿主能力调用失败"))
        return response.get("result")


class _PluginLogStream:
    """把插件 stdout/stderr 转换为受限协议日志。"""

    def __init__(self, protocol: _ProtocolClient, level: str) -> None:
        """初始化日志级别和行缓冲。"""
        self._protocol = protocol
        self._level = level
        self._buffer = ""

    def write(self, value: str) -> int:
        """按行发送日志，保留未结束的尾部。"""
        text = str(value or "")
        self._buffer += text
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            if line:
                self._protocol.write({"type": "log", "level": self._level, "message": line})
        return len(text)

    def flush(self) -> None:
        """发送当前未换行日志。"""
        if self._buffer:
            self._protocol.write({"type": "log", "level": self._level, "message": self._buffer})
            self._buffer = ""

    def isatty(self) -> bool:
        """工作进程日志流不是 TTY。"""
        return False


class _RemoteRuntimePort:
    """插件工作进程可见的显式宿主运行时 Port。"""

    def __init__(self, protocol: _ProtocolClient) -> None:
        """绑定宿主 RPC 通道。"""
        self._protocol = protocol

    def _call(self, method: str, args: Sequence[object], kwargs: Mapping[str, object]) -> object:
        """调用一个由宿主显式注册的运行时方法。"""
        return self._protocol.host_call("runtime_call", {
            "method": method,
            "args": list(args),
            "kwargs": dict(kwargs),
        })

    def assert_workload_open(self, workload_id: str) -> None:
        self._call("assert_workload_open", (workload_id,), {})

    def cache_policy(self) -> dict[str, object]:
        value = self._call("cache_policy", (), {})
        if not isinstance(value, dict):
            raise RuntimeError("invalid managed cache policy response")
        return value

    def lease_cache(self, workload_id: str, cache_id: str, *, counted: bool = True, discard: bool | None = None, launchable: bool = True) -> bool:
        return bool(self._call("lease_cache", (workload_id, cache_id), {"counted": counted, "discard": discard, "launchable": launchable}))

    def release_cache(self, workload_id: str, cache_id: str, discard: bool = False) -> None:
        self._call("release_cache", (workload_id, cache_id, discard), {})

    def publish_cache_ready(self, workload_id: str, cache_id: str, payload: Mapping[str, object]) -> None:
        self._call("publish_cache_ready", (workload_id, cache_id, dict(payload)), {})

    def resolve_path(self, scope: str, resource_id: str, relative_path: str = "") -> str:
        """解析 owner 隔离路径。"""
        return str(self._call("resolve_path", (scope, resource_id, relative_path), {}))

    def ensure_directory(self, scope: str, resource_id: str, relative_path: str = "") -> str:
        """创建 owner 隔离目录。"""
        return str(self._call("ensure_directory", (scope, resource_id, relative_path), {}))

    def exists(self, scope: str, resource_id: str, relative_path: str = "") -> bool:
        """检查 owner 路径是否存在。"""
        return bool(self._call("exists", (scope, resource_id, relative_path), {}))

    def read_json(self, scope: str, resource_id: str, relative_path: str) -> dict[str, object]:
        """读取 owner JSON 对象。"""
        value = self._call("read_json", (scope, resource_id, relative_path), {})
        if not isinstance(value, dict):
            raise RuntimeError("宿主 read_json 返回值非法")
        return {str(key): item for key, item in value.items()}

    def write_json(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
        payload: Mapping[str, object],
    ) -> None:
        """写入 owner JSON 对象。"""
        self._call("write_json", (scope, resource_id, relative_path, dict(payload)), {})

    def read_text(self, scope: str, resource_id: str, relative_path: str) -> str:
        """读取 owner UTF-8 文本文件。"""
        value = self._call("read_text", (scope, resource_id, relative_path), {})
        if not isinstance(value, str):
            raise RuntimeError("宿主 read_text 返回值非法")
        return value

    def write_text(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
        content: str,
        *,
        mode: int = 0o640,
    ) -> None:
        """原子写入 owner UTF-8 文本文件。"""
        if not isinstance(content, str):
            raise ValueError("content 必须是字符串")
        if len(content.encode("utf-8")) > 1024 * 1024:
            raise ValueError("文本内容超过大小限制 (1048576 字节)")
        if isinstance(mode, bool) or not isinstance(mode, int) or mode not in {0o600, 0o640, 0o644}:
            raise ValueError(f"不允许的文件权限位: {mode!r}")
        self._call(
            "write_text",
            (scope, resource_id, relative_path, content),
            {"mode": mode},
        )

    def remove(self, scope: str, resource_id: str, relative_path: str = "") -> None:
        """删除 owner 路径。"""
        self._call("remove", (scope, resource_id, relative_path), {})

    def move(
        self,
        source_scope: str,
        source_id: str,
        source_relative: str,
        target_scope: str,
        target_id: str,
        target_relative: str,
    ) -> None:
        """在 owner 根目录内移动路径。"""
        self._call("move", (
            source_scope,
            source_id,
            source_relative,
            target_scope,
            target_id,
            target_relative,
        ), {})

    async def download(self, **kwargs: object) -> dict[str, object]:
        """下载并校验制品。"""
        value = self._call("download", (), kwargs)
        return dict(value) if isinstance(value, dict) else {}

    async def download_files(self, **kwargs: object) -> None:
        self._call("download_files", (), kwargs)

    async def upload_files(self, **kwargs: object) -> list:
        value = self._call("upload_files", (), kwargs)
        if not isinstance(value, list):
            raise RuntimeError("工作负载上传回执无效")
        return value

    def extract_tar(self, **kwargs: object) -> None:
        """安全解包 owner 归档。"""
        self._call("extract_tar", (), kwargs)

    def extract_zip(self, **kwargs: object) -> None:
        self._call("extract_zip", (), kwargs)

    def find_directories_containing(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
        candidates: Sequence[str],
    ) -> tuple[str, ...]:
        """查找包含候选文件的目录。"""
        value = self._call(
            "find_directories_containing",
            (scope, resource_id, relative_path, list(candidates)),
            {},
        )
        return tuple(str(item) for item in value) if isinstance(value, list) else ()

    def find_file_parent_directories(
        self,
        scope: str,
        resource_id: str,
        relative_path: str,
        suffix: str,
    ) -> tuple[str, ...]:
        """查找匹配文件的父目录。"""
        value = self._call(
            "find_file_parent_directories",
            (scope, resource_id, relative_path, suffix),
            {},
        )
        return tuple(str(item) for item in value) if isinstance(value, list) else ()

    def host_executable(self, name: str) -> str:
        """解析宿主开放的解释器。"""
        return str(self._call("host_executable", (name,), {}))

    async def run_process(self, **kwargs: object) -> dict[str, object]:
        """执行一个有界前台进程。"""
        value = self._call("run_process", (), kwargs)
        return dict(value) if isinstance(value, dict) else {}

    async def start_process(self, **kwargs: object) -> dict[str, object]:
        """启动一个受管后台进程。"""
        value = self._call("start_process", (), kwargs)
        return dict(value) if isinstance(value, dict) else {}

    async def start_docker_log_follow(self, workload_id, handle_id, container_id, event_context, outbound_action):
        value = self._call("start_docker_log_follow", (workload_id, handle_id, container_id, event_context, outbound_action), {})
        return dict(value) if isinstance(value, dict) else {}

    async def docker_log_follow_status(self, workload_id, handle_id):
        value = self._call("docker_log_follow_status", (workload_id, handle_id), {})
        return dict(value) if isinstance(value, dict) else {}

    async def stop_docker_log_follow(self, workload_id, handle_id):
        value = self._call("stop_docker_log_follow", (workload_id, handle_id), {})
        return dict(value) if isinstance(value, dict) else {}

    async def signal_process(self, workload_id: str, pid: int, signal_name: str) -> dict[str, object]:
        """向 owner 进程发送受限信号。"""
        value = self._call("signal_process", (workload_id, pid, signal_name), {})
        return dict(value) if isinstance(value, dict) else {}

    async def probe_process(self, workload_id: str, pid: int) -> dict[str, object]:
        """探测 owner 进程状态。"""
        value = self._call("probe_process", (workload_id, pid), {})
        return dict(value) if isinstance(value, dict) else {}

    async def cleanup_workload(
        self,
        workload_id: str,
        retain_paths: Sequence[str] = (),
    ) -> dict[str, object]:
        """清理 owner 工作负载。"""
        value = self._call("cleanup_workload", (workload_id, list(retain_paths)), {})
        return dict(value) if isinstance(value, dict) else {}

    async def ensure_temporary_user(
        self,
        external_key: str,
        *,
        quota_bytes: int = 0,
        acquire_ref: str = "",
    ) -> dict[str, object]:
        """幂等确保本 owner 的临时用户并挂引用。"""
        value = self._call("ensure_temporary_user", (), {
            "external_key": external_key,
            "quota_bytes": quota_bytes,
            "acquire_ref": acquire_ref,
        })
        return dict(value) if isinstance(value, dict) else {}

    async def release_temporary_user(
        self,
        external_key: str,
        *,
        ref: str = "",
    ) -> dict[str, object]:
        """释放临时用户引用；重复释放幂等。"""
        value = self._call("release_temporary_user", (), {
            "external_key": external_key,
            "ref": ref,
        })
        return dict(value) if isinstance(value, dict) else {}

    async def list_temporary_users(self) -> list[dict[str, object]]:
        """列出本 owner 名下的临时用户。"""
        value = self._call("list_temporary_users", (), {})
        if not isinstance(value, list):
            return []
        return [dict(item) for item in value if isinstance(item, dict)]

    async def cleanup_temporary_user(
        self,
        external_key: str,
        *,
        force: bool = False,
    ) -> dict[str, object]:
        """回收本 owner 的单个临时用户。"""
        value = self._call("cleanup_temporary_user", (), {
            "external_key": external_key,
            "force": force,
        })
        return dict(value) if isinstance(value, dict) else {}

    async def enumerate_devices(self):
        """只读枚举节点串口与 USB 设备，返回冻结 dataclass。"""
        value = self._call("enumerate_devices", (), {})
        if not isinstance(value, dict):
            raise RuntimeError("宿主 enumerate_devices 返回值非法")
        return DeviceEnumerationResult.from_dict(value)

    async def grant_device_access(self, **kwargs: object) -> dict[str, object]:
        """为已枚举设备生成 owner 前缀 udev 规则。"""
        value = self._call("grant_device_access", (), kwargs)
        return dict(value) if isinstance(value, dict) else {}

    async def revoke_device_access(self, rule_id: str) -> dict[str, object]:
        """回收当前 owner 登记的 udev 规则。"""
        value = self._call("revoke_device_access", (rule_id,), {})
        return dict(value) if isinstance(value, dict) else {}

    async def list_device_access(self) -> list[dict[str, object]]:
        """列出当前 owner 登记的设备授权规则。"""
        value = self._call("list_device_access", (), {})
        return list(value) if isinstance(value, list) else []

    async def start_managed_service(self, **kwargs: object) -> dict[str, object]:
        """启动 owner 绑定的长驻托管服务。"""
        value = self._call("start_managed_service", (), kwargs)
        return dict(value) if isinstance(value, dict) else {}

    async def stop_managed_service(self, service_id: str) -> dict[str, object]:
        """停止 owner 管理的托管服务。"""
        value = self._call("stop_managed_service", (service_id,), {})
        return dict(value) if isinstance(value, dict) else {}

    async def probe_managed_service(self, service_id: str) -> dict[str, object]:
        """探测托管服务状态。"""
        value = self._call("probe_managed_service", (service_id,), {})
        return dict(value) if isinstance(value, dict) else {}

    async def list_managed_services(self) -> list[dict[str, object]]:
        """列出当前 owner 登记的所有托管服务状态。"""
        value = self._call("list_managed_services", (), {})
        return list(value) if isinstance(value, list) else []

    async def recover_managed_services(self) -> list[dict[str, object]]:
        """恢复或接管此前运行中的托管服务。"""
        value = self._call("recover_managed_services", (), {})
        return list(value) if isinstance(value, list) else []

    async def shutdown_system(self, **kwargs: object) -> dict[str, object]:
        """调度或执行受控系统关机。"""
        value = self._call("shutdown_system", (), kwargs)
        return dict(value) if isinstance(value, dict) else {}

    async def cancel_system_shutdown(self, **kwargs: object) -> dict[str, object]:
        """取消待执行的延时关机。"""
        value = self._call("cancel_system_shutdown", (), kwargs)
        return dict(value) if isinstance(value, dict) else {}

    async def get_system_power_status(self) -> dict[str, object]:
        """查询本地关机执行状态记录。"""
        value = self._call("get_system_power_status", (), {})
        return dict(value) if isinstance(value, dict) else {}

    async def send_wol_magic_packet(
        self,
        *,
        mac_address: str,
        broadcast_address: str = "255.255.255.255",
        port: int = 9,
        interface_ip: str = "",
    ) -> dict[str, object]:
        """通过宿主发送网络唤醒魔术包。"""
        value = self._call(
            "send_wol_magic_packet",
            (),
            {
                "mac_address": mac_address,
                "broadcast_address": broadcast_address,
                "port": port,
                **({"interface_ip": interface_ip} if interface_ip else {}),
            },
        )
        return dict(value) if isinstance(value, dict) else {}


class _RemoteWebsocket:
    """只允许插件向宿主提交已声明 action 的通信代理。"""

    def __init__(self, protocol: _ProtocolClient) -> None:
        """绑定宿主协议。"""
        self._protocol = protocol

    async def websocket_send_json(self, payload: dict[str, object]) -> None:
        """把出站 action 交给宿主重新校验和限流。"""
        self._protocol.host_call("outbound", {"message": payload})


def _apply_resource_limits(policy: Mapping[str, object]) -> None:
    """在插件代码加载前应用进程资源上限。"""
    if os.name == "nt":
        return
    import resource

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    limits = (
        (resource.RLIMIT_AS, int(policy.get("memory_limit_mb", 256)) * 1024 * 1024),
        (resource.RLIMIT_NOFILE, int(policy.get("nofile_limit", 64))),
        (resource.RLIMIT_NPROC, int(policy.get("process_limit", 32))),
        (resource.RLIMIT_FSIZE, 16 * 1024 * 1024),
    )
    for resource_name, requested in limits:
        try:
            _, hard_limit = resource.getrlimit(resource_name)
            effective = requested if hard_limit < 0 else min(requested, hard_limit)
            resource.setrlimit(resource_name, (effective, effective))
        except (OSError, ValueError):
            continue


def _hand_over_plugin_data(policy: Mapping[str, object], plugin_root: Path) -> None:
    """把插件数据目录交给即将降权运行的沙箱用户。

    宿主进程以 root 创建 ``data/plugin_runtime/<plugin>`` 及其子目录，随后
    工作进程才 ``_drop_privileges`` 到 ``nobody``。若这里不交接所有权，降权
    后的进程连自己的 cache 目录都写不了：``python -m venv`` 会因 EPERM
    生成缺少 pip 的残缺环境，依赖安装必定失败（现场表现是 prepare 阶段
    反复报 ``package install failed: 1``）。

    数据根不在插件源码目录下，而是 ``<node_root>/data/plugin_runtime/<id>``；
    ``plugin_root`` 是 ``<node_root>/plugins/<id>``，因此向上两级再拼路径。
    """

    if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    import grp
    import pwd

    username = str(policy.get("sandbox_user") or "nobody").strip()
    try:
        account = pwd.getpwnam(username)
    except KeyError:
        return
    try:
        grp.getgrgid(account.pw_gid)
        group_id = account.pw_gid
    except KeyError:
        group_id = account.pw_gid

    candidates: list[Path] = []
    node_root = plugin_root.parent.parent
    data_root = node_root.joinpath("data", "plugin_runtime", plugin_root.name)
    if data_root.is_dir():
        candidates.append(data_root)
    # 受管用户 home 根不在插件数据目录内，而是与其它插件共享的
    # ``managed_users/<owner>`` 子目录。该目录通常由 root 创建，若不一并
    # 交接给沙箱用户，降权后的插件调用 ensure_temporary_user 会因
    # Permission denied 直接失败（venv 首次启动实测）。
    managed_root = node_root.joinpath(
        "data", "plugin_runtime", "managed_users", plugin_root.name,
    )
    try:
        managed_root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        managed_root.mkdir(mode=0o700, exist_ok=True)
    except OSError:
        pass
    if managed_root.is_dir():
        candidates.append(managed_root)
    for target_root in candidates:
        try:
            root_stat = target_root.stat()
            if root_stat.st_uid == account.pw_uid and root_stat.st_gid == group_id:
                # 缓存目录可能包含数万个 venv 文件；每次插件启动都递归
                # chown 会让握手超过 10s 超时。根目录已归属沙箱用户时，
                # 说明之前已完成交接，跳过整树遍历。
                continue
        except OSError:
            pass
        for current, dirnames, filenames in os.walk(target_root):
            paths = [Path(current)]
            paths.extend(Path(current).joinpath(name) for name in dirnames)
            paths.extend(Path(current).joinpath(name) for name in filenames)
            for path in paths:
                try:
                    os.chown(path, account.pw_uid, group_id, follow_symlinks=False)
                except OSError:
                    continue


def _drop_privileges(policy: Mapping[str, object]) -> None:
    """Agent 以 root 运行时把插件进程降权到专用低权限用户。"""
    if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    import pwd

    username = str(policy.get("sandbox_user") or "nobody").strip()
    account = pwd.getpwnam(username)
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)


def _enable_no_new_privileges() -> None:
    """Linux 上禁止插件进程通过 exec 获得新权限。"""
    if not sys.platform.startswith("linux"):
        return
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(38, 1, 0, 0, 0)
    except Exception:
        return


def _apply_linux_seccomp() -> str:
    """用 libseccomp 拒绝网络、派生进程和高危内核调用。"""
    library_name = ctypes.util.find_library("seccomp") or "libseccomp.so.2"
    try:
        library = ctypes.CDLL(library_name, use_errno=True)
    except OSError as exc:
        raise RuntimeError("Linux 节点缺少 libseccomp，无法启动插件沙箱") from exc
    library.seccomp_init.argtypes = [ctypes.c_uint32]
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_release.argtypes = [ctypes.c_void_p]
    library.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    library.seccomp_syscall_resolve_name.restype = ctypes.c_int
    library.seccomp_rule_add.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    library.seccomp_rule_add.restype = ctypes.c_int
    library.seccomp_load.argtypes = [ctypes.c_void_p]
    library.seccomp_load.restype = ctypes.c_int
    action_allow = 0x7FFF0000
    action_errno = 0x00050000 | errno.EPERM
    context = library.seccomp_init(action_allow)
    if not context:
        raise RuntimeError("libseccomp 初始化失败")
    blocked_syscalls = (
        "accept", "accept4", "add_key", "bind", "bpf", "chroot", "clone",
        "clone3", "connect", "delete_module", "execve", "execveat", "finit_module",
        "fork", "init_module", "kexec_load", "keyctl", "kill", "listen", "mount",
        "open_by_handle_at", "perf_event_open", "pivot_root", "process_vm_readv",
        "process_vm_writev", "ptrace", "reboot", "recvmmsg", "recvfrom", "request_key",
        "sendmmsg", "sendto", "setns", "shutdown", "socket", "socketpair", "swapoff",
        "swapon", "tgkill", "tkill", "umount2", "unshare", "vfork",
    )
    try:
        for syscall_name in blocked_syscalls:
            syscall_number = library.seccomp_syscall_resolve_name(syscall_name.encode("ascii"))
            if syscall_number < 0:
                continue
            if library.seccomp_rule_add(context, action_errno, syscall_number, 0) != 0:
                raise RuntimeError(f"libseccomp 规则添加失败: {syscall_name}")
        if library.seccomp_load(context) != 0:
            raise RuntimeError("libseccomp 策略加载失败")
    finally:
        library.seccomp_release(context)
    return "linux-seccomp"


def _apply_macos_sandbox() -> str:
    """用 macOS sandbox profile 禁止网络和派生/执行新进程。"""
    library_name = ctypes.util.find_library("sandbox")
    if not library_name:
        raise RuntimeError("macOS 缺少系统 sandbox 库")
    library = ctypes.CDLL(library_name)
    library.sandbox_init.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_char_p),
    ]
    library.sandbox_init.restype = ctypes.c_int
    library.sandbox_free_error.argtypes = [ctypes.c_char_p]
    error_pointer = ctypes.c_char_p()
    profile = (
        b"(version 1)(allow default)"
        b"(deny network*)"
        b"(deny process-fork)"
        b"(deny process-exec)"
    )
    result = library.sandbox_init(profile, 0, ctypes.byref(error_pointer))
    if result != 0:
        detail = (
            error_pointer.value.decode("utf-8", errors="replace")
            if error_pointer.value
            else "unknown"
        )
        if error_pointer.value:
            library.sandbox_free_error(error_pointer)
        raise RuntimeError(f"macOS sandbox 策略加载失败: {detail}")
    return "macos-sandbox"


def _apply_os_sandbox(policy: Mapping[str, object]) -> str:
    """应用平台 OS 沙箱；要求模式下不得静默降级。"""
    required = bool(policy.get("require_os_sandbox", True))
    try:
        if sys.platform.startswith("linux"):
            return _apply_linux_seccomp()
        if sys.platform == "darwin":
            return _apply_macos_sandbox()
        if sys.platform == "win32":
            raise RuntimeError(
                "Windows 平台不支持节点插件 OS 沙箱，禁止加载插件；"
                "请保持 safe.load_plugins=false"
            )
        raise RuntimeError(f"当前平台不支持节点插件 OS 沙箱: {sys.platform}")
    except Exception:
        if required:
            raise
        return "process-only"


class _WorkerRuntime:
    """负责加载插件并在隔离进程内执行显式生命周期和动作。"""

    def __init__(
        self,
        manifest: Mapping[str, object],
        handler_source: str,
        expected_plugin_id: str,
        protocol: _ProtocolClient,
        event_loop: asyncio.AbstractEventLoop,
    ) -> None:
        """加载 manifest、沙箱与插件实例。"""
        from node_agent.protocol.actions import register_plugin_actions
        from utils.plugin_manager import (
            NodePluginBase,
            _node_sandbox,
            enter_plugin_context,
            exit_plugin_context,
        )

        manifest = {str(key): value for key, value in manifest.items()}
        plugin_id = str(manifest.get("id") or "").strip()
        if plugin_id != expected_plugin_id or not _PLUGIN_ID_RE.fullmatch(plugin_id):
            raise ValueError("节点插件工作进程 owner 不匹配")
        if manifest.get("disable_sandbox"):
            raise PermissionError("节点插件工作进程禁止关闭沙箱")
        permissions = [str(item) for item in manifest.get("permissions", [])]
        registered_actions = register_plugin_actions(plugin_id, tuple(manifest.get("node_actions", [])))

        _node_sandbox.activate_runtime()
        enter_plugin_context(plugin_id, permissions)
        try:
            warnings = _node_sandbox.validate_plugin_source(
                handler_source,
                label=f"{plugin_id}/handler.py",
                permissions=permissions,
            )
            if warnings:
                raise PermissionError(f"节点插件静态安全检查失败: {warnings[0]}")
            module_globals = _node_sandbox.execution_globals(plugin_id)
            compiled = compile(handler_source, f"{plugin_id}/handler.py", "exec", dont_inherit=True)
            exec(compiled, module_globals)
        finally:
            exit_plugin_context()
            _node_sandbox.deactivate_runtime()
        plugin_classes = [
            value
            for value in module_globals.values()
            if isinstance(value, type)
            and issubclass(value, NodePluginBase)
            and value is not NodePluginBase
        ]
        if len(plugin_classes) != 1:
            raise ValueError("节点插件必须且只能声明一个 NodePluginBase 子类")
        plugin = plugin_classes[0]()
        plugin.plugin_id = plugin_id
        plugin.plugin_name = str(manifest.get("name") or plugin_id)
        plugin.version = str(manifest.get("version") or "")
        plugin.permissions = permissions
        plugin._sandbox_disabled = False
        plugin.set_runtime(_RemoteRuntimePort(protocol))
        plugin.set_ws(_RemoteWebsocket(protocol))
        plugin.set_config(lambda: {"safe": {}})
        self._plugin = plugin
        self._manifest = manifest
        self._event_loop = event_loop
        self._actions = {
            f"plugin:{plugin_id}:{item['name']}": str(item.get("handler") or "")
            for item in manifest.get("node_actions", [])
            if isinstance(item, dict)
            and item.get("name")
            and item.get("direction") in {"panel_to_node", "bidirectional"}
        }
        if set(self._actions) - set(registered_actions):
            raise ValueError("节点插件动作注册结果不完整")

    def invoke_lifecycle(self, method: str) -> object:
        """执行允许的生命周期方法。"""
        if method not in {"on_load", "on_unload"}:
            raise ValueError("节点插件生命周期方法非法")
        return self._invoke(getattr(self._plugin, method), None)

    def invoke_action(self, action: str, payload: Mapping[str, object]) -> object:
        """执行 manifest 显式绑定的动作处理器。"""
        handler_name = self._actions.get(action)
        if not handler_name:
            raise ValueError(f"节点插件动作未注册: {action}")
        handler = getattr(self._plugin, handler_name, None)
        if not callable(handler):
            raise ValueError(f"节点插件动作处理器不存在: {handler_name}")
        return self._invoke(handler, dict(payload))

    def _invoke(self, handler: object, payload: Mapping[str, object] | None) -> object:
        """在 RestrictedPython 运行时守卫中执行插件调用。"""
        from utils.plugin_manager import _node_sandbox, enter_plugin_context, exit_plugin_context

        _node_sandbox.activate_runtime()
        enter_plugin_context(self._plugin.plugin_id, self._plugin.permissions)
        try:
            result = handler() if payload is None else handler(payload)
            return self._event_loop.run_until_complete(result) if inspect.isawaitable(result) else result
        finally:
            exit_plugin_context()
            _node_sandbox.deactivate_runtime()


def main(plugin_root_value: str, expected_plugin_id: str, policy_json: str) -> None:
    """启动单插件隔离工作进程。"""
    input_stream = sys.stdin
    output_stream = sys.stdout
    protocol = _ProtocolClient(input_stream, output_stream)
    sys.stdout = _PluginLogStream(protocol, "INFO")
    sys.stderr = _PluginLogStream(protocol, "ERROR")
    event_loop = asyncio.new_event_loop()
    asyncio.set_event_loop(event_loop)
    try:
        policy = json.loads(policy_json)
        if not isinstance(policy, dict):
            raise ValueError("插件工作进程策略必须是对象")
        plugin_root = Path(plugin_root_value).resolve()
        if not plugin_root.is_dir() or plugin_root.is_symlink():
            raise PermissionError("插件工作进程根目录非法")
        _hand_over_plugin_data(policy, plugin_root)
        _apply_resource_limits(policy)
        _enable_no_new_privileges()
        sandbox_backend = _apply_os_sandbox(policy)
        _drop_privileges(policy)
        bootstrap_line = input_stream.readline()
        if not bootstrap_line or len(bootstrap_line.encode("utf-8", errors="replace")) > 1024 * 1024:
            raise PermissionError("插件工作进程启动消息缺失或超限")
        bootstrap = json.loads(bootstrap_line)
        if not isinstance(bootstrap, dict) or set(bootstrap) != {
            "type",
            "manifest",
            "handler_source",
        }:
            raise PermissionError("插件工作进程启动消息非法")
        if bootstrap.get("type") != "bootstrap":
            raise PermissionError("插件工作进程启动消息类型非法")
        manifest = bootstrap.get("manifest")
        handler_source = bootstrap.get("handler_source")
        if not isinstance(manifest, dict) or not isinstance(handler_source, str):
            raise PermissionError("插件工作进程启动内容非法")
        runtime = _WorkerRuntime(
            manifest,
            handler_source,
            expected_plugin_id,
            protocol,
            event_loop,
        )
        protocol.write({
            "type": "ready",
            "plugin_id": expected_plugin_id,
            "sandbox_backend": sandbox_backend,
        })
        while True:
            line = input_stream.readline()
            if not line:
                return
            request = json.loads(line)
            if not isinstance(request, dict):
                raise ValueError("插件工作进程请求必须是对象")
            request_id = str(request.get("request_id") or "")
            try:
                request_type = request.get("type")
                if request_type == "lifecycle":
                    result = runtime.invoke_lifecycle(str(request.get("method") or ""))
                elif request_type == "action":
                    raw_payload = request.get("payload")
                    if not isinstance(raw_payload, dict):
                        raise ValueError("插件动作 payload 必须是对象")
                    result = runtime.invoke_action(str(request.get("action") or ""), raw_payload)
                elif request_type == "shutdown":
                    result = runtime.invoke_lifecycle("on_unload")
                    protocol.write({
                        "type": "response",
                        "request_id": request_id,
                        "ok": True,
                        "result": result,
                    })
                    return
                else:
                    raise ValueError("插件工作进程请求类型非法")
                protocol.write({
                    "type": "response",
                    "request_id": request_id,
                    "ok": True,
                    "result": result,
                })
            except BaseException as exc:
                protocol.write({
                    "type": "response",
                    "request_id": request_id,
                    "ok": False,
                    "error": f"{type(exc).__name__}: {str(exc)[:PLUGIN_ERROR_DETAIL_LIMIT]}",
                })
    except BaseException as exc:
        protocol.write({
            "type": "fatal",
            "error": f"{type(exc).__name__}: {str(exc)[:PLUGIN_ERROR_DETAIL_LIMIT]}",
        })
        raise SystemExit(70) from None
    finally:
        asyncio.set_event_loop(None)
        event_loop.close()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
