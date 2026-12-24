"""节点插件 owner 绑定受管长驻服务运行时（SHA-256 制品准入、指数退避重启、PID 复用防护与重启接管）。"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import re
import signal as signal_module
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

try:
    import pwd
except ImportError:  # Windows 没有 POSIX 账户数据库
    pwd = None

from node_agent.plugins.platform_utils import current_euid
from node_agent.protocol.actions import get_all_actions
from utils.security import SecurityError, validate_sha256


_SERVICE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
_RESTART_POLICIES = frozenset({"on_failure", "always", "never"})
_FORBIDDEN_RUN_AS_USERS = frozenset({"root", "0", "wheel", "sudo", "admin"})
_BLOCKED_ENV_KEYS = frozenset({
    "LD_PRELOAD",
    "LD_AUDIT",
    "BASH_ENV",
    "ENV",
    "IFS",
    "CDPATH",
    "PYTHONINSPECT",
})
_HASH_CHUNK_BYTES = 1024 * 1024
_TERMINATE_GRACE_SECONDS = 3.0
_TAKEOVER_POLL_INTERVAL_SECONDS = 0.5
_FORCE_SIGNAL = getattr(signal_module, "SIGKILL", signal_module.SIGTERM)


def _atomic_write_json(path: Path, payload: object, *, mode: int = 0o600) -> None:
    """原子写入 JSON 状态文件并收紧权限。"""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def _file_sha256(path: Path) -> str:
    """计算普通文件内容的 SHA-256（拒绝符号链接）。"""
    if path.is_symlink() or not path.is_file():
        raise SecurityError(f"可执行目标必须是普通文件且不得为符号链接: {path}")
    hasher = hashlib.sha256()
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        with os.fdopen(fd, "rb") as stream:
            while True:
                chunk = stream.read(_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                hasher.update(chunk)
    except BaseException:
        raise
    return hasher.hexdigest()


def read_process_start_time_ns(pid: int) -> int | None:
    """读取操作系统进程的启动时间纳秒标记，用于防御 PID 复用。"""
    if pid <= 0:
        return None
    stat_path = Path(f"/proc/{int(pid)}/stat")
    if stat_path.is_file():
        try:
            content = stat_path.read_text(encoding="utf-8")
            rparen = content.rfind(")")
            if rparen >= 0:
                fields = content[rparen + 2:].split()
                starttime_clk = int(fields[19])
                clk_tck = os.sysconf("SC_CLK_TCK") if hasattr(os, "SC_CLK_TCK") else 100
                return starttime_clk * (1_000_000_000 // int(clk_tck))
        except (OSError, ValueError, IndexError):
            return None
    try:
        import psutil

        proc = psutil.Process(int(pid))
        return int(round(float(proc.create_time()) * 1_000_000_000))
    except Exception:
        return None


def _pid_exists(pid: int) -> bool:
    """判断 PID 是否仍存在于进程表。"""
    if pid <= 0:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


class VerifiedArtifactLedger:
    """宿主侧持久化账本：只记录经 artifact.download SHA-256 校验落盘或由此解包出的文件。"""

    def __init__(self, *, owner_root: Path, host_state_dir: Path, cache_root: Path | None = None) -> None:
        self._owner_root = owner_root.resolve()
        self._host_state_dir = host_state_dir.resolve()
        self._cache_root = cache_root.resolve() if cache_root else None

    def update_roots(self, *, owner_root: Path, host_state_dir: Path, cache_root: Path | None = None) -> None:
        """在 data_root 切换时刷新根目录引用。"""
        self._owner_root = owner_root.resolve()
        self._host_state_dir = host_state_dir.resolve()
        self._cache_root = cache_root.resolve() if cache_root else None

    def _ledger_path(self) -> Path:
        return self._host_state_dir / "verified_artifacts.json"

    def _read(self) -> dict[str, dict[str, object]]:
        path = self._ledger_path()
        if not path.is_file():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        entries: dict[str, dict[str, object]] = {}
        for key, value in raw.items():
            if isinstance(value, dict) and isinstance(value.get("sha256"), str):
                entries[str(key)] = {str(k): v for k, v in value.items()}
        return entries

    def _write(self, entries: Mapping[str, Mapping[str, object]]) -> None:
        _atomic_write_json(self._ledger_path(), {k: dict(v) for k, v in entries.items()})

    def _relative_key(self, target: Path) -> str:
        resolved_root = self._owner_root.resolve()
        if target.is_symlink():
            raise SecurityError(f"制品路径不得为符号链接: {target}")
        resolved_target = target.resolve()
        if self._cache_root and self._cache_root in resolved_target.parents:
            cache_key = hashlib.sha256(str(self._cache_root).encode()).hexdigest()
            return "external-cache/" + cache_key + "/" + resolved_target.relative_to(self._cache_root).as_posix()
        if resolved_target == resolved_root or resolved_root not in resolved_target.parents:
            raise SecurityError(f"制品路径越界 owner 工作区: {target}")
        return resolved_target.relative_to(resolved_root).as_posix()

    def record_file(self, target: Path, sha256_hex: str, *, source: str = "download") -> None:
        """登记单个已通过 SHA-256 校验的制品文件。"""
        digest = validate_sha256(sha256_hex, "sha256")
        key = self._relative_key(target)
        entries = self._read()
        entries[key] = {
            "sha256": digest,
            "source": source,
            "recorded_at": time.time(),
        }
        self._write(entries)

    def is_verified_file(self, target: Path) -> bool:
        """检查目标文件是否在账本中且当前磁盘 SHA-256 仍然一致。"""
        try:
            key = self._relative_key(target)
        except SecurityError:
            return False
        entries = self._read()
        record = entries.get(key)
        if record is None:
            return False
        try:
            disk_digest = _file_sha256(target)
        except (OSError, SecurityError):
            return False
        return disk_digest == str(record.get("sha256") or "").lower()

    def record_extracted_tree(self, source_archive: Path, target_dir: Path) -> None:
        """若源归档本身已验证，则登记其安全解包出的常规文件哈希。"""
        if not self.is_verified_file(source_archive):
            return
        resolved_root = self._owner_root.resolve()
        resolved_dir = target_dir.resolve()
        if resolved_dir != resolved_root and resolved_root not in resolved_dir.parents and not (self._cache_root and self._cache_root in resolved_dir.parents):
            return
        archive_digest = _file_sha256(source_archive)
        entries = self._read()
        changed = False
        if resolved_dir.is_file() and not resolved_dir.is_symlink():
            rel = self._relative_key(resolved_dir)
            entries[rel] = {
                "sha256": _file_sha256(resolved_dir),
                "source": "extract",
                "archive_sha256": archive_digest,
                "recorded_at": time.time(),
            }
            changed = True
        elif resolved_dir.is_dir() and not resolved_dir.is_symlink():
            for candidate in sorted(resolved_dir.rglob("*")):
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                rel = self._relative_key(candidate)
                entries[rel] = {
                    "sha256": _file_sha256(candidate),
                    "source": "extract",
                    "archive_sha256": archive_digest,
                    "recorded_at": time.time(),
                }
                changed = True
        if changed:
            self._write(entries)

    def relocate_prefix(self, source_path: Path, target_path: Path) -> None:
        """在 owner 根内原子移动后迁移已验证制品记录。"""
        resolved_root = self._owner_root.resolve()
        old_resolved = source_path.resolve()
        new_resolved = target_path.resolve()
        try:
            old_prefix = self._relative_key(old_resolved)
            new_prefix = self._relative_key(new_resolved)
        except SecurityError:
            return
        entries = self._read()
        updated: dict[str, dict[str, object]] = {}
        changed = False
        for key, value in entries.items():
            if key == old_prefix:
                updated[new_prefix] = dict(value)
                changed = True
            elif key.startswith(f"{old_prefix}/"):
                suffix = key[len(old_prefix) + 1:]
                updated[f"{new_prefix}/{suffix}"] = dict(value)
                changed = True
            elif key == new_prefix or key.startswith(f"{new_prefix}/"):
                changed = True
            else:
                updated[key] = value
        if changed:
            self._write(updated)

    def remove_prefix(self, target_path: Path) -> None:
        """清理已删除目录/文件对应的制品校验记录。"""
        resolved_root = self._owner_root.resolve()
        resolved_target = target_path.resolve()
        if resolved_target == resolved_root:
            self._write({})
            return
        try:
            prefix = self._relative_key(resolved_target)
        except SecurityError:
            return
        entries = self._read()
        filtered = {
            key: value
            for key, value in entries.items()
            if key != prefix and not key.startswith(f"{prefix}/")
        }
        if len(filtered) != len(entries):
            self._write(filtered)

    def verify_executable(self, executable: Path, *, expected_sha256: str = "") -> str:
        """强制校验可执行文件位于 owner 工作区、非符号链接且通过 artifact.download 校验。"""
        if executable.is_symlink():
            raise PermissionError(f"托管服务可执行文件不得为符号链接: {executable}")
        resolved_root = self._owner_root.resolve()
        resolved_exe = executable.resolve()
        if resolved_exe == resolved_root or resolved_root not in resolved_exe.parents:
            raise PermissionError(f"托管服务只允许运行 owner 工作区内的二进制: {executable}")
        relative = resolved_exe.relative_to(resolved_root)
        if not relative.parts or relative.parts[0] not in {"workload", "cache", "retained"}:
            raise PermissionError(f"托管服务二进制必须位于工作负载或缓存目录: {relative.as_posix()}")
        # 检查父链中是否存在逃逸软链接
        current = resolved_root
        for part in relative.parts[:-1]:
            current = current / part
            if current.is_symlink():
                raise PermissionError(f"托管服务路径包含符号链接目录: {current}")
        key = relative.as_posix()
        entries = self._read()
        record = entries.get(key)
        if record is None:
            raise PermissionError(f"托管服务二进制未通过 artifact.download sha256 校验: {key}")
        recorded_sha256 = str(record.get("sha256") or "").lower()
        disk_sha256 = _file_sha256(resolved_exe)
        if disk_sha256 != recorded_sha256:
            raise SecurityError(f"托管服务二进制校验失败（内容与记录不一致）: {key}")
        if expected_sha256:
            expected_norm = validate_sha256(expected_sha256, "expected_sha256")
            if disk_sha256 != expected_norm:
                raise SecurityError(f"托管服务二进制 sha256 与期望值不匹配: {key}")
        return disk_sha256


@dataclass
class _LiveManagedService:
    """内存中正在监督的长驻服务句柄。"""

    service_id: str
    scope: str
    resource_id: str
    process: asyncio.subprocess.Process | None
    pid: int
    process_start_time_ns: int | None
    monitor_task: asyncio.Task[None] | None = None
    stop_requested: bool = False
    taken_over: bool = False


class ManagedServiceSupervisor:
    """owner 绑定的长驻托管进程生命周期管理器。"""

    def __init__(
        self,
        *,
        plugin_id: str,
        owner_root: Path,
        host_state_dir: Path,
        artifact_ledger: VerifiedArtifactLedger,
        config_getter: Callable[[], dict[str, object]] | None,
        websocket: object,
        euid_getter: Callable[[], int] | None = None,
        process_identity_reader: Callable[[int], int | None] | None = None,
        pid_alive_checker: Callable[[int], bool] | None = None,
    ) -> None:
        self._plugin_id = plugin_id
        self._owner_root = owner_root.resolve()
        self._host_state_dir = host_state_dir.resolve()
        self._artifact_ledger = artifact_ledger
        self._config_getter = config_getter
        self._websocket = websocket
        self._euid_getter = euid_getter or current_euid
        self._read_start_time_ns = process_identity_reader or read_process_start_time_ns
        self._pid_alive = pid_alive_checker or _pid_exists
        self._services: dict[str, _LiveManagedService] = {}

    def update_roots(self, *, owner_root: Path, host_state_dir: Path) -> None:
        """在 data_root 切换时同步更新根路径。"""
        self._owner_root = owner_root.resolve()
        self._host_state_dir = host_state_dir.resolve()

    def active_workload_ids(self) -> tuple[str, ...]:
        """返回当前仍在运行且绑定到 workload scope 的 resource_id。"""
        ids = [
            svc.resource_id
            for svc in self._services.values()
            if svc.scope == "workload" and self._is_live_service(svc)
        ]
        return tuple(dict.fromkeys(ids))

    def _services_dir(self) -> Path:
        return self._host_state_dir / "services"

    def _service_dir(self, service_id: str) -> Path:
        normalized = self._validate_service_id(service_id)
        return self._services_dir() / normalized

    def _state_file(self, service_id: str) -> Path:
        return self._service_dir(service_id) / "service.json"

    def _pid_file(self, service_id: str) -> Path:
        return self._service_dir(service_id) / "service.pid"

    @staticmethod
    def _validate_service_id(service_id: object) -> str:
        text = str(service_id or "").strip()
        if not _SERVICE_ID_RE.fullmatch(text) or text in {".", ".."} or ".." in text:
            raise SecurityError(f"非法 service_id: {service_id!r}")
        return text

    def _runtime_config(self) -> dict[str, object]:
        if self._config_getter is None:
            return {}
        try:
            raw = self._config_getter() or {}
        except Exception:
            return {}
        runtime = raw.get("plugin_runtime") if isinstance(raw, dict) else None
        return dict(runtime) if isinstance(runtime, Mapping) else {}

    def _allowed_run_as_users(self) -> tuple[str, ...]:
        runtime = self._runtime_config()
        candidates: list[str] = []
        raw_allowed = runtime.get("service_allowed_users")
        if isinstance(raw_allowed, (list, tuple)):
            for item in raw_allowed:
                name = str(item or "").strip()
                if name and name not in _FORBIDDEN_RUN_AS_USERS and _USER_RE.fullmatch(name):
                    candidates.append(name)
        if not candidates:
            candidates.append("nut")
        sandbox_user = str(runtime.get("sandbox_user") or "").strip()
        if (
            sandbox_user
            and sandbox_user not in _FORBIDDEN_RUN_AS_USERS
            and _USER_RE.fullmatch(sandbox_user)
            and sandbox_user not in candidates
        ):
            candidates.append(sandbox_user)
        return tuple(candidates)

    def _validate_run_as_user(self, raw_user: object) -> str:
        user = str(raw_user or "").strip()
        if not user:
            if self._euid_getter() == 0:
                sandbox_user = str(self._runtime_config().get("sandbox_user") or "nobody").strip()
                if not sandbox_user or sandbox_user in _FORBIDDEN_RUN_AS_USERS:
                    raise PermissionError("root 宿主环境下禁止以未降权身份启动托管服务")
                return sandbox_user
            return ""
        if user in _FORBIDDEN_RUN_AS_USERS or not _USER_RE.fullmatch(user):
            raise PermissionError(f"托管服务禁止以特权或非法用户运行: {user!r}")
        allowed = self._allowed_run_as_users()
        if user not in allowed:
            raise PermissionError(f"托管服务运行用户 {user!r} 不在允许列表 {list(allowed)} 中")
        return user

    @staticmethod
    def _validate_argv(argv: Sequence[object]) -> tuple[str, ...]:
        if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence):
            raise ValueError("argv 必须是非空字符串数组")
        items = tuple(str(item) for item in argv)
        if not items or any(not item or "\x00" in item for item in items):
            raise ValueError("argv 包含空参数或非法控制字符")
        return items

    @staticmethod
    def _filter_env(
        env: Mapping[str, object] | None,
        env_allowlist: Sequence[str] | None,
    ) -> tuple[dict[str, str], tuple[str, ...]]:
        if env_allowlist is None or isinstance(env_allowlist, (str, bytes)) or not isinstance(env_allowlist, Sequence):
            raise ValueError("env_allowlist 必须是环境变量名数组")
        allowlist: list[str] = []
        for raw_key in env_allowlist:
            key = str(raw_key or "").strip()
            if not _ENV_KEY_RE.fullmatch(key):
                raise ValueError(f"env_allowlist 变量名非法: {raw_key!r}")
            if key in _BLOCKED_ENV_KEYS:
                raise SecurityError(f"环境变量名被安全策略禁止: {key}")
            if key not in allowlist:
                allowlist.append(key)
        allow_set = frozenset(allowlist)
        filtered: dict[str, str] = {}
        if env is not None:
            if not isinstance(env, Mapping):
                raise ValueError("env 必须是映射对象")
            for raw_k, raw_v in env.items():
                key = str(raw_k or "")
                if not _ENV_KEY_RE.fullmatch(key):
                    raise ValueError(f"环境变量名非法: {raw_k!r}")
                value = str(raw_v)
                if "\x00" in value:
                    raise ValueError(f"环境变量值包含空字节: {key}")
                if key in _BLOCKED_ENV_KEYS:
                    raise SecurityError(f"环境变量被安全策略禁止: {key}")
                if key in allow_set:
                    filtered[key] = value
        filtered.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
        return filtered, tuple(allowlist)

    def _resolve_working_dir(self, scope: str, resource_id: str, cwd: str) -> Path:
        if scope not in {"workload", "cache", "retained"}:
            raise ValueError(f"运行时 scope 非法: {scope!r}")
        if not _SERVICE_ID_RE.fullmatch(resource_id) or resource_id in {".", ".."} or ".." in resource_id:
            raise SecurityError(f"运行时资源 ID 非法: {resource_id!r}")
        cwd_clean = str(cwd or "").strip()
        if cwd_clean:
            rel = Path(cwd_clean)
            if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
                raise SecurityError(f"托管服务 cwd 必须为安全相对路径: {cwd!r}")
        base = (self._owner_root / scope / resource_id).resolve()
        target = (base / cwd_clean).resolve() if cwd_clean else base
        if target != self._owner_root and self._owner_root not in target.parents:
            raise SecurityError("托管服务工作目录越界")
        if not target.is_dir():
            raise FileNotFoundError(f"托管服务工作目录不存在: {target}")
        return target

    def _resolve_binary(self, raw_executable: str, working_dir: Path) -> Path:
        text = str(raw_executable or "").strip()
        if not text or "\x00" in text:
            raise ValueError("可执行路径非法")
        candidate = Path(text)
        if ".." in candidate.parts:
            raise SecurityError(f"可执行路径不得包含 '..': {raw_executable!r}")
        if not candidate.is_absolute():
            candidate = working_dir / candidate
        if candidate.is_symlink():
            raise PermissionError(f"托管服务可执行文件不得为符号链接: {raw_executable}")
        return candidate

    def _read_state(self, service_id: str) -> dict[str, object] | None:
        path = self._state_file(service_id)
        if not path.is_file():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict):
            return None
        if raw.get("owner_plugin_id") != self._plugin_id:
            return None
        return {str(k): v for k, v in raw.items()}

    def _write_state(self, service_id: str, payload: Mapping[str, object]) -> None:
        _atomic_write_json(self._state_file(service_id), dict(payload))

    def _write_pidfile(
        self,
        service_id: str,
        *,
        pid: int,
        start_time_ns: int | None,
        binary_sha256: str,
    ) -> None:
        _atomic_write_json(self._pid_file(service_id), {
            "service_id": service_id,
            "owner_plugin_id": self._plugin_id,
            "pid": int(pid),
            "process_start_time_ns": start_time_ns,
            "binary_sha256": binary_sha256,
            "updated_at": time.time(),
        })

    def _remove_pidfile(self, service_id: str) -> None:
        with contextlib.suppress(OSError):
            self._pid_file(service_id).unlink()

    def _read_pidfile(self, service_id: str) -> dict[str, object] | None:
        path = self._pid_file(service_id)
        if not path.is_file():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict):
            return None
        if raw.get("owner_plugin_id") != self._plugin_id:
            return None
        return {str(k): v for k, v in raw.items()}

    def _verify_pid_identity(self, pid: int, recorded_start_ns: int | None) -> tuple[bool, bool]:
        """校验 PID 是否存活且启动时间一致；返回 (is_same_live_process, pid_reused)。"""
        if pid <= 0 or not self._pid_alive(pid):
            return False, False
        if recorded_start_ns is None:
            return False, True
        observed_start_ns = self._read_start_time_ns(pid)
        if observed_start_ns is None:
            return False, True
        if int(observed_start_ns) != int(recorded_start_ns):
            return False, True
        return True, False

    def _is_live_service(self, svc: _LiveManagedService) -> bool:
        if svc.process is not None and svc.process.returncode is None:
            return True
        if svc.taken_over and svc.pid > 0:
            same, _reused = self._verify_pid_identity(svc.pid, svc.process_start_time_ns)
            return same
        return False

    def _spawn_command(
        self,
        argv: tuple[str, ...],
        run_as_user: str,
    ) -> tuple[tuple[str, ...], dict[str, object]]:
        """构造实际启动参数与可选的 POSIX 降权 kwargs。"""
        if not run_as_user:
            return argv, {}
        if pwd is None:
            raise RuntimeError("当前平台不支持以 POSIX 用户降权启动托管服务")
        try:
            account = pwd.getpwnam(run_as_user)
        except KeyError as exc:
            raise RuntimeError(f"托管服务运行用户不存在: {run_as_user}") from exc
        if self._euid_getter() == 0:
            return argv, {"user": account.pw_uid, "group": account.pw_gid}
        try:
            current_name = pwd.getpwuid(self._euid_getter()).pw_name
        except KeyError:
            current_name = ""
        if current_name == run_as_user:
            return argv, {}
        return ("sudo", "-n", "-u", run_as_user, "--", *argv), {}

    async def _spawn_process(
        self,
        *,
        argv: tuple[str, ...],
        working_dir: Path,
        env: Mapping[str, str],
        run_as_user: str,
        expected_sha256: str,
    ) -> tuple[asyncio.subprocess.Process, int | None, str]:
        executable_path = self._resolve_binary(argv[0], working_dir)
        verified_sha256 = self._artifact_ledger.verify_executable(
            executable_path,
            expected_sha256=expected_sha256,
        )
        effective_argv = (str(executable_path.resolve()), *argv[1:])
        spawn_argv, spawn_kwargs = self._spawn_command(effective_argv, run_as_user)
        process = await asyncio.create_subprocess_exec(
            *spawn_argv,
            cwd=str(working_dir),
            env=dict(env),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=(os.name != "nt"),
            **spawn_kwargs,
        )
        if process.pid is None:
            raise RuntimeError("托管服务未返回 PID")
        start_time_ns = self._read_start_time_ns(int(process.pid))
        return process, start_time_ns, verified_sha256

    async def _emit_state(
        self,
        state_action: str,
        event_context: Mapping[str, object],
        payload: Mapping[str, object],
    ) -> None:
        if not state_action or self._websocket is None:
            return
        full_action = f"plugin:{self._plugin_id}:{state_action}"
        spec = get_all_actions().get(full_action)
        if (
            spec is None
            or spec.owner_plugin_id != self._plugin_id
            or spec.direction not in {"node_to_panel", "bidirectional"}
        ):
            return
        data = dict(event_context)
        data.update(payload)
        with contextlib.suppress(Exception):
            await self._websocket.websocket_send_json({"action": full_action, "data": data})

    def _validated_state_action(self, state_action: str) -> str:
        clean = str(state_action or "").strip()
        if not clean:
            return ""
        full_action = f"plugin:{self._plugin_id}:{clean}"
        spec = get_all_actions().get(full_action)
        if (
            spec is None
            or spec.owner_plugin_id != self._plugin_id
            or spec.direction not in {"node_to_panel", "bidirectional"}
        ):
            raise PermissionError(f"节点插件 {self._plugin_id} 未声明回传 action: {clean}")
        return clean

    async def start(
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
        """启动 owner 绑定的受管长驻服务。"""
        normalized_id = self._validate_service_id(service_id)
        existing = self._services.get(normalized_id)
        if existing is not None and self._is_live_service(existing):
            raise RuntimeError(f"托管服务已在运行: {normalized_id}")

        normalized_policy = str(restart_policy or "on_failure").strip()
        if normalized_policy not in _RESTART_POLICIES:
            raise ValueError(f"不支持的 restart_policy: {restart_policy!r}")
        if isinstance(max_restarts, bool) or not isinstance(max_restarts, int) or max_restarts < 0:
            raise ValueError("max_restarts 必须是非负整数")
        cap = int(self._runtime_config().get("service_max_restarts_cap", 20))
        effective_max_restarts = min(max_restarts, max(0, cap))

        b_init = float(backoff_initial_seconds)
        b_max = float(backoff_max_seconds)
        b_mult = float(backoff_multiplier)
        reset_up = float(reset_uptime_seconds)
        if b_init < 0.01 or b_max < b_init or b_mult < 1.0 or reset_up < 0:
            raise ValueError("退避重启参数非法")

        validated_action = self._validated_state_action(state_action)
        validated_argv = self._validate_argv(argv)
        working_dir = self._resolve_working_dir(scope, resource_id, cwd)
        filtered_env, validated_allowlist = self._filter_env(env, env_allowlist)
        normalized_user = self._validate_run_as_user(run_as_user)

        process, start_time_ns, verified_sha256 = await self._spawn_process(
            argv=validated_argv,
            working_dir=working_dir,
            env=filtered_env,
            run_as_user=normalized_user,
            expected_sha256=expected_sha256,
        )
        now = time.time()
        state: dict[str, object] = {
            "service_id": normalized_id,
            "owner_plugin_id": self._plugin_id,
            "scope": scope,
            "resource_id": resource_id,
            "cwd": cwd,
            "working_dir": str(working_dir),
            "argv": [str(self._resolve_binary(validated_argv[0], working_dir).resolve()), *validated_argv[1:]],
            "binary_sha256": verified_sha256,
            "env": filtered_env,
            "env_allowlist": list(validated_allowlist),
            "run_as_user": normalized_user,
            "restart_policy": normalized_policy,
            "max_restarts": effective_max_restarts,
            "backoff_initial_seconds": b_init,
            "backoff_max_seconds": b_max,
            "backoff_multiplier": b_mult,
            "reset_uptime_seconds": reset_up,
            "state_action": validated_action,
            "event_context": dict(event_context or {}),
            "status": "running",
            "pid": int(process.pid),
            "process_start_time_ns": start_time_ns,
            "restart_count": 0,
            "consecutive_failures": 0,
            "last_exit_code": None,
            "started_at": now,
            "updated_at": now,
            "error": "",
        }
        self._write_state(normalized_id, state)
        self._write_pidfile(
            normalized_id,
            pid=int(process.pid),
            start_time_ns=start_time_ns,
            binary_sha256=verified_sha256,
        )
        live = _LiveManagedService(
            service_id=normalized_id,
            scope=scope,
            resource_id=resource_id,
            process=process,
            pid=int(process.pid),
            process_start_time_ns=start_time_ns,
            taken_over=False,
        )
        self._services[normalized_id] = live
        live.monitor_task = asyncio.create_task(self._monitor_loop(normalized_id, live))
        return {
            "service_id": normalized_id,
            "status": "running",
            "pid": int(process.pid),
            "process_start_time_ns": start_time_ns,
            "binary_sha256": verified_sha256,
            "run_as_user": normalized_user,
            "restart_count": 0,
            "started_at": now,
        }

    async def _wait_exit(self, live: _LiveManagedService) -> int | None:
        if live.process is not None:
            return await live.process.wait()
        while not live.stop_requested:
            same, _reused = self._verify_pid_identity(live.pid, live.process_start_time_ns)
            if not same:
                return None
            await asyncio.sleep(_TAKEOVER_POLL_INTERVAL_SECONDS)
        return None

    async def _monitor_loop(self, service_id: str, live: _LiveManagedService) -> None:
        last_start_mono = time.monotonic()
        try:
            while not live.stop_requested:
                exit_code = await self._wait_exit(live)
                if live.stop_requested:
                    return
                state = self._read_state(service_id)
                if state is None:
                    return
                uptime = time.monotonic() - last_start_mono
                reset_uptime = float(state.get("reset_uptime_seconds") or 60.0)
                consecutive = 0 if uptime >= reset_uptime else int(state.get("consecutive_failures") or 0)
                policy = str(state.get("restart_policy") or "on_failure")
                max_restarts = int(state.get("max_restarts") or 0)

                should_restart = (
                    policy == "always"
                    or (policy == "on_failure" and exit_code != 0)
                )
                if not should_restart:
                    final_status = "stopped" if exit_code == 0 else "failed"
                    self._remove_pidfile(service_id)
                    state.update({
                        "status": final_status,
                        "pid": None,
                        "process_start_time_ns": None,
                        "last_exit_code": exit_code,
                        "updated_at": time.time(),
                    })
                    self._write_state(service_id, state)
                    await self._emit_state(
                        str(state.get("state_action") or ""),
                        state.get("event_context") if isinstance(state.get("event_context"), Mapping) else {},
                        {"service_id": service_id, "status": final_status, "exit_code": exit_code},
                    )
                    return

                consecutive += 1
                total_restarts = int(state.get("restart_count") or 0) + 1
                if consecutive > max_restarts:
                    self._remove_pidfile(service_id)
                    state.update({
                        "status": "failed",
                        "pid": None,
                        "process_start_time_ns": None,
                        "consecutive_failures": consecutive,
                        "last_exit_code": exit_code,
                        "error": f"崩溃重启次数超过上限 ({max_restarts})",
                        "updated_at": time.time(),
                    })
                    self._write_state(service_id, state)
                    await self._emit_state(
                        str(state.get("state_action") or ""),
                        state.get("event_context") if isinstance(state.get("event_context"), Mapping) else {},
                        {
                            "service_id": service_id,
                            "status": "failed",
                            "exit_code": exit_code,
                            "error": state["error"],
                        },
                    )
                    return

                b_init = float(state.get("backoff_initial_seconds") or 1.0)
                b_max = float(state.get("backoff_max_seconds") or 60.0)
                b_mult = float(state.get("backoff_multiplier") or 2.0)
                delay = min(b_max, b_init * (b_mult ** (consecutive - 1)))
                state.update({
                    "status": "restarting",
                    "pid": None,
                    "process_start_time_ns": None,
                    "consecutive_failures": consecutive,
                    "restart_count": total_restarts,
                    "last_exit_code": exit_code,
                    "next_restart_at": time.time() + delay,
                    "updated_at": time.time(),
                })
                self._remove_pidfile(service_id)
                self._write_state(service_id, state)
                await asyncio.sleep(delay)
                if live.stop_requested:
                    return

                try:
                    raw_argv = tuple(str(x) for x in state.get("argv", []))
                    working_dir = Path(str(state.get("working_dir") or ""))
                    raw_env = {str(k): str(v) for k, v in dict(state.get("env") or {}).items()}
                    run_as_user = str(state.get("run_as_user") or "")
                    expected_sha = str(state.get("binary_sha256") or "")
                    process, start_time_ns, verified_sha256 = await self._spawn_process(
                        argv=raw_argv,
                        working_dir=working_dir,
                        env=raw_env,
                        run_as_user=run_as_user,
                        expected_sha256=expected_sha,
                    )
                except Exception as exc:
                    state.update({
                        "status": "failed",
                        "pid": None,
                        "process_start_time_ns": None,
                        "error": f"重启托管服务失败: {exc}",
                        "updated_at": time.time(),
                    })
                    self._write_state(service_id, state)
                    return

                live.process = process
                live.pid = int(process.pid)
                live.process_start_time_ns = start_time_ns
                live.taken_over = False
                last_start_mono = time.monotonic()
                self._write_pidfile(
                    service_id,
                    pid=int(process.pid),
                    start_time_ns=start_time_ns,
                    binary_sha256=verified_sha256,
                )
                state.update({
                    "status": "running",
                    "pid": int(process.pid),
                    "process_start_time_ns": start_time_ns,
                    "started_at": time.time(),
                    "updated_at": time.time(),
                    "error": "",
                })
                self._write_state(service_id, state)
                await self._emit_state(
                    str(state.get("state_action") or ""),
                    state.get("event_context") if isinstance(state.get("event_context"), Mapping) else {},
                    {
                        "service_id": service_id,
                        "status": "running",
                        "pid": int(process.pid),
                        "restart_count": total_restarts,
                    },
                )
        except asyncio.CancelledError:
            return

    async def _terminate_verified_pid(self, pid: int, start_time_ns: int | None, process: asyncio.subprocess.Process | None) -> tuple[bool, bool]:
        """仅在进程启动时间与记录匹配时发送终止信号；返回 (signalled, pid_reused)。"""
        if process is not None and process.returncode is not None:
            return False, False
        same, reused = self._verify_pid_identity(pid, start_time_ns)
        if not same:
            return False, reused
        with contextlib.suppress(ProcessLookupError, OSError):
            if os.name == "nt":
                if process is not None:
                    process.terminate()
                else:
                    os.kill(pid, signal_module.SIGTERM)
            else:
                try:
                    os.killpg(os.getpgid(pid), signal_module.SIGTERM)
                except OSError:
                    os.kill(pid, signal_module.SIGTERM)
        deadline = time.monotonic() + _TERMINATE_GRACE_SECONDS
        if process is not None:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(process.wait(), timeout=_TERMINATE_GRACE_SECONDS)
                return True, False
        else:
            while time.monotonic() < deadline:
                still_same, _ = self._verify_pid_identity(pid, start_time_ns)
                if not still_same:
                    return True, False
                await asyncio.sleep(0.05)
        still_same, _ = self._verify_pid_identity(pid, start_time_ns)
        if still_same:
            with contextlib.suppress(ProcessLookupError, OSError):
                if os.name == "nt":
                    if process is not None:
                        process.kill()
                    else:
                        os.kill(pid, _FORCE_SIGNAL)
                else:
                    try:
                        os.killpg(os.getpgid(pid), _FORCE_SIGNAL)
                    except OSError:
                        os.kill(pid, _FORCE_SIGNAL)
            if process is not None:
                with contextlib.suppress(Exception):
                    await process.wait()
        return True, False

    async def stop(self, service_id: str) -> dict[str, object]:
        """停止并清理 owner 管理的托管服务（含 PID 复用防护）。"""
        normalized_id = self._validate_service_id(service_id)
        live = self._services.pop(normalized_id, None)
        state = self._read_state(normalized_id)
        pidfile = self._read_pidfile(normalized_id)
        if live is None and state is None and pidfile is None:
            raise LookupError(f"托管服务不存在: {normalized_id}")

        signalled = False
        pid_reused = False
        if live is not None:
            live.stop_requested = True
            if live.monitor_task is not None:
                live.monitor_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await live.monitor_task
            signalled, pid_reused = await self._terminate_verified_pid(
                live.pid, live.process_start_time_ns, live.process,
            )
        else:
            pid = int((pidfile or state or {}).get("pid") or 0)
            start_ns = (pidfile or state or {}).get("process_start_time_ns")
            start_ns_int = int(start_ns) if isinstance(start_ns, int) and not isinstance(start_ns, bool) else None
            if pid > 0:
                signalled, pid_reused = await self._terminate_verified_pid(pid, start_ns_int, None)

        self._remove_pidfile(normalized_id)
        if state is not None:
            state.update({
                "status": "stopped",
                "pid": None,
                "process_start_time_ns": None,
                "updated_at": time.time(),
            })
            self._write_state(normalized_id, state)
        return {
            "service_id": normalized_id,
            "status": "stopped",
            "signalled": signalled,
            "pid_reused": pid_reused,
        }

    async def probe(self, service_id: str) -> dict[str, object]:
        """查询托管服务当前状态（含防 PID 复用校验）。"""
        normalized_id = self._validate_service_id(service_id)
        state = self._read_state(normalized_id)
        if state is None:
            raise LookupError(f"托管服务不存在: {normalized_id}")
        live = self._services.get(normalized_id)
        pidfile = self._read_pidfile(normalized_id)
        pid_raw = live.pid if live is not None else (pidfile or state).get("pid")
        pid = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else 0
        start_raw = (
            live.process_start_time_ns
            if live is not None
            else (pidfile or state).get("process_start_time_ns")
        )
        start_ns = int(start_raw) if isinstance(start_raw, int) and not isinstance(start_raw, bool) else None
        running = False
        pid_reused = False
        if pid > 0:
            if live is not None and live.process is not None and live.process.returncode is None:
                running, pid_reused = self._verify_pid_identity(pid, start_ns)
            else:
                running, pid_reused = self._verify_pid_identity(pid, start_ns)
        status = str(state.get("status") or "stopped")
        if pid_reused:
            status = "failed"
        elif status == "running" and not running:
            status = "stopped"
        return {
            "service_id": normalized_id,
            "status": status,
            "running": running,
            "pid": pid if running else None,
            "process_start_time_ns": start_ns if running else None,
            "pid_reused": pid_reused,
            "restart_count": int(state.get("restart_count") or 0),
            "last_exit_code": state.get("last_exit_code"),
            "error": str(state.get("error") or ""),
        }

    def list_services(self) -> list[dict[str, object]]:
        """列出当前 owner 登记的所有托管服务摘要。"""
        root = self._services_dir()
        if not root.is_dir():
            return []
        items: list[dict[str, object]] = []
        for entry in sorted(root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            state = self._read_state(entry.name)
            if state is None:
                continue
            items.append({
                "service_id": entry.name,
                "status": state.get("status"),
                "pid": state.get("pid"),
                "restart_count": state.get("restart_count", 0),
                "run_as_user": state.get("run_as_user", ""),
            })
        return items

    async def recover(self) -> list[dict[str, object]]:
        """Agent 重启后恢复或接管此前运行中的托管服务（基于 pidfile + 启动时间防 PID 复用）。"""
        root = self._services_dir()
        if not root.is_dir():
            return []
        results: list[dict[str, object]] = []
        for entry in sorted(root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            service_id = entry.name
            state = self._read_state(service_id)
            if state is None:
                continue
            if str(state.get("status") or "") not in {"running", "restarting"}:
                continue
            if service_id in self._services and self._is_live_service(self._services[service_id]):
                results.append({"service_id": service_id, "action": "already_active", "pid": self._services[service_id].pid})
                continue
            pidfile = self._read_pidfile(service_id)
            source = pidfile or state
            pid_raw = source.get("pid")
            pid = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else 0
            start_raw = source.get("process_start_time_ns")
            start_ns = int(start_raw) if isinstance(start_raw, int) and not isinstance(start_raw, bool) else None

            same, pid_reused = self._verify_pid_identity(pid, start_ns)
            if same:
                live = _LiveManagedService(
                    service_id=service_id,
                    scope=str(state.get("scope") or "cache"),
                    resource_id=str(state.get("resource_id") or ""),
                    process=None,
                    pid=pid,
                    process_start_time_ns=start_ns,
                    taken_over=True,
                )
                self._services[service_id] = live
                live.monitor_task = asyncio.create_task(self._monitor_loop(service_id, live))
                state.update({"status": "running", "pid": pid, "updated_at": time.time()})
                self._write_state(service_id, state)
                results.append({"service_id": service_id, "action": "taken_over", "pid": pid, "pid_reused": False})
                continue

            self._remove_pidfile(service_id)
            policy = str(state.get("restart_policy") or "on_failure")
            max_restarts = int(state.get("max_restarts") or 0)
            total_restarts = int(state.get("restart_count") or 0)
            if policy not in {"always", "on_failure"} or total_restarts >= max_restarts:
                state.update({
                    "status": "failed",
                    "pid": None,
                    "process_start_time_ns": None,
                    "error": "检测到 PID 复用，放弃旧进程且不再重启" if pid_reused else "进程已退出且达到重启限制",
                    "updated_at": time.time(),
                })
                self._write_state(service_id, state)
                results.append({"service_id": service_id, "action": "failed", "pid_reused": pid_reused})
                continue

            try:
                raw_argv = tuple(str(x) for x in state.get("argv", []))
                working_dir = Path(str(state.get("working_dir") or ""))
                raw_env = {str(k): str(v) for k, v in dict(state.get("env") or {}).items()}
                run_as_user = str(state.get("run_as_user") or "")
                expected_sha = str(state.get("binary_sha256") or "")
                process, new_start_ns, verified_sha256 = await self._spawn_process(
                    argv=raw_argv,
                    working_dir=working_dir,
                    env=raw_env,
                    run_as_user=run_as_user,
                    expected_sha256=expected_sha,
                )
            except Exception as exc:
                state.update({
                    "status": "failed",
                    "pid": None,
                    "process_start_time_ns": None,
                    "error": f"恢复重启失败: {exc}",
                    "updated_at": time.time(),
                })
                self._write_state(service_id, state)
                results.append({"service_id": service_id, "action": "failed", "pid_reused": pid_reused, "error": str(exc)})
                continue

            total_restarts += 1
            self._write_pidfile(
                service_id,
                pid=int(process.pid),
                start_time_ns=new_start_ns,
                binary_sha256=verified_sha256,
            )
            state.update({
                "status": "running",
                "pid": int(process.pid),
                "process_start_time_ns": new_start_ns,
                "restart_count": total_restarts,
                "started_at": time.time(),
                "updated_at": time.time(),
                "error": "",
            })
            self._write_state(service_id, state)
            live = _LiveManagedService(
                service_id=service_id,
                scope=str(state.get("scope") or "cache"),
                resource_id=str(state.get("resource_id") or ""),
                process=process,
                pid=int(process.pid),
                process_start_time_ns=new_start_ns,
                taken_over=False,
            )
            self._services[service_id] = live
            live.monitor_task = asyncio.create_task(self._monitor_loop(service_id, live))
            results.append({
                "service_id": service_id,
                "action": "restarted",
                "pid": int(process.pid),
                "pid_reused": pid_reused,
            })
        return results

    async def close(self, *, stop_processes: bool = True) -> None:
        """关闭监管任务；卸载时停止全部服务，Agent 平滑退出可选择保留由重启接管。"""
        if stop_processes:
            for service_id in tuple(self._services):
                with contextlib.suppress(Exception):
                    await self.stop(service_id)
            return
        for service_id, live in tuple(self._services.items()):
            live.stop_requested = True
            if live.monitor_task is not None:
                live.monitor_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await live.monitor_task
            self._services.pop(service_id, None)


__all__ = [
    "ManagedServiceSupervisor",
    "VerifiedArtifactLedger",
    "read_process_start_time_ns",
]
