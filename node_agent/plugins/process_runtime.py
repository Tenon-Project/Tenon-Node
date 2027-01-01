"""节点插件独立工作进程的监督、能力代理与崩溃隔离。"""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from node_agent.plugins.error_detail import PLUGIN_ERROR_DETAIL_LIMIT
from node_agent.plugins.runtime_contracts import DeviceEnumerationResult
from node_agent.plugins.runtime_port import NodePluginRuntimePort
from node_agent.protocol.actions import get_all_actions
from utils.security import SecurityError
from utils.logger import logger


_SENSITIVE_LOG_RE = re.compile(
    r"(?i)(authorization|access[_-]?token|refresh[_-]?token|node[_-]?token|"
    r"client[_-]?token|api[_-]?key|secret|password|passwd)\s*[:=]\s*([^\s,;]+)"
)
_MAX_PROTOCOL_LINE_BYTES = 1024 * 1024


def _bounded_int(
    runtime: Mapping[str, object],
    key: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    """读取并收紧插件运行时整数配置。"""
    raw_value = runtime.get(key, default)
    if isinstance(raw_value, bool):
        return default
    try:
        value = int(raw_value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


@dataclass(frozen=True)
class PluginWorkerPolicy:
    """由节点管理员控制且插件不可扩大的工作进程策略。"""

    restart_limit: int
    restart_window_seconds: int
    memory_limit_mb: int
    nofile_limit: int
    process_limit: int
    log_lines_per_minute: int
    log_line_bytes: int
    max_messages_per_minute: int
    max_messages_per_channel_per_minute: int
    max_payload_bytes: int
    sandbox_user: str
    require_os_sandbox: bool

    @classmethod
    def from_config(
        cls,
        config_getter: Callable[[], dict[str, object]] | None,
    ) -> "PluginWorkerPolicy":
        """从通用 ``plugin_runtime`` section 构建安全策略。"""
        try:
            config = config_getter() if config_getter else {}
        except Exception:
            config = {}
        runtime_value = config.get("plugin_runtime") if isinstance(config, dict) else None
        runtime = runtime_value if isinstance(runtime_value, Mapping) else {}
        sandbox_user = str(runtime.get("sandbox_user") or "nobody").strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,63}", sandbox_user):
            sandbox_user = "nobody"
        return cls(
            restart_limit=_bounded_int(runtime, "worker_restart_limit", 3, 1, 10),
            restart_window_seconds=_bounded_int(
                runtime,
                "worker_restart_window_seconds",
                300,
                30,
                3600,
            ),
            memory_limit_mb=_bounded_int(runtime, "worker_memory_limit_mb", 256, 64, 4096),
            nofile_limit=_bounded_int(runtime, "worker_nofile_limit", 64, 16, 1024),
            process_limit=_bounded_int(runtime, "worker_process_limit", 32, 1, 256),
            log_lines_per_minute=_bounded_int(
                runtime,
                "worker_log_lines_per_minute",
                120,
                1,
                10000,
            ),
            log_line_bytes=_bounded_int(runtime, "worker_log_line_bytes", 4096, 256, 65536),
            max_messages_per_minute=_bounded_int(
                runtime,
                "max_messages_per_minute",
                240,
                1,
                10000,
            ),
            max_messages_per_channel_per_minute=_bounded_int(
                runtime,
                "max_messages_per_channel_per_minute",
                120,
                1,
                5000,
            ),
            max_payload_bytes=_bounded_int(
                runtime,
                "max_payload_bytes",
                262144,
                1024,
                1024 * 1024,
            ),
            sandbox_user=sandbox_user,
            # Windows 没有 seccomp/sandbox 实现：运行时强制要求 OS 沙箱，
            # 不依赖 doctor 或配置项，避免 worker_require_os_sandbox=false 绕过。
            require_os_sandbox=True if sys.platform == "win32" else bool(runtime.get("worker_require_os_sandbox", True)),
        )

    def child_payload(self) -> dict[str, object]:
        """返回传给工作进程的非敏感资源策略。"""
        return {
            "memory_limit_mb": self.memory_limit_mb,
            "nofile_limit": self.nofile_limit,
            "process_limit": self.process_limit,
            "sandbox_user": self.sandbox_user,
            "require_os_sandbox": self.require_os_sandbox,
        }


class PluginWorkerCrashed(RuntimeError):
    """节点插件工作进程意外退出。"""


class PluginWorkerQuarantined(RuntimeError):
    """节点插件连续崩溃后进入熔断隔离。"""


class PluginWorkerSupervisor:
    """监督单插件工作进程并在宿主侧执行最小能力调用。"""

    def __init__(
        self,
        *,
        plugin_id: str,
        plugin_root: Path,
        manifest: Mapping[str, object],
        handler_source: str,
        runtime_port: NodePluginRuntimePort,
        websocket: object,
        policy: PluginWorkerPolicy,
    ) -> None:
        """初始化进程、RPC、限流和崩溃状态。"""
        self._plugin_id = plugin_id
        self._plugin_root = plugin_root.resolve()
        self._manifest = {str(key): value for key, value in manifest.items()}
        self._handler_source = str(handler_source)
        self._runtime_port = runtime_port
        self._websocket = websocket
        self._policy = policy
        self._process: subprocess.Popen[str] | None = None
        self._messages: queue.Queue[dict[str, object]] = queue.Queue()
        self._request_lock = threading.RLock()
        self._unfinished_host_calls = []
        self._retiring = False
        self._writer_lock = threading.Lock()
        self._report_lock = threading.Lock()
        self._restart_times: deque[float] = deque()
        self._log_times: deque[float] = deque()
        self._outbound_times: deque[float] = deque()
        self._outbound_channel_times: dict[str, deque[float]] = {}
        self._sequence = 0
        self._pending_reports: deque[dict[str, object]] = deque(maxlen=200)
        self._report_flush_scheduled = False
        self._event_loop: asyncio.AbstractEventLoop | None = None
        self._quarantined = False
        self._sandbox_backend = "unknown"

    def start(self) -> None:
        """启动工作进程并执行 on_load；失败时不留残余进程。"""
        try:
            self._event_loop = asyncio.get_running_loop()
        except RuntimeError:
            self._event_loop = None
        try:
            self._spawn()
            self._request({"type": "lifecycle", "method": "on_load"}, timeout_seconds=15)
            self._report(
                "INFO",
                "started",
                f"插件隔离工作进程已启动 sandbox={self._sandbox_backend}",
            )
        except Exception:
            self.terminate()
            raise

    async def invoke_action(
        self,
        action: str,
        payload: Mapping[str, object],
        *,
        timeout_seconds: int,
    ) -> object:
        """在线程中驱动同步 JSON RPC，避免阻塞节点事件循环。"""
        self._event_loop = asyncio.get_running_loop()
        self._schedule_report_flush()
        if not self._retiring and not action.endswith((":launch",":follow")):
            schedule_recovery=getattr(self._runtime_port,"schedule_reliable_output_recovery",None)
            if callable(schedule_recovery):
                schedule_recovery()
        if action == f"plugin:{self._plugin_id}:launch_probe":
            spec = get_all_actions().get(action)
            if (not spec or not spec.critical or spec.owner_plugin_id != self._plugin_id
                    or spec.direction != "panel_to_node" or self._retiring):
                raise SecurityError("container launch proof unavailable")
            return await asyncio.to_thread(self._container_launch_probe, dict(payload))
        if action in {f"plugin:{self._plugin_id}:stage_input_begin",
                      f"plugin:{self._plugin_id}:stage_input_chunk",
                      f"plugin:{self._plugin_id}:stage_input_finish",
                      f"plugin:{self._plugin_id}:stage_input_abort"}:
            spec = get_all_actions().get(action)
            if (not spec or not spec.critical or spec.owner_plugin_id != self._plugin_id
                    or spec.direction != "panel_to_node" or self._retiring):
                raise SecurityError("guarded input stage unavailable")
            return await asyncio.to_thread(self._guarded_input_action, action, dict(payload))
        if action in {f"plugin:{self._plugin_id}:collect_manifest",
                      f"plugin:{self._plugin_id}:collect_chunk",
                      f"plugin:{self._plugin_id}:collect_release"}:
            spec = get_all_actions().get(action)
            if (not spec or not spec.critical or spec.owner_plugin_id != self._plugin_id
                    or spec.direction != "panel_to_node" or self._retiring):
                raise SecurityError("guarded artifact collection action unavailable")
            # This is owner-host IO, not a proxy to the plugin worker; the raw
            # bytes must never cross its JSON IPC or normal result logs.
            return await asyncio.to_thread(self._guarded_artifact_action, action, dict(payload))
        if action == f"plugin:{self._plugin_id}:output_ack":
            spec = get_all_actions().get(action)
            if (not spec or not spec.critical or spec.owner_plugin_id != self._plugin_id
                    or spec.direction != "panel_to_node" or self._retiring):
                raise SecurityError("reliable output acknowledgement unavailable")
            if set(payload) != {"request_id", "job_id", "handle_id", "through_seq"}:
                raise SecurityError("invalid reliable output acknowledgement payload")
            if (type(payload["request_id"]) is not str or type(payload["handle_id"]) is not str
                    or len(payload["handle_id"]) > 90 or type(payload["through_seq"]) is not int
                    or not 0 <= payload["through_seq"] <= 2**53-1
                    or payload["request_id"] != f'{payload["handle_id"]}-ack-{payload["through_seq"]}'):
                raise SecurityError("invalid reliable output acknowledgement identity")
            return await self._runtime_port.ack_reliable_output(
                payload["job_id"], payload["handle_id"], payload["through_seq"],
            )
        if action == f"plugin:{self._plugin_id}:cancel_prepare":
            # The registry has already authenticated the declared critical HMAC action.
            # Do not wait for the owner's serial worker while it is executing pip/uv.
            if not self._supports_attempt_cancellation() or self._retiring:
                raise SecurityError("managed cancellation action unavailable")
            if set(payload) != {"request_id", "job_id", "attempt_id", "attempt_generation"}:
                raise SecurityError("invalid managed cancellation payload")
            if type(payload["request_id"]) is not str or not 1 <= len(payload["request_id"]) <= 128:
                raise SecurityError("invalid managed cancellation request identity")
            return await self._runtime_port.cancel_workload_attempt(
                payload["job_id"], payload["attempt_id"], payload["attempt_generation"],
            )
        return await asyncio.to_thread(
            self._request,
            {"type": "action", "action": action, "payload": dict(payload)},
            timeout_seconds,
        )

    def _supports_attempt_cancellation(self) -> bool:
        spec = get_all_actions().get(f"plugin:{self._plugin_id}:cancel_prepare")
        return bool(spec and spec.owner_plugin_id == self._plugin_id and spec.critical
                    and spec.direction == "panel_to_node")

    def _container_launch_probe(self, payload: dict) -> dict:
        with self._request_lock:
            if self._retiring:
                raise SecurityError("container launch proof owner retired")
            self._ensure_host_calls_drained()
            self._runtime_port._require("runtime.docker.logs")
            self._runtime_port._require_capability("docker.logs.follow")
            from node_agent.plugins.docker_guarded_artifact import launch_probe
            try:
                return launch_probe(self._runtime_port, payload)
            except Exception:
                raise SecurityError("container launch proof unavailable") from None

    def _guarded_input_action(self, action: str, payload: dict) -> dict:
        with self._request_lock:
            if self._retiring:
                raise SecurityError("guarded input owner retired")
            self._ensure_host_calls_drained()
            try:
                short = action.removeprefix(f"plugin:{self._plugin_id}:")
                if short == "stage_input_abort":
                    if self._supports_attempt_cancellation():
                        raise SecurityError("managed attempt requires normal cancellation")
                    self._runtime_port._require("runtime.artifact.guarded_input")
                    self._runtime_port._require_capability("artifact.guarded_input.stage")
                    self._runtime_port._require_capability("docker.artifacts.collect")
                    from node_agent.plugins.docker_guarded_artifact import abort_guarded_inputs
                    return abort_guarded_inputs(self._runtime_port, payload)
                return self._runtime_port.stage_guarded_input(
                    short, payload, managed_attempt=self._supports_attempt_cancellation())
            except Exception:
                raise SecurityError("guarded input stage refused") from None

    def _guarded_artifact_action(self, action: str, payload: dict) -> dict:
        with self._request_lock:
            if self._retiring:
                raise SecurityError("guarded artifact collection retired")
            self._ensure_host_calls_drained()
            short = action.removeprefix(f"plugin:{self._plugin_id}:")
            if self._supports_attempt_cancellation():
                if short not in {"collect_manifest", "collect_chunk"}:
                    raise SecurityError("unsupported guarded artifact action")
                result = self._runtime_port.collect_guarded_artifact(short, payload)
            elif short in {"collect_manifest", "collect_chunk", "collect_release"}:
                from node_agent.plugins import docker_guarded_artifact
                result = getattr(docker_guarded_artifact, short)(self._runtime_port, payload)
            else:
                raise SecurityError("unsupported guarded artifact owner")
            if short != "collect_chunk":
                return result
            from node_agent.plugins.artifact_chunk_envelope import seal_chunk
            return seal_chunk(self._runtime_port._output_node_uuid(), action, payload,
                              result, payload["artifact_envelope_key"])

    def _bind_workload_action(self, envelope: Mapping[str, object]) -> None:
        if envelope.get("type") != "action":
            return
        action=str(envelope.get("action") or "")
        short=action.removeprefix(f"plugin:{self._plugin_id}:")
        payload=envelope.get("payload")
        if type(payload) is not dict:
            raise SecurityError("invalid workload action payload")
        job=payload.get("job_id")
        if self._supports_attempt_cancellation() and short in {"prepare","launch","cleanup"}:
            if "attempt_id" not in payload and "attempt_generation" not in payload:
                if self._runtime_port.has_workload_attempt(job):
                    raise SecurityError("workload action missing bound attempt")
            else:
                self._runtime_port.bind_workload_attempt(job,payload.get("attempt_id"),payload.get("attempt_generation"),short)
                if short=="launch":
                    register_mode=getattr(self._runtime_port,"record_workload_output_request",None)
                    if callable(register_mode):
                        register_mode(job,payload["attempt_id"],payload["attempt_generation"],payload.get("reliable_output") is True)
        gap_epoch = payload.pop("output_gap_conn_epoch",None)
        gap_protocol = payload.pop("output_gap_protocol", 0)
        if type(gap_protocol) is not int or gap_protocol not in (0,1):
            raise SecurityError("invalid reliable output gap protocol")
        batch_protocol = payload.pop("output_batch_protocol", 0)
        if type(batch_protocol) is not int or batch_protocol not in (0, 1):
            raise SecurityError("invalid reliable output batch protocol")
        if "output_envelope_key" not in payload:
            if batch_protocol or gap_protocol or gap_epoch is not None:
                raise SecurityError("unbound reliable output batch protocol")
            return
        spec=get_all_actions().get(action)
        if (not spec or not spec.critical or spec.direction!="panel_to_node"
                or spec.owner_plugin_id!=self._plugin_id or short not in ("launch","follow","probe") or self._retiring):
            raise SecurityError("invalid reliable output envelope registration action")
        if short == "probe":
            if (spec.protocol_version != 8 or not self._runtime_port.supports_output_gaps()
                    or gap_protocol != 1 or batch_protocol != 1 or type(gap_epoch) is not str):
                raise SecurityError("invalid reliable output gap probe")
            self._runtime_port.bind_existing_output_gap(job,payload.get("handle_id"),
                payload.pop("output_envelope_key"),gap_epoch)
            return
        if gap_epoch is not None:
            raise SecurityError("unexpected reliable output gap probe epoch")
        handle=payload.get("request_id")
        if short=="launch":
            if (not self._supports_attempt_cancellation() or payload.get("reliable_output") is not True
                    or type(handle) is not str or not handle.endswith("-launch")):
                raise SecurityError("invalid reliable output launch binding")
            handle=handle.removesuffix("-launch")
            if payload.get("attempt_id")!=handle:
                raise SecurityError("reliable output launch attempt mismatch")
        self._runtime_port.bind_output_envelope(job,handle,payload["output_envelope_key"], batch_protocol=batch_protocol,gap_protocol=gap_protocol)

    def reserve_unload(self) -> None:
        """Refuse replacement while active callbacks or timed-out writes remain."""
        if not self._request_lock.acquire(blocking=False):
            raise RuntimeError("plugin owner has an active action; retry unload after it settles")
        try:
            self._ensure_host_calls_drained()
            self._retiring = True
        finally:
            self._request_lock.release()

    def stop(self) -> None:
        """尽力执行 on_unload 后终止进程。"""
        if self._process is None:
            return
        if self._process.poll() is None:
            with contextlib.suppress(Exception):
                self._request({"type": "shutdown"}, timeout_seconds=5, allow_restart=False)
        self.terminate()
        self._report("INFO", "stopped", "插件隔离工作进程已停止")

    def terminate(self) -> None:
        """终止整个插件工作进程组，不影响节点宿主。"""
        process = self._process
        self._process = None
        if process is None:
            return
        if process.poll() is None:
            try:
                if os.name != "nt":
                    os.killpg(process.pid, signal.SIGTERM)
                else:
                    process.terminate()
                process.wait(timeout=2)
            except Exception:
                with contextlib.suppress(Exception):
                    if os.name != "nt":
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                with contextlib.suppress(Exception):
                    process.wait(timeout=2)
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                with contextlib.suppress(Exception):
                    stream.close()

    @property
    def process_id(self) -> int | None:
        """返回当前隔离工作进程 PID。"""
        process = self._process
        return process.pid if process is not None and process.poll() is None else None

    @property
    def quarantined(self) -> bool:
        """返回插件是否因反复崩溃进入熔断。"""
        return self._quarantined

    def _spawn(self) -> None:
        """以净化环境启动隔离 Python 解释器。"""
        if self._quarantined:
            raise PluginWorkerQuarantined(f"节点插件 {self._plugin_id} 已熔断")
        process = self._process
        if process is not None and process.poll() is None:
            return
        repository_root = Path(__file__).resolve().parents[2]
        bootstrap = (
            "import sys;"
            "sys.path.insert(0, sys.argv[1]);"
            "from node_agent.plugins.worker_process import main;"
            "main(sys.argv[2], sys.argv[3], sys.argv[4])"
        )
        environment = {
            key: value
            for key, value in os.environ.items()
            if key in {"PATH", "LANG", "LC_ALL", "PYTHONUTF8", "SYSTEMROOT", "WINDIR"}
        }
        if os.name == "nt":
            # Windows 的 pathlib/tempfile 依赖这些系统变量，缺失会让
            # Path.home() 抛 RuntimeError 并导致工作进程在 import 阶段崩溃。
            for key in ("USERPROFILE", "USERNAME", "HOMEDRIVE", "HOMEPATH", "TEMP", "TMP"):
                value = os.environ.get(key)
                if value:
                    environment[key] = value
        environment["PYTHONUNBUFFERED"] = "1"
        process = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-c",
                bootstrap,
                str(repository_root),
                str(self._plugin_root),
                self._plugin_id,
                json.dumps(self._policy.child_payload(), separators=(",", ":")),
            ],
            cwd=str(repository_root),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            close_fds=True,
            start_new_session=(os.name != "nt"),
            env=environment,
        )
        self._process = process
        self._messages = queue.Queue()
        threading.Thread(
            target=self._read_stdout,
            args=(process,),
            name=f"plugin-{self._plugin_id}-protocol",
            daemon=True,
        ).start()
        threading.Thread(
            target=self._read_stderr,
            args=(process,),
            name=f"plugin-{self._plugin_id}-stderr",
            daemon=True,
        ).start()
        self._write({
            "type": "bootstrap",
            "manifest": self._manifest,
            "handler_source": self._handler_source,
        })
        deadline = time.monotonic() + 10
        while True:
            try:
                ready = self._next_message(timeout_seconds=deadline - time.monotonic())
            except Exception as exc:
                self._record_crash(str(exc))
                self.terminate()
                raise
            if ready.get("type") == "log":
                self._handle_log(ready)
                continue
            if ready.get("type") == "ready" and ready.get("plugin_id") == self._plugin_id:
                self._sandbox_backend = str(ready.get("sandbox_backend") or "unknown")
                break
            error = str(ready.get("error") or "插件工作进程未完成握手")
            self._record_crash(error)
            self.terminate()
            raise PluginWorkerCrashed(error)

    def _request(
        self,
        payload: Mapping[str, object],
        timeout_seconds: int,
        allow_restart: bool = True,
    ) -> object:
        """执行一项工作进程请求并处理其中的宿主回调。"""
        with self._request_lock:
            if self._retiring and payload.get("type") != "shutdown":
                raise RuntimeError("plugin owner is retiring; action refused")
            self._ensure_host_calls_drained()
            self._bind_workload_action(payload)
            process = self._process
            if process is None or process.poll() is not None:
                if not allow_restart:
                    raise PluginWorkerCrashed(f"节点插件 {self._plugin_id} 工作进程未运行")
                self._record_crash("工作进程在请求前已退出")
                self._spawn()
                self._request({"type": "lifecycle", "method": "on_load"}, 15, allow_restart=False)
                process = self._process
            if process is None:
                raise PluginWorkerCrashed(f"节点插件 {self._plugin_id} 工作进程未启动")
            request_id = str(uuid.uuid4())
            self._write({**dict(payload), "request_id": request_id})
            deadline = time.monotonic() + max(1, int(timeout_seconds))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._record_crash("插件动作执行超时")
                    self.terminate()
                    raise TimeoutError(f"节点插件 {self._plugin_id} 工作进程超时")
                try:
                    message = self._next_message(timeout_seconds=remaining)
                except PluginWorkerCrashed as exc:
                    self._record_crash(str(exc))
                    self.terminate()
                    raise
                message_type = message.get("type")
                if message_type == "log":
                    self._handle_log(message)
                    continue
                if message_type == "runtime_call":
                    self._handle_runtime_call(message, remaining, action_context=payload)
                    continue
                if message_type == "outbound":
                    self._handle_outbound(message, remaining)
                    continue
                if message_type == "fatal":
                    error = str(message.get("error") or "插件工作进程异常退出")
                    self._record_crash(error)
                    self.terminate()
                    raise PluginWorkerCrashed(error)
                if message_type != "response" or message.get("request_id") != request_id:
                    self._record_crash("插件工作进程协议响应非法")
                    self.terminate()
                    raise PluginWorkerCrashed("插件工作进程协议响应非法")
                if message.get("ok") is not True:
                    raise RuntimeError(str(message.get("error") or "插件动作执行失败"))
                result = message.get("result")
                if (payload.get("type") == "action" and payload.get("action") == f"plugin:{self._plugin_id}:cleanup"
                        and self._supports_attempt_cancellation()):
                    action_payload = payload.get("payload")
                    if isinstance(action_payload, dict) and "attempt_id" in action_payload:
                        identity = {key: action_payload[key] for key in ("job_id", "attempt_id", "attempt_generation")}
                        if not isinstance(result, dict) or result.get("ok") is not True or result.get("cleaned") is not True or any(result.get(key) != value for key, value in identity.items()):
                            raise SecurityError("workload cleanup result has no exact proof")
                        if any(k.startswith("output_") or k in ("reliable_output","logs_incomplete") for k in result):
                            raise SecurityError("worker must not supply host-only output cleanup proof")
                        proof=self._runtime_port.record_workload_attempt_cleanup(identity["job_id"], identity["attempt_id"], identity["attempt_generation"])
                        if isinstance(proof,dict):
                            result={**result,**proof}
                return result

    def _handle_runtime_call(self, message: Mapping[str, object], timeout_seconds: float, *, action_context=None) -> None:
        """执行显式宿主运行时方法并返回 JSON 结果。"""
        call_id = str(message.get("call_id") or "")
        method = str(message.get("method") or "")
        args = message.get("args")
        kwargs = message.get("kwargs")
        if not call_id or not isinstance(args, list) or not isinstance(kwargs, dict):
            self._write_host_error(call_id, "插件运行时调用格式非法")
            return
        if self._retiring:
            self._write_host_error(call_id, "plugin owner is retiring; host mutation refused")
            return
        try:
            self._ensure_host_calls_drained()
            if method == "download_files":
                from node_agent.plugins.guarded_artifact_input import split_input_refs
                if "guarded_context" in kwargs:
                    raise SecurityError("worker cannot supply guarded input authority")
                _, guarded = split_input_refs(kwargs.get("files", []))
                if guarded:
                    outer = action_context.get("payload") if isinstance(action_context, dict) else None
                    if (args or not isinstance(outer, dict) or action_context.get("type") != "action"
                            or action_context.get("action") != f"plugin:{self._plugin_id}:prepare"
                            or not self._supports_attempt_cancellation()
                            or kwargs.get("workload_id") != outer.get("job_id")
                            or kwargs.get("directory") != "workspace/inputs"
                            or kwargs.get("files") != outer.get("input_file_refs")
                            or "attempt_id" not in outer or "attempt_generation" not in outer
                            or type(outer.get("project_id")) is not str):
                        raise SecurityError("guarded input does not match signed prepare")
                    kwargs = {**kwargs, "guarded_context": {k: outer[k] for k in
                              ("attempt_id", "attempt_generation", "project_id")}}
            result = self._run_on_host_loop(
                self._invoke_runtime(method, args, kwargs),
                timeout_seconds,
            )
            self._write({"type": "host_response", "call_id": call_id, "ok": True, "result": result})
        except Exception as exc:
            # TimeoutError/CancelledError 等异常的 str 为空，直接写会把真实
            # 失败类型降级成通用文案；无消息时至少回传异常类型名。
            self._write_host_error(
                call_id,
                (str(exc) or type(exc).__name__)[:PLUGIN_ERROR_DETAIL_LIMIT],
            )

    async def _invoke_runtime(
        self,
        method: str,
        args: Sequence[object],
        kwargs: Mapping[str, object],
    ) -> object:
        """通过显式 match 注册表调用 NodePluginRuntimePort。"""
        runtime = self._runtime_port
        match method:
            case "assert_workload_open":
                result = runtime.assert_workload_open(*args, **kwargs)
            case "cache_policy":
                result = await asyncio.to_thread(runtime.cache_policy, *args, **kwargs)
            case "lease_cache":
                result = runtime.lease_cache(*args, **kwargs)
            case "release_cache":
                result = await asyncio.to_thread(runtime.release_cache, *args, **kwargs)
            case "publish_cache_ready":
                result = await asyncio.to_thread(runtime.publish_cache_ready, *args, **kwargs)
            case "resolve_path":
                result = runtime.resolve_path(*args, **kwargs)
            case "ensure_directory":
                result = runtime.ensure_directory(*args, **kwargs)
            case "exists":
                result = runtime.exists(*args, **kwargs)
            case "read_json":
                result = runtime.read_json(*args, **kwargs)
            case "write_json":
                result = runtime.write_json(*args, **kwargs)
            case "read_text":
                result = runtime.read_text(*args, **kwargs)
            case "write_text":
                result = runtime.write_text(*args, **kwargs)
            case "remove":
                # 同步重 IO（rmtree 数万文件）：offload 到线程，避免长操作
                # 占满宿主事件循环导致心跳/遥测停滞（路由 TTL 过期误判离线）。
                result = await asyncio.to_thread(runtime.remove, *args, **kwargs)
            case "move":
                result = await asyncio.to_thread(runtime.move, *args, **kwargs)
            case "download":
                result = runtime.download(*args, **kwargs)
            case "download_files":
                result = runtime.download_files(*args, **kwargs)
            case "upload_files":
                result = runtime.upload_files(*args, **kwargs)
            case "extract_tar":
                # 同步重 IO（GB 级解包 + 全树哈希记账）：offload 到线程。
                result = await asyncio.to_thread(runtime.extract_tar, *args, **kwargs)
            case "extract_zip":
                result = await asyncio.to_thread(runtime.extract_zip, *args, **kwargs)
            case "find_directories_containing":
                result = await asyncio.to_thread(runtime.find_directories_containing, *args, **kwargs)
            case "find_file_parent_directories":
                result = await asyncio.to_thread(runtime.find_file_parent_directories, *args, **kwargs)
            case "host_executable":
                result = runtime.host_executable(*args, **kwargs)
            case "run_process":
                result = runtime.run_process(*args, **kwargs)
            case "start_process":
                result = runtime.start_process(*args, **kwargs)
            case "start_docker_log_follow":
                result = runtime.start_docker_log_follow(*args, **kwargs)
            case "docker_log_follow_status":
                result = runtime.docker_log_follow_status(*args, **kwargs)
            case "stop_docker_log_follow":
                result = runtime.stop_docker_log_follow(*args, **kwargs)
            case "signal_process":
                result = runtime.signal_process(*args, **kwargs)
            case "probe_process":
                result = runtime.probe_process(*args, **kwargs)
            case "cleanup_workload":
                result = runtime.cleanup_workload(*args, **kwargs)
            case "enumerate_devices":
                result = runtime.enumerate_devices(*args, **kwargs)
            case "grant_device_access":
                result = runtime.grant_device_access(*args, **kwargs)
            case "revoke_device_access":
                result = runtime.revoke_device_access(*args, **kwargs)
            case "list_device_access":
                result = runtime.list_device_access(*args, **kwargs)
            case "start_managed_service":
                result = runtime.start_managed_service(*args, **kwargs)
            case "stop_managed_service":
                result = runtime.stop_managed_service(*args, **kwargs)
            case "probe_managed_service":
                result = runtime.probe_managed_service(*args, **kwargs)
            case "list_managed_services":
                result = runtime.list_managed_services(*args, **kwargs)
            case "recover_managed_services":
                result = runtime.recover_managed_services(*args, **kwargs)
            case "shutdown_system":
                result = runtime.shutdown_system(*args, **kwargs)
            case "cancel_system_shutdown":
                result = runtime.cancel_system_shutdown(*args, **kwargs)
            case "get_system_power_status":
                result = runtime.get_system_power_status(*args, **kwargs)
            case "ensure_temporary_user":
                result = runtime.ensure_temporary_user(*args, **kwargs)
            case "release_temporary_user":
                result = runtime.release_temporary_user(*args, **kwargs)
            case "list_temporary_users":
                result = runtime.list_temporary_users(*args, **kwargs)
            case "cleanup_temporary_user":
                result = runtime.cleanup_temporary_user(*args, **kwargs)
            case "send_wol_magic_packet":
                result = runtime.send_wol_magic_packet(*args, **kwargs)
            case _:
                raise PermissionError(f"节点插件未获运行时方法: {method}")
        if inspect.isawaitable(result):
            result = await result
        if isinstance(result, DeviceEnumerationResult):
            return result.to_dict()
        return result

    def _handle_outbound(self, message: Mapping[str, object], timeout_seconds: float) -> None:
        """重新校验插件出站 action、所有权、方向、大小和速率。"""
        call_id = str(message.get("call_id") or "")
        outbound = message.get("message")
        if not call_id or not isinstance(outbound, dict):
            self._write_host_error(call_id, "插件出站消息格式非法")
            return
        if set(outbound) - {"action", "data"}:
            self._write_host_error(call_id, "插件出站消息包含未知字段")
            return
        action = str(outbound.get("action") or "")
        data = outbound.get("data")
        spec = get_all_actions().get(action)
        if action in {f"plugin:{self._plugin_id}:output_frame", f"plugin:{self._plugin_id}:output_batch"}:
            self._write_host_error(call_id, "reliable output frames are emitted only by the host capture port")
            return
        if (
            spec is None
            or spec.owner_plugin_id != self._plugin_id
            or spec.direction not in {"node_to_panel", "bidirectional"}
            or not isinstance(data, dict)
        ):
            self._write_host_error(call_id, "插件出站 action 未声明或方向非法")
            return
        try:
            encoded_size = len(json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8"))
        except (TypeError, ValueError):
            self._write_host_error(call_id, "插件出站 payload 不是合法 JSON")
            return
        if encoded_size > self._policy.max_payload_bytes:
            self._write_host_error(call_id, "插件出站 payload 超出限制")
            return
        now = time.monotonic()
        while self._outbound_times and now - self._outbound_times[0] >= 60:
            self._outbound_times.popleft()
        if len(self._outbound_times) >= self._policy.max_messages_per_minute:
            self._write_host_error(call_id, "插件出站消息速率超限")
            return
        channel_window = self._outbound_channel_times.setdefault(spec.channel, deque())
        while channel_window and now - channel_window[0] >= 60:
            channel_window.popleft()
        channel_limit = min(
            self._policy.max_messages_per_channel_per_minute,
            self._policy.max_messages_per_minute,
        )
        if len(channel_window) >= channel_limit:
            self._write_host_error(call_id, f"插件出站通道 {spec.channel} 速率超限")
            return
        self._outbound_times.append(now)
        channel_window.append(now)
        try:
            result = self._run_on_host_loop(
                self._websocket.websocket_send_json({"action": action, "data": data}),
                timeout_seconds,
            )
            self._write({"type": "host_response", "call_id": call_id, "ok": True, "result": result})
        except Exception as exc:
            # TimeoutError/CancelledError 等异常的 str 为空，直接写会把真实
            # 失败类型降级成通用文案；无消息时至少回传异常类型名。
            self._write_host_error(
                call_id,
                (str(exc) or type(exc).__name__)[:PLUGIN_ERROR_DETAIL_LIMIT],
            )

    def _ensure_host_calls_drained(self) -> None:
        self._unfinished_host_calls = [call for call in self._unfinished_host_calls if not call.done()]
        if self._unfinished_host_calls:
            raise RuntimeError("previous host operation is still draining; retry after completion")

    def _run_on_host_loop(self, awaitable: object, timeout_seconds: float) -> object:
        """在节点主事件循环执行宿主能力，加载阶段则使用临时循环。"""
        if not inspect.isawaitable(awaitable):
            return awaitable
        if self._event_loop is not None and self._event_loop.is_running():
            future = asyncio.run_coroutine_threadsafe(awaitable, self._event_loop)
            try:
                return future.result(timeout=max(1, timeout_seconds))
            except TimeoutError:
                # A task cancelled while doing to_thread may continue writing. Keep
                # the exact future alive and reject further owner operations until
                # it settles; never release lease based on an interrupted waiter.
                if not future.done():
                    self._unfinished_host_calls.append(future)
                raise
        return asyncio.run(awaitable)

    def _handle_log(self, message: Mapping[str, object]) -> None:
        """对插件日志脱敏、截断、限流后回传。"""
        now = time.monotonic()
        while self._log_times and now - self._log_times[0] >= 60:
            self._log_times.popleft()
        if len(self._log_times) >= self._policy.log_lines_per_minute:
            if len(self._log_times) == self._policy.log_lines_per_minute:
                self._log_times.append(now)
                self._report("WARNING", "log_rate_limited", "插件日志速率超限，后续日志已丢弃")
            return
        self._log_times.append(now)
        level = str(message.get("level") or "INFO").upper()
        raw = str(message.get("message") or "")
        encoded = raw.encode("utf-8", errors="replace")[:self._policy.log_line_bytes]
        text = encoded.decode("utf-8", errors="replace")
        redacted = _SENSITIVE_LOG_RE.sub(lambda match: f"{match.group(1)}=***", text)
        self._report(level, "plugin_log", redacted)

    def _report(self, level: str, event: str, message: str) -> None:
        """本地记录并通过签名通用动作向 Panel 回传运行时事件。"""
        safe_message = _SENSITIVE_LOG_RE.sub(
            lambda match: f"{match.group(1)}=***",
            str(message or "")[:4096],
        )
        log_method = {
            "DEBUG": logger.debug,
            "INFO": logger.info,
            "WARNING": logger.warning,
            "ERROR": logger.error,
            "CRITICAL": logger.critical,
        }.get(level.upper(), logger.info)
        log_method(f"节点插件 {self._plugin_id} [{event}] {safe_message}")
        self._sequence += 1
        payload = {
            "plugin_id": self._plugin_id,
            "level": level.upper() if level.upper() in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"} else "INFO",
            "event": str(event or "runtime")[:64],
            "message": safe_message,
            "sequence": self._sequence,
            "timestamp": time.time(),
        }
        with self._report_lock:
            self._pending_reports.append(payload)
        self._schedule_report_flush()

    def _schedule_report_flush(self) -> None:
        """在节点事件循环调度有界日志队列发送。"""
        event_loop = self._event_loop
        if event_loop is None or not event_loop.is_running():
            return
        with self._report_lock:
            if self._report_flush_scheduled or not self._pending_reports:
                return
            self._report_flush_scheduled = True
        asyncio.run_coroutine_threadsafe(self._flush_reports(), event_loop)

    async def _flush_reports(self) -> None:
        """顺序发送日志；失败时保留队首等待下一次触发。"""
        reschedule = True
        try:
            while True:
                with self._report_lock:
                    if not self._pending_reports:
                        return
                    payload = self._pending_reports[0]
                try:
                    await self._websocket.websocket_send_json({
                        "action": "plugin:runtime_log",
                        "data": payload,
                    })
                except Exception as exc:
                    reschedule = False
                    logger.warning(
                        f"节点插件 {self._plugin_id} 运行日志暂存等待重试: {type(exc).__name__}"
                    )
                    return
                with self._report_lock:
                    if self._pending_reports and self._pending_reports[0] is payload:
                        self._pending_reports.popleft()
        finally:
            with self._report_lock:
                self._report_flush_scheduled = False
            if reschedule:
                self._schedule_report_flush()

    def _record_crash(self, reason: str) -> None:
        """记录崩溃并在阈值达到后熔断。"""
        now = time.monotonic()
        while self._restart_times and now - self._restart_times[0] >= self._policy.restart_window_seconds:
            self._restart_times.popleft()
        self._restart_times.append(now)
        if len(self._restart_times) >= self._policy.restart_limit:
            self._quarantined = True
            self._report("CRITICAL", "quarantined", f"工作进程反复崩溃，已熔断: {reason}")
        else:
            self._report("ERROR", "crashed", reason)

    def _next_message(self, timeout_seconds: float) -> dict[str, object]:
        """读取下一条有界协议消息。"""
        try:
            message = self._messages.get(timeout=max(0.01, timeout_seconds))
        except queue.Empty as exc:
            raise TimeoutError("插件工作进程响应超时") from exc
        if message.get("type") == "eof":
            process = self._process
            exit_code = process.poll() if process is not None else None
            raise PluginWorkerCrashed(f"插件工作进程连接关闭(exit_code={exit_code})")
        return message

    def _write(self, message: Mapping[str, object]) -> None:
        """向工作进程写一条 JSON 消息。"""
        process = self._process
        if process is None or process.stdin is None or process.poll() is not None:
            raise PluginWorkerCrashed("插件工作进程不可写")
        encoded = json.dumps(
            dict(message),
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
        if len(encoded.encode("utf-8")) > _MAX_PROTOCOL_LINE_BYTES:
            raise ValueError("插件工作进程协议消息超出限制")
        with self._writer_lock:
            process.stdin.write(encoded + "\n")
            process.stdin.flush()

    def _write_host_error(self, call_id: str, error: str) -> None:
        """向工作进程返回不含堆栈的宿主错误。"""
        self._write({
            "type": "host_response",
            "call_id": call_id,
            "ok": False,
            "error": str(error or "宿主能力调用失败")[:PLUGIN_ERROR_DETAIL_LIMIT],
        })

    def _read_stdout(self, process: subprocess.Popen[str]) -> None:
        """后台读取工作进程协议输出。"""
        stream = process.stdout
        if stream is None:
            self._messages.put({"type": "eof"})
            return
        try:
            for line in stream:
                if len(line.encode("utf-8", errors="replace")) > _MAX_PROTOCOL_LINE_BYTES:
                    self._messages.put({"type": "fatal", "error": "插件协议行超出限制"})
                    return
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    self._messages.put({"type": "fatal", "error": "插件协议输出不是合法 JSON"})
                    return
                if not isinstance(message, dict):
                    self._messages.put({"type": "fatal", "error": "插件协议输出必须是对象"})
                    return
                self._messages.put({str(key): value for key, value in message.items()})
        finally:
            self._messages.put({"type": "eof"})

    def _read_stderr(self, process: subprocess.Popen[str]) -> None:
        """捕获工作进程启动阶段 stderr，避免日志丢失。"""
        stream = process.stderr
        if stream is None:
            return
        for line in stream:
            self._handle_log({"level": "ERROR", "message": line.rstrip("\r\n")})


class IsolatedNodePluginProxy:
    """宿主进程中的无业务代码插件代理。"""

    def __init__(
        self,
        *,
        plugin_id: str,
        plugin_name: str,
        version: str,
        permissions: Sequence[str],
        config_getter: Callable[[], dict[str, object]] | None,
        runtime_port: NodePluginRuntimePort,
        supervisor: PluginWorkerSupervisor,
    ) -> None:
        """保存只读元数据和隔离工作进程句柄。"""
        self.plugin_id = plugin_id
        self.plugin_name = plugin_name
        self.version = version
        self.permissions = list(permissions)
        self._config = config_getter
        self._runtime = runtime_port
        self._supervisor = supervisor

    @property
    def sandbox_disabled(self) -> bool:
        """隔离代理永远不允许关闭沙箱。"""
        return False

    @property
    def declared_permissions(self) -> list[str]:
        """返回 manifest 声明权限副本。"""
        return list(self.permissions)

    @property
    def worker_pid(self) -> int | None:
        """返回隔离工作进程 PID。"""
        return self._supervisor.process_id

    @property
    def quarantined(self) -> bool:
        """返回工作进程熔断状态。"""
        return self._supervisor.quarantined

    async def invoke_action(
        self,
        action: str,
        payload: Mapping[str, object],
        timeout_seconds: int,
    ) -> object:
        """调用隔离工作进程动作。"""
        return await self._supervisor.invoke_action(
            action,
            payload,
            timeout_seconds=timeout_seconds,
        )

    def reserve_unload(self) -> None:
        self._supervisor.reserve_unload()

    def stop(self) -> None:
        """停止隔离工作进程。"""
        self._supervisor.stop()


__all__ = [
    "IsolatedNodePluginProxy",
    "PluginWorkerCrashed",
    "PluginWorkerPolicy",
    "PluginWorkerQuarantined",
    "PluginWorkerSupervisor",
]
