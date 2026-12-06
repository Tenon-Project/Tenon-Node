"""节点插件受控系统电源控制器（受控关机调度与网络唤醒魔术包发送）。"""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import ipaddress
import json
import os
import re
import socket
import time
from collections.abc import Callable, Mapping
from pathlib import Path

from node_agent.services.system_operation import (
    SystemOperationExecutionError,
    SystemOperationExecutor,
)
from utils.security import SecurityError


_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_MAC_ADDRESS_RE = re.compile(r"^[0-9A-Fa-f]{2}([:\-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}$")
_WOL_ALLOWED_PORTS = frozenset({7, 9})
_WOL_PACKET_LENGTH = 102
_MAX_DELAY_SECONDS = 86400
_MAX_HISTORY = 100


def _validate_wol_mac_address(mac_address: object) -> tuple[str, bytes]:
    """校验 6 字节 MAC 地址并返回标准化格式与原始字节。"""
    if type(mac_address) is not str:
        raise ValueError("mac_address 必须是字符串")
    raw = mac_address.strip()
    if not _MAC_ADDRESS_RE.fullmatch(raw):
        raise ValueError(f"mac_address 格式非法: {mac_address!r}")
    mac_bytes = bytes.fromhex(raw.replace(":", "").replace("-", ""))
    if len(mac_bytes) != 6 or mac_bytes == b"\x00" * 6:
        raise ValueError("mac_address 不允许全 0 或非 6 字节地址")
    normalized = ":".join(f"{byte:02X}" for byte in mac_bytes)
    return normalized, mac_bytes


def _validate_wol_broadcast_address(broadcast_address: object) -> str:
    """校验网络唤醒广播地址为合法 IPv4。"""
    if type(broadcast_address) is not str:
        raise ValueError("broadcast_address 必须是字符串")
    raw = broadcast_address.strip()
    if not raw:
        raise ValueError("broadcast_address 不能为空")
    try:
        ip = ipaddress.IPv4Address(raw)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"broadcast_address 必须是合法 IPv4 地址: {broadcast_address!r}") from exc
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or str(ip) in {"100.100.100.200", "192.0.0.192", "168.63.129.16"}:
        raise ValueError("broadcast_address 不属于允许的广播网络")
    return str(ip)


def _validate_wol_port(port: object) -> int:
    """校验网络唤醒 UDP 端口仅允许 7 或 9。"""
    if type(port) is not int or port not in _WOL_ALLOWED_PORTS:
        raise ValueError("port 仅允许整数 7 或 9")
    return port


def _atomic_write_json(path: Path, payload: Mapping[str, object]) -> None:
    """原子持久化关机状态账本。"""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(dict(payload), ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


class SystemPowerController:
    """owner 隔离的受控系统关机调度器（复用 SystemOperationExecutor）。"""

    def __init__(
        self,
        *,
        plugin_id: str,
        host_state_dir: Path,
        config_getter: Callable[[], dict[str, object]] | None,
        power_executor: Callable[[str], object] | None = None,
        wol_sender: Callable[[bytes, str, int], object] | None = None,
        wol_socket_factory: Callable[[], object] | None = None,
    ) -> None:
        self._plugin_id = plugin_id
        self._host_state_dir = host_state_dir.resolve()
        self._config_getter = config_getter
        self._power_executor = power_executor or SystemOperationExecutor().execute
        self._wol_sender = wol_sender
        self._wol_socket_factory = wol_socket_factory
        self._timer_task: asyncio.Task[None] | None = None
        self._active_key: str = ""
        self._finish_interrupted_records("runtime_restarted")

    def update_host_state_dir(self, host_state_dir: Path) -> None:
        """data_root 切换时更新宿主状态目录。"""
        target = host_state_dir.resolve()
        if target == self._host_state_dir:
            return
        if self._timer_task is not None and not self._timer_task.done():
            self._timer_task.cancel()
        self._timer_task = None
        self._active_key = ""
        self._finish_interrupted_records("runtime_storage_changed")
        self._host_state_dir = target
        self._finish_interrupted_records("runtime_restarted")

    def _state_path(self) -> Path:
        return self._host_state_dir / "system_power.json"

    def _read_ledger(self) -> dict[str, object]:
        path = self._state_path()
        if not path.is_file():
            return {"active": None, "history": {}}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {"active": None, "history": {}}
        if not isinstance(raw, dict):
            return {"active": None, "history": {}}
        active = raw.get("active")
        history = raw.get("history")
        return {
            "active": dict(active) if isinstance(active, dict) else None,
            "history": {str(k): dict(v) for k, v in history.items() if isinstance(v, dict)}
            if isinstance(history, dict)
            else {},
        }

    def _write_ledger(self, ledger: Mapping[str, object]) -> None:
        history = dict(ledger.get("history") or {}) if isinstance(ledger.get("history"), Mapping) else {}
        while len(history) > _MAX_HISTORY:
            oldest = next(iter(history))
            history.pop(oldest, None)
        _atomic_write_json(self._state_path(), {
            "owner_plugin_id": self._plugin_id,
            "active": ledger.get("active"),
            "history": history,
        })

    def _finish_interrupted_records(self, reason: str) -> None:
        ledger = self._read_ledger()
        history = ledger["history"]
        changed = False
        for key, record in history.items():
            status = record.get("status")
            if status not in {"scheduled", "executing"}:
                continue
            updated = {**record, "status": "cancelled" if status == "scheduled" else "failed", "error": reason}
            if status == "scheduled":
                updated["cancelled_at"] = time.time()
            history[key] = updated
            active = ledger.get("active")
            if isinstance(active, dict) and active.get("idempotency_key") == key:
                ledger["active"] = updated
            changed = True
        if changed:
            self._write_ledger(ledger)

    def _check_policy_enabled(self) -> None:
        if self._config_getter is None:
            return
        try:
            raw = self._config_getter() or {}
        except Exception as exc:
            raise PermissionError("读取节点电源策略失败") from exc
        runtime = raw.get("plugin_runtime") if isinstance(raw, dict) else None
        if isinstance(runtime, Mapping) and runtime.get("allow_system_power", True) is False:
            raise PermissionError("节点配置禁止插件触发系统电源操作 (plugin_runtime.allow_system_power=false)")

    @staticmethod
    def _validate_idempotency_key(value: object) -> str:
        key = str(value or "").strip()
        if not _IDEMPOTENCY_RE.fullmatch(key) or key in {".", ".."} or ".." in key:
            raise SecurityError(f"非法的关机幂等键: {value!r}")
        return key

    async def _invoke_shutdown_executor(self) -> None:
        result = self._power_executor("shutdown")
        if hasattr(result, "__await__"):
            await result

    def _save_record(self, record: Mapping[str, object]) -> dict[str, object]:
        ledger = self._read_ledger()
        history = ledger["history"]
        assert isinstance(history, dict)
        normalized = dict(record)
        key = str(normalized["idempotency_key"])
        history[key] = normalized
        ledger["active"] = normalized
        self._write_ledger(ledger)
        return normalized

    async def _run_shutdown_now(self, record: dict[str, object]) -> dict[str, object]:
        try:
            self._check_policy_enabled()
        except PermissionError:
            record.update(status="cancelled", cancelled_at=time.time(), error="power_policy_denied")
            return self._save_record(record)
        record["status"] = "executing"
        record["executed_at"] = time.time()
        self._save_record(record)
        try:
            await self._invoke_shutdown_executor()
        except SystemOperationExecutionError as exc:
            record["status"] = "failed"
            record["error"] = str(exc)
            self._save_record(record)
            raise
        except Exception as exc:
            record["status"] = "failed"
            record["error"] = str(exc)
            self._save_record(record)
            raise SystemOperationExecutionError(str(exc)) from exc
        record["status"] = "completed"
        return self._save_record(record)

    async def _delayed_shutdown_task(self, key: str, delay_seconds: int) -> None:
        try:
            await asyncio.sleep(delay_seconds)
            ledger = self._read_ledger()
            history = ledger["history"]
            assert isinstance(history, dict)
            record = history.get(key)
            if not isinstance(record, dict) or record.get("status") != "scheduled":
                return
            await self._run_shutdown_now(dict(record))
        except asyncio.CancelledError:
            return
        finally:
            if self._active_key == key:
                self._timer_task = None
                self._active_key = ""

    async def shutdown(
        self,
        *,
        idempotency_key: str,
        delay_seconds: int = 0,
        reason: str = "",
        operation: str = "shutdown",
    ) -> dict[str, object]:
        """调度或立即执行受控系统关机（不提供任意命令，幂等防重复）。"""
        self._check_policy_enabled()
        if str(operation or "shutdown").strip() != "shutdown":
            raise PermissionError(f"system.power 仅支持受控 shutdown 操作，拒绝: {operation!r}")
        key = self._validate_idempotency_key(idempotency_key)
        if isinstance(delay_seconds, bool) or not isinstance(delay_seconds, int) or not 0 <= delay_seconds <= _MAX_DELAY_SECONDS:
            raise ValueError(f"delay_seconds 必须是 0..{_MAX_DELAY_SECONDS} 的整数")
        clean_reason = "".join(ch for ch in str(reason or "") if ch >= " " and ch != "\x7f").strip()[:256]

        ledger = self._read_ledger()
        history = ledger["history"]
        assert isinstance(history, dict)
        existing = history.get(key)
        if isinstance(existing, dict):
            return {**existing, "deduplicated": True}

        if self._timer_task is not None and not self._timer_task.done():
            raise RuntimeError(f"已有待执行的延时关机任务: {self._active_key}")

        now = time.time()
        record: dict[str, object] = {
            "idempotency_key": key,
            "owner_plugin_id": self._plugin_id,
            "operation": "shutdown",
            "status": "scheduled" if delay_seconds > 0 else "executing",
            "delay_seconds": delay_seconds,
            "reason": clean_reason,
            "requested_at": now,
            "execute_at": now + delay_seconds if delay_seconds > 0 else now,
            "executed_at": None,
            "cancelled_at": None,
            "error": "",
        }
        if delay_seconds == 0:
            saved = await self._run_shutdown_now(record)
            return {**saved, "deduplicated": False}

        saved = self._save_record(record)
        self._active_key = key
        self._timer_task = asyncio.create_task(self._delayed_shutdown_task(key, delay_seconds))
        return {**saved, "deduplicated": False}

    async def cancel_shutdown(self, *, idempotency_key: str = "") -> dict[str, object]:
        """取消待执行的延时关机。"""
        target_key = self._validate_idempotency_key(idempotency_key) if idempotency_key else ""
        ledger = self._read_ledger()
        history = ledger["history"]
        assert isinstance(history, dict)
        active = ledger.get("active") if isinstance(ledger.get("active"), dict) else None

        lookup_key = target_key or (str(active.get("idempotency_key") or "") if active else "")
        if not lookup_key:
            return {"status": "idle", "cancelled": False}

        record = history.get(lookup_key)
        if not isinstance(record, dict):
            if target_key:
                now = time.time()
                record = {"idempotency_key": target_key, "owner_plugin_id": self._plugin_id, "operation": "shutdown", "status": "cancelled", "delay_seconds": 0, "reason": "", "requested_at": now, "execute_at": None, "executed_at": None, "cancelled_at": now, "error": "cancelled_before_request"}
                history[target_key] = record
                if active is None or active.get("status") not in {"scheduled", "executing"}:
                    ledger["active"] = record
                self._write_ledger(ledger)
                return {**record, "cancelled": True}
            return {"idempotency_key": lookup_key, "status": "not_found", "cancelled": False}

        current_status = str(record.get("status") or "")
        if current_status == "cancelled":
            return {**record, "cancelled": False, "already_cancelled": True}
        if current_status != "scheduled":
            return {**record, "cancelled": False}

        if self._timer_task is not None and self._active_key == lookup_key:
            self._timer_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._timer_task
            self._timer_task = None
            self._active_key = ""

        updated = dict(record)
        updated["status"] = "cancelled"
        updated["cancelled_at"] = time.time()
        saved = self._save_record(updated)
        return {**saved, "cancelled": True}

    def get_status(self) -> dict[str, object]:
        """返回本地持久化的关机执行状态记录。"""
        ledger = self._read_ledger()
        active = ledger.get("active")
        history = ledger.get("history")
        return {
            "owner_plugin_id": self._plugin_id,
            "active": dict(active) if isinstance(active, dict) else None,
            "history_count": len(history) if isinstance(history, dict) else 0,
            "has_pending_timer": bool(self._timer_task is not None and not self._timer_task.done()),
        }

    async def send_wol_magic_packet(
        self,
        *,
        mac_address: str,
        broadcast_address: str = "255.255.255.255",
        port: int = 9,
        interface_ip: str = "",
    ) -> dict[str, object]:
        """构造并发送标准 102 字节网络唤醒 UDP 魔术包。"""
        self._check_policy_enabled()
        normalized_mac, mac_bytes = _validate_wol_mac_address(mac_address)
        target_ip = _validate_wol_broadcast_address(broadcast_address)
        target_port = _validate_wol_port(port)
        source_ip = _validate_wol_broadcast_address(interface_ip) if interface_ip else ""
        packet = b"\xff" * 6 + mac_bytes * 16

        if self._wol_sender is not None:
            sent_result = self._wol_sender(packet, target_ip, target_port)
            if inspect.isawaitable(sent_result):
                sent_result = await sent_result
            bytes_sent = len(packet) if sent_result is None else int(sent_result)
        else:
            socket_factory = self._wol_socket_factory or (
                lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            )

            def _send_udp() -> int:
                sock = socket_factory()
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                    sock.settimeout(3)
                    if source_ip:
                        sock.bind((source_ip, 0))
                    sent = sock.sendto(packet, (target_ip, target_port))
                    return int(sent)
                finally:
                    sock.close()

            bytes_sent = await asyncio.to_thread(_send_udp)

        if bytes_sent != _WOL_PACKET_LENGTH:
            raise OSError(f"WoL 魔术包发送长度异常: {bytes_sent} != {_WOL_PACKET_LENGTH}")
        return {
            "ok": True,
            "mac_address": normalized_mac,
            "broadcast_address": target_ip,
            "port": target_port,
            "bytes_sent": bytes_sent,
        }

    async def close(self) -> None:
        """卸载或关闭运行时时取消本实例持有的未到期定时器任务。"""
        task = self._timer_task
        self._timer_task = None
        self._active_key = ""
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._finish_interrupted_records("runtime_closed")


SystemPowerRuntime = SystemPowerController

__all__ = ["SystemPowerController", "SystemPowerRuntime"]
