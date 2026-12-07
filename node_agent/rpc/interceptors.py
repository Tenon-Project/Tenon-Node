"""5 层 gRPC 服务端拦截器链与 wire bytes 捕获 Codec。

拦截顺序（由外到内）：
1. ``RateLimitInterceptor`` — 每分钟滑动窗口限流（默认 600 req/min）。
2. ``SignatureVerifyInterceptor`` — 对 ``spec.critical`` 方法强制校验
   ``x-tenon-sign-ts`` / ``x-tenon-sign-nonce`` / ``x-tenon-sign-hmac``，
   按 ``HMAC-SHA512(node_token, "{full_method}:{ts}:{nonce}:{sha512_hex(raw_wire_bytes)}")``
   验签并接入 ``nonce_store.db`` 防重放（±300s），失败直接中止返回 ``PERMISSION_DENIED``。
3. ``SafeFlagGateInterceptor`` — 校验 ``spec.safe_flag`` 与存储切换写闸门 ``refuse_when_switching``。
4. ``BoundedExecutorInterceptor`` — 绑定有界执行器池信号量及 ``spec.timeout_seconds`` 超时控制。
5. ``SanitizedAuditLogInterceptor`` — 敏感字段脱敏审计日志及未捕获异常 -> ``GRPCError`` 状态映射。
"""
from __future__ import annotations

import asyncio
from collections import deque
from contextvars import ContextVar
import re
import time
from types import MappingProxyType
from typing import Any, Awaitable, Callable

from grpclib.const import Cardinality, Status
from grpclib.encoding.proto import ProtoCodec
from grpclib.exceptions import GRPCError

from node_agent.protocol.signing import (
    validate_grpc_sign_headers,
    verify_grpc_signature,
)
from node_agent.rpc.context import (
    RpcNodeContext,
    reset_active_executor_pool,
    reset_rpc_context,
    set_active_executor_pool,
    set_rpc_context,
)
from node_agent.rpc.registry import RpcEndpointSpec
from node_agent.services.system_storage.switch_gate import (
    StorageSwitchBusy,
    refuse_when_switching,
)
from utils.logger import logger

_SENSITIVE_KEYS: frozenset[str] = frozenset({
    "token",
    "node_token",
    "bootstrap_token",
    "server_token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "access_token",
    "refresh_token",
    "client_secret",
    "private_key",
    "authorization",
    "x-tenon-sign-hmac",
})

_SECRET_PATTERN = re.compile(
    r"(?i)(token|password|passwd|secret|authorization|api[_-]?key|x-tenon-sign-hmac)\s*[=:]\s*[^\s,;]+"
)

_WIRE_BYTES_BUF: ContextVar[list[bytes] | None] = ContextVar("tenon_wire_bytes_buf", default=None)


class CapturingProtoCodec(ProtoCodec):
    """在 protobuf 反序列化瞬间精确记录原始 wire bytes，供 HMAC-SHA512 验签使用。"""

    def decode(self, data: bytes, message_type: Any) -> Any:
        buf = _WIRE_BYTES_BUF.get()
        if buf is not None:
            buf.append(bytes(data))
        return super().decode(data, message_type)


def sanitize_text(text: str) -> str:
    if not text:
        return ""
    return _SECRET_PATTERN.sub(r"\1=[REDACTED]", text)


def sanitize_metadata(metadata: dict[str, Any] | MappingProxyType[str, Any] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    out: dict[str, Any] = {}
    for k, v in metadata.items():
        key_str = str(k)
        if key_str.lower() in _SENSITIVE_KEYS:
            out[key_str] = "[REDACTED]"
        elif isinstance(v, str):
            out[key_str] = sanitize_text(v)
        else:
            out[key_str] = v
    return out


class _BufferedStream:
    """包装 ``grpclib.server.Stream``（显式委托，无 ``__getattr__``）。"""

    def __init__(
        self,
        inner: Any,
        *,
        on_recv_message: Callable[[Any, bytes], Awaitable[None]] | None = None,
        on_eof_without_message: Callable[[], Awaitable[None]] | None = None,
        pre_received: tuple[bool, Any] | None = None,
    ) -> None:
        self._inner = inner
        self._on_recv_message = on_recv_message
        self._on_eof_without_message = on_eof_without_message
        self._pre_received = pre_received
        self._pre_consumed = False
        self._saw_first_message = pre_received is not None

    @property
    def metadata(self):
        return self._inner.metadata

    @property
    def peer(self):
        return self._inner.peer

    @property
    def deadline(self):
        return self._inner.deadline

    @property
    def user_agent(self):
        return self._inner.user_agent

    async def recv_message(self) -> Any:
        if self._pre_received is not None:
            if not self._pre_consumed:
                self._pre_consumed = True
                present, msg = self._pre_received
                return msg if present else None
            return None

        wire_buf: list[bytes] = []
        tok = _WIRE_BYTES_BUF.set(wire_buf)
        try:
            msg = await self._inner.recv_message()
        finally:
            _WIRE_BYTES_BUF.reset(tok)

        if msg is None:
            if not self._saw_first_message and self._on_eof_without_message is not None:
                self._saw_first_message = True
                await self._on_eof_without_message()
            return None

        raw_bytes = wire_buf[0] if wire_buf else msg.SerializeToString(deterministic=True)
        if not self._saw_first_message:
            self._saw_first_message = True
            if self._on_recv_message is not None:
                await self._on_recv_message(msg, raw_bytes)
        return msg

    async def send_message(self, message: Any) -> None:
        await self._inner.send_message(message)

    async def send_initial_metadata(self, *, metadata: Any = None) -> None:
        await self._inner.send_initial_metadata(metadata=metadata)

    async def send_trailing_metadata(
        self,
        *,
        status: Status = Status.OK,
        status_message: str | None = None,
        metadata: Any = None,
    ) -> None:
        await self._inner.send_trailing_metadata(
            status=status,
            status_message=status_message,
            metadata=metadata,
        )

    async def cancel(self) -> None:
        await self._inner.cancel()

    def __aiter__(self):
        return self

    async def __anext__(self):
        msg = await self.recv_message()
        if msg is None:
            raise StopAsyncIteration
        return msg


async def _recv_with_wire_bytes(stream: Any) -> tuple[bool, Any, bytes]:
    """从 stream 接收首帧并提取原始 wire bytes。"""
    wire_buf: list[bytes] = []
    tok = _WIRE_BYTES_BUF.set(wire_buf)
    try:
        msg = await stream.recv_message()
    finally:
        _WIRE_BYTES_BUF.reset(tok)

    if msg is None:
        return False, None, b""
    raw_bytes = wire_buf[0] if wire_buf else msg.SerializeToString(deterministic=True)
    return True, msg, raw_bytes


def _extract_sign_headers(metadata: Any) -> tuple[str | None, str | None, str | None]:
    if not metadata:
        return None, None, None
    lower_map: dict[str, str] = {}
    for k, v in metadata.items():
        key_l = str(k).lower()
        if key_l not in lower_map:
            lower_map[key_l] = str(v) if not isinstance(v, bytes) else v.decode("utf-8", errors="ignore")
    return (
        lower_map.get("x-tenon-sign-ts"),
        lower_map.get("x-tenon-sign-nonce"),
        lower_map.get("x-tenon-sign-hmac"),
    )


class RateLimitInterceptor:
    """Layer 1: 滑动窗口限流（默认 600 req/min）。"""

    def __init__(self, limit_per_minute: int = 600, window_seconds: float = 60.0) -> None:
        self.limit_per_minute = max(1, int(limit_per_minute))
        self.window_seconds = float(window_seconds)
        self._timestamps: deque[float] = deque()

    async def intercept(
        self,
        spec: RpcEndpointSpec,
        stream: Any,
        ctx: RpcNodeContext,
        call_next: Callable[[Any], Awaitable[None]],
    ) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()
        if len(self._timestamps) >= self.limit_per_minute:
            raise GRPCError(
                Status.RESOURCE_EXHAUSTED,
                f"Rate limit exceeded ({self.limit_per_minute}/{int(self.window_seconds)}s)",
            )
        self._timestamps.append(now)
        await call_next(stream)


class SignatureVerifyInterceptor:
    """Layer 2: 对 ``spec.critical`` 方法执行 HMAC-SHA512 签名与 nonce 防重放校验。"""

    async def intercept(
        self,
        spec: RpcEndpointSpec,
        stream: Any,
        ctx: RpcNodeContext,
        call_next: Callable[[Any], Awaitable[None]],
    ) -> None:
        if not spec.critical:
            await call_next(stream)
            return

        token = ctx.token_getter()
        if not token:
            raise GRPCError(Status.PERMISSION_DENIED, "Node signing token is unavailable")

        ts, nonce, signature = _extract_sign_headers(stream.metadata)
        if not validate_grpc_sign_headers(ts, nonce, signature):
            raise GRPCError(
                Status.PERMISSION_DENIED,
                f"Missing or expired signature headers for critical RPC {spec.full_method}",
            )

        is_client_streaming = spec.cardinality in (
            Cardinality.STREAM_UNARY,
            Cardinality.STREAM_STREAM,
        )
        if not is_client_streaming:
            present, first_msg, raw_bytes = await _recv_with_wire_bytes(stream)
            if not verify_grpc_signature(
                token,
                spec.full_method,
                raw_bytes,
                ts,
                nonce,
                signature,
            ):
                raise GRPCError(
                    Status.PERMISSION_DENIED,
                    f"Signature verification failed for {spec.full_method}",
                )
            wrapped = _BufferedStream(
                stream,
                pre_received=(present, first_msg),
            )
            await call_next(wrapped)
            return

        async def _verify_first_frame(_msg: Any, raw_bytes: bytes) -> None:
            if not verify_grpc_signature(
                token,
                spec.full_method,
                raw_bytes,
                ts,
                nonce,
                signature,
            ):
                raise GRPCError(
                    Status.PERMISSION_DENIED,
                    f"Signature verification failed for streaming RPC {spec.full_method}",
                )

        async def _verify_empty_stream() -> None:
            if not verify_grpc_signature(
                token,
                spec.full_method,
                b"",
                ts,
                nonce,
                signature,
            ):
                raise GRPCError(
                    Status.PERMISSION_DENIED,
                    f"Signature verification failed for empty stream {spec.full_method}",
                )

        wrapped = _BufferedStream(
            stream,
            on_recv_message=_verify_first_frame,
            on_eof_without_message=_verify_empty_stream,
        )
        await call_next(wrapped)


class SafeFlagGateInterceptor:
    """Layer 3: 节点本地 safe_flag 开关与存储迁移写闸门检查。"""

    async def intercept(
        self,
        spec: RpcEndpointSpec,
        stream: Any,
        ctx: RpcNodeContext,
        call_next: Callable[[Any], Awaitable[None]],
    ) -> None:
        if spec.safe_flag:
            safe_cfg = ctx.safe_config()
            if not bool(safe_cfg.get(spec.safe_flag, False)):
                raise GRPCError(
                    Status.PERMISSION_DENIED,
                    f"Operation disabled by safe flag: {spec.safe_flag}",
                )

        if spec.refuse_when_switching:
            try:
                refuse_when_switching(ctx.data_root())
            except StorageSwitchBusy as exc:
                raise GRPCError(Status.FAILED_PRECONDITION, str(exc)) from exc

        await call_next(stream)


class BoundedExecutorInterceptor:
    """Layer 4: 绑定隔离线程池/信号量与 RPC 超时上限。"""

    async def intercept(
        self,
        spec: RpcEndpointSpec,
        stream: Any,
        ctx: RpcNodeContext,
        call_next: Callable[[Any], Awaitable[None]],
    ) -> None:
        pool_name = spec.executor_pool
        sem: asyncio.Semaphore | None = None
        if pool_name:
            sem = await ctx.executor_manager.acquire_slot(pool_name)

        pool_tok = set_active_executor_pool(pool_name or "default_blocking")
        try:
            if spec.timeout_seconds and spec.timeout_seconds > 0:
                try:
                    await asyncio.wait_for(call_next(stream), timeout=spec.timeout_seconds)
                except asyncio.TimeoutError as exc:
                    raise GRPCError(
                        Status.DEADLINE_EXCEEDED,
                        f"RPC {spec.full_method} timed out after {spec.timeout_seconds}s",
                    ) from exc
            else:
                await call_next(stream)
        finally:
            reset_active_executor_pool(pool_tok)
            if sem is not None:
                sem.release()


class SanitizedAuditLogInterceptor:
    """Layer 5: 脱敏审计日志与异常 -> gRPC Status 映射。"""

    async def intercept(
        self,
        spec: RpcEndpointSpec,
        stream: Any,
        ctx: RpcNodeContext,
        call_next: Callable[[Any], Awaitable[None]],
    ) -> None:
        started = time.monotonic()
        clean_meta = sanitize_metadata(stream.metadata)
        try:
            await call_next(stream)
            elapsed_ms = (time.monotonic() - started) * 1000.0
            logger.debug(
                f"gRPC {spec.full_method} OK ({elapsed_ms:.1f}ms) meta={clean_meta}"
            )
        except GRPCError as exc:
            elapsed_ms = (time.monotonic() - started) * 1000.0
            logger.warning(
                f"gRPC {spec.full_method} status={exc.status.name} "
                f"({elapsed_ms:.1f}ms) msg={sanitize_text(str(exc.message or ''))}"
            )
            raise
        except (asyncio.TimeoutError, TimeoutError) as exc:
            elapsed_ms = (time.monotonic() - started) * 1000.0
            logger.warning(f"gRPC {spec.full_method} DEADLINE_EXCEEDED ({elapsed_ms:.1f}ms)")
            raise GRPCError(Status.DEADLINE_EXCEEDED, "RPC execution timed out") from exc
        except StorageSwitchBusy as exc:
            raise GRPCError(Status.FAILED_PRECONDITION, sanitize_text(str(exc))) from exc
        except PermissionError as exc:
            raise GRPCError(Status.PERMISSION_DENIED, sanitize_text(str(exc))) from exc
        except FileNotFoundError as exc:
            raise GRPCError(Status.NOT_FOUND, sanitize_text(str(exc))) from exc
        except ValueError as exc:
            raise GRPCError(Status.INVALID_ARGUMENT, sanitize_text(str(exc))) from exc
        except (ConnectionError, OSError) as exc:
            raise GRPCError(Status.UNAVAILABLE, sanitize_text(str(exc))) from exc
        except Exception as exc:
            elapsed_ms = (time.monotonic() - started) * 1000.0
            logger.error(
                f"gRPC {spec.full_method} unhandled error ({elapsed_ms:.1f}ms): "
                f"{sanitize_text(str(exc))}"
            )
            raise GRPCError(Status.INTERNAL, "Internal node execution error") from exc


def wrap_endpoint_with_interceptors(
    spec: RpcEndpointSpec,
    ctx_getter: Callable[[], RpcNodeContext],
    *,
    rate_limiter: RateLimitInterceptor | None = None,
    signature_verifier: SignatureVerifyInterceptor | None = None,
    safe_gate: SafeFlagGateInterceptor | None = None,
    bounded_executor: BoundedExecutorInterceptor | None = None,
    audit_logger: SanitizedAuditLogInterceptor | None = None,
) -> Callable[[Any], Awaitable[None]]:
    """将 ``RpcEndpointSpec.handler`` 包装为经过 5 层拦截器的 ``grpclib`` handler。"""
    layer1 = rate_limiter or RateLimitInterceptor()
    layer2 = signature_verifier or SignatureVerifyInterceptor()
    layer3 = safe_gate or SafeFlagGateInterceptor()
    layer4 = bounded_executor or BoundedExecutorInterceptor()
    layer5 = audit_logger or SanitizedAuditLogInterceptor()

    async def _wrapped(stream: Any) -> None:
        ctx = ctx_getter()
        ctx_tok = set_rpc_context(ctx)
        try:
            async def _invoke_handler(active_stream: Any) -> None:
                await spec.handler(active_stream)

            async def _run_layer5(active_stream: Any) -> None:
                await layer5.intercept(spec, active_stream, ctx, _invoke_handler)

            async def _run_layer4(active_stream: Any) -> None:
                await layer4.intercept(spec, active_stream, ctx, _run_layer5)

            async def _run_layer3(active_stream: Any) -> None:
                await layer3.intercept(spec, active_stream, ctx, _run_layer4)

            async def _run_layer2(active_stream: Any) -> None:
                await layer2.intercept(spec, active_stream, ctx, _run_layer3)

            await layer1.intercept(spec, stream, ctx, _run_layer2)
        finally:
            reset_rpc_context(ctx_tok)

    return _wrapped


__all__ = [
    "CapturingProtoCodec",
    "RateLimitInterceptor",
    "SignatureVerifyInterceptor",
    "SafeFlagGateInterceptor",
    "BoundedExecutorInterceptor",
    "SanitizedAuditLogInterceptor",
    "sanitize_text",
    "sanitize_metadata",
    "wrap_endpoint_with_interceptors",
]
