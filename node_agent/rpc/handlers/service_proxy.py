"""节点受管服务端点反向双向流代理处理器（tenon.node.v1.ServiceProxy）。

安全与传输契约：
- 仅接受既有 mTLS 反向通道上经 ``SignatureVerifyInterceptor`` 验签的 ``ServiceProxy/Open``；
- 首帧必须为 ``Open``，校验短期受限 ``grant``（绑定节点受众、请求 ID、路由与策略版本、端点及代次、到期时间）；
- 严禁从协议帧接收任意拨号地址，目标仅从 ``ServiceEndpointRegistry`` 本地可信绑定表解析；
- 验证通过并完成本地连接与 ``Ready`` 发送前，绝不向目标服务写入任何请求字节；
- 单帧数据上限 32 KiB，单向缓冲 8 帧 / 512 KiB，默认建连超时 5 秒，支持 HTTP、SSE 流式刷新与 WebSocket 101 升级全双工字节转发。
"""
from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import ssl
import time
from typing import Protocol

from node_agent.gen.tenon_proto.tenon.node.v1 import service_proxy_pb2
from node_agent.gen.tenon_proto.tenon.node.v1.service_proxy_grpc import ServiceProxyStub
from node_agent.rpc.context import get_rpc_context
from node_agent.rpc.handlers.service_endpoints import (
    ActiveStreamLease,
    BoundLocalEndpoint,
    DEFAULT_ENDPOINT_REGISTRY,
    ServiceEndpointRegistry,
    sync_granted_endpoints_from_panel,
)
from node_agent.rpc.registry import RpcModuleRegistry
from utils.logger import logger


REGISTRY = RpcModuleRegistry("service_proxy")

GRANT_KEY_DOMAIN = b"tenon-service-proxy-grant-v1"
MAX_DATA_FRAME_BYTES = 32 * 1024
MAX_HEADER_BLOCK_BYTES = 64 * 1024
MAX_QUEUED_FRAMES = 8
MAX_QUEUED_BYTES = 512 * 1024
DEFAULT_DIAL_TIMEOUT_SECONDS = 5.0
MAX_GRANT_LIFETIME_SECONDS = 60
MAX_GRANT_CLOCK_SKEW_SECONDS = 60

_ALLOWED_METHODS: frozenset[str] = frozenset({
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
})

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
})

_ALLOWED_GRANT_KEYS: frozenset[str] = frozenset({
    "v",
    "aud",
    "req",
    "rt",
    "rv",
    "pv",
    "ep",
    "eg",
    "epc",
    "iat",
    "exp",
})


class ProxyGrpcStream(Protocol):
    """``ServiceProxy.Open`` 双向 gRPC 流最小类型协议。"""

    async def recv_message(self) -> service_proxy_pb2.Frame | None:
        """接收下一条客户端流消息。"""
        ...

    async def send_message(self, message: service_proxy_pb2.Frame) -> None:
        """发送一条服务端流消息。"""
        ...


@dataclass(frozen=True)
class VerifiedProxyGrant:
    """经 HMAC 与作用域校验通过的短期服务代理授权证明。"""

    audience_node_uuid: str
    request_id: str
    route_id: str
    route_version: int
    policy_version: int
    endpoint_ref: str
    endpoint_generation: int
    node_epoch: str
    issued_at: int
    expires_at: int


class _ProtocolViolationError(Exception):
    """流帧状态机或大小边界违例。"""


def derive_grant_signing_key(node_token: str) -> bytes:
    """从节点签名密钥派生专用于 ``ServiceProxy`` 短期授权证明的子密钥。"""
    return hmac.new(
        node_token.encode("utf-8"),
        GRANT_KEY_DOMAIN,
        hashlib.sha256,
    ).digest()


def mint_service_proxy_grant(
    node_token: str,
    *,
    node_uuid: str,
    request_id: str,
    route_id: str,
    route_version: int,
    policy_version: int,
    endpoint_ref: str,
    endpoint_generation: int,
    node_epoch: str = "",
    issued_at: int | None = None,
    ttl_seconds: int = 30,
) -> bytes:
    """签发绑定请求、节点受众、路由/策略版本与端点代次的短期 HMAC 授权证明。"""
    now_sec = int(time.time()) if issued_at is None else int(issued_at)
    payload = {
        "v": 1,
        "aud": str(node_uuid).strip().lower(),
        "req": str(request_id),
        "rt": str(route_id),
        "rv": int(route_version),
        "pv": int(policy_version),
        "ep": str(endpoint_ref),
        "eg": int(endpoint_generation),
        "epc": str(node_epoch),
        "iat": now_sec,
        "exp": now_sec + max(1, min(int(ttl_seconds), MAX_GRANT_LIFETIME_SECONDS)),
    }
    raw_json = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(raw_json).rstrip(b"=")
    sig_hex = hmac.new(
        derive_grant_signing_key(node_token),
        b64_payload,
        hashlib.sha256,
    ).hexdigest().encode("ascii")
    return b64_payload + b"." + sig_hex


def verify_service_proxy_grant(
    raw_grant: bytes,
    *,
    node_token: str,
    expected_node_uuid: str,
    open_frame: service_proxy_pb2.Open,
    now: float | None = None,
) -> VerifiedProxyGrant | None:
    """校验 ``Open.grant`` 的 HMAC、有效期、未知字段与请求/端点作用域一致性。"""
    if not raw_grant or not node_token or not expected_node_uuid:
        return None
    parts = raw_grant.split(b".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None

    b64_payload, provided_sig_bytes = parts
    try:
        provided_sig = provided_sig_bytes.decode("ascii")
    except UnicodeDecodeError:
        return None

    expected_sig = hmac.new(
        derive_grant_signing_key(node_token),
        b64_payload,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        return None

    pad_len = (-len(b64_payload)) % 4
    try:
        decoded_bytes = base64.urlsafe_b64decode(b64_payload + (b"=" * pad_len))
        parsed = json.loads(decoded_bytes.decode("utf-8"))
    except Exception:
        return None

    if not isinstance(parsed, dict):
        return None
    if set(parsed.keys()) != _ALLOWED_GRANT_KEYS:
        return None
    if parsed.get("v") != 1 or isinstance(parsed.get("v"), bool):
        return None

    aud = parsed.get("aud")
    req_id = parsed.get("req")
    route_id = parsed.get("rt")
    route_ver = parsed.get("rv")
    policy_ver = parsed.get("pv")
    ep_ref = parsed.get("ep")
    ep_gen = parsed.get("eg")
    node_epoch = parsed.get("epc")
    iat = parsed.get("iat")
    exp = parsed.get("exp")

    if not all(type(s) is str for s in (aud, req_id, route_id, ep_ref, node_epoch)):
        return None
    if not all(type(n) is int and not isinstance(n, bool) for n in (route_ver, policy_ver, ep_gen, iat, exp)):
        return None

    if not req_id or not route_id or not ep_ref or route_ver < 1 or policy_ver < 1 or ep_gen < 1:
        return None
    if aud.strip().lower() != expected_node_uuid.strip().lower():
        return None

    now_sec = time.time() if now is None else float(now)
    if exp < now_sec or iat > now_sec + MAX_GRANT_CLOCK_SKEW_SECONDS:
        return None
    if (exp - iat) > MAX_GRANT_LIFETIME_SECONDS or exp < iat:
        return None

    if (
        req_id != open_frame.request_id
        or route_id != open_frame.route_id
        or route_ver != int(open_frame.route_version)
        or policy_ver != int(open_frame.policy_version)
        or ep_ref != open_frame.endpoint_ref
        or ep_gen != int(open_frame.endpoint_generation)
    ):
        return None

    if node_epoch and open_frame.node_epoch and node_epoch != open_frame.node_epoch:
        return None

    return VerifiedProxyGrant(
        audience_node_uuid=aud.strip().lower(),
        request_id=req_id,
        route_id=route_id,
        route_version=route_ver,
        policy_version=policy_ver,
        endpoint_ref=ep_ref,
        endpoint_generation=ep_gen,
        node_epoch=node_epoch,
        issued_at=iat,
        expires_at=exp,
    )


def _strip_gateway_cookies(raw_cookie: bytes) -> bytes:
    """剥离 ``_tenon_gw_`` 前缀的网关保留会话/绑定 Cookie，仅保留显式应用 Cookie。"""
    text = raw_cookie.decode("latin-1")
    kept: list[str] = []
    for part in text.split(";"):
        segment = part.strip()
        if not segment:
            continue
        name, _, _val = segment.partition("=")
        if name.strip().lower().startswith("_tenon_gw_"):
            continue
        kept.append(segment)
    return "; ".join(kept).encode("latin-1")


def _sanitize_request_headers(
    open_frame: service_proxy_pb2.Open,
    bound: BoundLocalEndpoint,
) -> tuple[list[tuple[str, bytes]], int | None]:
    """校验并过滤转发给本地目标服务的请求头，返回规范化头列表与可选 Content-Length。"""
    method = str(open_frame.method or "").strip().upper()
    if method not in _ALLOWED_METHODS:
        raise _ProtocolViolationError(f"Unsupported HTTP method: {method!r}")

    rel_uri = str(open_frame.relative_uri or "")
    if not rel_uri.startswith("/") or "\r" in rel_uri or "\n" in rel_uri or " " in rel_uri:
        raise _ProtocolViolationError("Invalid relative_uri")

    total_header_bytes = 0
    cleaned: list[tuple[str, bytes]] = []
    has_host = False
    content_length: int | None = None
    ws_upgrade_protocol: bytes | None = None

    for hdr in open_frame.headers:
        raw_name = str(hdr.name or "").strip()
        raw_val = bytes(hdr.value or b"")
        if not raw_name or "\r" in raw_name or "\n" in raw_name or ":" in raw_name:
            raise _ProtocolViolationError("Invalid header name")
        if b"\r" in raw_val or b"\n" in raw_val:
            raise _ProtocolViolationError("Invalid CR/LF in header value")

        total_header_bytes += len(raw_name) + len(raw_val)
        if total_header_bytes > MAX_HEADER_BLOCK_BYTES:
            raise _ProtocolViolationError("Header block exceeds 64 KiB limit")

        lower = raw_name.lower()
        if lower.startswith("x-tenon-") or lower.startswith("x-sm-"):
            continue
        if lower == "upgrade" and open_frame.upgrade:
            ws_upgrade_protocol = raw_val
            continue
        if lower in _HOP_BY_HOP_HEADERS:
            continue
        if lower == "cookie":
            filtered_cookie = _strip_gateway_cookies(raw_val)
            if not filtered_cookie:
                continue
            raw_val = filtered_cookie
        elif lower == "host":
            has_host = True
        elif lower == "content-length":
            try:
                parsed_len = int(raw_val.decode("ascii").strip())
            except (UnicodeDecodeError, ValueError) as exc:
                raise _ProtocolViolationError("Invalid Content-Length") from exc
            if parsed_len < 0:
                raise _ProtocolViolationError("Negative Content-Length")
            if content_length is not None and content_length != parsed_len:
                raise _ProtocolViolationError("Conflicting Content-Length headers")
            content_length = parsed_len

        cleaned.append((raw_name, raw_val))

    if not has_host:
        host_val = bound.target_host or "localhost"
        if bound.target_port and bound.target_port not in (80, 443):
            host_val = f"{host_val}:{bound.target_port}"
        cleaned.insert(0, ("Host", host_val.encode("ascii", errors="ignore")))

    if open_frame.upgrade:
        proto_val = ws_upgrade_protocol if ws_upgrade_protocol else b"websocket"
        cleaned.append(("Connection", b"Upgrade"))
        cleaned.append(("Upgrade", proto_val))
    else:
        cleaned.append(("Connection", b"close"))

    return cleaned, content_length


async def _dial_bound_endpoint(
    bound: BoundLocalEndpoint,
    *,
    timeout_seconds: float = DEFAULT_DIAL_TIMEOUT_SECONDS,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """按本地可信绑定拨号 TCP/TLS 或 Unix Domain Socket。"""
    if bound.unix_socket_path:
        return await asyncio.wait_for(
            asyncio.open_unix_connection(bound.unix_socket_path),
            timeout=timeout_seconds,
        )

    ssl_ctx: ssl.SSLContext | None = None
    server_hostname: str | None = None
    if bound.scheme in {"https", "wss"}:
        ssl_ctx = ssl.create_default_context()
        server_hostname = bound.target_host

    return await asyncio.wait_for(
        asyncio.open_connection(
            host=bound.target_host,
            port=bound.target_port,
            ssl=ssl_ctx,
            server_hostname=server_hostname,
        ),
        timeout=timeout_seconds,
    )


async def _read_http_header_block(
    reader: asyncio.StreamReader,
    *,
    max_bytes: int = MAX_HEADER_BLOCK_BYTES,
) -> tuple[int, list[tuple[str, bytes]], bytes]:
    """从上游连接读取单个 HTTP/1.x 响应头块，返回 ``(status_code, headers, leftover_body)``。"""
    buf = bytearray()
    while True:
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            header_bytes = bytes(buf[:idx])
            leftover = bytes(buf[idx + 4 :])
            break
        if len(buf) >= max_bytes:
            raise _ProtocolViolationError("Upstream response header exceeds 64 KiB limit")
        chunk = await reader.read(min(4096, max_bytes - len(buf) + 4))
        if not chunk:
            raise ConnectionError("Upstream closed connection before response headers")
        buf.extend(chunk)

    lines = header_bytes.split(b"\r\n")
    if not lines:
        raise _ProtocolViolationError("Empty upstream HTTP status line")
    status_parts = lines[0].split(b" ", 2)
    if len(status_parts) < 2 or not status_parts[0].startswith(b"HTTP/1."):
        raise _ProtocolViolationError("Malformed upstream HTTP status line")
    try:
        status_code = int(status_parts[1].decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _ProtocolViolationError("Invalid upstream HTTP status code") from exc
    if not 100 <= status_code <= 599:
        raise _ProtocolViolationError("Out-of-range upstream HTTP status code")

    headers: list[tuple[str, bytes]] = []
    for raw_line in lines[1:]:
        if not raw_line:
            continue
        sep = raw_line.find(b":")
        if sep <= 0:
            raise _ProtocolViolationError("Malformed upstream header line")
        name = raw_line[:sep].decode("latin-1").strip()
        val = raw_line[sep + 1 :].strip()
        headers.append((name, val))

    return status_code, headers, leftover


class _PrefixedReader:
    """将响应头解析剩余字节与底层 ``StreamReader`` 无缝拼接的流读取器。"""

    def __init__(self, prefix: bytes, reader: asyncio.StreamReader) -> None:
        """初始化带前缀缓冲的异步读取器。"""
        self._buf = bytearray(prefix)
        self._reader = reader

    async def read(self, max_n: int = MAX_DATA_FRAME_BYTES) -> bytes:
        """按上游到达批次立即返回最多 ``max_n`` 字节（不做整包聚合，确保 SSE 零缓冲刷新）。"""
        if self._buf:
            out = bytes(self._buf[:max_n])
            del self._buf[:max_n]
            return out
        return await self._reader.read(max_n)

    async def readexactly(self, n: int) -> bytes:
        """精确读取 ``n`` 字节，不足时抛出 ``asyncio.IncompleteReadError``。"""
        if n <= 0:
            return b""
        while len(self._buf) < n:
            chunk = await self._reader.read(max(4096, n - len(self._buf)))
            if not chunk:
                partial = bytes(self._buf)
                self._buf.clear()
                raise asyncio.IncompleteReadError(partial, n)
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def readline_crlf(self, max_len: int = MAX_HEADER_BLOCK_BYTES) -> bytes:
        """读取一行以 ``\\r\\n`` 结尾的数据（不含 ``\\r\\n``）。"""
        while True:
            idx = self._buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self._buf[:idx])
                del self._buf[: idx + 2]
                return line
            if len(self._buf) > max_len:
                raise _ProtocolViolationError("Chunk header/trailer line exceeds limit")
            chunk = await self._reader.read(4096)
            if not chunk:
                raise ConnectionError("Unexpected EOF while reading chunked HTTP stream")
            self._buf.extend(chunk)


class _BoundedOutboundSender:
    """带每向 8 帧及 512 KiB 字节上限背压控制的 gRPC 出站发送器。"""

    def __init__(self, stream: ProxyGrpcStream) -> None:
        """初始化有界帧队列与字节信号量条件变量。"""
        self._stream = stream
        self._queue: asyncio.Queue[service_proxy_pb2.Frame | None] = asyncio.Queue(maxsize=MAX_QUEUED_FRAMES)
        self._queued_bytes = 0
        self._space_cond = asyncio.Condition()
        self._closed = False

    async def enqueue(self, frame: service_proxy_pb2.Frame) -> None:
        """按帧数上限（8 帧）与字节上限（512 KiB）施加背压并入队待发帧。"""
        data_len = len(frame.data.payload) if frame.WhichOneof("kind") == "data" else 0
        if self._closed:
            raise ConnectionError("ServiceProxy outbound stream closed")
        if data_len > 0:
            async with self._space_cond:
                while not self._closed and (self._queued_bytes + data_len) > MAX_QUEUED_BYTES:
                    await self._space_cond.wait()
                if self._closed:
                    raise ConnectionError("ServiceProxy outbound stream closed")
                self._queued_bytes += data_len
        await self._queue.put(frame)
        if self._closed:
            raise ConnectionError("ServiceProxy outbound stream closed")

    async def close(self) -> None:
        """通知出站泵排空并退出。"""
        async with self._space_cond:
            if self._closed:
                return
            self._closed = True
            self._space_cond.notify_all()
        await self._queue.put(None)

    async def pump(self) -> None:
        """持续将队列中的帧写入底层 gRPC stream 并释放字节预算。"""
        try:
            while True:
                frame = await self._queue.get()
                if frame is None:
                    break
                data_len = len(frame.data.payload) if frame.WhichOneof("kind") == "data" else 0
                try:
                    await self._stream.send_message(frame)
                finally:
                    if data_len > 0:
                        async with self._space_cond:
                            self._queued_bytes = max(0, self._queued_bytes - data_len)
                            self._space_cond.notify_all()
        finally:
            # The transport may already be reset when the last response bytes
            # arrive. Wake every blocked producer and any pending close sentinel.
            async with self._space_cond:
                self._closed = True
                self._queued_bytes = 0
                self._space_cond.notify_all()
            while not self._queue.empty():
                self._queue.get_nowait()


async def _send_error_only(
    stream: ProxyGrpcStream,
    code: int,
    request_id: str = "",
) -> None:
    """在尚未启动并发出站泵时直接返回单条脱敏 ``Error`` 帧。"""
    await stream.send_message(
        service_proxy_pb2.Frame(
            error=service_proxy_pb2.Error(
                code=code,  # type: ignore[arg-type]
                request_id=str(request_id or ""),
            )
        )
    )


async def handle_service_proxy_open(
    stream: ProxyGrpcStream,
    *,
    registry: ServiceEndpointRegistry = DEFAULT_ENDPOINT_REGISTRY,
    dial_timeout_seconds: float = DEFAULT_DIAL_TIMEOUT_SECONDS,
) -> None:
    """处理单条 ``ServiceProxy.Open`` 双向流的核心状态机（支持测试注入自定义注册表）。"""
    ctx = get_rpc_context()

    first_frame = await stream.recv_message()
    if first_frame is None:
        return

    first_kind = first_frame.WhichOneof("kind")
    if first_kind == "cancel":
        return
    if first_kind != "open":
        await _send_error_only(stream, service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
        return

    open_msg = first_frame.open
    request_id = str(open_msg.request_id or "")

    safe_cfg = ctx.safe_config()
    if safe_cfg.get("service_proxy", True) is False:
        await _send_error_only(
            stream,
            service_proxy_pb2.PROXY_ERROR_CODE_UNSUPPORTED_CAPABILITY,
            request_id,
        )
        return

    verified_grant = verify_service_proxy_grant(
        bytes(open_msg.grant),
        node_token=ctx.token_getter(),
        expected_node_uuid=ctx.node_uuid(),
        open_frame=open_msg,
    )
    if verified_grant is None:
        await _send_error_only(
            stream,
            service_proxy_pb2.PROXY_ERROR_CODE_UNAUTHORIZED_GRANT,
            request_id,
        )
        return

    loop = asyncio.get_running_loop()
    revoked_event = asyncio.Event()

    def _on_endpoint_invalidated() -> None:
        loop.call_soon_threadsafe(revoked_event.set)

    lease: ActiveStreamLease | None
    acquire_err: int
    lease, acquire_err = registry.acquire_stream(
        open_msg.endpoint_ref,
        int(open_msg.endpoint_generation),
        _on_endpoint_invalidated,
    )
    if (
        lease is None
        and acquire_err == service_proxy_pb2.PROXY_ERROR_CODE_ENDPOINT_NOT_FOUND
        and registry is DEFAULT_ENDPOINT_REGISTRY
    ):
        panel_internal_url = str(os.getenv("TENON_PANEL_INTERNAL_URL") or "").strip()
        if panel_internal_url:
            try:
                await asyncio.to_thread(
                    sync_granted_endpoints_from_panel,
                    panel_internal_url=panel_internal_url,
                    node_uuid=ctx.node_uuid(),
                    node_token=ctx.token_getter(),
                    registry=registry,
                )
            except Exception as exc:
                logger.debug(f"On-demand granted endpoint sync skipped: {exc}")
            lease, acquire_err = registry.acquire_stream(
                open_msg.endpoint_ref,
                int(open_msg.endpoint_generation),
                _on_endpoint_invalidated,
            )
    if lease is None:
        await _send_error_only(stream, acquire_err, request_id)
        return

    writer: asyncio.StreamWriter | None = None
    premature_recv_task: asyncio.Task[service_proxy_pb2.Frame | None] | None = None
    try:
        try:
            req_headers, declared_content_length = _sanitize_request_headers(open_msg, lease.bound)
        except _ProtocolViolationError:
            await _send_error_only(
                stream,
                service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION,
                request_id,
            )
            return

        # 在拨号与发送 Ready 期间并发监听客户端是否违规提前发送 Data / 重复 Open，或主动 Cancel
        dial_task = asyncio.create_task(
            _dial_bound_endpoint(lease.bound, timeout_seconds=dial_timeout_seconds)
        )
        premature_recv_task = asyncio.create_task(stream.recv_message())
        revoke_wait_task = asyncio.create_task(revoked_event.wait())

        done, _pending = await asyncio.wait(
            {dial_task, premature_recv_task, revoke_wait_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        revoke_wait_task.cancel()

        if revoked_event.is_set():
            dial_task.cancel()
            premature_recv_task.cancel()
            await _send_error_only(
                stream,
                service_proxy_pb2.PROXY_ERROR_CODE_STALE_GENERATION,
                request_id,
            )
            return

        if premature_recv_task in done:
            dial_task.cancel()
            try:
                _r, early_writer = await dial_task
                early_writer.close()
            except ( asyncio.CancelledError, Exception ):
                pass
            early_frame = premature_recv_task.result()
            premature_recv_task = None
            if early_frame is None or early_frame.WhichOneof("kind") == "cancel":
                return
            # Ready 前收到 Data、HalfClose、重复 Open 等任何非 Cancel 帧均属协议违例，绝不触达目标
            await _send_error_only(
                stream,
                service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION,
                request_id,
            )
            return

        try:
            reader, writer = await dial_task
        except (asyncio.TimeoutError, TimeoutError):
            premature_recv_task.cancel()
            await _send_error_only(
                stream,
                service_proxy_pb2.PROXY_ERROR_CODE_DIAL_TIMEOUT,
                request_id,
            )
            return
        except (OSError, ConnectionError):
            premature_recv_task.cancel()
            await _send_error_only(
                stream,
                service_proxy_pb2.PROXY_ERROR_CODE_UPSTREAM_UNREACHABLE,
                request_id,
            )
            return

        # 若拨号与提前发帧在同一事件循环 tick 同时就绪，仍必须在 Ready 前拦截违规帧
        if premature_recv_task.done():
            early_frame = premature_recv_task.result()
            premature_recv_task = None
            if early_frame is None or early_frame.WhichOneof("kind") == "cancel":
                return
            await _send_error_only(
                stream,
                service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION,
                request_id,
            )
            return

        # 严格先发送 Ready，随后才允许向本地目标写入首个 HTTP 请求字节
        await stream.send_message(
            service_proxy_pb2.Frame(
                ready=service_proxy_pb2.Ready(
                    endpoint_generation=int(lease.bound.generation),
                )
            )
        )

        method = open_msg.method.strip().upper()
        use_chunked_request = (
            not open_msg.upgrade
            and declared_content_length is None
            and method not in {"GET", "HEAD"}
        )
        if use_chunked_request:
            req_headers.append(("Transfer-Encoding", b"chunked"))

        head_lines = [f"{method} {open_msg.relative_uri} HTTP/1.1\r\n".encode("latin-1")]
        for h_name, h_val in req_headers:
            head_lines.append(h_name.encode("latin-1") + b": " + h_val + b"\r\n")
        head_lines.append(b"\r\n")
        writer.write(b"".join(head_lines))
        await writer.drain()

        outbound = _BoundedOutboundSender(stream)
        outbound_pump_task = asyncio.create_task(outbound.pump())
        upgraded_event = asyncio.Event()
        abort_code_holder: list[int] = []

        async def _pump_gateway_to_upstream() -> None:
            nonlocal premature_recv_task
            client_half_closed = False
            sent_body_bytes = 0
            while True:
                if premature_recv_task is not None:
                    in_frame = await premature_recv_task
                    premature_recv_task = None
                else:
                    in_frame = await stream.recv_message()

                if in_frame is None:
                    break

                f_kind = in_frame.WhichOneof("kind")
                if f_kind == "cancel" or f_kind == "error":
                    raise asyncio.CancelledError("Cancelled by peer")

                if client_half_closed:
                    abort_code_holder.append(service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
                    raise _ProtocolViolationError("Frame received after HalfClose")

                if f_kind == "data":
                    chunk = bytes(in_frame.data.payload)
                    if len(chunk) > MAX_DATA_FRAME_BYTES:
                        abort_code_holder.append(service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
                        raise _ProtocolViolationError("Data frame exceeds 32 KiB limit")
                    if not chunk:
                        continue
                    if open_msg.upgrade:
                        await upgraded_event.wait()
                        writer.write(chunk)
                        await writer.drain()
                    elif use_chunked_request:
                        writer.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                        await writer.drain()
                    elif declared_content_length is not None:
                        sent_body_bytes += len(chunk)
                        if sent_body_bytes > declared_content_length:
                            abort_code_holder.append(service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
                            raise _ProtocolViolationError("Request body exceeds declared Content-Length")
                        writer.write(chunk)
                        await writer.drain()
                    else:
                        abort_code_holder.append(service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
                        raise _ProtocolViolationError("Unexpected request body on bodyless method")
                elif f_kind == "half_close":
                    client_half_closed = True
                    if use_chunked_request:
                        writer.write(b"0\r\n\r\n")
                        await writer.drain()
                    elif open_msg.upgrade and upgraded_event.is_set() and writer.can_write_eof():
                        writer.write_eof()
                else:
                    # 重复 Open、Ready、ResponseHead、Trailers 均属非法入站帧
                    abort_code_holder.append(service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
                    raise _ProtocolViolationError(f"Illegal client frame kind: {f_kind}")

        async def _pump_upstream_to_gateway() -> None:
            while True:
                status_code, resp_headers, leftover = await _read_http_header_block(reader)
                if status_code == 100:
                    reader_with_leftover = _PrefixedReader(leftover, reader)
                    # 继续读取最终响应头（极少见 100 Continue 过渡头）
                    leftover_bytes = bytes(reader_with_leftover._buf)
                    if leftover_bytes:
                        # 将剩余字节写回临时包装并非必需，仅当无黏连时直接继续读
                        pass
                    else:
                        continue
                break

            if status_code == 101 and not open_msg.upgrade:
                abort_code_holder.append(service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
                raise _ProtocolViolationError("Unexpected 101 Switching Protocols without upgrade=True")

            out_headers: list[service_proxy_pb2.Header] = []
            resp_chunked = False
            resp_content_len: int | None = None
            declared_trailers: set[str] = set()

            for h_name, h_val in resp_headers:
                lower = h_name.lower()
                if lower == "transfer-encoding" and b"chunked" in h_val.lower():
                    resp_chunked = True
                    continue
                if lower == "trailer":
                    for t_name in h_val.decode("latin-1").split(","):
                        clean_t = t_name.strip().lower()
                        if clean_t and clean_t not in _HOP_BY_HOP_HEADERS:
                            declared_trailers.add(clean_t)
                    continue
                if lower in _HOP_BY_HOP_HEADERS:
                    if status_code == 101 and lower in {"connection", "upgrade"}:
                        out_headers.append(service_proxy_pb2.Header(name=h_name, value=h_val))
                    continue
                if lower == "content-length":
                    try:
                        resp_content_len = int(h_val.decode("ascii").strip())
                    except (UnicodeDecodeError, ValueError):
                        resp_content_len = None
                out_headers.append(service_proxy_pb2.Header(name=h_name, value=h_val))

            await outbound.enqueue(
                service_proxy_pb2.Frame(
                    response_head=service_proxy_pb2.ResponseHead(
                        status=status_code,
                        headers=out_headers,
                    )
                )
            )

            body_reader = _PrefixedReader(leftover, reader)

            # 101 升级后立即切换全双工原始字节转发，不再按 HTTP 消息解析
            if status_code == 101:
                upgraded_event.set()
                while True:
                    ws_bytes = await body_reader.read(MAX_DATA_FRAME_BYTES)
                    if not ws_bytes:
                        break
                    await outbound.enqueue(
                        service_proxy_pb2.Frame(data=service_proxy_pb2.Data(payload=ws_bytes))
                    )
                await outbound.enqueue(service_proxy_pb2.Frame(half_close=service_proxy_pb2.HalfClose()))
                return

            if method == "HEAD" or status_code in {204, 304}:
                await outbound.enqueue(service_proxy_pb2.Frame(half_close=service_proxy_pb2.HalfClose()))
                return

            if resp_chunked:
                while True:
                    size_line = await body_reader.readline_crlf()
                    size_token = size_line.split(b";", 1)[0].strip()
                    try:
                        chunk_size = int(size_token.decode("ascii"), 16)
                    except (UnicodeDecodeError, ValueError) as exc:
                        abort_code_holder.append(service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
                        raise _ProtocolViolationError("Malformed upstream chunk size") from exc
                    if chunk_size < 0:
                        abort_code_holder.append(service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
                        raise _ProtocolViolationError("Negative upstream chunk size")
                    if chunk_size == 0:
                        trailer_headers: list[service_proxy_pb2.Header] = []
                        while True:
                            t_line = await body_reader.readline_crlf()
                            if not t_line:
                                break
                            sep = t_line.find(b":")
                            if sep > 0:
                                t_name = t_line[:sep].decode("latin-1").strip()
                                t_val = t_line[sep + 1 :].strip()
                                if t_name.lower() in declared_trailers:
                                    trailer_headers.append(
                                        service_proxy_pb2.Header(name=t_name, value=t_val)
                                    )
                        if trailer_headers:
                            await outbound.enqueue(
                                service_proxy_pb2.Frame(
                                    trailers=service_proxy_pb2.Trailers(headers=trailer_headers)
                                )
                            )
                        break

                    remaining = chunk_size
                    while remaining > 0:
                        step = min(MAX_DATA_FRAME_BYTES, remaining)
                        piece = await body_reader.readexactly(step)
                        remaining -= len(piece)
                        await outbound.enqueue(
                            service_proxy_pb2.Frame(data=service_proxy_pb2.Data(payload=piece))
                        )
                    crlf = await body_reader.readexactly(2)
                    if crlf != b"\r\n":
                        abort_code_holder.append(service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION)
                        raise _ProtocolViolationError("Missing CRLF after upstream chunk")

                await outbound.enqueue(service_proxy_pb2.Frame(half_close=service_proxy_pb2.HalfClose()))
                return

            if resp_content_len is not None:
                remaining = resp_content_len
                while remaining > 0:
                    piece = await body_reader.read(min(MAX_DATA_FRAME_BYTES, remaining))
                    if not piece:
                        raise ConnectionError("Upstream closed before declared Content-Length")
                    remaining -= len(piece)
                    await outbound.enqueue(
                        service_proxy_pb2.Frame(data=service_proxy_pb2.Data(payload=piece))
                    )
                await outbound.enqueue(service_proxy_pb2.Frame(half_close=service_proxy_pb2.HalfClose()))
                return

            while True:
                piece = await body_reader.read(MAX_DATA_FRAME_BYTES)
                if not piece:
                    break
                await outbound.enqueue(
                    service_proxy_pb2.Frame(data=service_proxy_pb2.Data(payload=piece))
                )
            await outbound.enqueue(service_proxy_pb2.Frame(half_close=service_proxy_pb2.HalfClose()))

        gw_to_up_task = asyncio.create_task(_pump_gateway_to_upstream())
        up_to_gw_task = asyncio.create_task(_pump_upstream_to_gateway())
        revoked_watch_task = asyncio.create_task(revoked_event.wait())

        try:
            if open_msg.upgrade:
                done_set, _ = await asyncio.wait(
                    {gw_to_up_task, up_to_gw_task, revoked_watch_task, outbound_pump_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if outbound_pump_task in done_set:
                    outbound_pump_task.result()
                elif revoked_watch_task in done_set:
                    await outbound.enqueue(
                        service_proxy_pb2.Frame(
                            cancel=service_proxy_pb2.Cancel(
                                reason=service_proxy_pb2.CANCEL_REASON_ROUTE_REVOKED
                            )
                        )
                    )
                else:
                    for finished in done_set:
                        exc = finished.exception()
                        if exc is not None and not isinstance(exc, asyncio.CancelledError):
                            raise exc
            else:
                # 标准 HTTP / SSE：响应结束即可完成，但期间若入站报错或端点失效则立即终止
                while not up_to_gw_task.done():
                    wait_targets: set[asyncio.Task[object]] = {up_to_gw_task, revoked_watch_task, outbound_pump_task}  # type: ignore[assignment]
                    if not gw_to_up_task.done():
                        wait_targets.add(gw_to_up_task)  # type: ignore[arg-type]
                    done_set, _ = await asyncio.wait(
                        wait_targets,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if outbound_pump_task in done_set:
                        outbound_pump_task.result()
                        break
                    if revoked_watch_task in done_set:
                        await outbound.enqueue(
                            service_proxy_pb2.Frame(
                                cancel=service_proxy_pb2.Cancel(
                                    reason=service_proxy_pb2.CANCEL_REASON_ROUTE_REVOKED
                                )
                            )
                        )
                        break
                    if gw_to_up_task in done_set:
                        gw_exc = gw_to_up_task.exception()
                        if gw_exc is not None:
                            raise gw_exc
                if up_to_gw_task.done() and not up_to_gw_task.cancelled():
                    up_exc = up_to_gw_task.exception()
                    if up_exc is not None:
                        raise up_exc
        except asyncio.CancelledError:
            outbound_pump_task.cancel()
        except _ProtocolViolationError:
            err_code = (
                abort_code_holder[0]
                if abort_code_holder
                else service_proxy_pb2.PROXY_ERROR_CODE_PROTOCOL_VIOLATION
            )
            await outbound.enqueue(
                service_proxy_pb2.Frame(
                    error=service_proxy_pb2.Error(code=err_code, request_id=request_id)  # type: ignore[arg-type]
                )
            )
        except (ConnectionError, OSError, asyncio.IncompleteReadError) as exc:
            logger.debug(f"ServiceProxy upstream stream ended with I/O error req={request_id}: {exc}")
            if not outbound_pump_task.done():
                await outbound.enqueue(
                    service_proxy_pb2.Frame(
                        error=service_proxy_pb2.Error(
                            code=service_proxy_pb2.PROXY_ERROR_CODE_UPSTREAM_UNREACHABLE,
                            request_id=request_id,
                        )
                    )
                )
        finally:
            for t in (gw_to_up_task, up_to_gw_task, revoked_watch_task):
                if not t.done():
                    t.cancel()
            await asyncio.gather(gw_to_up_task, up_to_gw_task, revoked_watch_task, return_exceptions=True)
            try:
                if not outbound_pump_task.done():
                    # Drain valid slow clients normally. Transport reset wakes
                    # the bounded queue; cancellation aborts the pump below.
                    await outbound.close()
                    await asyncio.shield(outbound_pump_task)
            except (TimeoutError, ConnectionError, OSError):
                pass
            finally:
                if not outbound_pump_task.done():
                    outbound_pump_task.cancel()
                await asyncio.gather(outbound_pump_task, return_exceptions=True)
    finally:
        try:
            if premature_recv_task is not None and not premature_recv_task.done():
                premature_recv_task.cancel()
                await asyncio.gather(premature_recv_task, return_exceptions=True)
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(),timeout=2)
                except Exception:
                    pass
        finally:
            lease.release()


@REGISTRY.rpc_method(
    ServiceProxyStub,
    "Open",
    critical=True,
    safe_flag=None,
    timeout_seconds=0.0,
)
async def open_service_proxy(stream: ProxyGrpcStream) -> None:
    """``tenon.node.v1.ServiceProxy/Open`` 注册入口处理器。"""
    await handle_service_proxy_open(stream)


__all__ = [
    "REGISTRY",
    "GRANT_KEY_DOMAIN",
    "MAX_DATA_FRAME_BYTES",
    "MAX_HEADER_BLOCK_BYTES",
    "MAX_QUEUED_FRAMES",
    "MAX_QUEUED_BYTES",
    "DEFAULT_DIAL_TIMEOUT_SECONDS",
    "VerifiedProxyGrant",
    "derive_grant_signing_key",
    "mint_service_proxy_grant",
    "verify_service_proxy_grant",
    "handle_service_proxy_open",
    "open_service_proxy",
]
