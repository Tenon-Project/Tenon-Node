"""节点本地受管服务端点所有权注册表与并发流配额控制。

仅接受来自节点可信启动器（托管进程监管器、受管容器运行时或经面板签名下发的受管策略绑定）
的本地端点证明。拒绝仅有 PID/端口号的无证明绑定、元数据保留网段与宿主内部基础设施端口；
在实例退出或换代时，先使本地端点失效并主动中断活动代理流，再允许释放底层端口。
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import uuid

from node_agent.gen.tenon_proto.tenon.node.v1 import service_proxy_pb2


TRUSTED_ENDPOINT_SOURCES: frozenset[str] = frozenset({
    "node_supervisor",
    "container_runtime",
    "panel_granted_target",
})

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https", "ws", "wss", "unix"})

RESERVED_HOST_PORTS: frozenset[int] = frozenset({
    5432,   # PostgreSQL
    6379,   # Redis
    6041,   # TDengine REST
    8443,   # Gateway mTLS
    9443,   # Gateway Internal gRPC / Nginx internal TLS
})

_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::/32"),
)

_LOCAL_OR_ISOLATED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

DEFAULT_MAX_STREAMS_PER_NODE = 64
DEFAULT_MAX_STREAMS_PER_PLUGIN = 128


@dataclass(frozen=True)
class LocalEndpointAttestation:
    """来自节点本地可信启动器的受管端点归属证明。"""

    endpoint_ref: str
    owner_plugin_id: str
    service: str
    instance_id: str
    generation: int
    source: str
    scheme: str = "http"
    target_host: str = "127.0.0.1"
    target_port: int = 0
    unix_socket_path: str = ""
    binding_ref: str = ""
    container_id: str = ""
    prebound_fd: int | None = None
    expires_at: float | None = None


@dataclass(frozen=True)
class EndpointRef:
    """对外返回的不可变本地端点引用（不含底层拨号凭据）。"""

    id: str
    generation: int
    instance_id: str
    owner_plugin_id: str
    expires_at: float | None = None


@dataclass(frozen=True)
class BoundLocalEndpoint:
    """经核验可供单条代理流拨号的不可变本地目标快照。"""

    endpoint_ref: str
    binding_ref: str
    owner_plugin_id: str
    service: str
    instance_id: str
    generation: int
    scheme: str
    target_host: str
    target_port: int
    unix_socket_path: str
    expires_at: float | None


@dataclass
class _MutableEndpointEntry:
    """注册表内部持有的可变端点状态（受互斥锁保护）。"""

    bound: BoundLocalEndpoint
    source: str
    revoked: bool = False


class ActiveStreamLease:
    """单条活动反向代理流的配额与生命周期租约句柄。"""

    def __init__(
        self,
        registry: ServiceEndpointRegistry,
        stream_id: str,
        endpoint_key: tuple[str, int],
        owner_plugin_id: str,
        bound: BoundLocalEndpoint,
    ) -> None:
        """初始化流租约句柄。"""
        self._registry = registry
        self._stream_id = stream_id
        self._endpoint_key = endpoint_key
        self._owner_plugin_id = owner_plugin_id
        self.bound = bound
        self._released = False

    def release(self) -> None:
        """幂等归还节点级与插件级并发流配额并注销活动流索引。"""
        if self._released:
            return
        self._released = True
        self._registry._release_stream(
            self._stream_id,
            self._endpoint_key,
            self._owner_plugin_id,
        )


def _validate_attestation(attestation: LocalEndpointAttestation) -> BoundLocalEndpoint:
    """严格校验端点证明字段、启动器来源、保留端口与隔离网络边界。"""
    if not isinstance(attestation, LocalEndpointAttestation):
        raise TypeError("attestation must be a LocalEndpointAttestation instance")

    source = str(attestation.source or "").strip()
    if source not in TRUSTED_ENDPOINT_SOURCES:
        raise PermissionError(f"Untrusted endpoint attestation source: {source!r}")

    endpoint_ref = str(attestation.endpoint_ref or "").strip()
    owner_plugin_id = str(attestation.owner_plugin_id or "").strip()
    service = str(attestation.service or "").strip()
    instance_id = str(attestation.instance_id or "").strip()
    if not endpoint_ref or not owner_plugin_id or not service or not instance_id:
        raise ValueError("endpoint_ref, owner_plugin_id, service, and instance_id are required")

    if type(attestation.generation) is not int or isinstance(attestation.generation, bool) or attestation.generation < 1:
        raise ValueError("generation must be a positive integer")

    # 托管进程监管器必须提供预绑定监听句柄，受管容器运行时必须提供不可变容器 ID，拒绝仅凭 PID/端口裸绑
    if source == "node_supervisor":
        if attestation.prebound_fd is None or type(attestation.prebound_fd) is not int or attestation.prebound_fd < 0:
            raise PermissionError("node_supervisor attestation requires a valid prebound_fd")
    elif source == "container_runtime":
        if not str(attestation.container_id or "").strip():
            raise PermissionError("container_runtime attestation requires an immutable container_id")

    scheme = str(attestation.scheme or "http").strip().lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"Unsupported endpoint scheme: {scheme!r}")

    unix_socket_path = str(attestation.unix_socket_path or "").strip()
    target_host = str(attestation.target_host or "").strip().lower().rstrip(".")
    target_port = attestation.target_port

    if unix_socket_path:
        sock_path = Path(unix_socket_path)
        if not sock_path.is_absolute() or ".." in sock_path.parts:
            raise ValueError("unix_socket_path must be a normalized absolute path")
        target_host = ""
        target_port = 0
    else:
        if scheme == "unix":
            raise ValueError("unix scheme requires unix_socket_path")
        if type(target_port) is not int or isinstance(target_port, bool) or not 1 <= target_port <= 65535:
            raise ValueError("target_port must be an integer in 1..65535")
        if target_port in RESERVED_HOST_PORTS:
            raise PermissionError(f"Target port {target_port} is reserved by host infrastructure")
        if not target_host:
            raise ValueError("target_host is required for TCP endpoints")
        if target_host == "localhost":
            target_host = "127.0.0.1"
        try:
            ip_obj = ipaddress.ip_address(target_host)
        except ValueError as exc:
            if source in {"node_supervisor", "container_runtime"}:
                raise PermissionError("Managed local endpoints must bind an explicit IP address") from exc
            ip_obj = None

        if ip_obj is not None:
            if ip_obj.is_unspecified or ip_obj.is_multicast:
                raise PermissionError(f"Target IP {target_host} is not routable")
            for blocked in _BLOCKED_NETWORKS:
                if ip_obj in blocked:
                    raise PermissionError(f"Target IP {target_host} is in a blocked metadata/link-local range")
            if source in {"node_supervisor", "container_runtime"}:
                if not any(ip_obj.version == net.version and ip_obj in net for net in _LOCAL_OR_ISOLATED_NETWORKS):
                    raise PermissionError(
                        f"Managed local endpoint IP {target_host} must be loopback or isolated private network"
                    )

    expires_at: float | None = None
    if attestation.expires_at is not None:
        expires_at = float(attestation.expires_at)

    binding_ref = str(attestation.binding_ref or endpoint_ref).strip()
    return BoundLocalEndpoint(
        endpoint_ref=endpoint_ref,
        binding_ref=binding_ref,
        owner_plugin_id=owner_plugin_id,
        service=service,
        instance_id=instance_id,
        generation=attestation.generation,
        scheme=scheme,
        target_host=target_host,
        target_port=int(target_port),
        unix_socket_path=unix_socket_path,
        expires_at=expires_at,
    )


class ServiceEndpointRegistry:
    """线程安全的节点本地受管端点注册表与流配额治理器。"""

    def __init__(
        self,
        *,
        max_streams_per_node: int = DEFAULT_MAX_STREAMS_PER_NODE,
        max_streams_per_plugin: int = DEFAULT_MAX_STREAMS_PER_PLUGIN,
    ) -> None:
        """初始化端点注册表及节点/插件并发流上限。"""
        if max_streams_per_node < 1 or max_streams_per_plugin < 1:
            raise ValueError("Stream limits must be positive integers")
        self._max_node_streams = int(max_streams_per_node)
        self._max_plugin_streams = int(max_streams_per_plugin)
        self._lock = threading.Lock()
        # 主键: (endpoint_ref, generation) -> _MutableEndpointEntry
        self._entries: dict[tuple[str, int], _MutableEndpointEntry] = {}
        # endpoint_ref -> 最新已登记 generation（用于区分 NOT_FOUND 与 STALE_GENERATION）
        self._latest_generation_by_ref: dict[str, int] = {}
        # 别名映射: panel_endpoint_id -> canonical endpoint_ref
        self._aliases: dict[str, str] = {}
        # 活动流索引: (canonical_ref, generation) -> {stream_id: cancel_callback}
        self._streams_by_endpoint: dict[tuple[str, int], dict[str, Callable[[], None]]] = {}
        self._active_node_streams = 0
        self._active_plugin_streams: dict[str, int] = {}

    @property
    def active_node_streams(self) -> int:
        """返回当前节点正在运行的代理流总数。"""
        with self._lock:
            return self._active_node_streams

    def active_plugin_streams(self, plugin_id: str) -> int:
        """返回指定插件当前占用的并发代理流数量。"""
        with self._lock:
            return self._active_plugin_streams.get(plugin_id, 0)

    def bind_endpoint(self, attestation: LocalEndpointAttestation) -> EndpointRef:
        """登记可信端点证明，自动淘汰同绑定旧代次并中断其遗留连接。"""
        bound = _validate_attestation(attestation)
        callbacks_to_cancel: list[Callable[[], None]] = []

        with self._lock:
            key = (bound.endpoint_ref, bound.generation)
            existing = self._entries.get(key)
            if existing is not None:
                if existing.revoked:
                    raise ValueError(
                        f"Endpoint generation already revoked: ({bound.endpoint_ref}, {bound.generation})"
                    )
                if (
                    existing.bound.owner_plugin_id != bound.owner_plugin_id
                    or existing.bound.instance_id != bound.instance_id
                    or existing.bound.target_host != bound.target_host
                    or existing.bound.target_port != bound.target_port
                    or existing.bound.unix_socket_path != bound.unix_socket_path
                ):
                    raise ValueError(
                        f"Conflicting endpoint attestation for ({bound.endpoint_ref}, {bound.generation})"
                    )
                return EndpointRef(
                    id=existing.bound.endpoint_ref,
                    generation=existing.bound.generation,
                    instance_id=existing.bound.instance_id,
                    owner_plugin_id=existing.bound.owner_plugin_id,
                    expires_at=existing.bound.expires_at,
                )

            latest_gen = self._latest_generation_by_ref.get(bound.endpoint_ref, 0)
            if bound.generation < latest_gen:
                raise ValueError(
                    f"Stale endpoint generation {bound.generation} < latest {latest_gen} for {bound.endpoint_ref}"
                )

            # 同 endpoint_ref 或同 (owner_plugin_id, binding_ref) 的旧代次自动失效
            for existing_key, entry in self._entries.items():
                same_ref = entry.bound.endpoint_ref == bound.endpoint_ref
                same_binding = (
                    bool(bound.binding_ref)
                    and entry.bound.owner_plugin_id == bound.owner_plugin_id
                    and entry.bound.binding_ref == bound.binding_ref
                )
                if (same_ref or same_binding) and entry.bound.generation < bound.generation and not entry.revoked:
                    entry.revoked = True
                    stream_map = self._streams_by_endpoint.get(existing_key)
                    if stream_map:
                        callbacks_to_cancel.extend(stream_map.values())

            self._entries[key] = _MutableEndpointEntry(bound=bound, source=attestation.source, revoked=False)
            self._latest_generation_by_ref[bound.endpoint_ref] = max(latest_gen, bound.generation)
            if bound.binding_ref and bound.binding_ref != bound.endpoint_ref:
                self._aliases[bound.binding_ref] = bound.endpoint_ref

        for cb in callbacks_to_cancel:
            try:
                cb()
            except Exception:
                pass

        return EndpointRef(
            id=bound.endpoint_ref,
            generation=bound.generation,
            instance_id=bound.instance_id,
            owner_plugin_id=bound.owner_plugin_id,
            expires_at=bound.expires_at,
        )

    def register_alias(self, alias_endpoint_ref: str, canonical_endpoint_ref: str) -> None:
        """为已登记的本地端点绑定面板侧分配的 Endpoint UUID 别名。"""
        clean_alias = str(alias_endpoint_ref or "").strip()
        clean_target = str(canonical_endpoint_ref or "").strip()
        if not clean_alias or not clean_target:
            raise ValueError("alias_endpoint_ref and canonical_endpoint_ref must be non-empty")
        with self._lock:
            if clean_target not in self._latest_generation_by_ref:
                raise KeyError(f"Unknown canonical endpoint_ref: {clean_target!r}")
            self._aliases[clean_alias] = clean_target

    def invalidate(self, instance_id: str, generation: int | None = None) -> int:
        """使指定受管实例（及不高于指定代次）的本地绑定立即失效并取消所有活动流。"""
        clean_instance = str(instance_id or "").strip()
        if not clean_instance:
            raise ValueError("instance_id is required")

        invalidated_count = 0
        callbacks_to_cancel: list[Callable[[], None]] = []

        with self._lock:
            for key, entry in self._entries.items():
                if entry.bound.instance_id != clean_instance:
                    continue
                if generation is not None and entry.bound.generation > int(generation):
                    continue
                if not entry.revoked:
                    entry.revoked = True
                    invalidated_count += 1
                stream_map = self._streams_by_endpoint.get(key)
                if stream_map:
                    callbacks_to_cancel.extend(stream_map.values())

        for cb in callbacks_to_cancel:
            try:
                cb()
            except Exception:
                pass

        return invalidated_count

    def acquire_stream(
        self,
        endpoint_ref: str,
        generation: int,
        cancel_callback: Callable[[], None],
        *,
        now: float | None = None,
    ) -> tuple[ActiveStreamLease | None, int]:
        """核验本地端点有效性与代次，并原子预留单条反向代理流配额。"""
        clean_ref = str(endpoint_ref or "").strip()
        if not clean_ref or generation < 1:
            return None, service_proxy_pb2.PROXY_ERROR_CODE_ENDPOINT_NOT_FOUND

        current_ts = time.time() if now is None else float(now)

        with self._lock:
            canonical_ref = self._aliases.get(clean_ref, clean_ref)
            latest_gen = self._latest_generation_by_ref.get(canonical_ref)
            if latest_gen is None:
                return None, service_proxy_pb2.PROXY_ERROR_CODE_ENDPOINT_NOT_FOUND

            key = (canonical_ref, int(generation))
            entry = self._entries.get(key)
            if entry is None:
                return None, service_proxy_pb2.PROXY_ERROR_CODE_STALE_GENERATION

            if entry.revoked or entry.bound.generation < latest_gen:
                return None, service_proxy_pb2.PROXY_ERROR_CODE_STALE_GENERATION

            if entry.bound.expires_at is not None and entry.bound.expires_at <= current_ts:
                entry.revoked = True
                return None, service_proxy_pb2.PROXY_ERROR_CODE_STALE_GENERATION

            plugin_id = entry.bound.owner_plugin_id
            plugin_active = self._active_plugin_streams.get(plugin_id, 0)
            if self._active_node_streams >= self._max_node_streams:
                return None, service_proxy_pb2.PROXY_ERROR_CODE_QUOTA_EXCEEDED
            if plugin_active >= self._max_plugin_streams:
                return None, service_proxy_pb2.PROXY_ERROR_CODE_QUOTA_EXCEEDED

            stream_id = uuid.uuid4().hex
            self._active_node_streams += 1
            self._active_plugin_streams[plugin_id] = plugin_active + 1
            self._streams_by_endpoint.setdefault(key, {})[stream_id] = cancel_callback

            return (
                ActiveStreamLease(
                    registry=self,
                    stream_id=stream_id,
                    endpoint_key=key,
                    owner_plugin_id=plugin_id,
                    bound=entry.bound,
                ),
                service_proxy_pb2.PROXY_ERROR_CODE_UNSPECIFIED,
            )

    def _release_stream(
        self,
        stream_id: str,
        endpoint_key: tuple[str, int],
        owner_plugin_id: str,
    ) -> None:
        """内部回收单条代理流配额并移除流索引。"""
        with self._lock:
            stream_map = self._streams_by_endpoint.get(endpoint_key)
            if stream_map is not None:
                removed = stream_map.pop(stream_id, None)
                if not stream_map:
                    self._streams_by_endpoint.pop(endpoint_key, None)
                if removed is None:
                    return
            else:
                return

            if self._active_node_streams > 0:
                self._active_node_streams -= 1
            cur_plugin = self._active_plugin_streams.get(owner_plugin_id, 0)
            if cur_plugin <= 1:
                self._active_plugin_streams.pop(owner_plugin_id, None)
            else:
                self._active_plugin_streams[owner_plugin_id] = cur_plugin - 1

    def clear_for_testing(self) -> None:
        """清空注册表状态（仅供隔离单元/集成测试使用）。"""
        with self._lock:
            self._entries.clear()
            self._latest_generation_by_ref.clear()
            self._aliases.clear()
            self._streams_by_endpoint.clear()
            self._active_node_streams = 0
            self._active_plugin_streams.clear()


DEFAULT_ENDPOINT_REGISTRY = ServiceEndpointRegistry()


@dataclass
class ManagedLocalProcess:
    """由节点可信启动器预绑定套接字并拉起的受管子进程句柄。"""

    endpoint_ref: str
    owner_plugin_id: str
    service: str
    instance_id: str
    generation: int
    port: int
    process: subprocess.Popen[bytes]
    prebound_socket: socket.socket
    registry: ServiceEndpointRegistry
    _stopped: bool = False

    def stop(self, *, grace_seconds: float = 3.0) -> None:
        """严格按顺序先使端点失效并切断代理流，再终止进程与释放监听端口。"""
        if self._stopped:
            return
        self._stopped = True
        self.registry.invalidate(self.instance_id, self.generation)
        try:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=max(0.2, float(grace_seconds)))
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=2.0)
        finally:
            try:
                self.prebound_socket.close()
            except OSError:
                pass


def launch_managed_local_endpoint(
    command: Sequence[str],
    *,
    owner_plugin_id: str,
    service: str,
    instance_id: str,
    generation: int,
    endpoint_ref: str | None = None,
    binding_ref: str = "",
    bind_host: str = "127.0.0.1",
    bind_port: int = 0,
    extra_env: Mapping[str, str] | None = None,
    expires_at: float | None = None,
    registry: ServiceEndpointRegistry = DEFAULT_ENDPOINT_REGISTRY,
) -> ManagedLocalProcess:
    """由可信启动器预绑定回环监听句柄、启动子进程并原子登记本地受管端点。"""
    if not command:
        raise ValueError("command must not be empty")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((bind_host, int(bind_port)))
        sock.listen(128)
        os.set_inheritable(sock.fileno(), True)
        actual_port = int(sock.getsockname()[1])
        assigned_ref = str(endpoint_ref or uuid.uuid4())

        attestation = LocalEndpointAttestation(
            endpoint_ref=assigned_ref,
            binding_ref=binding_ref or assigned_ref,
            owner_plugin_id=owner_plugin_id,
            service=service,
            instance_id=instance_id,
            generation=generation,
            source="node_supervisor",
            scheme="http",
            target_host=bind_host,
            target_port=actual_port,
            prebound_fd=sock.fileno(),
            expires_at=expires_at,
        )
        registry.bind_endpoint(attestation)

        child_env = dict(os.environ)
        if extra_env:
            for k, v in extra_env.items():
                child_env[str(k)] = str(v)
        child_env["TENON_PREBOUND_FD"] = str(sock.fileno())
        child_env["TENON_PREBOUND_PORT"] = str(actual_port)

        proc = subprocess.Popen(
            list(command),
            env=child_env,
            pass_fds=(sock.fileno(),),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return ManagedLocalProcess(
            endpoint_ref=assigned_ref,
            owner_plugin_id=owner_plugin_id,
            service=service,
            instance_id=instance_id,
            generation=generation,
            port=actual_port,
            process=proc,
            prebound_socket=sock,
            registry=registry,
        )
    except Exception:
        registry.invalidate(instance_id, generation)
        try:
            sock.close()
        except OSError:
            pass
        raise


def bind_endpoint(attestation: LocalEndpointAttestation) -> EndpointRef:
    """在节点默认受管端点注册表中登记可信启动器证明。"""
    return DEFAULT_ENDPOINT_REGISTRY.bind_endpoint(attestation)


def invalidate(instance_id: str, generation: int | None = None) -> int:
    """在节点默认受管端点注册表中使指定实例与代次失效并中断活动流。"""
    return DEFAULT_ENDPOINT_REGISTRY.invalidate(instance_id, generation)


def sync_granted_endpoints_from_panel(
    *,
    panel_internal_url: str,
    node_uuid: str,
    node_token: str,
    registry: ServiceEndpointRegistry = DEFAULT_ENDPOINT_REGISTRY,
    timeout_seconds: float = 2.0,
) -> int:
    """从面板内部可信端点同步已授权给本节点的管理员策略目标（仅同步 proof_kind=grant）。"""
    base_url = str(panel_internal_url or "").strip().rstrip("/")
    clean_uuid = str(node_uuid or "").strip().lower()
    if not base_url or not clean_uuid or not node_token:
        return 0

    path = "/api/plugins/gateway/internal/endpoints/report"
    ts_val = int(time.time())
    canonical = f"GET:{path}:{clean_uuid}:{ts_val}"
    sig = hmac.new(
        node_token.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    query = urllib.parse.urlencode({"node_uuid": clean_uuid})
    req = urllib.request.Request(
        f"{base_url}{path}?{query}",
        method="GET",
        headers={
            "X-Tenon-Node-Uuid": clean_uuid,
            "X-Tenon-Node-Ts": str(ts_val),
            "X-Tenon-Node-Sig": sig,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=max(0.5, float(timeout_seconds))) as resp:
        raw_body = resp.read(2 * 1024 * 1024)
    parsed = json.loads(raw_body.decode("utf-8"))
    if not isinstance(parsed, Mapping):
        return 0
    data = parsed.get("data")
    if not isinstance(data, Mapping):
        return 0
    endpoints = data.get("endpoints")
    if not isinstance(endpoints, list):
        return 0

    synced = 0
    for item in endpoints:
        if not isinstance(item, Mapping):
            continue
        ep_id = str(item.get("id") or "").strip()
        instance_id = str(item.get("instance_id") or "").strip()
        gen = item.get("generation")
        if not ep_id or not instance_id or type(gen) is not int:
            continue
        if bool(item.get("revoked")):
            registry.invalidate(instance_id, gen)
            continue
        if str(item.get("proof_kind") or "") != "grant":
            continue
        raw_exp = item.get("expires_at")
        exp_val = float(raw_exp) if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool) else None
        try:
            registry.bind_endpoint(
                LocalEndpointAttestation(
                    endpoint_ref=ep_id,
                    binding_ref=str(item.get("binding_ref") or ep_id),
                    owner_plugin_id=str(item.get("owner_plugin_id") or ""),
                    service=str(item.get("service") or ""),
                    instance_id=instance_id,
                    generation=gen,
                    source="panel_granted_target",
                    scheme=str(item.get("scheme") or "http"),
                    target_host=str(item.get("target_host") or "127.0.0.1"),
                    target_port=int(item["target_port"]) if type(item.get("target_port")) is int else 0,
                    expires_at=exp_val,
                )
            )
            synced += 1
        except (PermissionError, ValueError):
            continue
    return synced


__all__ = [
    "TRUSTED_ENDPOINT_SOURCES",
    "ALLOWED_SCHEMES",
    "RESERVED_HOST_PORTS",
    "DEFAULT_MAX_STREAMS_PER_NODE",
    "DEFAULT_MAX_STREAMS_PER_PLUGIN",
    "LocalEndpointAttestation",
    "EndpointRef",
    "BoundLocalEndpoint",
    "ActiveStreamLease",
    "ServiceEndpointRegistry",
    "DEFAULT_ENDPOINT_REGISTRY",
    "ManagedLocalProcess",
    "launch_managed_local_endpoint",
    "bind_endpoint",
    "invalidate",
    "sync_granted_endpoints_from_panel",
]
