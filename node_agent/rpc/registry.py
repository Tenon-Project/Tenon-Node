"""声明式 gRPC 方法与插件动作冻结注册表。

严格遵循项目约束：
- 不使用 ``getattr`` / ``setattr`` / ``hasattr`` 扫描或派发业务 payload；
- 所有模块本地通过 ``@registry.rpc_method(...)`` 声明并导出 ``MappingProxyType``；
- 所有插件动作通过 ``@plugin_action(...)`` 与 ``PluginActionRegistry`` 按
  ``plugin:<plugin_id>:<action_name>`` 命名空间隔离注册，严禁跨插件覆写。
"""
from __future__ import annotations

import inspect
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Awaitable, Callable
from weakref import WeakKeyDictionary

import grpclib.client
from grpclib.const import Cardinality
from google.protobuf.message import Message

from node_agent.gen.tenon_proto.tenon.node.v1.command_grpc import CommandExecutionServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.diagnostics_grpc import DiagnosticsServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.docker_grpc import DockerServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.files_grpc import FileServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.node_control_grpc import NodeLifecycleControlServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.plugin_grpc import PluginServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.process_grpc import ProcessServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.service_proxy_grpc import ServiceProxyStub
from node_agent.gen.tenon_proto.tenon.node.v1.stdio_grpc import StdioServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.storage_grpc import StorageServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.system_management_grpc import SystemManagementServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.system_operation_grpc import SystemOperationServiceStub
from node_agent.gen.tenon_proto.tenon.node.v1.terminal_grpc import TerminalServiceStub


SERVICE_STUBS: MappingProxyType[str, type[Any]] = MappingProxyType({
    "CommandExecutionService": CommandExecutionServiceStub,
    "tenon.node.v1.CommandExecutionService": CommandExecutionServiceStub,
    "DiagnosticsService": DiagnosticsServiceStub,
    "tenon.node.v1.DiagnosticsService": DiagnosticsServiceStub,
    "DockerService": DockerServiceStub,
    "tenon.node.v1.DockerService": DockerServiceStub,
    "FileService": FileServiceStub,
    "tenon.node.v1.FileService": FileServiceStub,
    "NodeLifecycleControlService": NodeLifecycleControlServiceStub,
    "tenon.node.v1.NodeLifecycleControlService": NodeLifecycleControlServiceStub,
    "PluginService": PluginServiceStub,
    "tenon.node.v1.PluginService": PluginServiceStub,
    "ProcessService": ProcessServiceStub,
    "tenon.node.v1.ProcessService": ProcessServiceStub,
    "ServiceProxy": ServiceProxyStub,
    "tenon.node.v1.ServiceProxy": ServiceProxyStub,
    "StdioService": StdioServiceStub,
    "tenon.node.v1.StdioService": StdioServiceStub,
    "StorageService": StorageServiceStub,
    "tenon.node.v1.StorageService": StorageServiceStub,
    "SystemManagementService": SystemManagementServiceStub,
    "tenon.node.v1.SystemManagementService": SystemManagementServiceStub,
    "SystemOperationService": SystemOperationServiceStub,
    "tenon.node.v1.SystemOperationService": SystemOperationServiceStub,
    "TerminalService": TerminalServiceStub,
    "tenon.node.v1.TerminalService": TerminalServiceStub,
})

_METHOD_CARDINALITY: MappingProxyType[type[Any], Cardinality] = MappingProxyType({
    grpclib.client.UnaryUnaryMethod: Cardinality.UNARY_UNARY,
    grpclib.client.UnaryStreamMethod: Cardinality.UNARY_STREAM,
    grpclib.client.StreamUnaryMethod: Cardinality.STREAM_UNARY,
    grpclib.client.StreamStreamMethod: Cardinality.STREAM_STREAM,
})


@dataclass(frozen=True)
class RpcEndpointSpec:
    """单个 gRPC 方法端点的不可变注册规格。"""

    full_method: str
    cardinality: Cardinality
    request_type: type[Message]
    response_type: type[Message]
    handler: Callable[..., Awaitable[Any]]
    critical: bool
    safe_flag: str | None = None
    timeout_seconds: float = 30.0
    executor_pool: str | None = None
    domain: str = ""
    refuse_when_switching: bool = False


def _resolve_stub_method(
    service_stub_or_name: type[Any] | str,
    method_name: str,
) -> tuple[str, Cardinality, type[Message], type[Message]]:
    """从 generated Stub 类显式读取方法元数据，不使用 getattr。"""
    if isinstance(service_stub_or_name, str):
        stub_cls = SERVICE_STUBS.get(service_stub_or_name)
        if stub_cls is None:
            raise ValueError(f"Unknown gRPC service stub: {service_stub_or_name!r}")
    elif isinstance(service_stub_or_name, type):
        stub_cls = service_stub_or_name
    else:
        raise TypeError(f"Invalid service_stub_or_name: {service_stub_or_name!r}")

    stub = stub_cls(None)
    stub_methods = vars(stub)
    method_desc = stub_methods.get(method_name)
    if method_desc is None:
        raise ValueError(f"Unknown method {method_name!r} on stub {stub_cls.__name__}")

    cardinality = _METHOD_CARDINALITY.get(type(method_desc))
    if cardinality is None:
        raise TypeError(f"Unsupported grpclib method descriptor: {type(method_desc)!r}")

    return (
        method_desc.name,
        cardinality,
        method_desc.request_type,
        method_desc.reply_type,
    )


class RpcModuleRegistry:
    """领域模块本地 RPC 注册表，构建后导出不可变 MappingProxyType。"""

    def __init__(self, domain: str) -> None:
        if not domain or not isinstance(domain, str):
            raise ValueError("domain must be a non-empty string")
        self.domain = domain
        self._specs: dict[str, RpcEndpointSpec] = {}

    def rpc_method(
        self,
        service_stub_or_name: type[Any] | str,
        method_name: str,
        *,
        critical: bool,
        safe_flag: str | None = None,
        timeout_seconds: float = 30.0,
        executor_pool: str | None = None,
        refuse_when_switching: bool = False,
    ) -> Callable[[Callable[..., Awaitable[Any]]], Callable[..., Awaitable[Any]]]:
        """声明式装饰器：将异步 handler 绑定到指定 proto RPC 方法。"""
        full_method, cardinality, request_type, response_type = _resolve_stub_method(
            service_stub_or_name,
            method_name,
        )
        normalized_safe_flag = safe_flag if safe_flag else None

        def _decorator(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
            if not inspect.iscoroutinefunction(fn):
                raise TypeError(
                    f"RPC handler for {full_method} must be async def, got {fn!r}"
                )
            if full_method in self._specs:
                raise ValueError(f"Duplicate RPC registration for {full_method}")
            self._specs[full_method] = RpcEndpointSpec(
                full_method=full_method,
                cardinality=cardinality,
                request_type=request_type,
                response_type=response_type,
                handler=fn,
                critical=bool(critical),
                safe_flag=normalized_safe_flag,
                timeout_seconds=float(timeout_seconds),
                executor_pool=executor_pool,
                domain=self.domain,
                refuse_when_switching=bool(refuse_when_switching),
            )
            return fn

        return _decorator

    def export(self) -> MappingProxyType[str, RpcEndpointSpec]:
        """导出不可变只读端点映射。"""
        return MappingProxyType(dict(self._specs))


@dataclass(frozen=True)
class PluginActionSpec:
    """隔离插件动作的不可变注册规格。"""

    qualified_name: str
    plugin_id: str
    action_name: str
    handler: Callable[..., Any]
    critical: bool = False
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class _PluginActionDecl:
    name: str
    critical: bool
    timeout_seconds: float


_PLUGIN_ACTION_DECLS: WeakKeyDictionary[Callable[..., Any], _PluginActionDecl] = WeakKeyDictionary()


def plugin_action(
    name: str,
    *,
    critical: bool = False,
    timeout_seconds: float = 30.0,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """声明式插件动作装饰器（通过 WeakKeyDictionary 记录元数据，不使用 setattr）。"""
    clean_name = str(name).strip()
    if not clean_name or ":" in clean_name:
        raise ValueError(f"Invalid plugin action name: {name!r}")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")

    def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        _PLUGIN_ACTION_DECLS[fn] = _PluginActionDecl(
            name=clean_name,
            critical=bool(critical),
            timeout_seconds=float(timeout_seconds),
        )
        return fn

    return _decorator


def get_plugin_action_decl(fn: Callable[..., Any]) -> _PluginActionDecl | None:
    """读取函数上的 ``@plugin_action`` 声明。"""
    if not callable(fn):
        return None
    try:
        return _PLUGIN_ACTION_DECLS.get(fn)
    except TypeError:
        return None


def qualify_plugin_action_name(plugin_id: str, action_name: str) -> str:
    """生成规范化的插件动作命名空间标识 ``plugin:<plugin_id>:<action_name>``。"""
    pid = str(plugin_id).strip()
    act = str(action_name).strip()
    if not pid or ":" in pid:
        raise ValueError(f"Invalid plugin_id: {plugin_id!r}")
    if not act or ":" in act:
        raise ValueError(f"Invalid action_name: {action_name!r}")
    return f"plugin:{pid}:{act}"


class PluginActionRegistry:
    """命名空间隔离的插件动作注册表（禁止跨插件覆写）。"""

    def __init__(self) -> None:
        self._actions: dict[str, PluginActionSpec] = {}
        self._plugin_keys: dict[str, set[str]] = {}

    def register_action(
        self,
        plugin_id: str,
        action_name: str,
        handler: Callable[..., Any],
        *,
        critical: bool = False,
        timeout_seconds: float = 30.0,
    ) -> PluginActionSpec:
        qualified = qualify_plugin_action_name(plugin_id, action_name)
        existing = self._actions.get(qualified)
        if existing is not None:
            raise ValueError(
                f"Plugin action {qualified!r} is already registered by plugin {existing.plugin_id!r}"
            )
        spec = PluginActionSpec(
            qualified_name=qualified,
            plugin_id=plugin_id.strip(),
            action_name=action_name.strip(),
            handler=handler,
            critical=bool(critical),
            timeout_seconds=float(timeout_seconds),
        )
        self._actions[qualified] = spec
        self._plugin_keys.setdefault(spec.plugin_id, set()).add(qualified)
        return spec

    def register_decorated(self, plugin_id: str, target: Any) -> list[PluginActionSpec]:
        """注册显式标记了 ``@plugin_action`` 的函数或类/实例成员（不使用 getattr/hasattr）。"""
        registered: list[PluginActionSpec] = []
        decl = get_plugin_action_decl(target)
        if decl is not None:
            registered.append(
                self.register_action(
                    plugin_id,
                    decl.name,
                    target,
                    critical=decl.critical,
                    timeout_seconds=decl.timeout_seconds,
                )
            )
            return registered

        cls = target if isinstance(target, type) else type(target)
        for member in vars(cls).values():
            member_decl = get_plugin_action_decl(member)
            if member_decl is None:
                continue
            bound_handler = member if isinstance(target, type) else member.__get__(target, cls)
            registered.append(
                self.register_action(
                    plugin_id,
                    member_decl.name,
                    bound_handler,
                    critical=member_decl.critical,
                    timeout_seconds=member_decl.timeout_seconds,
                )
            )
        return registered

    def unregister_plugin(self, plugin_id: str) -> None:
        pid = str(plugin_id).strip()
        keys = self._plugin_keys.pop(pid, set())
        for key in keys:
            spec = self._actions.get(key)
            if spec is not None and spec.plugin_id == pid:
                self._actions.pop(key, None)

    def get(self, plugin_id: str, action_name: str) -> PluginActionSpec | None:
        qualified = qualify_plugin_action_name(plugin_id, action_name)
        return self._actions.get(qualified)

    def resolve(self, qualified_name: str) -> PluginActionSpec | None:
        return self._actions.get(qualified_name)

    def export(self) -> MappingProxyType[str, PluginActionSpec]:
        return MappingProxyType(dict(self._actions))


PLUGIN_ACTION_REGISTRY = PluginActionRegistry()


__all__ = [
    "SERVICE_STUBS",
    "RpcEndpointSpec",
    "RpcModuleRegistry",
    "PluginActionSpec",
    "PluginActionRegistry",
    "PLUGIN_ACTION_REGISTRY",
    "plugin_action",
    "get_plugin_action_decl",
    "qualify_plugin_action_name",
]
