"""Tenon Node Agent gRPC 服务端基础设施、5 层拦截器链与反向 mTLS 隧道。"""
from __future__ import annotations

from node_agent.rpc.bootstrap import (
    build_grpc_server,
    build_grpclib_mapping,
    get_registered_methods,
)
from node_agent.rpc.context import (
    BoundedExecutorManager,
    GrpcOutboundBridge,
    RequestCaptureBridge,
    RpcNodeContext,
    get_rpc_context,
)
from node_agent.rpc.registry import (
    PLUGIN_ACTION_REGISTRY,
    PluginActionRegistry,
    PluginActionSpec,
    RpcEndpointSpec,
    RpcModuleRegistry,
    plugin_action,
    qualify_plugin_action_name,
)

__all__ = [
    "BoundedExecutorManager",
    "GrpcOutboundBridge",
    "PLUGIN_ACTION_REGISTRY",
    "PluginActionRegistry",
    "PluginActionSpec",
    "RequestCaptureBridge",
    "RpcEndpointSpec",
    "RpcModuleRegistry",
    "RpcNodeContext",
    "build_grpc_server",
    "build_grpclib_mapping",
    "get_registered_methods",
    "get_rpc_context",
    "plugin_action",
    "qualify_plugin_action_name",
]
