"""显式聚合 13 个领域模块 RPC 注册表并与 proto 安全策略执行双向门禁校验。"""
from __future__ import annotations

from types import MappingProxyType
from typing import Any, Callable

import grpclib.const
import grpclib.server

from node_agent.gen.tenon_proto.method_policy import METHOD_POLICIES
from node_agent.rpc.context import RpcNodeContext
from node_agent.rpc.handlers import (
    command,
    diagnostics,
    docker,
    files,
    lifecycle,
    plugins,
    process,
    remote_desktop,
    service_proxy,
    stdio,
    storage,
    system_management,
    system_operations,
    terminal,
)
from node_agent.rpc.interceptors import (
    BoundedExecutorInterceptor,
    CapturingProtoCodec,
    RateLimitInterceptor,
    SafeFlagGateInterceptor,
    SanitizedAuditLogInterceptor,
    SignatureVerifyInterceptor,
    wrap_endpoint_with_interceptors,
)
from node_agent.rpc.registry import RpcEndpointSpec

_DOMAIN_REGISTRIES = (
    lifecycle.REGISTRY,
    remote_desktop.REGISTRY,
    terminal.REGISTRY,
    command.REGISTRY,
    process.REGISTRY,
    files.REGISTRY,
    docker.REGISTRY,
    stdio.REGISTRY,
    storage.REGISTRY,
    system_operations.REGISTRY,
    system_management.REGISTRY,
    diagnostics.REGISTRY,
    plugins.REGISTRY,
    service_proxy.REGISTRY,
)


def _aggregate_and_verify() -> MappingProxyType[str, RpcEndpointSpec]:
    aggregated: dict[str, RpcEndpointSpec] = {}
    for mod_registry in _DOMAIN_REGISTRIES:
        exported = mod_registry.export()
        for full_method, spec in exported.items():
            if full_method in aggregated:
                existing = aggregated[full_method]
                raise ValueError(
                    f"Duplicate gRPC method registration across domains: {full_method} "
                    f"({existing.domain} vs {spec.domain})"
                )
            aggregated[full_method] = spec

    expected_policies = {
        full_method: policy
        for full_method, policy in METHOD_POLICIES.items()
        if policy.service.startswith("tenon.node.v1.")
    }

    registered_set = set(aggregated.keys())
    expected_set = set(expected_policies.keys())
    missing = sorted(expected_set - registered_set)
    extra = sorted(registered_set - expected_set)
    if missing or extra:
        raise ValueError(
            f"gRPC method contract mismatch: missing={missing}, extra={extra}"
        )

    for full_method, spec in aggregated.items():
        policy = expected_policies[full_method]
        if spec.critical != policy.critical:
            raise ValueError(
                f"Critical flag mismatch on {full_method}: "
                f"registered={spec.critical}, policy={policy.critical}"
            )
        if (spec.safe_flag or "") != policy.safe_flag:
            raise ValueError(
                f"Safe flag mismatch on {full_method}: "
                f"registered={spec.safe_flag!r}, policy={policy.safe_flag!r}"
            )

    return MappingProxyType(aggregated)


_REGISTERED_METHODS: MappingProxyType[str, RpcEndpointSpec] = _aggregate_and_verify()


def get_registered_methods() -> MappingProxyType[str, RpcEndpointSpec]:
    """返回不可变全量节点 RPC 注册表（供契约检查与路由构建使用）。"""
    return _REGISTERED_METHODS


class _MappingService:
    """为 ``grpclib.server.Server`` 暴露 ``__mapping__()``。"""

    def __init__(self, mapping: MappingProxyType[str, grpclib.const.Handler]) -> None:
        self._mapping = dict(mapping)

    def __mapping__(self) -> dict[str, grpclib.const.Handler]:
        return dict(self._mapping)


def build_grpclib_mapping(
    ctx_getter: Callable[[], RpcNodeContext],
    *,
    rate_limiter: RateLimitInterceptor | None = None,
    signature_verifier: SignatureVerifyInterceptor | None = None,
    safe_gate: SafeFlagGateInterceptor | None = None,
    bounded_executor: BoundedExecutorInterceptor | None = None,
    audit_logger: SanitizedAuditLogInterceptor | None = None,
) -> MappingProxyType[str, grpclib.const.Handler]:
    """将全量端点规格包装为带 5 层拦截器的不可变 ``grpclib`` handler 映射。"""
    limiter = rate_limiter or RateLimitInterceptor()
    sig_verify = signature_verifier or SignatureVerifyInterceptor()
    gate = safe_gate or SafeFlagGateInterceptor()
    executor = bounded_executor or BoundedExecutorInterceptor()
    auditor = audit_logger or SanitizedAuditLogInterceptor()

    handlers: dict[str, grpclib.const.Handler] = {}
    for full_method, spec in _REGISTERED_METHODS.items():
        wrapped_fn = wrap_endpoint_with_interceptors(
            spec,
            ctx_getter,
            rate_limiter=limiter,
            signature_verifier=sig_verify,
            safe_gate=gate,
            bounded_executor=executor,
            audit_logger=auditor,
        )
        handlers[full_method] = grpclib.const.Handler(
            wrapped_fn,
            spec.cardinality,
            spec.request_type,
            spec.response_type,
        )
    return MappingProxyType(handlers)


def build_grpc_server(
    ctx_getter: Callable[[], RpcNodeContext],
    *,
    rate_limiter: RateLimitInterceptor | None = None,
    signature_verifier: SignatureVerifyInterceptor | None = None,
    safe_gate: SafeFlagGateInterceptor | None = None,
    bounded_executor: BoundedExecutorInterceptor | None = None,
    audit_logger: SanitizedAuditLogInterceptor | None = None,
) -> grpclib.server.Server:
    """构建带 5 层拦截器与原始 wire bytes 捕获 codec 的 ``grpclib.server.Server``。"""
    mapping = build_grpclib_mapping(
        ctx_getter,
        rate_limiter=rate_limiter,
        signature_verifier=signature_verifier,
        safe_gate=safe_gate,
        bounded_executor=bounded_executor,
        audit_logger=audit_logger,
    )
    return grpclib.server.Server(
        [_MappingService(mapping)],
        codec=CapturingProtoCodec(),
    )


__all__ = [
    "get_registered_methods",
    "build_grpclib_mapping",
    "build_grpc_server",
]
