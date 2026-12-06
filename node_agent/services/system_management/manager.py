"""统一系统管理门面，供协议 dispatcher 调用。"""
from __future__ import annotations

import time

from .contracts import ManagementError, ManagementOperation, OperationResult
from .detector import CapabilityProbe
from .firewall import FirewallManager
from .services import ServiceManager


class SystemManagementService:
    def __init__(self, probe: CapabilityProbe | None = None) -> None:
        self.probe = probe or CapabilityProbe()

    async def execute(self, operation: ManagementOperation, *, risk_confirmed: bool = False) -> OperationResult:
        started = time.monotonic()
        report = self.probe.detect()
        backend = report.service_backend if operation.domain == "service" else report.firewall_backend
        try:
            if not backend:
                raise ManagementError("backend_not_detected", "节点未检测到可安全使用的管理后端")
            if operation.domain == "service":
                result = await self._service(ServiceManager(backend), operation)
            else:
                result = await self._firewall(FirewallManager(backend), operation, risk_confirmed=risk_confirmed)
            self.probe.invalidate()
            return OperationResult(operation.request_id, True, operation.operation, report.platform, backend, changes=result, duration_ms=int((time.monotonic() - started) * 1000))
        except ManagementError as exc:
            return OperationResult(operation.request_id, False, operation.operation, report.platform, backend, error_code=exc.code, message=exc.message, raw_error_summary=exc.raw_summary, duration_ms=int((time.monotonic() - started) * 1000))

    async def recover_expired_rollbacks(self) -> tuple[tuple[str, str], ...]:
        """按快照记录的后端恢复，避免依赖当前探测结果。"""
        store_owner = FirewallManager("")
        root = store_owner.rollback_store.root
        outcomes: list[tuple[str, str]] = []
        backends: set[str] = set()
        for _, data in store_owner.rollback_store.entries():
            backend = str(data.get("backend") or "")
            if backend not in {"iptables", "nftables", "windows_defender"}:
                continue
            backends.add(backend)
        for backend in sorted(backends):
            manager = FirewallManager(backend, rollback_root=root)
            outcomes.extend(await manager.resume_rollbacks_after_restart())
        return tuple(outcomes)

    async def _service(self, manager: ServiceManager, operation: ManagementOperation) -> dict[str, object]:
        if operation.operation == "list":
            return {"services": [record.to_data() for record in await manager.list()]}
        service_ids = operation.service_ids or ((operation.resource_id,) if operation.resource_id else ())
        if operation.operation == "detail":
            return {"service": (await manager.detail(service_ids[0])).to_data()}
        if operation.operation == "logs":
            return {"logs": await manager.logs(service_ids[0])}
        records = [await manager.operate(service_id, operation.operation) for service_id in service_ids]
        return {"services": [record.to_data() for record in records]}

    async def _firewall(self, manager: FirewallManager, operation: ManagementOperation, *, risk_confirmed: bool) -> dict[str, object]:
        if operation.operation == "status":
            return {"status": await manager.status()}
        if operation.operation == "list":
            return {"rules": [rule.to_data() for rule in await manager.list_rules()]}
        if operation.operation == "preview":
            return {"preview": manager.preview(operation.preview_operation, operation.rule).to_data()}
        if operation.operation in {"create", "update"}:
            if operation.rule is None:
                raise ManagementError("invalid_parameter", "防火墙写操作缺少规则")
            if operation.operation == "update" and not operation.resource_id:
                raise ManagementError("invalid_parameter", "更新防火墙规则缺少 resource_id")
            preview, confirmation_token = await manager.apply(operation.request_id, operation.operation, operation.rule, risk_confirmed=risk_confirmed, resource_id=operation.resource_id)
            return {"preview": preview.to_data(), "rollback_confirmation_token": confirmation_token}
        if operation.operation == "delete":
            if not operation.resource_id:
                raise ManagementError("invalid_parameter", "删除防火墙规则缺少 resource_id")
            preview, confirmation_token = await manager.delete(
                operation.request_id,
                operation.resource_id,
                risk_confirmed=risk_confirmed,
            )
            return {"deleted_rule_id": operation.resource_id, "preview": preview.to_data(), "rollback_confirmation_token": confirmation_token}
        if operation.operation == "confirm":
            await manager.confirm(operation.request_id, operation.confirm_token)
            return {"rollback_confirmed": True}
        raise ManagementError("unsupported_backend", "当前防火墙操作暂不支持")
