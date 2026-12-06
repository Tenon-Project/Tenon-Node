"""``node:system_user_query`` / ``node:system_user_manage`` 的协议处理。

仅做三件事：解析冻结 DTO、调用 ``SystemUserService``、把结果包成回执
action。业务规则全部在 service/guards 里，本模块不含判断逻辑。
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from utils.logger import logger

from .contracts import (
    SystemUserError,
    UserManageRequest,
    UserManageResult,
    UserQuery,
    UserQueryResult,
)
from .service import ServiceConfig, SystemUserService


def _service_from_config(config_getter: Callable[[], dict[str, object]] | None) -> SystemUserService:
    """按当前配置构建服务实例（每次调用取最新配置，支持热更新）。"""
    raw: dict[str, object] = {}
    if config_getter is not None:
        try:
            config = config_getter() or {}
        except Exception:  # noqa: BLE001 - 配置不可读时退回默认
            config = {}
        if isinstance(config, dict):
            section = config.get("user_management")
            raw = section if isinstance(section, dict) else {}
    data_root = None
    if config_getter is not None:
        try:
            config = config_getter() or {}
            runtime = config.get("plugin_runtime") if isinstance(config, dict) else None
            if isinstance(runtime, dict) and runtime.get("data_root"):
                data_root = runtime.get("data_root")
        except Exception:  # noqa: BLE001
            data_root = None

    return SystemUserService(
        config=ServiceConfig.from_config(raw),
        data_root=Path(str(data_root)) if data_root else None,
    )


def handle_query(
    payload: object,
    *,
    config_getter: Callable[[], dict[str, object]] | None = None,
) -> UserQueryResult:
    """处理只读查询请求。"""
    try:
        query = UserQuery.from_data(payload)
    except SystemUserError as exc:
        request_id = ""
        if isinstance(payload, dict):
            request_id = str(payload.get("request_id") or "")
        logger.warning(f"拒绝非法系统用户查询请求: {exc.message}")
        return UserQueryResult(
            request_id=request_id,
            ok=False,
            error_code=exc.code,
            message=exc.message,
        )
    try:
        return _service_from_config(config_getter).list_users(query)
    except SystemUserError as exc:
        return UserQueryResult(
            request_id=query.request_id,
            ok=False,
            error_code=exc.code,
            message=exc.message,
        )
    except Exception as exc:  # noqa: BLE001 - 查询失败必须回执而不是静默
        logger.error(f"系统用户查询失败: {exc}")
        return UserQueryResult(
            request_id=query.request_id,
            ok=False,
            error_code="operation_failed",
            message="系统用户查询失败",
        )


def handle_manage(
    payload: object,
    *,
    config_getter: Callable[[], dict[str, object]] | None = None,
) -> UserManageResult:
    """处理写操作请求（create / update / delete / cleanup）。"""
    try:
        request = UserManageRequest.from_data(payload)
    except SystemUserError as exc:
        request_id = ""
        operation = ""
        if isinstance(payload, dict):
            request_id = str(payload.get("request_id") or "")
            operation = str(payload.get("operation") or "")
        logger.warning(f"拒绝非法系统用户管理请求: {exc.message}")
        return UserManageResult(
            request_id=request_id,
            ok=False,
            operation=operation,
            error_code=exc.code,
            message=exc.message,
        )
    service = _service_from_config(config_getter)
    try:
        if request.create is not None:
            return service.create_user(request.request_id, request.create)
        if request.update is not None:
            return service.update_user(request.request_id, request.update)
        if request.delete is not None:
            return service.delete_user(request.request_id, request.delete)
        assert request.cleanup is not None
        return service.cleanup_users(
            request.request_id,
            request.cleanup.usernames,
            force=request.cleanup.force,
        )
    except SystemUserError as exc:
        return UserManageResult(
            request_id=request.request_id,
            ok=False,
            operation=request.operation,
            error_code=exc.code,
            message=exc.message,
        )
    except Exception as exc:  # noqa: BLE001 - 任何异常都要有回执，否则 Panel 只能等超时
        logger.error(f"系统用户管理操作失败 operation={request.operation}: {exc}")
        return UserManageResult(
            request_id=request.request_id,
            ok=False,
            operation=request.operation,
            error_code="operation_failed",
            message="系统用户管理操作失败",
        )


__all__ = ["handle_manage", "handle_query"]
