"""节点侧系统用户管理（受管用户注册表 + 临时用户 + 配额）。

该包是 Node Agent 唯一允许调用 ``useradd`` / ``usermod`` / ``userdel`` 的
边界。调用方只能传递 ``contracts`` 中的冻结 DTO；所有参数在执行前经过
``guards`` 的白名单校验，命令一律以固定 argv 列表执行（无 shell）。

两层入口：

* **管理面**（Panel，``node:system_user_*``）：``SystemUserService`` 的
  create / update / delete / cleanup 与只读枚举；
* **插件面**（Runtime Port，``runtime.user.managed``）：仅限本 owner 名下、
  带 ``temp:*`` 标签的临时用户。
"""
from .contracts import (
    SystemUserError,
    SystemUserRecord,
    UserCleanupSpec,
    UserCreateSpec,
    UserDeleteSpec,
    UserManageRequest,
    UserManageResult,
    UserQuery,
    UserQueryResult,
    UserUpdateSpec,
)
from .gc import GcReport, UserGarbageCollector
from .guards import GuardPolicy
from .quota import ProjectQuotaManager, QuotaCapability, QuotaDecision
from .service import ServiceConfig, SystemUserService

__all__ = [
    "GcReport",
    "GuardPolicy",
    "ProjectQuotaManager",
    "QuotaCapability",
    "QuotaDecision",
    "ServiceConfig",
    "SystemUserError",
    "SystemUserRecord",
    "SystemUserService",
    "UserCleanupSpec",
    "UserCreateSpec",
    "UserDeleteSpec",
    "UserGarbageCollector",
    "UserManageRequest",
    "UserManageResult",
    "UserQuery",
    "UserQueryResult",
    "UserUpdateSpec",
]
