import os
import sys
import json
import re
import ast
import asyncio
import inspect
import shutil
import builtins
import time
import types
from collections import deque
from contextvars import ContextVar
from datetime import datetime, timezone as datetime_timezone
from pathlib import Path
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from node_agent.plugins.bundle_installer import NodePluginBundleInstaller, NodePluginInstallResult
from node_agent.plugins.process_runtime import (
    IsolatedNodePluginProxy,
    PluginWorkerPolicy,
    PluginWorkerSupervisor,
)
from node_agent.plugins.bundle_trust import verify_installed_bundle
from node_agent.protocol.parsers import PluginSyncPayload
from utils.logger import logger


BLOCKED_MODULES_BASE = {
    'os', 'shutil',
    'sys', 'builtins', 'io', 'pathlib',
    'utils.plugin_manager', 'node_agent', 'plugins',
    'subprocess', 'multiprocessing', 'ctypes',
    'xmlrpc', 'pickle', 'shelve', 'marshal', 'code', 'codeop',
    'dis', 'inspect', 'pdb', 'profile', 'cProfile', 'trace',
    'webbrowser', 'cgi', 'cgitb', 'wsgiref',
    'poplib', 'zipimport', 'runpy', 'site',
    'atexit', 'faulthandler', 'gc', 'sysconfig',
    'importlib', 'pkgutil',
    'http.server', 'socketserver',
    'distutils', 'setuptools', 'pip', 'wheel', 'ensurepip', 'venv', 'zipapp',
    'test', 'doctest', 'pydoc', 'compileall', 'py_compile', 'modulefinder',
    'smtpd', 'curses', 'tty', 'termios', 'pty', 'fcntl', 'pipes',
    'tkinter', 'turtle', 'idlelib', 'turtledemo',
    'aifc', 'sunau', 'chunk', 'imghdr', 'sndhdr', 'ossaudiodev', 'audioop',
    'readline', 'rlcompleter',
    'macpath', 'os2emxpath', 'riscospath', 'riscosenviron',
    'posix',
}

BLOCKED_MODULES_NETWORK = {
    'socket', 'ftplib', 'smtplib', 'telnetlib', 'imaplib',
}

ALLOWED_PLUGIN_IMPORT_ROOTS = frozenset({
    '__future__',
    'base64',
    'binascii',
    'bisect',
    'collections',
    'dataclasses',
    'datetime',
    'decimal',
    'enum',
    'fractions',
    'hashlib',
    'heapq',
    'hmac',
    'itertools',
    'json',
    'math',
    'random',
    're',
    'shlex',
    'statistics',
    'time',
    'typing',
    'uuid',
})
FORBIDDEN_PLUGIN_NAMES = frozenset({
    '__builtins__',
    'breakpoint',
    'compile',
    'delattr',
    'dir',
    'eval',
    'exec',
    'getattr',
    'globals',
    'help',
    'input',
    'locals',
    'open',
    'setattr',
    'vars',
})
FORBIDDEN_PLUGIN_ATTRIBUTES = frozenset({
    'execute_cluster_command',
    'execute_command',
    'get_data_dir',
    'get_network_info',
    'get_node_base_info',
    'get_node_telemetry',
    'get_process_list',
    'get_safe_config',
    'get_system_info',
    'http_get',
    'http_post',
    'kill_process',
    'read_file',
    'read_path',
    'send_notification',
    'subscribe_event',
    'write_file',
    'write_path',
})
FORBIDDEN_PLUGIN_TEXT_TOKENS = frozenset({
    '__base__',
    '__bases__',
    '__builtins__',
    '__class__',
    '__code__',
    '__func__',
    '__getattribute__',
    '__globals__',
    '__mro__',
    '__subclasses__',
})

BLOCKED_OS_FUNCTIONS = {
    'system', 'popen', 'execv', 'execve', 'spawnv', 'spawnve',
    'fork', 'forkpty', 'wait', 'waitpid', 'wait3', 'wait4',
    'kill', 'killpg', 'nice', 'setuid', 'setgid', 'setreuid',
    'setregid', 'setsid', 'setpgid', 'setpgrp',
    'remove', 'rmdir', 'rename', 'unlink',
}

VALID_PERMISSIONS = {
    'event.subscribe', 'event.publish',
    'node.action', 'node.action.critical',
    'file.read', 'file.write',
    'process.info',
    'system.info',
    'notification.send',
    'command.execute', 'command.read',
    'drift.read', 'drift.write',
    'runtime.workspace', 'runtime.process', 'runtime.artifact.download', 'runtime.artifact.upload',
    'runtime.device.read', 'runtime.device.access', 'runtime.service', 'runtime.system.power',
    'runtime.user.managed', 'runtime.docker.logs', 'runtime.docker.artifacts', 'runtime.artifact.guarded_input',
}

PERMISSION_RISKS = {
    'low': ['event.subscribe', 'event.publish', 'system.info', 'process.info', 'file.read',
            'command.read', 'drift.read', 'runtime.device.read'],
    'medium': ['node.action', 'file.write',
               'notification.send'],
    'high': ['node.action.critical', 'command.execute', 'drift.write',
             'runtime.device.access', 'runtime.service', 'runtime.system.power',
             'runtime.user.managed'],
    'critical': ['runtime.docker.logs', 'runtime.docker.artifacts', 'runtime.artifact.guarded_input'],
}

PLUGIN_NAME_RE = re.compile(r'^[A-Za-z0-9_.-]{1,64}$')
ACTION_NAME_RE = re.compile(r'^[A-Za-z0-9_.-]{1,64}$')
NODE_PLUGIN_ACTION_TIMEOUT_SECONDS = 30

_plugin_context: ContextVar = ContextVar('plugin_context', default=None)


def _safe_config(config) -> dict:
    if not config:
        return {}
    try:
        cfg = config()
    except Exception:
        return {}
    return (cfg or {}).get('safe') or {}


def _safe_flag(config, key: str, default: bool = False) -> bool:
    return bool(_safe_config(config).get(key, default))


def _storage_write_gate(config_getter):
    """构造数据目录切换闸门回调。

    ``config_getter`` 与传给 ``NodePluginRuntimePort`` 的是**同一个 getter**
    （不是 dict）——传 dict 会让 ``_resolve_data_root`` 走进 except 分支，
    静默退回默认根，闸门盯错目录，切根期间形同不存在。

    返回 ``None`` 表示当前配置无法定位数据根（此时不启用闸门，而不是
    让每次写入都失败）。
    """
    try:
        from node_agent.plugins.runtime_port import _resolve_data_root
        from node_agent.services.system_storage.switch_gate import (
            StorageSwitchBusy,
            refuse_when_switching,
        )
    except ImportError:
        return None
    if not callable(config_getter):
        return None
    # 每次写入时重新解析 data_root：闸门回调在插件加载期构造，但切根会改变
    # data_root。构造期算一次会把回调永久绑到旧路径，切根后闸门就盯错目录。
    #
    # 同时检查**上一个根**：切根顺序是"复制 → 写配置 → 重载运行时"，写配置
    # 后闸门若只盯新根，旧根仍在被复制/切换却没有保护。config.toml 里记的
    # ``data_root_previous`` 让闸门在整个窗口内同时覆盖两侧。
    def _candidate_roots() -> tuple[Path, ...]:
        roots: list[Path] = []
        try:
            roots.append(_resolve_data_root(config_getter))
        except Exception:  # noqa: BLE001 - 配置不可读时不启用闸门
            return ()
        try:
            config = config_getter() or {}
        except Exception:  # noqa: BLE001
            config = {}
        runtime = config.get("plugin_runtime") if isinstance(config, dict) else None
        previous = ""
        if isinstance(runtime, dict):
            previous = str(runtime.get("data_root_previous") or "").strip()
        if previous:
            previous_path = Path(previous)
            if previous_path.is_absolute():
                roots.append(previous_path)
        return tuple(roots)

    def _gate() -> None:
        from utils.security import SecurityError

        roots = _candidate_roots()
        if not roots:
            return
        for root in roots:
            try:
                refuse_when_switching(root)
            except StorageSwitchBusy as exc:
                raise SecurityError(str(exc)) from exc

    return _gate


def _register_runtime_for_data_root(runtime_port: object) -> None:
    """把新建的插件运行时登记到所有活跃的存储动作实例。

    切根后 ``_reload_runtime_roots`` 依赖这张表逐个刷新实例根目录；表为空时
    重载是空操作，结果是"面板显示已切根、插件继续写旧根"。登记失败不能让
    插件加载失败（那会让节点无法启动），但要留下明确日志。
    """
    try:
        from node_agent.services.system_storage.actions import (
            register_runtime_everywhere,
        )
    except ImportError:
        return
    if register_runtime_everywhere(runtime_port) == 0:
        from utils.logger import logger as _logger

        _logger.debug("当前进程还没有存储动作实例，跳过运行时登记")


def _unregister_runtime_for_data_root(runtime_port: object) -> None:
    """把运行时从所有活跃存储动作实例注销（插件卸载时调用）。"""
    try:
        from node_agent.services.system_storage.actions import (
            unregister_runtime_everywhere,
        )
    except ImportError:
        return
    unregister_runtime_everywhere(runtime_port)


def _plugin_runtime_limit(
    config: Callable[[], dict[str, object]] | None,
    key: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    """读取由节点管理员控制的插件运行时整数配额。"""
    try:
        raw_config = config() if config else {}
    except Exception:
        raw_config = {}
    runtime = raw_config.get("plugin_runtime") if isinstance(raw_config, dict) else None
    raw_value = runtime.get(key, default) if isinstance(runtime, dict) else default
    if isinstance(raw_value, bool):
        return default
    try:
        value = int(raw_value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


def _loadavg_values(psutil_module) -> list:
    try:
        return [round(x, 2) for x in psutil_module.getloadavg()]
    except (AttributeError, OSError, NotImplementedError):
        return [0, 0, 0]


def _validate_plugin_name(value: str, field: str = 'plugin') -> str:
    value = str(value or '')
    if not PLUGIN_NAME_RE.match(value) or value in {'.', '..'} or '..' in value:
        raise ValueError(f"非法节点插件{field}: {value}")
    return value


def _validate_action_name(value: str) -> str:
    value = str(value or '')
    if not ACTION_NAME_RE.match(value) or value in {'.', '..'} or '..' in value:
        raise ValueError(f"非法节点插件动作名: {value}")
    return value


def _is_relative_to(path: Path, base: Path) -> bool:
    path = path.resolve()
    base = base.resolve()
    return path == base or base in path.parents


def get_blocked_modules_for_permissions(permissions: list) -> set:
    """返回兼容性黑名单；运行时同时执行更严格的导入白名单。"""
    blocked = set(BLOCKED_MODULES_BASE)
    blocked.update(BLOCKED_MODULES_NETWORK)
    return blocked


def _plugin_import_allowed(name: object) -> bool:
    """只允许无宿主副作用的标准库和 NodePluginBase 门面。"""
    module_name = str(name or '').strip()
    if module_name == 'utils.plugin_manager':
        return True
    root_module = module_name.split('.')[0]
    return root_module in ALLOWED_PLUGIN_IMPORT_ROOTS


class _NodePluginImportFinder:
    def __init__(self):
        self._base_blocked = set(BLOCKED_MODULES_BASE)

    def find_spec(self, fullname, path, target=None):
        ctx = _plugin_context.get()
        if ctx is None:
            return None

        root_module = fullname.split('.')[0]
        permissions = ctx.get('permissions', [])
        plugin_id = ctx.get('plugin_id', 'unknown')
        del root_module, permissions
        if not _plugin_import_allowed(fullname):
            logger.warning(f"节点插件 {plugin_id} 尝试导入未授权模块: {fullname}")
            raise ImportError(f"插件无权导入模块: {fullname}")

        return None


_node_plugin_import_guard = _NodePluginImportFinder()
_guard_installed = False
_original_open = builtins.open
_original_import = builtins.__import__
_open_guard_installed = False
_import_builtin_guard_installed = False


def install_import_guard():
    global _guard_installed
    if not _guard_installed:
        if _node_plugin_import_guard not in sys.meta_path:
            sys.meta_path.insert(0, _node_plugin_import_guard)
        _guard_installed = True


def uninstall_import_guard():
    global _guard_installed
    if _plugin_context.get() is not None:
        raise PermissionError("插件上下文中不允许卸载 import guard")
    if _guard_installed:
        if _node_plugin_import_guard in sys.meta_path:
            sys.meta_path.remove(_node_plugin_import_guard)
        _guard_installed = False


def _guarded_open(file, mode='r', *args, **kwargs):
    ctx = _plugin_context.get()
    if ctx is None:
        return _original_open(file, mode, *args, **kwargs)
    plugin_id = ctx.get('plugin_id', 'unknown')
    permissions = ctx.get('permissions') or []
    target = Path(str(file or '')).expanduser().resolve()
    plugin_data_dir = Path.cwd().joinpath('plugins', plugin_id, 'data').resolve()
    write_mode = any(flag in str(mode) for flag in ('w', 'a', 'x', '+'))
    allowed = False
    required = 'file.write' if write_mode else 'file.read'
    if required in permissions and _is_relative_to(target, plugin_data_dir):
        allowed = True
    for permission in permissions:
        if permission == 'file.path':
            allowed = True
            break
        if permission.startswith('file.path:') and _is_relative_to(target, Path(permission[len('file.path:'):]).expanduser().resolve()):
            allowed = True
            break
    if not allowed:
        raise PermissionError(f"节点插件 {plugin_id} 无权直接访问文件: {file}")
    return _original_open(file, mode, *args, **kwargs)


def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
    ctx = _plugin_context.get()
    if ctx is None:
        return _original_import(name, globals, locals, fromlist, level)
    caller_name = str(globals.get('__name__') or '') if isinstance(globals, dict) else ''
    if not caller_name.startswith('isolated_node_plugin_'):
        return _original_import(name, globals, locals, fromlist, level)
    name_text = str(name or '')
    root_module = name_text.split('.')[0]
    permissions = ctx.get('permissions', [])
    plugin_id = ctx.get('plugin_id', 'unknown')
    if name_text == 'utils.plugin_manager':
        allowed = {'NodePluginBase'}
        requested = {str(item) for item in (fromlist or ())}
        if requested and requested <= allowed:
            return _safe_plugin_manager_facade()
    if name_text == 'utils' and fromlist and any(str(item) == 'plugin_manager' for item in fromlist):
        raise ImportError("插件无权导入模块: utils.plugin_manager")
    del root_module, permissions
    if not _plugin_import_allowed(name_text):
        logger.warning(f"节点插件 {plugin_id} 尝试导入未授权模块: {name}")
        raise ImportError(f"插件无权导入模块: {name}")
    return _original_import(name, globals, locals, fromlist, level)


def install_builtin_guards():
    global _open_guard_installed, _import_builtin_guard_installed
    if not _open_guard_installed:
        builtins.open = _guarded_open
        _open_guard_installed = True
    if not _import_builtin_guard_installed:
        builtins.__import__ = _guarded_import
        _import_builtin_guard_installed = True


def uninstall_builtin_guards():
    global _open_guard_installed, _import_builtin_guard_installed
    if _plugin_context.get() is not None:
        raise PermissionError("插件上下文中不允许卸载 builtin guards")
    if _open_guard_installed:
        builtins.open = _original_open
        _open_guard_installed = False
    if _import_builtin_guard_installed:
        builtins.__import__ = _original_import
        _import_builtin_guard_installed = False


def enter_plugin_context(plugin_id: str, permissions: list = None):
    _plugin_context.set({'plugin_id': plugin_id, 'permissions': permissions or []})


def exit_plugin_context():
    if _plugin_context.get() is not None and builtins.__import__ is not _guarded_import:
        builtins.__import__ = _guarded_import
    if _plugin_context.get() is not None and builtins.open is not _guarded_open:
        builtins.open = _guarded_open
    _plugin_context.set(None)


class NodePluginSandbox:
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    @classmethod
    def reset(cls):
        uninstall_import_guard()
        uninstall_builtin_guards()
        cls._instance = None

    def activate(self):
        install_import_guard()

    def deactivate(self):
        uninstall_import_guard()

    def activate_runtime(self):
        install_builtin_guards()

    def deactivate_runtime(self):
        uninstall_builtin_guards()

    def validate_plugin_source(
        self,
        source: str,
        *,
        label: str,
        permissions: list | None = None,
    ) -> list[str]:
        """静态拒绝未授权导入、动态代码和双下划线反射。"""
        del permissions
        warnings: list[str] = []

        try:
            tree = ast.parse(source)
        except SyntaxError as e:
            return [f"{label}: 语法错误: {e}"]

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if not _plugin_import_allowed(alias.name):
                        warnings.append(f"{label}: 导入未授权模块: {alias.name}")
            if isinstance(node, ast.ImportFrom):
                if node.module:
                    if node.module == 'utils.plugin_manager':
                        imported = {str(alias.name) for alias in node.names}
                        if imported != {'NodePluginBase'}:
                            warnings.append(f"{label}: 只能从 utils.plugin_manager 导入 NodePluginBase")
                    elif not _plugin_import_allowed(node.module):
                        warnings.append(f"{label}: 从未授权模块导入: {node.module}")
            if isinstance(node, ast.Attribute) and (
                node.attr.startswith('__')
                or node.attr in FORBIDDEN_PLUGIN_ATTRIBUTES
                or (
                    node.attr.startswith('_')
                    and not (isinstance(node.value, ast.Name) and node.value.id == 'self')
                )
            ):
                warnings.append(f"{label}: 禁止访问宿主直连或反射属性: {node.attr}")
            if isinstance(node, ast.Name) and (
                node.id in FORBIDDEN_PLUGIN_NAMES or node.id.startswith('__')
            ):
                warnings.append(f"{label}: 禁止使用动态或反射名称: {node.id}")
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.name.startswith('__'):
                    warnings.append(f"{label}: 禁止声明双下划线成员: {node.name}")
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if any(token in node.value for token in FORBIDDEN_PLUGIN_TEXT_TOKENS):
                    warnings.append(f"{label}: 字符串包含禁止的反射标识")

        return list(dict.fromkeys(warnings))

    def validate_plugin_code(self, handler_path: str, permissions: list = None) -> list[str]:
        """读取处理器文件并委托统一源码检查。"""
        if not os.path.isfile(handler_path):
            return []
        with open(handler_path, 'r', encoding='utf-8') as handler_stream:
            source = handler_stream.read()
        return self.validate_plugin_source(
            source,
            label=handler_path,
            permissions=permissions,
        )

    @staticmethod
    def execution_globals(plugin_id: str) -> dict[str, object]:
        """构建不含文件、反射和动态代码能力的插件全局环境。"""
        allowed_builtin_names = (
            '__build_class__',
            'abs', 'all', 'any', 'bool', 'bytes', 'bytearray',
            'classmethod', 'dict', 'enumerate', 'filter', 'float', 'format',
            'frozenset', 'hash', 'hex', 'int', 'isinstance', 'issubclass',
            'iter', 'len', 'list', 'map', 'max', 'min', 'next', 'object',
            'oct', 'ord', 'pow', 'print', 'property', 'range', 'repr',
            'reversed', 'round', 'set', 'slice', 'sorted', 'staticmethod',
            'str', 'sum', 'super', 'tuple', 'zip',
            'ArithmeticError', 'AssertionError', 'AttributeError', 'EOFError',
            'Exception', 'FileNotFoundError', 'IndexError', 'KeyError',
            'LookupError', 'NotImplementedError', 'OSError', 'OverflowError',
            'PermissionError', 'RuntimeError', 'StopIteration', 'TimeoutError',
            'TypeError', 'ValueError', 'ZeroDivisionError',
        )
        safe_builtins = {
            name: getattr(builtins, name)
            for name in allowed_builtin_names
        }
        safe_builtins['__import__'] = _guarded_import
        return {
            '__builtins__': safe_builtins,
            '__name__': f'isolated_node_plugin_{plugin_id.replace("-", "_")}',
            '__package__': '',
        }


_node_sandbox = NodePluginSandbox()


HOOK_ACTION_MAP = {
    'on_connected': 'plugin_internal:connected',
    'on_disconnected': 'plugin_internal:disconnected',
}


class NodePluginBase:
    plugin_id: str = ''
    plugin_name: str = ''
    version: str = '1.0.0'
    permissions: list = []

    _ws = None
    _config = None
    _sandbox_disabled = False
    _event_handlers = None
    _runtime = None

    def __init__(self):
        self._event_handlers = {}

    @property
    def sandbox_disabled(self) -> bool:
        return bool(self._sandbox_disabled)

    @property
    def declared_permissions(self) -> list:
        return list(self.permissions)

    def set_ws(self, ws):
        self._ws = ws

    def set_config(self, config):
        self._config = config

    def set_runtime(self, runtime: object) -> None:
        """绑定宿主提供的通用插件运行时 Port。"""
        self._runtime = runtime

    @property
    def runtime(self) -> object:
        """返回当前插件的通用运行时 Port。"""
        if self._runtime is None:
            raise RuntimeError(f"节点插件 {self.plugin_id} 尚未绑定运行时 Port")
        return self._runtime

    # ===== 生命周期 Hook =====

    def on_load(self):
        """插件加载时调用 — 初始化资源"""

    def on_unload(self):
        """插件卸载时调用 — 清理资源"""

    def on_connected(self):
        """节点连接到服务器时调用"""

    def on_disconnected(self):
        """节点断开连接时调用"""

    async def on_action(self, action: str, payload: dict):
        """收到服务器动作时调用 — 默认分派到 on_action_xxx 方法"""

    async def on_periodic(self):
        """定时任务 Hook（如果配置了定时器）"""

    # ===== 通信方法 =====

    async def send_to_server(self, action: str, data: dict):
        """向服务器发送数据，action 自动添加 plugin:{id}: 前缀"""
        action_name = str(action or '').strip()
        if not ACTION_NAME_RE.fullmatch(action_name) or action_name in {'.', '..'} or '..' in action_name:
            raise ValueError(f"节点插件 {self.plugin_id} 回传 action 非法: {action}")
        if not isinstance(data, dict):
            raise TypeError("节点插件回传 data 必须是对象")
        full_action = f'plugin:{self.plugin_id}:{action_name}'
        if self._ws:
            await self._ws.websocket_send_json({
                'action': full_action,
                'data': data,
            })

    # ===== 安全配置访问 =====

    def get_safe_config(self) -> dict:
        """获取安全配置（不含 client_token 等敏感信息）"""
        if not self._config:
            return {}
        cfg = self._config()
        server_cfg = cfg.get('server', {})
        return {
            'server_host': server_cfg.get('server_host', ''),
            'server_port': server_cfg.get('server_port', ''),
            'client_name': server_cfg.get('client_name', ''),
            'enable_SSL': server_cfg.get('enable_SSL', False),
        }

    # ===== 权限检查 =====

    def has_permission(self, permission: str) -> bool:
        if '*' in self.permissions:
            return True
        if permission in self.permissions:
            return True
        for p in self.permissions:
            if p.endswith('.*') and permission.startswith(p[:-1]):
                return True
        return False

    def _require_permission(self, permission: str):
        if not self.has_permission(permission) and not self._sandbox_disabled:
            raise PermissionError(f"节点插件 {self.plugin_id} 缺少权限: {permission}")

    # ===== 便利方法：系统信息 =====

    def get_system_info(self) -> dict:
        """获取系统信息（需要 system.info 权限）"""
        self._require_permission('system.info')
        import platform
        return {
            'system': platform.system(),
            'release': platform.release(),
            'version': platform.version(),
            'machine': platform.machine(),
            'processor': platform.processor(),
            'node': platform.node(),
            'python_version': platform.python_version(),
        }

    # ===== 便利方法：进程管理 =====

    def get_process_list(self) -> list:
        """获取进程列表（需要 process.info 权限）"""
        self._require_permission('process.info')
        import psutil
        processes = []
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent']):
            try:
                processes.append(proc.info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return processes

    def kill_process(self, pid: int) -> bool:
        """终止进程（需要 process.kill 权限）"""
        self._require_permission('process.kill')
        import psutil
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            return True
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False

    # ===== 便利方法：文件操作 =====

    def get_data_dir(self) -> str:
        """获取插件数据目录"""
        plugin_id = _validate_plugin_name(self.plugin_id, 'ID')
        data_dir = Path.cwd().joinpath('plugins', plugin_id, 'data').resolve()
        plugins_dir = Path.cwd().joinpath('plugins').resolve()
        if not _is_relative_to(data_dir, plugins_dir):
            raise PermissionError(f"非法插件数据目录: {self.plugin_id}")
        data_dir.mkdir(parents=True, exist_ok=True)
        return str(data_dir)

    def read_file(self, filename: str, mode: str = 'r'):
        """读取插件数据目录中的文件（需要 file.read 权限）"""
        self._require_permission('file.read')
        data_dir = Path(self.get_data_dir()).resolve()
        filepath = data_dir.joinpath(str(filename or '')).resolve()
        if not _is_relative_to(filepath, data_dir):
            raise PermissionError(f"无权访问插件数据目录之外的文件: {filename}")
        with open(filepath, mode) as f:
            return f.read()

    def write_file(self, filename: str, content, mode: str = 'w'):
        """写入插件数据目录中的文件（需要 file.write 权限）"""
        self._require_permission('file.write')
        data_dir = Path(self.get_data_dir()).resolve()
        filepath = data_dir.joinpath(str(filename or '')).resolve()
        if not _is_relative_to(filepath, data_dir):
            raise PermissionError(f"无权访问插件数据目录之外的文件: {filename}")
        filepath.parent.mkdir(parents=True, exist_ok=True)
        with open(filepath, mode) as f:
            f.write(content)

    def read_path(self, filepath: str):
        """读取指定路径文件（需要 file.path 权限）"""
        self._require_file_path_permission(filepath)
        with open(filepath, 'r') as f:
            return f.read()

    def write_path(self, filepath: str, content, mode: str = 'w'):
        """写入指定路径文件（需要 file.path 权限）"""
        self._require_file_path_permission(filepath)
        with open(filepath, mode) as f:
            f.write(content)

    def _require_file_path_permission(self, filepath: str):
        allowed = False
        target = Path(str(filepath or '')).expanduser().resolve()
        for p in self.permissions:
            if p == 'file.path' or p.startswith('file.path:'):
                if p == 'file.path':
                    allowed = True
                    break
                declared = p[len('file.path:'):]
                if _is_relative_to(target, Path(declared).expanduser().resolve()):
                    allowed = True
                    break
        if not allowed and not self._sandbox_disabled:
            raise PermissionError(f"节点插件 {self.plugin_id} 无权访问路径: {filepath}")

    # ===== 便利方法：网络请求 =====

    @staticmethod
    def _require_http_url(url: str) -> None:
        """拒绝非 http/https URL，防止插件用 file:// 读取宿主文件。"""
        from urllib.parse import urlparse

        parsed = urlparse(str(url or ''))
        if parsed.scheme not in ('http', 'https') or not parsed.netloc:
            raise PermissionError('插件网络请求仅允许 http/https URL')

    def http_get(self, url: str, **kwargs):
        """发起 HTTP GET 请求（需要 network.access 权限）"""
        self._require_permission('network.access')
        self._require_http_url(url)
        import urllib.request
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, **kwargs) as resp:
            return resp.read().decode('utf-8')

    def http_post(self, url: str, data: dict = None, json: dict = None):
        """发起 HTTP POST 请求（需要 network.access 权限）"""
        self._require_permission('network.access')
        self._require_http_url(url)
        import urllib.request
        import json as json_module
        body = None
        if json:
            body = json_module.dumps(json).encode('utf-8')
            headers = {'Content-Type': 'application/json'}
        elif data:
            import urllib.parse
            body = urllib.parse.urlencode(data).encode('utf-8')
            headers = {}
        else:
            body = b''
            headers = {}
        req = urllib.request.Request(url, data=body, headers=headers, method='POST')
        with urllib.request.urlopen(req) as resp:
            return resp.read().decode('utf-8')

    # ===== 便利方法：命令执行 =====

    def execute_command(self, command: str, timeout: int = 30) -> dict:
        """拒绝旧式宿主命令执行；插件必须使用受控 Runtime Port。

        该兼容方法保留用于给旧插件返回明确错误，不再存在关闭沙箱的路径。
        """
        del command, timeout
        raise PermissionError("节点插件不得直接执行宿主命令，请使用声明式 Runtime Port")

    # ===== 便利方法：节点遥测 =====

    def get_node_telemetry(self) -> dict:
        """获取节点当前遥测数据（需要 system.info 权限）

        Returns: CPU、内存、磁盘、负载等实时数据
        """
        self._require_permission('system.info')
        import psutil
        try:
            cpu_percent = psutil.cpu_percent(interval=0.1)
            memory = psutil.virtual_memory()
            swap = psutil.swap_memory()
            loadavg = _loadavg_values(psutil)
            disk = psutil.disk_usage('/')
            return {
                'cpu_percent': cpu_percent,
                'memory': {
                    'total': memory.total,
                    'used': memory.used,
                    'percent': memory.percent,
                },
                'swap': {
                    'total': swap.total,
                    'used': swap.used,
                    'percent': swap.percent,
                },
                'loadavg': loadavg,
                'disk': {
                    'total': disk.total,
                    'used': disk.used,
                    'percent': disk.percent,
                },
            }
        except Exception as e:
            return {'error': str(e)}

    def get_node_base_info(self) -> dict:
        """获取节点基础信息（需要 system.info 权限）

        Returns: 主机名、OS、架构、内核版本、启动时间等
        """
        self._require_permission('system.info')
        import platform
        import os
        info = {
            'hostname': platform.node(),
            'system': platform.system(),
            'release': platform.release(),
            'version': platform.version(),
            'architecture': platform.machine(),
            'processor': platform.processor(),
            'python_version': platform.python_version(),
            'pid': os.getpid(),
            'uid': os.getuid() if os.name != 'nt' else None,
        }
        try:
            import psutil
            boot_time = psutil.boot_time()
            info['boot_time'] = datetime.fromtimestamp(
                boot_time,
                tz=datetime_timezone.utc,
            ).isoformat()
            info['uptime_seconds'] = int(time.time() - boot_time)
        except Exception:
            pass
        return info

    def get_network_info(self) -> dict:
        """获取网络接口信息（需要 system.info 权限）

        Returns: 网络接口、IP 地址、连接统计
        """
        self._require_permission('system.info')
        import psutil
        try:
            interfaces = {}
            for name, addrs in psutil.net_if_addrs().items():
                interfaces[name] = []
                for addr in addrs:
                    if addr.family.name == 'AF_INET':
                        interfaces[name].append({'type': 'ipv4', 'address': addr.address})
                    elif addr.family.name == 'AF_INET6':
                        interfaces[name].append({'type': 'ipv6', 'address': addr.address})
            counters = psutil.net_io_counters()
            return {
                'interfaces': interfaces,
                'io': {
                    'bytes_sent': counters.bytes_sent,
                    'bytes_recv': counters.bytes_recv,
                    'packets_sent': counters.packets_sent,
                    'packets_recv': counters.packets_recv,
                },
            }
        except Exception as e:
            return {'error': str(e)}

    # ===== 便利方法：通知 =====

    async def send_notification(self, title: str, content: str, level: str = 'info'):
        """向 Panel 发送通知（需要 notification.send 权限）

        Args:
            title: 通知标题
            content: 通知内容
            level: 通知级别 (info/warning/error)
        """
        self._require_permission('notification.send')
        await self.send_to_server('notification', {
            'title': title,
            'content': content,
            'level': level,
        })

    # ===== 便利方法：集群命令 =====

    async def execute_cluster_command(self, group_id: int, shell: str, strategy: dict = None):
        """在集群上执行命令（需要 command.execute 权限）

        ⚠️ 此命令通过 Panel 执行，会影响集群中的所有节点。
        """
        self._require_permission('command.execute')
        await self.send_to_server('execute_command', {
            'group_id': group_id,
            'shell': shell,
            'strategy': strategy or {},
        })

    # ===== 便利方法：事件订阅 =====

    def subscribe_event(self, event_name: str, callback):
        """订阅 Panel 事件（需要 event.subscribe 权限）

        Args:
            event_name: 事件名称（如 'command.completed', 'drift.finding'）
            callback: 回调函数 async def callback(data: dict)
        """
        self._require_permission('event.subscribe')
        if self._event_handlers is None:
            self._event_handlers = {}
        self._event_handlers[event_name] = callback

    async def on_server_event(self, event_name: str, data: dict):
        """处理来自 Panel 的事件（内部调用）"""
        handlers = self._event_handlers or {}
        if event_name in handlers:
            try:
                await handlers[event_name](data)
            except Exception as e:
                import logging
                logging.warning(f"插件 {self.plugin_id} 处理事件 {event_name} 失败: {e}")


_plugin_manager_facade: types.ModuleType | None = None


@dataclass(frozen=True)
class _RegisteredPluginAction:
    """节点插件显式 action 绑定。"""

    plugin: IsolatedNodePluginProxy
    action: str
    timeout_seconds: int
    channel: str = "command"


def _safe_plugin_manager_facade() -> types.ModuleType:
    """Expose only the stable plugin base class to sandboxed plugin imports."""
    global _plugin_manager_facade
    if _plugin_manager_facade is None:
        facade = types.ModuleType('utils.plugin_manager')
        facade.NodePluginBase = NodePluginBase
        facade.__all__ = ('NodePluginBase',)
        _plugin_manager_facade = facade
    return _plugin_manager_facade


class NodePluginManager:
    _instance = None
    ACTION_TIMEOUT = NODE_PLUGIN_ACTION_TIMEOUT_SECONDS

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._plugins: Dict[str, IsolatedNodePluginProxy] = {}
            cls._instance._action_map: Dict[str, _RegisteredPluginAction] = {}
            cls._instance._manifests: Dict[str, dict] = {}
            cls._instance._plugins_dir = str(Path.cwd().joinpath('plugins').resolve())
            cls._instance._action_windows: Dict[str, deque[float]] = {}
            cls._instance._action_channel_windows: Dict[tuple[str, str], deque[float]] = {}
            cls._instance._action_inflight: Dict[str, int] = {}
        return cls._instance

    @classmethod
    def reset(cls):
        if cls._instance is not None:
            from node_agent.protocol.actions import unregister_plugin_actions

            for plugin in tuple(cls._instance._plugins.values()):
                try:
                    plugin.stop()
                except Exception as exc:
                    logger.warning(f"重置节点插件管理器时停止工作进程失败: {exc}")
            for plugin_id in tuple(cls._instance._manifests):
                unregister_plugin_actions(plugin_id)
        cls._instance = None

    def discover_plugins(self) -> List[str]:
        plugins_root = Path(self._plugins_dir)
        if plugins_root.is_symlink():
            raise PermissionError("节点插件运行时根目录不得为符号链接")
        if not os.path.isdir(self._plugins_dir):
            return []
        discovered = []
        for entry in os.listdir(self._plugins_dir):
            try:
                entry = _validate_plugin_name(entry, '目录')
                plugin_path = self._resolve_plugin_dir(entry)
            except ValueError as e:
                logger.warning(f"跳过非法节点插件目录 {entry}: {e}")
                continue
            manifest_path = os.path.join(plugin_path, 'plugin.json')
            if os.path.isdir(plugin_path) and os.path.isfile(manifest_path):
                discovered.append(entry)
        return discovered

    def load_all_plugins(self, ws=None, config=None):
        _node_sandbox.activate()
        try:
            discovered = self.discover_plugins()
            if discovered:
                logger.info(f"发现 {len(discovered)} 个节点插件")
            for dir_name in discovered:
                try:
                    self.load_plugin(dir_name, ws, config)
                except Exception as e:
                    logger.error(f"加载节点插件 {dir_name} 失败: {e}")
        finally:
            _node_sandbox.deactivate()

    def load_plugin(self, dir_name: str, ws=None, config=None, confirm_sandbox_disable=False):
        dir_name = _validate_plugin_name(dir_name, '目录')
        plugin_dir = self._resolve_plugin_dir(dir_name)
        verified_bundle = verify_installed_bundle(plugin_dir, config_getter=config or (lambda: {}))
        manifest = dict(verified_bundle.manifest)

        plugin_id = _validate_plugin_name(manifest.get('id', dir_name), 'ID')
        if plugin_id != verified_bundle.plugin_id:
            raise PermissionError("节点插件 manifest owner 与签名元数据不一致")
        if str(manifest.get('version') or '') != verified_bundle.version:
            raise PermissionError("节点插件 manifest version 与签名元数据不一致")
        # 重连幂等：tunnel 每次重连握手后都会触发 load_all_plugins；已加载插件直接跳过，
        # 否则重复注册抛冲突，异常清理会误注销仍在正常服务的旧注册，导致插件失联。
        if plugin_id in self._plugins:
            logger.info(f"节点插件 {plugin_id} 已加载，跳过重复加载")
            return
        permissions = self._normalize_permissions(manifest.get('permissions', []), plugin_id)
        sandbox_disabled = bool(manifest.get('disable_sandbox', False))

        if sandbox_disabled or confirm_sandbox_disable:
            raise PermissionError(f"节点插件 {plugin_id} 禁止关闭隔离沙箱")

        if not sandbox_disabled:
            warnings = _node_sandbox.validate_plugin_source(
                verified_bundle.handler_source,
                label=f"{plugin_id}/handler.py",
                permissions=permissions,
            )
            if warnings:
                raise PermissionError(f"节点插件 {plugin_id} 静态安全检查失败: {warnings[0]}")

        requirements_path = os.path.join(plugin_dir, 'requirements.txt')
        if os.path.isfile(requirements_path):
            raise PermissionError("节点插件工作进程禁止在宿主安装 requirements.txt")

        from node_agent.plugins.runtime_capabilities import validate_runtime_capabilities
        from node_agent.plugins.runtime_port import NodePluginRuntimePort

        raw_runtime_capabilities = manifest.get('runtime_capabilities', [])
        if not isinstance(raw_runtime_capabilities, list) or any(
            not isinstance(item, str) for item in raw_runtime_capabilities
        ):
            raise ValueError(f"节点插件 {plugin_id} runtime_capabilities 必须是字符串列表")

        runtime_capabilities = validate_runtime_capabilities(
            raw_runtime_capabilities,
            permissions,
        )

        runtime_port = NodePluginRuntimePort(
            plugin_id=plugin_id,
            websocket=ws,
            config_getter=config,
            permissions=permissions,
            capabilities=runtime_capabilities,
            # 数据目录切换期间拒绝一切工作区写入：闸门是文件锁，跨进程可见，
            # 因此插件子进程与宿主 worker 都能看到同一状态。
            write_gate=_storage_write_gate(config),
        )
        # 登记到存储动作的运行时注册表：切根时必须逐个刷新这些实例的根目录，
        # 否则面板显示"已切换"而插件继续写旧根。注册表为空时重载是空操作，
        # 那正是"切根成功但数据写到老地方"的成因。
        _register_runtime_for_data_root(runtime_port)

        from node_agent.protocol.actions import register_plugin_actions, unregister_plugin_actions

        registered_actions: tuple[str, ...] = ()
        try:
            registered_actions = register_plugin_actions(
                plugin_id,
                tuple(manifest.get('node_actions', [])),
                max_actions=_plugin_runtime_limit(
                    config,
                    "max_actions_per_plugin",
                    32,
                    minimum=1,
                    maximum=32,
                ),
                max_channels=_plugin_runtime_limit(
                    config,
                    "max_channels_per_plugin",
                    3,
                    minimum=1,
                    maximum=3,
                ),
            )
            supervisor = PluginWorkerSupervisor(
                plugin_id=plugin_id,
                plugin_root=Path(plugin_dir),
                manifest=manifest,
                handler_source=verified_bundle.handler_source,
                runtime_port=runtime_port,
                websocket=ws,
                policy=PluginWorkerPolicy.from_config(config),
            )
            plugin = IsolatedNodePluginProxy(
                plugin_id=plugin_id,
                plugin_name=str(manifest.get('name') or plugin_id),
                version=str(manifest.get('version') or '1.0.0'),
                permissions=permissions,
                config_getter=config,
                runtime_port=runtime_port,
                supervisor=supervisor,
            )
            supervisor.start()
        except Exception as e:
            # 仅注销本次成功注册的 action：注册阶段若因「已注册」冲突失败，
            # registered_actions 为空，此时注销会误删先前实例仍正常服务的旧注册，
            # 导致插件 action 从协议注册表消失、派发永久失联。
            if registered_actions:
                unregister_plugin_actions(plugin_id)
            # 加载失败也必须从存储重载表注销：否则这个从未成功启动的实例
            # 会在切根时被刷新，并让活动排空把它的历史负载算成在跑。
            _unregister_runtime_for_data_root(runtime_port)
            close_result = runtime_port.close()
            if inspect.isawaitable(close_result):
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    asyncio.run(close_result)
                else:
                    loop.create_task(close_result)
            logger.error(f"节点插件 {plugin_id} 隔离工作进程加载失败: {e}")
            raise

        self._plugins[plugin_id] = plugin
        self._manifests[plugin_id] = manifest

        from node_agent.protocol.actions import get_all_actions
        from node_agent.rpc.registry import PLUGIN_ACTION_REGISTRY

        action_specs = get_all_actions()
        for full_action in registered_actions:
            action_spec = action_specs[full_action]
            if action_spec.direction not in {'panel_to_node', 'bidirectional'}:
                continue
            self._action_map[full_action] = _RegisteredPluginAction(
                plugin=plugin,
                action=full_action,
                timeout_seconds=action_spec.timeout_seconds,
                channel=action_spec.channel,
            )
            action_short = full_action.split(":", 2)[2] if full_action.count(":") >= 2 else full_action
            async def _dispatch_to_worker(
                payload: dict,
                _plugin=plugin,
                _action=full_action,
                _timeout=action_spec.timeout_seconds,
            ):
                return await _plugin.invoke_action(_action, payload, _timeout)

            if PLUGIN_ACTION_REGISTRY.resolve(full_action) is None:
                PLUGIN_ACTION_REGISTRY.register_action(
                    plugin_id,
                    action_short,
                    _dispatch_to_worker,
                    critical=action_spec.critical,
                    timeout_seconds=action_spec.timeout_seconds,
                )

        logger.success(
            f"节点插件 {plugin_id} ({plugin.plugin_name} v{plugin.version}) "
            f"已在隔离进程 pid={plugin.worker_pid} 加载"
        )

    def unload_plugin(self, plugin_id: str):
        plugin_id = _validate_plugin_name(plugin_id, 'ID')
        from node_agent.protocol.actions import unregister_plugin_actions
        from node_agent.rpc.registry import PLUGIN_ACTION_REGISTRY

        plugin = self._plugins.get(plugin_id)
        if plugin is not None:
            plugin.reserve_unload()
        plugin = self._plugins.pop(plugin_id, None)
        manifest = self._manifests.pop(plugin_id, None)

        if plugin:
            try:
                plugin.stop()
            except Exception as e:
                logger.error(f"节点插件 {plugin_id} 隔离工作进程停止失败: {e}")

            to_remove = [k for k, binding in self._action_map.items() if binding.plugin is plugin]
            for k in to_remove:
                del self._action_map[k]

            self._close_plugin_runtime(plugin)

            logger.success(f"节点插件 {plugin_id} 已卸载")
        unregister_plugin_actions(plugin_id)
        PLUGIN_ACTION_REGISTRY.unregister_plugin(plugin_id)

    @staticmethod
    def _close_plugin_runtime(plugin: IsolatedNodePluginProxy) -> None:
        """关闭插件运行时并从存储重载表注销。"""
        runtime = plugin._runtime
        if runtime is None:
            return
        # 先注销再关闭：留在注册表里的已卸载实例会被切根刷新，且其
        # active_workload_ids 会让活动排空把历史负载当成在跑，永久超时。
        _unregister_runtime_for_data_root(runtime)
        close_result = runtime.close()
        if not inspect.isawaitable(close_result):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(close_result)
            return
        loop.create_task(close_result)

    def uninstall_plugin(self, plugin_id: str, remove_files: bool = True, remove_venv: bool = True) -> bool:
        plugin_id = _validate_plugin_name(plugin_id, 'ID')
        plugin_dir = Path(self._find_plugin_dir(plugin_id)).resolve()
        plugins_dir = Path(self._plugins_dir).resolve()
        if not _is_relative_to(plugin_dir, plugins_dir):
            raise ValueError(f"节点插件目录越界: {plugin_id}")

        self.unload_plugin(plugin_id)
        if remove_venv:
            venv_dir = plugin_dir / 'venv'
            if venv_dir.is_dir() and not venv_dir.is_symlink():
                shutil.rmtree(venv_dir)
        if remove_files and plugin_dir.exists():
            shutil.rmtree(plugin_dir)
            logger.success(f"节点插件 {plugin_id} 文件已删除")
        return True

    def reload_plugin(self, dir_name: str, ws=None, config=None, confirm_sandbox_disable=False):
        dir_name = _validate_plugin_name(dir_name, '目录')
        plugin_dir = self._resolve_plugin_dir(dir_name)
        manifest_path = os.path.join(plugin_dir, 'plugin.json')
        with open(manifest_path, 'r', encoding='utf-8') as f:
            manifest = json.load(f)
        plugin_id = _validate_plugin_name(manifest.get('id', dir_name), 'ID')
        self.unload_plugin(plugin_id)
        self.load_plugin(dir_name, ws, config, confirm_sandbox_disable=confirm_sandbox_disable)

    async def sync_plugin_bundle(
        self,
        payload: PluginSyncPayload,
        ws: object,
        config_getter: Callable[[], dict[str, object]],
    ) -> NodePluginInstallResult:
        """安装 Panel 下发的节点插件 bundle，并在失败时保持旧运行时。"""
        installer = NodePluginBundleInstaller(plugins_root=Path(self._plugins_dir))
        return await installer.install(
            payload,
            manager=self,
            websocket=ws,
            config_getter=config_getter,
        )

    async def handle_action(self, action: str, payload: dict) -> bool:
        if not action.startswith('plugin:'):
            return False

        binding = self._action_map.get(action)
        if not binding:
            logger.warning(f"未找到节点插件动作: {action}")
            return False

        plugin = binding.plugin
        sandbox_disabled = plugin.sandbox_disabled
        permissions = plugin.declared_permissions
        if not isinstance(payload, dict):
            logger.warning(f"节点插件动作 payload 必须是对象: {action}")
            return False
        max_payload_bytes = _plugin_runtime_limit(
            plugin._config,
            "max_payload_bytes",
            262144,
            minimum=1024,
            maximum=1024 * 1024,
        )
        payload_bytes = len(json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8"))
        if payload_bytes > max_payload_bytes:
            logger.warning(f"节点插件 {plugin.plugin_id} 动作 payload 超出限制: {payload_bytes}")
            return False
        now = time.monotonic()
        window = self._action_windows.setdefault(plugin.plugin_id, deque())
        while window and now - window[0] >= 60:
            window.popleft()
        messages_per_minute = _plugin_runtime_limit(
            plugin._config,
            "max_messages_per_minute",
            240,
            minimum=1,
            maximum=10000,
        )
        if len(window) >= messages_per_minute:
            logger.warning(f"节点插件 {plugin.plugin_id} 动作速率超限")
            return False
        channel_window = self._action_channel_windows.setdefault(
            (plugin.plugin_id, binding.channel),
            deque(),
        )
        while channel_window and now - channel_window[0] >= 60:
            channel_window.popleft()
        messages_per_channel = min(
            messages_per_minute,
            _plugin_runtime_limit(
                plugin._config,
                "max_messages_per_channel_per_minute",
                120,
                minimum=1,
                maximum=5000,
            ),
        )
        if len(channel_window) >= messages_per_channel:
            logger.warning(
                f"节点插件 {plugin.plugin_id} 通道 {binding.channel} 动作速率超限"
            )
            return False
        max_inflight = _plugin_runtime_limit(
            plugin._config,
            "max_inflight_actions",
            4,
            minimum=1,
            maximum=16,
        )
        inflight = self._action_inflight.get(plugin.plugin_id, 0)
        if inflight >= max_inflight:
            logger.warning(f"节点插件 {plugin.plugin_id} 并发动作超限")
            return False
        window.append(now)
        channel_window.append(now)
        self._action_inflight[plugin.plugin_id] = inflight + 1

        try:
            await plugin.invoke_action(action, payload, binding.timeout_seconds)
            return True
        except (asyncio.TimeoutError, TimeoutError):
            logger.error(f"节点插件 {plugin.plugin_id} 处理动作 {action} 超时")
            return False
        except Exception as e:
            logger.error(f"节点插件 {plugin.plugin_id} 处理动作 {action} 出错: {e}")
            return False
        finally:
            current_inflight = self._action_inflight.get(plugin.plugin_id, 1)
            self._action_inflight[plugin.plugin_id] = max(0, current_inflight - 1)

    def get_manifest(self, plugin_id: str) -> Optional[dict]:
        return self._manifests.get(plugin_id)

    def get_plugin(self, plugin_id: str) -> Optional[IsolatedNodePluginProxy]:
        return self._plugins.get(plugin_id)

    def get_all_plugins(self) -> Dict[str, IsolatedNodePluginProxy]:
        return dict(self._plugins)

    def get_plugin_actions(self) -> List[str]:
        return list(self._action_map.keys())

    def install_package(self, plugin_id: str, package_name: str) -> dict:
        del plugin_id, package_name
        raise PermissionError("隔离节点插件禁止在宿主在线安装依赖")

    def list_packages(self, plugin_id: str) -> list:
        del plugin_id
        raise PermissionError("隔离节点插件不暴露宿主依赖环境")

    def _resolve_plugin_dir(self, dir_name: str) -> str:
        dir_name = _validate_plugin_name(dir_name, '目录')
        plugins_root = Path(self._plugins_dir)
        if plugins_root.is_symlink():
            raise PermissionError("节点插件运行时根目录不得为符号链接")
        plugins_dir = plugins_root.resolve()
        candidate = plugins_dir.joinpath(dir_name)
        if candidate.is_symlink():
            raise PermissionError(f"节点插件目录不得为符号链接: {dir_name}")
        plugin_dir = candidate.resolve()
        if not _is_relative_to(plugin_dir, plugins_dir):
            raise ValueError(f"节点插件目录越界: {dir_name}")
        return str(plugin_dir)

    @staticmethod
    def _normalize_permissions(raw_permissions, plugin_id: str) -> list:
        if not isinstance(raw_permissions, list):
            raise ValueError(f"节点插件 {plugin_id} permissions必须是列表")
        if any(not isinstance(permission, str) for permission in raw_permissions):
            raise ValueError(f"节点插件 {plugin_id} permissions 必须是字符串列表")
        permissions: list[str] = []
        for permission in raw_permissions:
            permission = permission.strip()
            if not permission or permission not in VALID_PERMISSIONS:
                raise PermissionError(f"节点插件 {plugin_id} 声明未知或禁用权限: {permission}")
            if permission in permissions:
                raise ValueError(f"节点插件 {plugin_id} permissions 包含重复项: {permission}")
            permissions.append(permission)
        return permissions

    def _find_plugin_dir(self, plugin_id: str) -> str:
        """安装目录由签名 owner 固定为 plugin_id，不扫描未验证 manifest。"""
        plugin_id = _validate_plugin_name(plugin_id, 'ID')
        return self._resolve_plugin_dir(plugin_id)


class SandboxNotConfirmedError(Exception):
    def __init__(self, plugin_id: str):
        self.plugin_id = plugin_id
        self.manifest = None
        super().__init__(f"节点插件 {plugin_id} 禁用了沙箱保护，需要确认后才能启用")


node_plugin_manager = NodePluginManager()
