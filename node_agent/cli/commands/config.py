"""`config` 命令组：show/get/set/validate/init。

set 采用行级编辑（与 utils/config.py 的 __write_missing_safe_defaults 风格一致），
保留注释、保留顺序、原子写回，并强制 0600 权限。
"""
from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any
from uuid import UUID

import typer

from node_agent.cli.shared import (
    get_nested,
    harden_config_permissions,
    load_raw_config,
    mask_sensitive,
    resolve_config_path,
    toml_scalar_repr,
)

app = typer.Typer(no_args_is_help=True, add_completion=False, help="配置文件管理")

# config set 允许写入的字段白名单（防止误改身份/协议）
_ALLOWED_SET_KEYS = {
    # server
    "server.server_host",
    "server.server_port",
    "server.enable_SSL",
    "server.require_mtls",
    "server.tls_ca_file",
    "server.panel_tls_ca_file",
    "server.tls_client_cert_file",
    "server.tls_client_key_file",
    "server.re_connect",
    "server.client_name",
    "plugin_runtime.python_package_installer",
    # safe.* 全部放开（运行时安全开关）
}

# 高危字段，set 时必须 --force
_FORCE_KEYS = {
    "server.client_token",
    "plugin_runtime.python_uv_sha256",
}

# server 布尔字段
_BOOL_SERVER_KEYS = {"server.enable_SSL", "server.require_mtls", "server.re_connect"}
_INT_SERVER_KEYS = {"server.server_port"}

# 默认 config.toml 模板（与 utils/config.py 一致，便于 config init 生成）
_DEFAULT_CONFIG_TEMPLATE = """[server]
# 服务器地址
server_host = "127.0.0.1"
# 服务器端口号
server_port = 8080
# 启用SSL（生产环境默认开启；本地调试如确需明文连接再改为false）
enable_SSL = true
# 客户端名称（请替换为面板创建节点时生成的名称）
client_name = ""
node_uuid = ""
# 客户端Token（请替换为面板创建节点时生成的Token，禁止提交真实Token）
client_token = ""
# 强制要求节点客户端证书（启用前必须配置证书和私钥）
require_mtls = false
# 私有 CA、节点客户端证书和私钥路径
panel_tls_ca_file = ""
tls_ca_file = ""
tls_client_cert_file = ""
tls_client_key_file = ""
# 自动重连到服务器
re_connect = true

[safe]
# 允许服务器执行命令（高风险，默认关闭）
execute_command = false
# 允许服务器连接终端（高风险，默认关闭）
connect_terminal = false
# 允许下载服务器上的文件
download_file = false
# 允许上报进程列表
process_list = false
# 允许远程杀进程
process_kill = false
# 允许加载节点插件
load_plugins = false
# 允许管理面板浏览节点本地文件（默认仅限data/file_manager目录）
file_manager = false
# 允许文件管理读取文件
file_manager_read = true
# 允许文件管理写入、创建目录、重命名
file_manager_write = false
# 允许文件管理删除
file_manager_delete = false
# 允许文件管理修改权限
file_manager_chmod = false
# 允许通过MinIO把文件上传/落盘到节点文件管理目录
file_manager_upload = false
# 允许管理面板发起远程桌面转发（高风险，默认关闭）
remote_desktop = false
# 允许管理节点Docker资源（高风险，默认关闭）
docker_manager = false
# 允许拉取、删除、标记、清理Docker镜像
docker_image_manage = false
# 允许创建、启动、停止、删除、执行Docker容器
docker_container_manage = false
# 允许创建、删除、连接、断开Docker网络
docker_network_manage = false
# 允许创建、删除、清理Docker存储卷
docker_volume_manage = false
# 允许读取和修改Docker daemon配置并重载/重启服务
docker_config_manage = false
# 允许创建、修改和执行Docker Compose项目
docker_compose_manage = false
# 允许Docker privileged模式（极高风险，默认关闭）
allow_docker_privileged = false
# 允许容器挂载宿主机路径（极高风险，默认关闭）
allow_docker_host_mounts = false
# 私网/回环制品下载统一 host allowlist，多个 host 用逗号分隔
trusted_download_hosts = ""
allow_insecure_trusted_download_http = false
# 允许从任意Registry拉取镜像（默认关闭，仅允许docker.io）
allow_unrestricted_docker_registries = false
# 允许的Docker Registry，逗号分隔
docker_allowed_registries = "docker.io,registry-1.docker.io,index.docker.io"
# 文件管理根目录，仅allow_custom_file_manager_root=true时生效
file_manager_root = "data/file_manager"
# 允许自定义文件管理根目录
allow_custom_file_manager_root = false
# 允许文件管理访问根目录之外的宿主机路径（极高风险，默认关闭）
allow_file_manager_host_path = false
# 允许SSH终端自动信任未知主机密钥
allow_unknown_ssh_host = false
# 允许文件下载保存到服务端指定的绝对路径
allow_custom_download_path = false
# 允许命令在服务端指定的工作目录执行
allow_custom_exec_path = false
# 启用固定参数的网络诊断；默认只允许公网目标
network_diagnose = false
# 管理员显式放行的内网诊断主机与 CIDR，均为逗号分隔；云元数据地址始终拒绝
network_diagnostic_allow_hosts = ""
network_diagnostic_allow_cidrs = ""
# 启用节点端危险命令二次拦截
strict_command_policy = true

[plugin_runtime]
# Panel 节点插件发布公钥，格式为 key_id:base64
trusted_signing_keys = []
max_actions_per_plugin = 32
max_channels_per_plugin = 3
max_inflight_actions = 4
max_messages_per_minute = 240
max_messages_per_channel_per_minute = 120
max_payload_bytes = 262144
worker_restart_limit = 3
worker_restart_window_seconds = 300
worker_memory_limit_mb = 256
worker_nofile_limit = 64
worker_process_limit = 32
worker_log_lines_per_minute = 120
worker_log_line_bytes = 4096
sandbox_user = "nobody"
worker_require_os_sandbox = true
device_access_auto_create_user = false
python_package_installer = "auto"
# administrator verifies official uv binary; no automatic installation/download
python_uv_sha256 = ""
"""


@app.command(name="show")
def show(
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径"),
    section: str = typer.Option(None, "--section", "-s", help="仅显示指定 section（如 server/safe）"),
    reveal: bool = typer.Option(False, "--reveal", help="显示敏感字段原值（默认打码）"),
) -> None:
    """打印 config.toml（敏感字段默认打码）。"""
    config_path = resolve_config_path(config)
    raw = _require_config(config_path)
    if section:
        if section not in raw:
            typer.secho(f"未知 section: {section}", fg=typer.colors.RED)
            raise typer.Exit(code=2)
        raw = {section: raw[section]}
    output = raw if reveal else mask_sensitive(raw)
    _print_toml_like(output)


@app.command(name="get")
def get(
    key: str = typer.Argument(..., help="形如 section.key 的键名"),
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径"),
    reveal: bool = typer.Option(False, "--reveal", help="显示敏感字段原值（默认打码）"),
) -> None:
    """读取单个配置值。"""
    config_path = resolve_config_path(config)
    raw = _require_config(config_path)
    try:
        value = get_nested(raw, key)
    except KeyError:
        typer.secho(f"键不存在: {key}", fg=typer.colors.RED)
        raise typer.Exit(code=2)
    from node_agent.cli.shared import mask_value

    display = value if reveal else mask_value(key.split(".")[-1], value)
    typer.echo(f"{key} = {_format_value(display)}")


@app.command(name="set")
def set_value(
    key: str = typer.Argument(..., help="形如 section.key 的键名"),
    value: str = typer.Argument(..., help="新值（布尔/数字自动推断；其余视为字符串）"),
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径"),
    force: bool = typer.Option(False, "--force", help="高危字段（如 server.client_token）需显式强制"),
) -> None:
    """修改单个配置值，保留注释、原子写回并收紧权限为 0600。"""
    config_path = resolve_config_path(config)
    raw_config = _require_config(config_path)

    # 权限校验：仅允许白名单 + safe.*；高危字段需 --force
    if not (_is_allowed_key(key)):
        typer.secho(f"拒绝修改字段: {key}（不在允许范围）", fg=typer.colors.RED)
        typer.echo("允许范围：server 的 host/port/SSL/re_connect/client_name，以及 safe.*")
        raise typer.Exit(code=2)
    if key in _FORCE_KEYS and not force:
        typer.secho(f"修改 {key} 需要显式 --force 确认", fg=typer.colors.RED)
        raise typer.Exit(code=2)

    typed_value = _coerce_value(key, value)
    if key in {"plugin_runtime.python_package_installer", "plugin_runtime.python_uv_sha256"}:
        from node_agent.plugins.verified_python_installer import installer_config
        settings = dict(raw_config.get("plugin_runtime") or {})
        settings[key.split(".", 1)[1]] = typed_value
        installer_config(settings)
    _replace_key_in_file(config_path, key, typed_value)

    # 收紧权限
    if harden_config_permissions(config_path):
        typer.secho("已收紧 config.toml 权限为 0600", fg=typer.colors.YELLOW)

    typer.secho(f"已更新 {key} = {toml_scalar_repr(typed_value)}", fg=typer.colors.GREEN)
    typer.echo("提示：修改后请重启服务使配置生效（`python -m node_agent cli service restart`）。")


@app.command(name="cache-profile-set")
def cache_profile_set(
    owner: str = typer.Argument(..., help="已授权插件 owner"),
    path: str = typer.Option(..., "--path", help="节点上独占缓存绝对目录"),
    ttl_hours: int = typer.Option(24, "--ttl-hours"),
    max_entries: int = typer.Option(4, "--max-entries"),
    max_gib: int = typer.Option(0, "--max-gib"),
    retention: str = typer.Option("reuse", "--retention"),
    config: str = typer.Option(None, "--config", "-c"),
    force: bool = typer.Option(False, "--force"),
) -> None:
    """原子设置单 owner 缓存策略，不搬迁旧目录。"""
    from node_agent.plugins.owner_cache_policy import configured_profiles
    from utils.security import SecurityError
    import json
    import tomllib
    config_path = resolve_config_path(config)
    raw = _require_config(config_path)
    runtime = dict(raw.get("plugin_runtime") or {})
    profiles = dict(runtime.get("cache_profiles") or {})
    old = profiles.get(owner)
    if (not old or old.get("path") != path) and not force:
        raise typer.BadParameter("新增/修改目录需要 --force，不会迁移旧目录")
    settings = {"path": path, "ttl_hours": ttl_hours, "max_entries": max_entries, "max_gib": max_gib, "retention": retention}
    profiles[owner] = settings
    runtime["cache_profiles"] = profiles
    root = Path(str(runtime.get("data_root") or Path.cwd() / "data" / "plugin_runtime")).resolve()
    configured_profiles(runtime, root)
    # Existing full owner table is replaced atomically; all unrelated content stays.
    section = '[plugin_runtime.cache_profiles.' + json.dumps(owner) + ']'
    lines = Path(config_path).read_text(encoding="utf-8").splitlines(keepends=True)
    replacement = [section + "\n"] + [f"{key} = {toml_scalar_repr(value)}\n" for key, value in settings.items()]
    start = next((i for i, line in enumerate(lines) if line.strip() in {section, "[plugin_runtime.cache_profiles." + owner + "]"}), None)
    if start is not None:
        end = next((i for i in range(start + 1,len(lines)) if re.match(r"^\s*\[", lines[i])), len(lines))
        lines[start:end] = replacement + ["\n"]
    elif old is not None:
        raise typer.BadParameter("缓存策略必须使用独立 TOML 表；请手工校正原有内联配置")
    else:
        lines += ["\n"] + replacement
    text = "".join(lines)
    check = tomllib.loads(text)
    if check.get("plugin_runtime", {}).get("cache_profiles", {}).get(owner) != settings:
        raise typer.BadParameter("配置写入验证失败")
    _atomic_write(config_path, text)
    typer.echo("缓存策略已保存；节点重启后生效。旧目录不会迁移。")


@app.command(name="validate")
def validate(
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径"),
) -> None:
    """校验 config.toml 结构与必填字段。"""
    config_path = resolve_config_path(config)
    raw = _require_config(config_path)
    problems: list[str] = []

    server = raw.get("server") or {}
    if not server.get("server_host"):
        problems.append("server.server_host 为空")
    if not server.get("server_port"):
        problems.append("server.server_port 为空")
    if not server.get("client_name"):
        problems.append("server.client_name 为空（节点未注册）")
    if server.get("node_uuid") or server.get("require_mtls"):
        try:
            UUID(str(server.get("node_uuid") or server.get("client_name") or "").strip())
        except ValueError:
            problems.append("server.node_uuid 需要填写面板分配的节点 UUID")
    if not server.get("client_token"):
        problems.append("server.client_token 为空（节点未注册）")
    safe = raw.get("safe")
    if safe is None:
        problems.append("缺少 [safe] 段")

    runtime = raw.get("plugin_runtime") or {}
    if isinstance(runtime, dict):
        from node_agent.plugins.owner_cache_policy import configured_profiles
        from node_agent.plugins.verified_python_installer import installer_config
        from utils.security import SecurityError
        root = Path(str(runtime.get("data_root") or Path.cwd() / "data" / "plugin_runtime")).resolve()
        try:
            configured_profiles(runtime, root)
            installer_config(runtime)
        except (OSError, ValueError, SecurityError) as exc:
            problems.append(str(exc))

    if problems:
        for p in problems:
            typer.secho(f"  [FAIL] {p}", fg=typer.colors.RED)
        raise typer.Exit(code=1)
    typer.secho("配置校验通过", fg=typer.colors.GREEN)


@app.command(name="init")
def init(
    config: str = typer.Option(None, "--config", "-c", help="指定 config.toml 路径"),
    force: bool = typer.Option(False, "--force", help="目标文件已存在时强制覆盖"),
) -> None:
    """生成默认 config.toml 模板（已存在则拒绝，除非 --force）。"""
    config_path = resolve_config_path(config)
    if os.path.exists(config_path) and not force:
        typer.secho(f"配置文件已存在: {config_path}（使用 --force 覆盖）", fg=typer.colors.YELLOW)
        raise typer.Exit(code=1)

    Path(config_path).parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(config_path, _DEFAULT_CONFIG_TEMPLATE)
    harden_config_permissions(config_path)
    typer.secho(f"已生成默认配置: {config_path}", fg=typer.colors.GREEN)
    typer.echo("请编辑文件填入 server_host/server_port/client_name/node_uuid/client_token 后重启节点。")


# ----------------- 内部工具 -----------------

def _is_allowed_key(key: str) -> bool:
    if key in _ALLOWED_SET_KEYS or key in _FORCE_KEYS:
        return True
    return key.startswith("safe.")


def _coerce_value(key: str, raw_value: str) -> Any:
    """按 key 语义把字符串入参转成 TOML 标量。"""
    if key in _BOOL_SERVER_KEYS:
        return _parse_bool(raw_value)
    if key in _INT_SERVER_KEYS:
        try:
            return int(raw_value)
        except ValueError:
            raise typer.BadParameter(f"{key} 需要整数，得到: {raw_value}")
    if key.startswith("safe."):
        # safe 下除路径/主机列表外均为布尔开关。
        if key in {
            "safe.file_manager_root",
            "safe.docker_allowed_registries",
            "safe.trusted_download_hosts",
        }:
            return raw_value
        return _parse_bool(raw_value)
    return raw_value


def _parse_bool(raw: str) -> bool:
    norm = raw.strip().lower()
    if norm in ("true", "1", "yes", "on"):
        return True
    if norm in ("false", "0", "no", "off"):
        return False
    raise typer.BadParameter(f"期望布尔值，得到: {raw}")


def _replace_key_in_file(config_path: str, dotted_key: str, new_value: Any) -> None:
    """行级定位并替换 TOML 中 `section.key = ...` 的右值。

    保留注释、字段顺序与空白。未找到则抛错。
    """
    section, _, leaf = dotted_key.partition(".")
    if not leaf:
        raise typer.BadParameter("键名需为 section.key 形式")

    with open(config_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    current_section: str | None = None
    target_line_idx: int | None = None
    section_pattern = re.compile(r"^\s*\[([^\]]+)\]\s*$")
    key_pattern = re.compile(rf"^(\s*)({re.escape(leaf)})\s*=\s*(.+?)\s*(#.*)?$")

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        sec_match = section_pattern.match(line)
        if sec_match:
            current_section = sec_match.group(1).strip()
            continue
        key_match = key_pattern.match(line)
        if key_match and current_section == section:
            target_line_idx = idx
            indent, _, trailing_comment = key_match.group(1), key_match.group(2), key_match.group(4) or ""
            old_right = key_match.group(3)
            # 同值则跳过写回
            new_right = toml_scalar_repr(new_value)
            if old_right.strip() == new_right:
                return
            comment_part = f"  {trailing_comment}" if trailing_comment else ""
            lines[idx] = f"{indent}{leaf} = {new_right}{comment_part}\n"
            break

    if target_line_idx is None:
        raise typer.BadParameter(
            f"在 [{section}] 段未找到键 {leaf}；如需新增字段请手工编辑 config.toml"
        )

    _atomic_write(config_path, "".join(lines))


def _atomic_write(path: str, content: str) -> None:
    """先写临时文件再原子替换，避免半成品。"""
    parent = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".config.toml.", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        if os.name != "nt":
            os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _require_config(config_path: str) -> dict[str, Any]:
    if not os.path.exists(config_path):
        typer.secho(f"配置文件不存在: {config_path}", fg=typer.colors.RED)
        typer.echo("提示：运行 `python -m node_agent cli config init` 生成默认配置。")
        raise typer.Exit(code=1)
    return load_raw_config(config_path)


def _format_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return f'"{value}"'
    return str(value)


def _print_toml_like(data: dict[str, Any]) -> None:
    """简单打印 dict 为 TOML 风格文本（仅用于 show 输出）。"""
    for section, content in data.items():
        if isinstance(content, dict):
            typer.secho(f"[{section}]", bold=True)
            for k, v in content.items():
                typer.echo(f"{k} = {_format_value(v)}")
            typer.echo("")
        else:
            typer.echo(f"{section} = {_format_value(content)}")
