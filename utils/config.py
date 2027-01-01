import os.path
import stat
from copy import deepcopy

from utils.logger import logger

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

DEFAULT_SAFE_CONFIG = {
    "execute_command": False,
    "connect_terminal": False,
    "terminal_default_user": "",
    "download_file": False,
    "process_list": False,
    "process_kill": False,
    "load_plugins": False,
    "file_manager": False,
    "file_manager_read": True,
    "file_manager_write": False,
    "file_manager_delete": False,
    "file_manager_chmod": False,
    "file_manager_upload": False,
    "remote_desktop": False,
    "docker_manager": False,
    "docker_image_manage": False,
    "docker_container_manage": False,
    "docker_network_manage": False,
    "docker_volume_manage": False,
    "docker_config_manage": False,
    "docker_compose_manage": False,
    "allow_docker_privileged": False,
    "allow_docker_host_mounts": False,
    # 节点自身跑在容器里并经 docker.sock 创建兄弟容器时，节点内数据根
    # （/app/data）对宿主 daemon 不可见。配置本项后，托管工作区挂载前会把该
    # 前缀替换成宿主路径；留空表示节点直接运行在宿主上，行为不变。
    "host_data_root": "",
    "trusted_download_hosts": "",
    "allow_insecure_trusted_download_http": False,
    "allow_unrestricted_docker_registries": False,
    "docker_allowed_registries": "docker.io,registry-1.docker.io,index.docker.io",
    "file_manager_root": "data/file_manager",
    "allow_custom_file_manager_root": False,
    "allow_file_manager_host_path": False,
    "allow_unknown_ssh_host": False,
    "allow_custom_download_path": False,
    "allow_custom_exec_path": False,
    "strict_command_policy": True,
    "system_operation": False,
    "system_maintenance": False,
    "system_service_management": False,
    "system_firewall_management": False,
    "gpu_health_collect": True,
    "storage_inventory": True,
    "inventory_collect": True,
    "package_inventory_collect": True,
    "package_cache_preview": True,
    "storage_manage": False,
    "storage_destructive": False,
    "storage_config": False,
}

DEFAULT_PLUGIN_RUNTIME_CONFIG = {
    "trusted_signing_keys": [],
    "max_actions_per_plugin": 32,
    "max_channels_per_plugin": 3,
    "max_inflight_actions": 4,
    "max_messages_per_minute": 240,
    "max_messages_per_channel_per_minute": 120,
    "max_payload_bytes": 262144,
    "worker_restart_limit": 3,
    "worker_restart_window_seconds": 300,
    "worker_memory_limit_mb": 256,
    "worker_nofile_limit": 64,
    "worker_process_limit": 32,
    "worker_log_lines_per_minute": 120,
    "worker_log_line_bytes": 4096,
    "sandbox_user": "nobody",
    "worker_require_os_sandbox": True,
    "device_access_auto_create_user": False,
    "python_package_installer": "auto",
    "python_uv_sha256": "",
}


class config:
    """节点配置文件访问器。

    解析结果保存在**类属性**上：进程内多处把 ``config().get_config`` 捕获成
    回调（websocket 客户端、插件管理器），而 ``config()`` 每次构造都是新实例。
    若解析结果放实例属性，``set_section_value`` 只更新自己那份，回调仍返回
    旧值（例如数据根切换后运行时仍读旧根）。共享一份后"写盘 + 更新内存"
    对全部持有者一致生效。
    """

    __config = None

    def __init__(self):
        try:
            self.__load()
        except RuntimeError:
            logger.error('配置文件加载失败，应用启动失败')
            raise RuntimeError("配置文件加载失败，客户端启动失败")

    def __load(self):
        if not os.path.exists("config.toml"):
            self.__init_config()
        try:
            with open("config.toml", "rb") as f:
                # 赋值到类属性：`self.__config = ...` 会创建一个实例属性并遮蔽
                # 类级共享字典，导致其它持有者继续读旧内容。
                type(self).__config = tomllib.load(f)
                self.__ensure_safe_defaults()
                self.__ensure_plugin_runtime_defaults()
                self.__harden_config_permissions()
                logger.info("配置文件加载完成")
        except Exception as err:
            logger.error(err)
            raise RuntimeError("配置文件加载失败")

    def __init_config(self):
        file_data = """[server]
# 服务器地址
server_host = "127.0.0.1"
# 服务器端口号
server_port = 8080
# 启用SSL（生产环境默认开启；本地调试如确需明文连接再改为false）
enable_SSL = true
# 客户端名称
client_name = "client"
node_uuid = ""
# 客户端Token(需与客户端名称对应，请勿提交真实Token)
client_token = ""
# 强制要求节点客户端证书（启用前必须配置证书和私钥）
require_mtls = false
# 私有 CA、节点客户端证书和私钥路径；留空时使用系统 CA 且不发送客户端证书
panel_tls_ca_file = ""
# 受管 APT/YUM 源须显式登记面板 HTTPS origin；留空不接管。
os_repo_origin = ""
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
# 本地 PTY 终端默认降权系统用户（配置后优先于服务端请求，留空则使用当前进程用户或请求用户）
terminal_default_user = ""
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
# 容器化节点：节点内数据根对应的宿主绝对路径（如 /var/lib/tenon/node-data）。
# 配置后托管工作区的 bind 挂载会使用宿主路径；裸机节点留空。
host_data_root = ""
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
# 启用节点端危险命令二次拦截
strict_command_policy = true"""
        file_data += """

[plugin_runtime]
# Panel 节点插件发布公钥，格式为 key_id:base64，每次轮换可并存多个公钥
trusted_signing_keys = []
# 单插件可注册的动作与系统通道上限
max_actions_per_plugin = 32
max_channels_per_plugin = 3
# 单插件并发、消息速率和单消息大小限制
max_inflight_actions = 4
max_messages_per_minute = 240
max_messages_per_channel_per_minute = 120
max_payload_bytes = 262144
# 插件工作进程崩溃后的熔断策略
worker_restart_limit = 3
worker_restart_window_seconds = 300
# 插件工作进程资源限制
worker_memory_limit_mb = 256
worker_nofile_limit = 64
worker_process_limit = 32
# 插件日志回传限制
worker_log_lines_per_minute = 120
worker_log_line_bytes = 4096
# Agent 以 root 运行时，插件工作进程降权到该用户
sandbox_user = "nobody"
# 默认要求 Linux seccomp 或 macOS sandbox；不可用时拒绝加载插件
worker_require_os_sandbox = true
# device.access 目标服务账号不存在时是否允许自动创建系统账号
device_access_auto_create_user = false
python_package_installer = "auto"
# administrator verifies official uv binary; no automatic installation/download
python_uv_sha256 = """""
        with open("config.toml", "w",encoding='utf-8') as f:
            f.write(file_data)
        self.__harden_config_permissions()
        logger.info("配置文件已初始化，请填写完成后重启本程序")
        exit(0)

    def __harden_config_permissions(self):
        if os.name == 'nt' or not os.path.exists("config.toml"):
            return
        try:
            mode = stat.S_IMODE(os.stat("config.toml").st_mode)
            if mode & 0o077:
                os.chmod("config.toml", 0o600)
                logger.warning("已收紧config.toml权限为0600")
        except Exception as err:
            logger.warning(f"收紧config.toml权限失败: {err}")

    def __ensure_safe_defaults(self):
        safe = self.__config.setdefault("safe", {})
        missing = {key: value for key, value in DEFAULT_SAFE_CONFIG.items() if key not in safe}
        if not missing:
            return
        safe.update(deepcopy(missing))
        try:
            self.__write_missing_safe_defaults(missing)
            logger.warning(f"已补全config.toml缺失安全配置项: {', '.join(missing.keys())}")
        except Exception as err:
            logger.warning(f"补全config.toml安全配置项失败: {err}")

    def __ensure_plugin_runtime_defaults(self):
        """补齐节点插件通用运行时安全配置。"""
        runtime = self.__config.setdefault("plugin_runtime", {})
        missing = {
            key: deepcopy(value)
            for key, value in DEFAULT_PLUGIN_RUNTIME_CONFIG.items()
            if key not in runtime
        }
        if not missing:
            return
        runtime.update(missing)
        try:
            self.__write_missing_section_defaults("plugin_runtime", missing)
            logger.warning(f"已补全config.toml缺失插件运行时配置项: {', '.join(missing.keys())}")
        except Exception as err:
            logger.warning(f"补全config.toml插件运行时配置项失败: {err}")

    def __write_missing_safe_defaults(self, missing: dict):
        self.__write_missing_section_defaults("safe", missing)

    def __write_missing_section_defaults(self, section_name: str, missing: dict):
        """把缺失默认值写入指定 TOML section。"""
        with open("config.toml", "r", encoding="utf-8") as f:
            lines = f.readlines()

        section_start = None
        section_end = len(lines)
        for index, line in enumerate(lines):
            stripped = line.strip()
            if stripped == f"[{section_name}]":
                section_start = index
                continue
            if section_start is not None and index > section_start and stripped.startswith("[") and stripped.endswith("]"):
                section_end = index
                break

        insert_lines = ["\n# 自动补全的安全配置项，请按需调整\n"]
        insert_lines.extend(f"{key} = {self.__toml_value(value)}\n" for key, value in missing.items())
        if section_start is None:
            if lines and lines[-1].strip():
                lines.append("\n")
            lines.extend([f"[{section_name}]\n", *insert_lines])
        else:
            lines[section_end:section_end] = insert_lines

        with open("config.toml", "w", encoding="utf-8") as f:
            f.writelines(lines)

    @staticmethod
    def __toml_value(value):
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, list):
            return "[" + ", ".join(config.__toml_value(item) for item in value) + "]"
        escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'

    def reload(self):
        logger.debug("重新加载配置文件......")
        self.__load()

    def get_config(self):
        return self.__config

    def set_section_value(self, section_name: str, key: str, value) -> None:
        """把单个键写回 config.toml 并同步内存值。

        只处理标量与该 section 中已存在键的覆盖：新增键走注释块尾部追加，
        已有键就地替换整行，避免把用户手写的格式与注释冲掉。
        """
        import re as _re

        if not _re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ValueError(f"非法配置键: {key!r}")
        if not _re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", section_name):
            raise ValueError(f"非法配置段: {section_name!r}")
        rendered = self.__toml_value(value)
        with open("config.toml", "r", encoding="utf-8") as handle:
            lines = handle.readlines()
        section_start = None
        section_end = len(lines)
        for index, line in enumerate(lines):
            stripped = line.strip()
            if stripped == f"[{section_name}]":
                section_start = index
                continue
            if section_start is not None and index > section_start and stripped.startswith("[") and stripped.endswith("]"):
                section_end = index
                break
        if section_start is None:
            if lines and lines[-1].strip():
                lines.append("\n")
            lines.extend([f"[{section_name}]\n", f"{key} = {rendered}\n"])
        else:
            replaced = False
            pattern = _re.compile(rf"^\s*{_re.escape(key)}\s*=")
            for index in range(section_start + 1, section_end):
                if pattern.match(lines[index]):
                    lines[index] = f"{key} = {rendered}\n"
                    replaced = True
                    break
            if not replaced:
                lines.insert(section_end, f"{key} = {rendered}\n")
        temporary = "config.toml.tmp"
        # config.toml 含 client_token 等敏感值：必须先以 0600 建临时文件再
        # 原子替换，否则默认 umask 会让替换后的正式文件变成 0644。
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.writelines(lines)
            os.chmod(temporary, 0o600)
            os.replace(temporary, "config.toml")
        except OSError:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        # replace 已经生效：此时 chmod 失败**不能再抛**。抛出去会让调用方
        # 以为配置没写成功并回滚数据目录，而磁盘上配置已指向新根——节点重启
        # 后就指向一个已被回滚删除的目录。权限收紧失败只记录，替换本身
        # 用的是 0600 临时文件，正式文件的内容已经安全。
        try:
            os.chmod("config.toml", 0o600)
        except OSError as err:
            logger.warning(f"收紧 config.toml 权限失败（内容已写入）: {err}")
        section = self.__config.setdefault(section_name, {})
        if isinstance(section, dict):
            section[key] = value
