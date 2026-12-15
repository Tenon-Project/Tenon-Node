# Tenon-Node

使用宿主 Docker 套接字的容器化节点须在 `config.toml` 的 `[safe]` 中配置 `host_data_root`。例如将宿主机 `/srv/tenon/data` 挂到节点容器 `/app/data` 时，填写 `host_data_root = "/srv/tenon/data"` 并重启节点。裸机节点可留空。若容器化节点需启用按进程 GPU 采样归因（NVML PID 关联兄弟训练容器进程），还须以 `pid: host`（`docker run --pid=host`）启动节点容器。

**Tenon** 集群管理系统的跨平台节点客户端（Node Agent），负责与控制面板保持安全长连接、采集主机与加速器遥测数据、执行受控指令，并运行沙箱化的节点侧插件。

> 源自开源项目 [ServerManager-Node](https://github.com/infinite-superstring/ServerManager-Node)，沿用原仓库 GPL-3.0 协议。本仓库通常作为 git 子模块挂载在 [Tenon](https://github.com/skyfsj/Tenon) 主仓的 `node/` 目录下。

## 主要功能

- **多通道实时通信**：基于 WebSocket 与控制面通信，采用带时间戳的 HMAC-SHA256 认证与关键指令双向防重放签名。
- **主机与容器管理**：系统/GPU 指标采集、进程与文件操作、交互式终端、Docker 容器与镜像管理、网络诊断、系统用户治理。
- **节点插件隔离运行时**：支持接收控制面下发的 Ed25519 签名插件 bundle，并在独立隔离进程与 OS 沙箱中运行。
- **自带运维 CLI**：无需手工改配置文件即可在节点本机查状态、做自检、改配置、管服务、看日志。

## 安装与部署

### 推荐：由控制面板一键安装

在 Tenon 控制面板添加节点时，Panel 会自动下发对应平台的安装包、`config.toml` 与安装脚本：

- **Linux**：默认安装至 `/opt/node-client`，自动注册为 `node-client` systemd 服务；
- **Windows**：自动创建 `TenonNode` 系统服务并托管运行 `main.exe`。

手动执行安装脚本：

```bash
# Linux
sudo ./scripts/install.sh --install-dir /opt/node-client

# Windows (PowerShell 管理员权限)
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -InstallDir "C:\Program Files\TenonNode"
```

### 源码本地运行

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 生成默认配置并启动
python3 -m node_agent cli config init
python3 main.py
```

### 打包可执行文件

```bash
# x86_64（通过 Docker 构建并导出到 ./output）
docker build -t tenon-node-builder .
docker run --rm -v "$(pwd)/output:/output" tenon-node-builder

# LoongArch64
docker build -f Dockerfile.loongarch -t tenon-node-builder-loongarch .
docker run --rm -v "$(pwd)/output:/output" tenon-node-builder-loongarch
```

## 节点 CLI 速查

统一入口为 `python3 -m node_agent cli <command>`（二进制安装后可直接用 `node-client <command>`）：

```bash
# 基础信息与健康诊断
python3 -m node_agent cli version
python3 -m node_agent cli status                        # 节点身份、连接状态、能力与安全开关
python3 -m node_agent cli info                          # OS / CPU / 内存 / 磁盘概览
python3 -m node_agent cli doctor                        # 全量环境自检（可加 --skip-connectivity）

# 配置读写（保留注释、原子写回、权限 0600）
python3 -m node_agent cli config show                   # 默认对敏感字段打码（--reveal 查看原文）
python3 -m node_agent cli config get safe.execute_command
python3 -m node_agent cli config set safe.execute_command true
python3 -m node_agent cli config set server.client_token <token> --force
python3 -m node_agent cli config validate

# 系统服务管理（自动识别 systemd / OpenRC / Windows）
python3 -m node_agent cli service status
sudo python3 -m node_agent cli service restart
sudo python3 -m node_agent cli service enable

# 日志查看
python3 -m node_agent cli logs tail --lines 100
python3 -m node_agent cli logs follow
```

常用全局选项：`-c / --config <path>` 指定 `config.toml`（默认读取 `NODE_CONFIG` 或当前目录）；`--service-name <name>` 覆盖默认服务名。

> 注：macOS（`launchd`）暂不提供系统服务托管，执行 `service` 子命令时会给出明确提示。

## 测试与协议校验

```bash
# 运行单元与安全测试
python3 -m pytest tests/unit tests/security

# 在主仓根目录校验 Panel / Node / 契约三端协议一致性
python3 scripts/check_action_registry_parity.py --node-repo ./node --contract src/protocol-contract/actions.json --json
```

## 许可证

本仓库沿用 **GNU General Public License v3.0 (GPLv3)** 许可协议，详见 [LICENSE](./LICENSE)。
