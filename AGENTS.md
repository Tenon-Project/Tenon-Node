# AGENTS.md

## Project

Tenon-Node — Python WebSocket node agent for Tenon Panel. It authenticates with the Panel using HMAC-SHA256, maintains a node WebSocket connection, reports telemetry, executes explicitly enabled node capabilities, and handles terminal, command, scheduled task, file, Docker, remote desktop, and plugin actions.

Entry point: `main.py`

Companion Panel repo: this repository is checked out as the Panel repo's `node/` git submodule, so the Panel root is the parent directory (`..`).

## Run

```bash
python -m venv venv
source venv/bin/activate   # Windows: .\venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

First run generates `config.toml` then exits. Fill in server host, port, node name, token, and safe-mode flags, then re-run.

### 命令行管理（CLI）

`python -m node_agent cli <command>` 提供节点进程的命令行管理（查看状态/配置/日志、控制系统服务、编辑安全配置）：

```bash
python -m node_agent cli version                 # 版本号/协议版本/平台
python -m node_agent cli status                  # 节点身份、服务器、服务状态、能力、安全开关
python -m node_agent cli info                    # 本机硬件信息
python -m node_agent cli doctor                  # 环境自检（配置/依赖/DB/服务/面板连通性）
python -m node_agent cli config show             # 打印 config.toml（敏感字段打码）
python -m node_agent cli config get safe.execute_command
python -m node_agent cli config set safe.execute_command true
python -m node_agent cli config set server.client_token <token> --force   # 高危字段需 --force
python -m node_agent cli config validate
python -m node_agent cli config init            # 生成默认 config.toml
python -m node_agent cli service status|start|stop|restart|enable|disable
python -m node_agent cli logs tail --lines 200
python -m node_agent cli logs follow
```

CLI 默认入口 `python -m node_agent`（无 `cli` 参数）仍启动节点主进程，systemd 的 `ExecStart=-m node_agent` 行为不变。

## Current Architecture

- `main.py` — bootstraps SQLite DB, creates aiohttp session, opens WebSocket.
- `utils/websocket.py` — current main `WebSocket` class: connects, authenticates, verifies signatures, dispatches `action` strings, owns service lifecycle.
- `utils/config.py` — loads and initializes `config.toml` using `tomllib`/`tomli`.
- `utils/model.py` — Peewee ORM, SQLite at `data/database.db`.
- `utils/node.py` — system metrics, node info, process list, process kill.
- `utils/tty.py` and `utils/terminal.py` — terminal session management; Paramiko on Unix, WinPTY on Windows.
- `utils/shellTaskUtils.py` — APScheduler task runner and scheduled shell/bat execution.
- `utils/executeUtils.py` — ad-hoc command execution and output streaming.
- `utils/downloadFileUtil.py` — Panel/MinIO download with SHA-256 verification.
- `utils/fileManager.py` — file manager actions under safe path policy.
- `utils/dockerManager.py` — Docker resource operations.
- `utils/remoteDesktop.py` — remote desktop relay lifecycle.
- `utils/plugin_manager.py` — node plugin loading, sandboxing, action dispatch, dependency handling.
- `utils/auth.py` — node HMAC authentication; node token is never sent over the wire.
- `utils/signUtil.py` — WebSocket HMAC signing and verification for critical actions.
- `utils/security.py` — path, UUID, hash, command, and file safety helpers.
- `node_agent/__main__.py` — module entrypoint: dispatches `cli` subcommand to the management CLI, otherwise boots the node agent (preserves `systemd ExecStart=-m node_agent`).
- `node_agent/cli/` — typer-based CLI for managing the node process from the command line (version/status/info/doctor, config show/get/set/validate/init, service start/stop/restart/status/enable/disable, logs tail/follow). `node_agent/__init__.py` owns the `__version__` single source of truth consumed by the CLI and the handshake payload.
- `node_agent/__init__.py` — defines `__version__`, the single source of truth for the node client version (read by the CLI `version` command and the handshake `node_version` field).
- `node_agent/__main__.py` — entrypoint dispatcher: `python -m node_agent` starts the node process (default, used by systemd `ExecStart`); `python -m node_agent cli <command>` invokes the CLI management tool.
- `node_agent/cli/` — Typer-based CLI for managing the node process from the command line: `version`/`status`/`info`/`doctor` (view), `config show|get|set|validate|init` (edit), `service start|stop|restart|status|enable|disable` (system service control via systemd/OpenRC/Windows), `logs tail|follow` (logs). `shared.py` holds pure helpers (config paths, masking, capability/safe-flags builders, node-info collection, init-system detection).
- `node_agent/__main__.py` — entry dispatcher: `python -m node_agent cli ...` runs the management CLI; otherwise starts the node agent (preserves the systemd `ExecStart=-m node_agent` contract).
- `node_agent/cli/` — Typer-based management CLI (`build_app`). Subcommands: `version`, `status`, `info`, `doctor`, `config {show|get|set|validate|init}`, `service {start|stop|restart|status|enable|disable}`, `logs {tail|follow}`. `shared.py` holds pure helpers (config locating/masking, capability & safe-flag builders, node-info collection, init-system detection). `node_agent/__init__.py:__version__` is the single source of truth for the client version, read by both the CLI `version` command and the WS handshake `_get_node_version()`.
- `node_agent/__init__.py` — defines `__version__`, the single source of truth for the node client version (used by CLI `version`, handshake `node_version`, packaging checks).
- `node_agent/__main__.py` — module entrypoint: runs the node main process by default (`python -m node_agent`); dispatches to the CLI tool when the first arg is `cli` (`python -m node_agent cli ...`), preserving the systemd `ExecStart=-m node_agent` contract.
- `node_agent/cli/` — typer-based CLI tool for managing the node process from the command line. `app.py` aggregates subcommands; `shared.py` holds pure helpers (config locating/loading, sensitive-field masking, capability/safe-flag builders, node-info collection, init-system detection); `commands/` implements `version`/`status`/`info`/`doctor`, `config show/get/set/validate/init`, `service start/stop/restart/status/enable/disable`, and `logs tail/follow`.
- `node_agent/__main__.py` — entrypoint dispatcher: default behaviour runs the node agent (`run_node_agent`); `python -m node_agent cli <command>` switches to the management CLI, so the systemd `ExecStart=-m node_agent` contract is preserved.
- `node_agent/__init__.py` — declares `__version__`, the single source of truth for the node client version (read by the handshake payload and the CLI `version` command).
- `node_agent/cli/` — typer-based CLI tool for managing the node process. `build_app()` mounts `version` / `status` / `info` / `doctor` top-level commands plus `config` / `service` / `logs` command groups. `shared.py` holds pure helpers (config location/masking, capability/safe-flag builders, node-info collection, init-system detection) reused across commands without instantiating the WS client.

## Active Refactor Direction

The Panel-side security matrix lives in the Panel repo (`../src/tests/security/security_cases.yml` plus `../scripts/generate_security_matrix.py`). Treat it as the target contract, not implemented state.

Target node-agent shape:

```text
node_agent/
  app.py
  lifecycle.py
  config/
    schema.py        # NodeAgentConfig, ServerConfig, SafetyConfig, CommandPolicy dataclasses
    loader.py
    safety.py
  protocol/
    actions.py       # ActionSpec registry shared with Panel expectations
    envelopes.py     # InboundEnvelope, OutboundEnvelope, SignedEnvelope
    parsers.py       # explicit dict -> dataclass parsers
    signing.py
  transport/
    auth.py
    websocket_client.py
    dispatcher.py
    outbound.py
  services/
    telemetry.py
    node_info.py
    process.py
    terminal.py
    command.py
    scheduled_tasks.py
    downloads.py
    file_manager.py
    docker.py
    remote_desktop.py
  plugins/
    manifest.py
    registry.py
    sandbox.py
    loader.py
    dependencies.py
  storage/
    models.py
    database.py
  platform/
    base.py
    linux.py
    windows.py
    loongarch.py
  security/
    paths.py
    commands.py
    tokens.py
```

Target rules:

- `main.py` should only create the app, initialize storage, and start lifecycle.
- Transport modules own aiohttp, authentication, reconnect, envelope parse/sign/verify, and dispatcher calls.
- Business services must not hold raw `ClientWebSocketResponse`; they send through `OutboundBus`/`transport.outbound`.
- `utils/websocket.py` must stop carrying business action handlers after migration.
- All complex cross-layer payloads should prefer frozen `dataclass` contracts with explicit parsers.
- Preserve agile locality: node protocol actions and plugin hooks may use module-local decorators/builders that register typed specs into a local `ActionRegistry`/plugin registry. Do not replace local declarations with far-away central hand-written action tables.
- Dispatcher/signing code should read frozen registries exported by `node_agent/protocol/actions.py`; it must not discover handlers by scanning attributes or calling `getattr(self, action_name)`.
- Do not use `getattr()`, `setattr()`, or `hasattr()` to read/write project dataclasses, protocol DTOs, typed config, request/response payloads, plugin manifests, or action definitions.
- Every inbound WebSocket action, config value, plugin manifest, file operation, Docker operation, command request, and remote desktop request must pass an explicit parser/validator before reaching services. Unknown fields should be rejected by default.
- Multi-step local state updates should be atomic where possible: write temp files then atomic rename, serialize SQLite writes or use explicit transactions, and avoid leaving half-written download/plugin/task records after failure.
- External side effects should be ordered after durable local state is written, and retries must be idempotent by task/action id.
- Services must not create unbounded long-lived threads or `time.sleep()` polling loops. Use asyncio tasks, `asyncio.Queue`, semaphores, bounded thread/process pools, or subprocess adapters.
- Long-running command/task/terminal/Docker/plugin operations must drain stdout/stderr without blocking the WebSocket receive loop and must support timeout, cancellation, kill-tree cleanup, and backpressure.
- All outbound messages must go through the bounded OutboundBus. Telemetry and progress messages may be coalesced/throttled; terminal output must be rate-limited without silent loss.
- Downloads should use async queues and semaphores, stream large files, throttle progress updates, and avoid blocking the event loop during hashing.
- Node SQLite writes should be serialized or use a controlled connection strategy to avoid `database locked` under concurrent tasks.
- Necessary dynamic usage is acceptable for plugin sandbox interception, third-party capability checks, or framework adapters, but it must be centralized and documented.
- `__import__()` should not be used as a shortcut for ordinary imports.
- Panel and Node action registries must stay in sync; when changing a WebSocket action, update both repos and add/adjust the registry comparison test.
- Critical signature policy must come from the action registry, not a hand-maintained string set in multiple files.
- Security boundary tests are mandatory for any transport, action, config, safe flag, file/path, command, Docker, remote desktop, download, plugin, or local storage change. Add or update `tests/security/*` and keep this repo's `tests/security/security_cases.yml` matrix refs satisfied so the Panel security matrix gate stays green.
- Privilege boundary regressions are release blockers: Node JWT must not act as a user token, user JWT must not act as a node token, reset node tokens must invalidate old credentials, fake node UUIDs must fail, nonce replay must fail, and disabled safe flags must reject dangerous actions.
- Do not weaken path traversal, command injection, Docker host mount, plugin sandbox escape, token masking, or signature failure tests to make refactors pass.

## Protocol Conventions

- Node authentication uses HMAC-SHA256 with timestamp; `node_token` is never transmitted.
- WebSocket token is obtained from Panel auth and used as `?token=<access_token>`.
- Critical actions must include HMAC signature with timestamp and nonce.
- Signature verification must reject missing signatures, invalid signatures, expired timestamps, and nonce replay.
- Existing action names should remain stable unless a coordinated Panel + Node protocol migration is planned.
- Current important namespaces: `node:*`, `terminal:*`, `process_list:*`, `task:*`, `execute:*`, `download_file:*`, `file_manager:*`, `docker:*`, `remote_desktop:*`, `plugin:*`.

## Safety Conventions

- `config.toml` is gitignored and auto-generated; never hardcode secrets from it.
- Config permissions should be hardened to `0600` on Unix-like systems.
- Runtime data lives under `data/`; do not assume it exists before startup.
- Use `utils/security.py` or the future `node_agent/security/*` helpers for path joining, UUID validation, SHA-256 validation, and command checks.
- Dangerous features are opt-in through safe flags: command execution, terminal, process list/kill, file writes/deletes/chmod/upload, remote desktop, Docker, plugin loading, custom host paths.
- Panel-dispatched command and scheduled-task execution must use direct argv execution through `utils/security.py:build_command_argv`; do not reintroduce `/bin/sh -c`, `cmd.exe /c`, `subprocess shell=True`, or shell control operators unless a separate high-risk capability and approval flow is added.
- File download and upload paths must not escape allowed roots unless the explicit high-risk safe flag is enabled.
- Plugin sandbox escape tests are security-critical; do not weaken them to make tests pass.

## Build

Docker-based PyInstaller packaging:

```bash
# x86
docker build -f Dockerfile -t build_node_client:x86_64 .
docker run --rm -v $(pwd)/output:/output build_node_client:x86_64

# LoongArch
docker build -f Dockerfile.loongarch -t build_node_client:loongarch64 .
docker run --rm -v $(pwd)/output:/output build_node_client:loongarch64

# auto-detect
./build.sh
```

## Tests

Current tests are `unittest`-style scripts under `tests/`.

```bash
python -m unittest discover tests
```

Refactor target test layout:

```text
tests/unit/
  test_config_schema.py
  test_action_registry.py
  test_signing.py
  test_dispatcher.py
  test_outbound.py
  test_telemetry.py
  test_process_service.py
  test_terminal_service.py
  test_command_service.py
  test_download_service.py
  test_file_manager_service.py
  test_docker_service.py
  test_remote_desktop_service.py
  test_plugin_runtime.py
tests/integration/
  test_ws_lifecycle.py
  test_panel_node_action_contract.py
  test_safe_defaults.py
```

Expected commands after refactor infrastructure exists:

```bash
python -m unittest discover tests
python -m unittest discover tests/unit
python -m unittest discover tests/integration
python scripts/check_action_registry.py --panel ..
python scripts/check_dynamic_usage.py
```

## Gotchas

- `requirements.txt` uses platform markers: `paramiko` is excluded on Windows, `pywinpty` is Windows-only.
- Windows 节点不支持节点插件 OS 沙箱（无 seccomp/sandbox）：`safe.load_plugins` 必须保持 `false`，`doctor` 会明确拒绝启用插件。Windows 终端走 WinPTY，其余节点能力与 Linux/macOS 保持一致。
- Platform behavior matters. Keep Linux, Windows, and LoongArch paths explicit in platform adapters.
- `data/`, `logs/`, terminal recordings, downloads, and SQLite DB are runtime artifacts.
- Existing `utils/websocket.py` catches some action errors by returning from the receive loop; refactor dispatcher should isolate per-message failures unless shutdown is intended.
- Do not log tokens, terminal credentials, remote desktop relay tokens, signatures, or raw Authorization headers.

## 验收规则

### 测试不能只覆盖管理员，至少覆盖以下身份：
- 系统管理员
- 普通用户
- 无对应权限的用户
如果项目实际角色与上述名称不同，以现有权限模型为准映射测试。

### API 测试必须直接调用真实 API 验证，不允许仅依赖前端间接验证，需要覆盖：
- 正常请求
- 参数缺失
- 参数类型错误
- 非法枚举值
- 资源不存在
- 无权限访问
- 跨项目访问
- 越权修改
- 重复请求
- 幂等请求
- 并发请求
- 分页
- 搜索
- 筛选
- 排序
- 大数据量
- 空数据
- 服务异常
- 上游插件异常
- 下游插件异常

### 直接 API 测试需要检查：
- HTTP 状态码
- 统一响应结构
- 错误码
- 错误信息
- 数据库最终状态
- 事件是否发布
- 审计是否记录
- 权限是否生效
- 重复执行是否产生副作用
- 失败后资源是否回滚或释放

### 浏览器 E2E 测试必须使用浏览器访问实际页面并完成操作，不能只检查页面能否打开，至少覆盖：
- 管理员完整操作流程
- 普通用户完整操作流程
- 不同项目角色的可见性和可操作性
- 无权限用户访问页面
- 直接输入受限 URL
- 列表、详情、创建、编辑、删除
- 表单校验
- 后端错误展示
- Loading 状态
- 空状态
- 长列表
- 长文本
- 大量日志
- 实时状态更新
- 页面刷新后的状态恢复
- 前进和后退
- 重复点击
- 操作中断
- 移动端
- 桌面端
- 深色模式  
*浏览器测试不能通过绕过页面直接执行 JavaScript 或伪造状态来代替真实用户操作。*

### 故障与恢复测试必须验证：
- Scheduler 重启
- Runner 重启
- Redis 数据丢失
- 事件重复投递
- 事件投递失败
- Outbox 堆积
- 节点突然离线
- GPU 消失
- 容器启动失败
- Venv 创建失败
- pip 安装失败
- 镜像拉取失败
- MinIO 上传失败
- 日志上传失败
- 任务运行中取消
- 取消超时后强制终止
- Gang 部分成员启动失败
- 预算结算失败后重试
- 数据库事务回滚
- 浏览器刷新或断线重连

### 验证恢复后不存在：
- GPU 分配泄漏
- 容器残留
- 进程残留
- 重复扣费
- 重复退费
- 重复任务
- 永久卡住的队列条目
- Job 与 QueueEntry 状态冲突
- Job 与 Runner 状态冲突
- 已结束任务仍显示运行中
- 已取消任务重新被派发

## 完整性和半成品检查：
### 所有计划功能完成后，不要立即结束，必须进行一次全局完整性审查，主动查找以下问题：
- 只创建了模型但没有业务逻辑
- 只创建了 API 但没有前端入口
- 只创建了前端入口但没有真实后端
- 页面使用了假数据或临时数据
- API 已完成但没有被调用
- 事件被发布但没有消费者
- Hook 已注册但从未触发
- 周期任务存在但没有注册或不会执行
- 权限已声明但未实际校验
- 审计动作已定义但未记录
- 配置项已定义但未在逻辑中使用
- 状态已定义但没有进入或退出路径
- 数据库字段已创建但未被读取
- 前后端字段名称或枚举不一致
- 前端路由存在但菜单或页面没有入口
- 功能只能由管理员使用，普通用户流程未接通
- 正常流程完成但异常流程没有清理
- 任务可以提交但不能恢复、取消或结算
- Checkpoint 可以生成但无法展示或恢复
- Artifact 可以上传但无法下载或清理
- 通知事件产生但没有通过系统通知能力送达
- Agent 工具已注册但权限、审批或执行链路不完整
- 测试只覆盖 Mock，没有真实集成链路
- 文档描述与实际代码不一致
- TODO、pass、stub、临时返回值或未实现分支仍存在
- 被注释掉的关键逻辑
- 因中途改动产生的废弃代码或重复实现
- 数据迁移无法在已有数据环境执行
- 插件启用、禁用、重启后功能无法恢复

### 检查方法包括：
1. 搜索 TODO、FIXME、pass、NotImplemented、stub、mock 和临时假数据。
2. 对照模型、API、路由、页面、菜单、权限、审计和测试建立功能矩阵。
3. 检查每个状态是否有完整进入、退出、失败和恢复路径。
4. 检查每个 API 是否存在真实调用方。
5. 检查每个前端按钮是否连接真实后端。
6. 检查每个事件是否存在消费者及失败处理。
7. 检查每个周期任务是否实际注册和执行。
8. 检查所有公共能力是否正确复用。
9. 再执行一次管理员与普通用户完整 E2E 回归。
10. 发现半成品、断链或中断功能时直接完善，不要只记录问题后结束。

## 插件安全与开发边界

1. 插件原则上必须运行在沙箱模式，禁止通过关闭沙箱、宿主进程注入、直接执行宿主命令等方式绕过隔离。确有必要时，必须使用 `select` 工具说明原因、风险及替代方案，经确认后再实施。

2. 插件只能通过插件 SDK 提供的能力、`plugin_api`、Hook、事件总线和已授权的公共服务与系统交互，禁止：
   - 跨插件直接访问数据库表或 ORM
   - 直接导入其他插件内部模块
   - 绕过 SDK 访问宿主文件系统、Redis、数据库或进程
   - 调用未声明、未授权的系统接口
   - 依赖宿主内部实现细节

3. 所有插件遵循零信任原则：
   - 不信任前端参数、事件载荷、Hook 参数和其他插件返回值
   - 对调用方身份、最终用户身份、项目归属和资源权限分别校验
   - 所有对象查询必须防止 IDOR 和跨项目访问
   - 所有写操作必须校验权限、状态机、幂等键和并发版本
   - Agent 调用不得继承系统管理员权限或绕过用户权限
   - 高成本、破坏性和敏感操作必须经过审批门控

4. 权限采用最小授权：
   - 插件清单中仅声明实际使用的权限
   - plugin_api 必须限制允许调用的插件和操作范围
   - Secret 只允许按引用注入，禁止读取或返回明文
   - 日志、错误信息和审计记录必须自动脱敏
   - 临时凭证必须设置最小作用域和有效期

5. 所有跨插件调用和安全敏感操作必须记录审计，包括调用插件、最终用户、项目、资源、参数摘要、结果和失败原因。

6. E2E 测试必须覆盖：
   - 未授权插件调用 plugin_api
   - 普通用户伪造管理员身份
   - Agent 越权访问其他用户或项目
   - 修改 URL、资源 ID、事件载荷或 Hook 参数越权
   - 重放审批、事件和幂等请求
   - 插件请求超出已声明权限
   - Secret、Token 和敏感环境变量是否泄漏
   - 插件禁用、重启或异常退出后的资源清理和状态恢复

7. 节点源码仓不得承载任何具体插件实现。`plugins/` 仅是被 gitignore 的运行时安装目录；禁止提交 `plugins/<plugin-id>/handler.py`、manifest、requirements、service、fixture、镜像、测试或其他业务文件。具体节点插件源码必须位于 Panel 仓 `plugins/<plugin-id>/node/`。

8. 节点核心只能提供中性的插件加载器、沙箱、能力 Port、动作注册表、签名同步、哈希校验、原子安装和失败回滚。Panel 插件只能通过 `plugin:sync` 下发经校验的 bundle，或调用已注册的通用 action/DTO；禁止把 Panel 插件 ID、领域前缀、任务名、数据模型、safe flag、缓存键或固定路径写进节点核心。

9. 节点公共测试只能验证通用协议、安全、同步、安装、回滚和运行时能力。任何插件专属单元、集成、安全、E2E、fixture、镜像或部署测试必须位于 Panel 插件目录，例如 `Tenon/plugins/<plugin-id>/tests/node/`；禁止以中性文件名、字符串拼接、编码或白名单隐藏领域耦合。

10. Panel 的 `plugin:sync` 动作必须经过节点 HMAC 签名，bundle 本体必须再经过独立 Ed25519 发布密钥签名。节点必须在下载前验证发布者、时间窗与签名，在安装和每次加载时复验原始签名归档、owner/version/size/SHA-256、归档成员和 manifest；安装必须原子替换，加载失败必须恢复旧目录与旧运行时。节点不得自行拉取插件 Git 仓库、从内置源码复制插件或根据插件 ID 分支执行宿主逻辑。

11. 跨仓库插件边界是发布阻断项。修改节点 action、配置、Docker、进程、遥测、测试或安全策略后，必须从本仓运行 `python3 ../scripts/check_plugin_boundaries.py --repository-root .. --companion-root .`；检查必须拒绝 Node 仓已跟踪的任何 `plugins/<plugin-id>/` 源码，不得加排除项绕过。

12. 生产节点连接必须支持并优先启用 mTLS：Node 校验 Panel 主机名和 CA，并向 Panel 提供节点客户端证书；Panel 侧证书指纹必须绑定节点身份。客户端证书不得复用于第三方对象存储请求，TLS 私钥文件必须是非符号链接且权限不宽于 `0600`。预签名制品 URL 默认必须使用 HTTPS；仅精确命中可信主机的私网实验环境可显式开启 `allow_insecure_trusted_download_http`，禁止静默降级。

13. 节点插件可以注册多个逻辑通道，但不能创建连接。动态 action 只能使用宿主管理的 `control`、`telemetry`、`command`，`terminal` 和自定义通道一律拒绝；每插件 action 数、通道数、全局/单通道消息速率、并发、payload 和超时由节点配置统一收紧，manifest 不得覆盖系统上限。

14. 节点插件必须运行在独立工作进程，使用 `python -I`、净化环境、签名归档源码启动消息、最小导入白名单、受限 builtins、降权用户、资源限制和平台 OS 沙箱。默认要求 Linux seccomp 或 macOS sandbox 可用，否则拒绝加载；禁止 `requirements.txt`、在线 pip、任意 socket、任意文件、任意子进程、关闭沙箱和宿主内部模块访问，所有副作用必须经显式 Runtime Port。

15. 插件崩溃、超时或输出异常不得影响节点宿主。宿主必须终止插件进程组、限制重启并在连续崩溃后熔断；stdout/stderr 必须脱敏、截断、限流后通过通用签名 `plugin:runtime_log` 回传。禁用、卸载、升级失败和重连必须清理动态 action、工作进程及 Runtime Port 资源。

16. 节点插件安全测试是发布阻断项，至少覆盖未知发布者、签名篡改/过期、原始归档和安装文件篡改、mTLS 错证书与伪造代理头、路径穿越/链接/压缩炸弹、网络/进程/文件/反射逃逸、未声明或跨 owner action、通道和速率滥用、payload/JSON-RPC 畸形、日志泄密与洪泛、超时/崩溃/熔断、宿主存活和升级回滚。

发现依赖关闭沙箱、直接访问宿主内部资源或绕过插件 SDK 的现有实现时，必须优先整改，不得在其上继续增加功能。

## 开发新功能前需检查

规划前先检查现有架构、插件 SDK、公共服务、相似功能、权限体系和前后端实现，明确哪些能力可以直接复用。通知、Webhook、审批、审计、Secret、Realtime、任务调度等通用能力应由系统提供，禁止在插件内重复设计。

插件默认必须保持沙箱运行，只能使用插件 SDK、plugin_api、Hook、事件和已授权公共接口，禁止跨插件访问数据库、导入其他插件内部模块或绕过 SDK 使用宿主资源。规划需遵循零信任和最小权限原则，考虑用户身份、项目归属、调用插件、权限校验、IDOR、幂等、并发、审批、审计和敏感信息脱敏。

如果功能范围、交互方式、技术选型、插件归属或兼容策略存在关键歧义，使用 `select` 工具集中询问我，并给出推荐方案；能从现有代码确定的内容自行判断，不要频繁中断。

最终输出一份可直接执行的规划，至少包含：

1. 功能目标、用户场景和非目标
2. 当前能力与缺口分析
3. 系统公共能力复用方案
4. 插件边界和模块归属
5. 数据模型及迁移设计
6. API、plugin_api、Hook 和事件设计
7. 前端页面、入口和交互流程
8. 权限、审批、审计和安全设计
9. 状态机、幂等、并发和异常恢复
10. 与现有功能的兼容及影响范围
11. 分阶段实施顺序和依赖关系
12. 管理员、普通用户及不同角色的 E2E 测试场景
13. 浏览器测试、直接 API 测试和故障恢复测试
14. 风险、待确认事项及验收标准

规划必须具体到模型、接口、页面和调用链，不要只给概念性建议；同时检查是否会产生只有后端、只有页面、事件无消费者或流程无法接通的半成品设计。
