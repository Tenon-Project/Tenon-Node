#!/usr/bin/env bash
# Tenon Node Client 安装脚本（源码化运行模式）
#
# 在目标主机上：探测包管理器 → 安装系统 Python → 创建 venv → 安装依赖
# → 部署源码 → 渲染并安装系统服务（systemd 或 OpenRC）→ 启动并健康检查。
#
# 每个步骤为独立函数并带独立退出码，便于 Agent 诊断"哪一步失败"。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---- 默认参数 ----
INSTALL_DIR="/opt/node-client"
VENV_DIR=""
PYTHON_VERSION=""
SOURCE_URL=""
SOURCE_SHA256=""
REQUIREMENTS_URL=""
REQUIREMENTS_SHA256=""
WHEELHOUSE_URL=""
WHEELHOUSE_SHA256=""
INSTALL_DOCKER="skip"
SERVICE_NAME="node-client"
SERVICE_TEMPLATE_PATH=""
CONFIG_NAME="config.toml"
BINARY_NAME="main"
# 源码化运行入口模块；为兼容旧二进制模式保留 --binary-name
ENTRYPOINT="-m node_agent"

# ---- 日志 ----
log() { printf '[install] %s\n' "$*" >&2; }
warn() { printf '[install][WARN] %s\n' "$*" >&2; }
die() { printf '[install][ERROR] %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: install.sh [options]
  --install-dir PATH           安装目录（默认 /opt/node-client）
  --venv-dir PATH              虚拟环境目录（默认 <install-dir>/venv）
  --python-version VER         期望的 Python 版本（如 3.11，仅作记录与探测，不强制）
  --source-url URL             节点客户端源码包下载地址
  --source-sha256 HASH         源码包 SHA-256
  --requirements-url URL       requirements.txt 下载地址
  --requirements-sha256 HASH   requirements.txt SHA-256
  --wheelhouse-url URL         离线 wheelhouse 下载地址（可选）
  --wheelhouse-sha256 HASH     wheelhouse SHA-256（可选）
  --install-docker auto|skip   是否自动安装 Docker（默认 skip）
  --service-name NAME          服务名（默认 node-client）
  --service-template PATH      systemd/OpenRC 服务模板路径（可选）
  --config-name NAME           配置文件名（默认 config.toml）
  --binary-name NAME           兼容旧二进制模式的入口名（默认 main，源码模式下不使用）
  --entrypoint ARGS            源码运行入口（默认 "-m node_agent"）
EOF
}

# ---- 参数解析 ----
while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --venv-dir) VENV_DIR="${2:-}"; shift 2 ;;
    --python-version) PYTHON_VERSION="${2:-}"; shift 2 ;;
    --source-url) SOURCE_URL="${2:-}"; shift 2 ;;
    --source-sha256) SOURCE_SHA256="${2:-}"; shift 2 ;;
    --requirements-url) REQUIREMENTS_URL="${2:-}"; shift 2 ;;
    --requirements-sha256) REQUIREMENTS_SHA256="${2:-}"; shift 2 ;;
    --wheelhouse-url) WHEELHOUSE_URL="${2:-}"; shift 2 ;;
    --wheelhouse-sha256) WHEELHOUSE_SHA256="${2:-}"; shift 2 ;;
    --install-docker) INSTALL_DOCKER="${2:-skip}"; shift 2 ;;
    --service-name) SERVICE_NAME="${2:-}"; shift 2 ;;
    --service-template) SERVICE_TEMPLATE_PATH="${2:-}"; shift 2 ;;
    --config-name) CONFIG_NAME="${2:-}"; shift 2 ;;
    --binary-name) BINARY_NAME="${2:-}"; shift 2 ;;
    --entrypoint) ENTRYPOINT="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unsupported argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$INSTALL_DIR" ]] || die "Missing --install-dir"
[[ -n "$SERVICE_NAME" ]] || die "Missing --service-name"
[[ -n "$SOURCE_URL" && -n "$SOURCE_SHA256" ]] || die "Missing --source-url/--source-sha256"
[[ -n "$REQUIREMENTS_URL" && -n "$REQUIREMENTS_SHA256" ]] || die "Missing --requirements-url/--requirements-sha256"
[[ -z "$VENV_DIR" ]] && VENV_DIR="${INSTALL_DIR}/venv"

CONFIG_PATH="${INSTALL_DIR}/${CONFIG_NAME}"
VENV_PYTHON="${VENV_DIR}/bin/python"

# ============================================================
# 步骤 1：探测包管理器
# 输出：apt|yum|dnf|apk|pacman|unsupported
# ============================================================
detect_pkg_manager() {
  if command -v apt-get >/dev/null 2>&1; then echo "apt"
  elif command -v dnf >/dev/null 2>&1; then echo "dnf"
  elif command -v yum >/dev/null 2>&1; then echo "yum"
  elif command -v apk >/dev/null 2>&1; then echo "apk"
  elif command -v pacman >/dev/null 2>&1; then echo "pacman"
  else echo "unsupported"
  fi
}

# ============================================================
# 步骤 2：安装系统 Python + venv + pip
# ============================================================
ensure_python() {
  local pkg_mgr="$1"
  case "$pkg_mgr" in
    apt)
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -y
      apt-get install -y python3 python3-venv python3-pip ca-certificates curl
      ;;
    dnf)
      # --allowerasing 处理 curl-minimal 与 curl 的包冲突（Rocky/CentOS 常见）
      dnf install -y --allowerasing python3 python3-pip ca-certificates curl
      ;;
    yum)
      yum install -y python3 python3-pip ca-certificates curl
      ;;
    apk)
      apk add --no-cache python3 py3-pip ca-certificates curl bash
      ;;
    pacman)
      pacman -Sy --noconfirm python python-pip ca-certificates curl
      ;;
    *) die "不支持的包管理器，无法安装 Python: $pkg_mgr" ;;
  esac
  command -v python3 >/dev/null 2>&1 || die "python3 安装后仍不可用"
}

# ============================================================
# 步骤 2.5：探测可用 Python 版本（>=3.9）
# 返回可用的 python3 路径，版本过低则退出
# ============================================================
resolve_python() {
  local py
  py="$(command -v python3 || true)"
  [[ -n "$py" ]] || die "找不到 python3"
  local ver
  ver="$("$py" -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null || echo 0.0)"
  local major minor
  major="${ver%%.*}"
  minor="${ver#*.}"
  if [[ "$major" -lt 3 || ( "$major" -eq 3 && "$minor" -lt 9 ) ]]; then
    die "Python 版本过低: $ver（需要 >=3.9），请手动安装新版 Python"
  fi
  echo "$py"
}

# ============================================================
# 步骤 3：创建虚拟环境
# ============================================================
create_venv() {
  local py="$1"
  "$py" -m venv "$VENV_DIR"
  # 不同发行版的 venv 可能只生成 bin/python3 而无 bin/python（如 Alpine），
  # 统一解析为实际存在的解释器路径，并补一个 python 软链接保证后续兼容。
  local venv_bin="${VENV_DIR}/bin"
  if [[ ! -x "${venv_bin}/python" && -x "${venv_bin}/python3" ]]; then
    ln -sf python3 "${venv_bin}/python"
  fi
  # 重新解析 VENV_PYTHON（覆盖 source 阶段的静态赋值）
  if [[ -x "${venv_bin}/python" ]]; then
    VENV_PYTHON="${venv_bin}/python"
  elif [[ -x "${venv_bin}/python3" ]]; then
    VENV_PYTHON="${venv_bin}/python3"
  else
    die "venv 创建后未找到 python 解释器: $venv_bin"
  fi
  "$VENV_PYTHON" -m pip install --upgrade pip
}

# ============================================================
# 步骤 4：安装依赖（requirements，可选 wheelhouse 离线）
# ============================================================
install_deps() {
  local req_file="$1"
  if [[ -n "$WHEELHOUSE_URL" ]]; then
    local wh_dir="${INSTALL_DIR}/.wheelhouse"
    mkdir -p "$wh_dir"
    curl -fsSL "$WHEELHOUSE_URL" -o "${wh_dir}/wheelhouse.tar.gz"
    verify_sha256 "${wh_dir}/wheelhouse.tar.gz" "$WHEELHOUSE_SHA256"
    tar -xzf "${wh_dir}/wheelhouse.tar.gz" -C "$wh_dir"
    "$VENV_PYTHON" -m pip install --no-index --find-links "$wh_dir" -r "$req_file"
  else
    "$VENV_PYTHON" -m pip install -r "$req_file"
  fi
}

# ============================================================
# 步骤 5：部署源码包（下载 + sha256 校验 + 解包，防路径穿越）
# ============================================================
deploy_source() {
  local src_archive="${INSTALL_DIR}/.source.tar.gz"
  curl -fsSL "$SOURCE_URL" -o "$src_archive"
  verify_sha256 "$src_archive" "$SOURCE_SHA256"
  # 解包到临时目录再原子替换，避免半成品
  local staging="${INSTALL_DIR}/.source-staging"
  rm -rf "$staging"
  mkdir -p "$staging"
  tar -xzf "$src_archive" -C "$staging"
  # 防路径穿越：拒绝绝对路径或 .. 成员
  if tar -tzf "$src_archive" | grep -E '^/|\.\.' ; then
    die "源码包包含不安全路径成员"
  fi
  # 若解包后是单一顶层目录，提升其内容
  local top
  top="$(find "$staging" -mindepth 1 -maxdepth 1 -type d | head -n1 || true)"
  local count
  count="$(find "$staging" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')"
  if [[ "$count" -eq 1 && -n "$top" ]]; then
    _sync_tree "$top/" "${INSTALL_DIR}/"
  else
    _sync_tree "$staging/" "${INSTALL_DIR}/"
  fi
  rm -rf "$staging" "$src_archive"
}

# 同步目录树：优先 rsync，不可用时回退到 cp -a（部分发行版 slim 镜像无 rsync）
_sync_tree() {
  local src="$1" dst="$2"
  if command -v rsync >/dev/null 2>&1; then
    rsync -a "$src" "$dst"
  else
    mkdir -p "$dst"
    cp -a "${src%/}"/* "${src%/}"/.[!.]* "$dst" 2>/dev/null || cp -a "${src%/}"/* "$dst"
  fi
}

# ============================================================
# 步骤 6：自动安装 Docker（可选模块，失败降级为警告）
# ============================================================
ensure_docker() {
  local pkg_mgr="$1"
  if command -v docker >/dev/null 2>&1; then
    log "docker 已安装，跳过"
    return 0
  fi
  case "$pkg_mgr" in
    apt)
      export DEBIAN_FRONTEND=noninteractive
      apt-get install -y apt-transport-https ca-certificates curl gnupg lsb-release
      install -m 0755 -d /etc/apt/keyrings
      curl -fsSL https://download.docker.com/linux/$(. /etc/os-release; echo "$ID")/gpg \
        | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
      chmod a+r /etc/apt/keyrings/docker.gpg
      echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/$(. /etc/os-release; echo "$ID") $(lsb_release -cs) stable" \
        > /etc/apt/sources.list.d/docker.list
      apt-get update -y
      apt-get install -y docker-ce docker-ce-cli containerd.io
      ;;
    dnf)
      dnf install -y --allowerasing dnf-plugins-core
      dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
      dnf install -y --allowerasing docker-ce docker-ce-cli containerd.io
      ;;
    yum)
      yum install -y yum-utils
      yum-config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
      yum install -y docker-ce docker-ce-cli containerd.io
      ;;
    apk)
      apk add --no-cache docker docker-cli-compose
      ;;
    pacman)
      pacman -Sy --noconfirm docker docker-compose
      ;;
    *)
      warn "不支持的包管理器，跳过 Docker 安装: $pkg_mgr"
      return 0
      ;;
  esac
  if command -v systemctl >/dev/null 2>&1; then
    systemctl enable --now docker || warn "docker 服务启用失败"
  fi
}

# ============================================================
# 步骤 7：探测 init 系统（systemd / openrc）
# ============================================================
detect_init_system() {
  if command -v systemctl >/dev/null 2>&1; then echo "systemd"
  elif command -v rc-update >/dev/null 2>&1; then echo "openrc"
  else echo "none"
  fi
}

# ============================================================
# 步骤 8：渲染服务单元（systemd 模板占位符替换）
# ============================================================
render_service_unit() {
  local template_source="$1"
  local rendered_path="$2"
  sed \
    -e "s|{{INSTALL_DIR}}|${INSTALL_DIR}|g" \
    -e "s|{{VENV_PYTHON}}|${VENV_PYTHON}|g" \
    -e "s|{{CONFIG_PATH}}|${CONFIG_PATH}|g" \
    -e "s|{{SERVICE_NAME}}|${SERVICE_NAME}|g" \
    -e "s|{{ENTRYPOINT}}|${ENTRYPOINT}|g" \
    "$template_source" > "$rendered_path"
}

# ============================================================
# 步骤 9：安装并启动服务（systemd / OpenRC 分流）
# ============================================================
install_and_start_service() {
  local init_sys="$1"
  local unit_path="$2"
  case "$init_sys" in
    systemd)
      systemctl daemon-reload
      systemctl enable "${SERVICE_NAME}.service"
      systemctl restart "${SERVICE_NAME}.service"
      systemctl is-active --quiet "${SERVICE_NAME}.service" \
        || die "服务启动后状态非 active"
      ;;
    openrc)
      rc-update add "${SERVICE_NAME}" default
      rc-service "${SERVICE_NAME}" restart
      rc-service "${SERVICE_NAME}" status \
        || die "服务启动后状态非 running"
      ;;
    *)
      die "不支持的 init 系统，无法注册服务"
      ;;
  esac
}

# ============================================================
# 工具：SHA-256 校验
# ============================================================
verify_sha256() {
  local file="$1" expected="$2"
  [[ -n "$expected" ]] || return 0
  local actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  fi
  [[ "$actual" = "$expected" ]] || die "SHA-256 校验失败: $file (期望 $expected 实际 $actual)"
}

# ============================================================
# 主流程
# ============================================================
main() {
  log "安装目录: $INSTALL_DIR"
  log "虚拟环境: $VENV_DIR"
  mkdir -p "$INSTALL_DIR"

  log "步骤1: 探测包管理器"
  local pkg_mgr
  pkg_mgr="$(detect_pkg_manager)"
  log "包管理器: $pkg_mgr"
  [[ "$pkg_mgr" != "unsupported" ]] || die "无法识别包管理器"

  log "步骤2: 安装系统 Python"
  ensure_python "$pkg_mgr"

  log "步骤2.5: 校验 Python 版本"
  local py_bin
  py_bin="$(resolve_python)"

  log "步骤3: 创建虚拟环境"
  create_venv "$py_bin"

  log "步骤4: 下载并校验 requirements"
  local req_file="${INSTALL_DIR}/requirements.txt"
  curl -fsSL "$REQUIREMENTS_URL" -o "$req_file"
  verify_sha256 "$req_file" "$REQUIREMENTS_SHA256"

  log "步骤4.1: 安装依赖"
  install_deps "$req_file"

  if [[ "$INSTALL_DOCKER" == "auto" ]]; then
    log "步骤5: 自动安装 Docker"
    ensure_docker "$pkg_mgr" || warn "Docker 安装失败，已降级（docker 为可选模块）"
  else
    log "步骤5: 跳过 Docker 安装"
  fi

  log "步骤6: 部署源码包"
  deploy_source

  log "步骤7: 校验配置文件存在"
  [[ -f "$CONFIG_PATH" ]] || die "配置文件不存在: $CONFIG_PATH（应由 Panel 通过 SFTP 写入）"
  chmod 0600 "$CONFIG_PATH"

  log "步骤8: 探测 init 系统"
  local init_sys
  init_sys="$(detect_init_system)"
  log "init 系统: $init_sys"

  log "步骤9: 渲染服务单元"
  local unit_path
  local template_path
  template_path="$(mktemp)"
  # trap 用 :- 防 unbound（set -u 下退出时局部变量可能已脱离作用域）
  trap 'rm -f "${template_path:-}"' EXIT
  if [[ -n "$SERVICE_TEMPLATE_PATH" && -f "$SERVICE_TEMPLATE_PATH" ]]; then
    cp "$SERVICE_TEMPLATE_PATH" "$template_path"
  elif [[ -f "${SCRIPT_DIR}/node-client.service" ]]; then
    cp "${SCRIPT_DIR}/node-client.service" "$template_path"
  else
    die "缺少服务模板（--service-template 或 scripts/node-client.service）"
  fi

  case "$init_sys" in
    systemd)
      unit_path="/etc/systemd/system/${SERVICE_NAME}.service"
      mkdir -p "$(dirname "$unit_path")"
      render_service_unit "$template_path" "$unit_path"
      chmod 0644 "$unit_path"
      ;;
    openrc)
      unit_path="/etc/init.d/${SERVICE_NAME}"
      mkdir -p "$(dirname "$unit_path")"
      render_service_unit "$template_path" "$unit_path"
      chmod 0755 "$unit_path"
      ;;
  esac

  log "步骤10: 安装并启动服务"
  install_and_start_service "$init_sys" "$unit_path"

  log "安装完成: $SERVICE_NAME @ $INSTALL_DIR"
}

main "$@"
