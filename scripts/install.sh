#!/usr/bin/env bash
# Tenon Node Client 安装脚本（源码化运行模式）
#
# 在目标主机上：探测包管理器 → 安装系统 Python → 创建 venv → 安装依赖
# → 部署源码 → 渲染并安装系统服务（systemd 或 OpenRC）→ 启动并健康检查。
#
# 每个步骤为独立函数并带独立退出码，便于 Agent 诊断"哪一步失败"。
set -euo pipefail
# TENON_MANAGED_OS_REPO_V1
# TENON_MANAGED_APK_SSH_V1
# 仅受控安装器能指定专用目录。所有包名仍由安装脚本固定，不执行仓库返回的命令。
tenon_pkg() {
  local exe="$1"; shift
  local -a args=()
  local d="${TENON_OS_REPO_DIR:-}"
  if [[ -n "${TENON_OS_REPO_MANAGER:-}" ]]; then
    case "$TENON_OS_REPO_MANAGER:$exe" in apt:apt-get|yum:dnf|yum:dnf5|yum:yum|apk:apk) ;; *) return 65;; esac
    if [[ -n "$d" ]]; then
      [[ "$d" =~ ^/(run|tmp)/tenon-osrepo-[0-9a-f]{32}$ && ! -L "$d" && -d "$d" && "$(stat -c '%u:%a' "$d")" == 0:700 ]] || return 65
      if [[ "$exe" == apt-get ]]; then
        args=(-o "Dir::Etc::sourcelist=$d/sources.list" -o Dir::Etc::sourceparts=- -o "Dir::Etc::netrc=$d/auth.conf" -o Dir::Etc::netrcparts=-
          -o "Dir::State::lists=$d/lists" -o "Dir::Cache::archives=$d/archives" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=)
        if [[ -f "$d/panel-ca.pem" ]]; then args+=(-o "Acquire::https::CaInfo=$d/panel-ca.pem"); fi
      elif [[ "$exe" == apk ]]; then
        [[ "$(stat -f -c %T "$d")" == tmpfs && "$(stat -c '%u:%a' "$d/netrc")" == 0:600 && ! -L "$d/netrc" ]] || return 65
        args=(--repositories-file "$d/repositories" --keys-dir "$d/keys" --cache-dir "$d/cache" --no-cache)
        ( unset HTTP_AUTH HTTP_PROXY_AUTH HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
          export NETRC="$d/netrc"; if [[ -s "$d/panel-ca.pem" ]]; then export SSL_CERT_FILE="$d/panel-ca.pem"; fi
          if [[ -f "$d/release-tool" || -d "$d/bin" && -e "$d/bin/wget" ]]; then
            local b="$d/bin"; [[ ! -f "$d/release-tool" ]] || b=/opt/node-client/libexec/tenon-apk
            [[ -x "$b/wget" ]] || exit 78; export PATH="$b:/usr/sbin:/usr/bin:/sbin:/bin" TENON_APK_SOURCES="$d/repositories"
          fi
          command apk "${args[@]}" "$@" )
        return
      else
        args=("--setopt=reposdir=$d" "--setopt=cachedir=$d/cache" "--setopt=persistdir=$d/persist")
      fi
    fi
  fi
  command "$exe" "${args[@]}" "$@"
}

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
# pip 索引源：--pip-index-url 参数 > 环境变量 PIP_INDEX_URL > 内置默认（国内镜像）。
# 国内节点访问海外 PyPI 慢且易在下载中途断开（pip 报 hash 失配/IncompleteRead），
# 默认走清华镜像；海外部署可用 --pip-index-url 或 PIP_INDEX_URL 覆盖（如 https://pypi.org/simple）。
PIP_INDEX_URL_DEFAULT="https://pypi.tuna.tsinghua.edu.cn/simple"
PIP_INDEX_URL_ARG=""
INSTALL_DOCKER="skip"
SERVICE_NAME="node-client"
SERVICE_TEMPLATE_PATH=""
CONFIG_NAME="config.toml"
BINARY_NAME="main"
# 源码化运行入口模块；为兼容旧二进制模式保留 --binary-name
ENTRYPOINT="-m node_agent"
# mTLS gRPC 网关引导参数（可选；传入时自动写入 config.toml 的 [server] 段）
BOOTSTRAP_TOKEN=""
GATEWAY_ENDPOINT=""
PANEL_HOST=""
PANEL_PORT=""
NODE_UUID=""
NODE_NAME=""
ENABLE_SSL="true"
TLS_CA_FILE=""
TLS_CLIENT_CERT_FILE=""
TLS_CLIENT_KEY_FILE=""
PREFLIGHT_ONLY=0
SOURCE_TMP=""
CONTENT_ROOT=""

# ---- 日志 ----
log() { printf '[install] %s\n' "$*" >&2; }
warn() { printf '[install][WARN] %s\n' "$*" >&2; }
die() { printf '[install][ERROR] %s\n' "$*" >&2; exit 1; }

# ---- 网络重试参数（可用环境变量调整特殊网络环境，非法值回落默认） ----
DOWNLOAD_MAX_ATTEMPTS="${TENON_DOWNLOAD_MAX_ATTEMPTS:-5}"
DOWNLOAD_RETRY_BASE_SECONDS="${TENON_DOWNLOAD_RETRY_BASE_SECONDS:-2}"
PIP_MAX_ATTEMPTS="${TENON_PIP_MAX_ATTEMPTS:-3}"
PIP_RETRY_BASE_SECONDS="${TENON_PIP_RETRY_BASE_SECONDS:-5}"
[[ "$DOWNLOAD_MAX_ATTEMPTS" =~ ^[0-9]+$ ]] || DOWNLOAD_MAX_ATTEMPTS=5
[[ "$DOWNLOAD_RETRY_BASE_SECONDS" =~ ^[0-9]+$ ]] || DOWNLOAD_RETRY_BASE_SECONDS=2
[[ "$PIP_MAX_ATTEMPTS" =~ ^[0-9]+$ ]] || PIP_MAX_ATTEMPTS=3
[[ "$PIP_RETRY_BASE_SECONDS" =~ ^[0-9]+$ ]] || PIP_RETRY_BASE_SECONDS=5
# 尝试次数最小为 1：0 语义是「零次尝试直接失败」（歧义），钳制回默认
[[ "$DOWNLOAD_MAX_ATTEMPTS" -ge 1 ]] || DOWNLOAD_MAX_ATTEMPTS=5
[[ "$PIP_MAX_ATTEMPTS" -ge 1 ]] || PIP_MAX_ATTEMPTS=3

# 带重试下载：网络中断/超时时按递增间隔自动重试，
# 最终失败返回非零，由调用方决定报错方式。
# 用法: download_with_retry MODE URL DEST [CA_FILE]
#   MODE=redirect-follow : 跟随重定向（curl -fsSL，本脚本用）
#   MODE=no-redirect     : 不跟随重定向且强制 HTTPS（upgrade.sh 用，
#                          保持「初始 URL 已预先授权、不得跳转」的安全语义）
download_with_retry() {
  local mode="$1" url="$2" dest="$3" ca_file="${4:-}"
  local curl_args
  if [[ "$mode" == "no-redirect" ]]; then
    curl_args=(-fsS --proto =https)
  elif [[ -n "$ca_file" ]]; then
    curl_args=(-fsSL --cacert "$ca_file" --proto =https)
  else
    curl_args=(-fsSL)
  fi
  local attempt
  for ((attempt = 1; attempt <= DOWNLOAD_MAX_ATTEMPTS; attempt++)); do
    if curl "${curl_args[@]}" "$url" -o "$dest"; then
      return 0
    fi
    rm -f "$dest"
    if [[ $attempt -lt $DOWNLOAD_MAX_ATTEMPTS ]]; then
      log "下载失败，准备重试 ($attempt/$DOWNLOAD_MAX_ATTEMPTS): $url"
      sleep $((attempt * DOWNLOAD_RETRY_BASE_SECONDS))
    fi
  done
  log "下载失败，已重试 $DOWNLOAD_MAX_ATTEMPTS 次: $url"
  return 1
}

# 带重试执行 pip install：下载中断/网络失败时按递增间隔自动重试，
# 最终失败返回非零，由调用方决定报错方式（die 或回滚）。
# 用法: pip_install_with_retry <pip install 参数...>
pip_install_with_retry() {
  local attempt
  for ((attempt = 1; attempt <= PIP_MAX_ATTEMPTS; attempt++)); do
    if "$VENV_PYTHON" -m pip install "$@"; then
      return 0
    fi
    if [[ $attempt -lt $PIP_MAX_ATTEMPTS ]]; then
      log "pip install 失败，准备重试 ($attempt/$PIP_MAX_ATTEMPTS)"
      sleep $((attempt * PIP_RETRY_BASE_SECONDS))
    fi
  done
  log "pip install 重试 $PIP_MAX_ATTEMPTS 次后仍失败"
  return 1
}

usage() {
  cat <<'EOF'
Usage: install.sh [options]
  --install-dir PATH           安装目录（默认 /opt/node-client）
  --venv-dir PATH              虚拟环境目录（默认 <install-dir>/venv）
  --python-version VER         期望的 Python 版本（如 3.11，仅作记录与探测，不强制）
  --preflight-only             仅校验已安装节点的目标源码与受管身份策略，不停服务
  --source-url URL             节点客户端源码包下载地址
  --source-sha256 HASH         源码包 SHA-256
  --requirements-url URL       requirements.txt 下载地址
  --requirements-sha256 HASH   requirements.txt SHA-256
  --wheelhouse-url URL         离线 wheelhouse 下载地址（可选）
  --wheelhouse-sha256 HASH     wheelhouse SHA-256（可选）
  --pip-index-url URL          pip 索引源（默认：环境变量 PIP_INDEX_URL 或清华镜像）
  --install-docker auto|skip   是否自动安装 Docker（默认 skip）
  --service-name NAME          服务名（默认 node-client）
  --service-template PATH      systemd/OpenRC 服务模板路径（可选）
  --config-name NAME           配置文件名（默认 config.toml）
  --binary-name NAME           兼容旧二进制模式的入口名（默认 main，源码模式下不使用）
  --entrypoint ARGS            源码运行入口（默认 "-m node_agent"）
  --bootstrap-token TOKEN      一次性节点 PKI 签发 bootstrap_token（写入 mTLS gRPC 配置）
  --gateway-endpoint HOST:PORT Go 网关 mTLS gRPC 地址（例如 gateway.example.com:8443）
  --panel-host HOST            Panel 控制面地址（仅生成初始 config.toml 时使用）
  --panel-port PORT            Panel 控制面端口（默认 443）
  --node-uuid UUID             节点 UUID（可选，自动从证书或配置推导）
  --node-name NAME             节点名称（可选）
  --enable-ssl true|false      Panel 控制面是否启用 HTTPS（默认 true）
  --tls-ca-file PATH           节点信任的私有 CA PEM 路径（默认 data/pki/ca.crt）
  --tls-client-cert-file PATH  节点 mTLS 客户端证书 PEM 路径（默认 data/pki/node.crt）
  --tls-client-key-file PATH   节点 mTLS 客户端私钥 PEM 路径（默认 data/pki/node.key）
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
    --pip-index-url) PIP_INDEX_URL_ARG="${2:-}"; shift 2 ;;
    --install-docker) INSTALL_DOCKER="${2:-skip}"; shift 2 ;;
    --service-name) SERVICE_NAME="${2:-}"; shift 2 ;;
    --service-template) SERVICE_TEMPLATE_PATH="${2:-}"; shift 2 ;;
    --config-name) CONFIG_NAME="${2:-}"; shift 2 ;;
    --binary-name) BINARY_NAME="${2:-}"; shift 2 ;;
    --entrypoint) ENTRYPOINT="${2:-}"; shift 2 ;;
    --bootstrap-token) BOOTSTRAP_TOKEN="${2:-}"; shift 2 ;;
    --gateway-endpoint) GATEWAY_ENDPOINT="${2:-}"; shift 2 ;;
    --panel-host) PANEL_HOST="${2:-}"; shift 2 ;;
    --panel-port) PANEL_PORT="${2:-}"; shift 2 ;;
    --node-uuid) NODE_UUID="${2:-}"; shift 2 ;;
    --node-name) NODE_NAME="${2:-}"; shift 2 ;;
    --enable-ssl) ENABLE_SSL="${2:-true}"; shift 2 ;;
    --tls-ca-file) TLS_CA_FILE="${2:-}"; shift 2 ;;
    --tls-client-cert-file) TLS_CLIENT_CERT_FILE="${2:-}"; shift 2 ;;
    --tls-client-key-file) TLS_CLIENT_KEY_FILE="${2:-}"; shift 2 ;;
    --preflight-only) PREFLIGHT_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unsupported argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$INSTALL_DIR" ]] || die "Missing --install-dir"
[[ -n "$SERVICE_NAME" ]] || die "Missing --service-name"
[[ -n "$SOURCE_URL" && -n "$SOURCE_SHA256" ]] || die "Missing --source-url/--source-sha256"
[[ -n "$REQUIREMENTS_URL" && -n "$REQUIREMENTS_SHA256" ]] || die "Missing --requirements-url/--requirements-sha256"
[[ -z "$VENV_DIR" ]] && VENV_DIR="${INSTALL_DIR}/venv"

# pip 索引源最终取值：参数 > 环境变量 PIP_INDEX_URL > 内置国内镜像默认
PIP_INDEX_URL="${PIP_INDEX_URL_ARG:-${PIP_INDEX_URL:-$PIP_INDEX_URL_DEFAULT}}"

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
      tenon_pkg apt-get update -y
      tenon_pkg apt-get install -y python3 python3-venv python3-pip ca-certificates curl
      ;;
    dnf)
      # --allowerasing 处理 curl-minimal 与 curl 的包冲突（Rocky/CentOS 常见）
      tenon_pkg dnf install -y --allowerasing python3 python3-pip ca-certificates curl
      ;;
    yum)
      tenon_pkg yum install -y python3 python3-pip ca-certificates curl
      ;;
    apk)
      tenon_pkg apk add --no-cache python3 py3-pip ca-certificates curl bash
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
  # pip 自升级只在在线模式执行：纯离线 wheelhouse 安装不产生联网升级，
  # 避免离线环境因升级步联网失败；离线模式下如确需升级改用已验包。
  if [[ -z "$WHEELHOUSE_URL" ]]; then
    pip_install_with_retry --upgrade pip --index-url "$PIP_INDEX_URL" \
      || die "pip 自升级失败（已重试 $PIP_MAX_ATTEMPTS 次）"
  else
    log "离线 wheelhouse 模式：跳过 pip 联网自升级"
  fi
}

# ============================================================
# 步骤 4：安装依赖（requirements，可选 wheelhouse 离线）
# ============================================================
install_deps() {
  local req_file="$1"
  if [[ -n "$WHEELHOUSE_URL" ]]; then
    local wh_dir="${INSTALL_DIR}/.wheelhouse"
    mkdir -p "$wh_dir"
    download_with_retry redirect-follow "$WHEELHOUSE_URL" "${wh_dir}/wheelhouse.tar.gz" "${TENON_WHEELHOUSE_CA:-}" \
      || die "wheelhouse 下载失败（已重试 $DOWNLOAD_MAX_ATTEMPTS 次）"
    verify_sha256 "${wh_dir}/wheelhouse.tar.gz" "$WHEELHOUSE_SHA256"
    tar -xzf "${wh_dir}/wheelhouse.tar.gz" -C "$wh_dir"
    pip_install_with_retry --no-index --find-links "$wh_dir" -r "$req_file" \
      || die "依赖安装失败（离线 wheelhouse，已重试 $PIP_MAX_ATTEMPTS 次）"
  else
    pip_install_with_retry --index-url "$PIP_INDEX_URL" -r "$req_file" \
      || die "依赖安装失败（已重试 $PIP_MAX_ATTEMPTS 次）"
  fi
}

# ============================================================
# 步骤 5：部署源码包（下载 + sha256 校验 + 解包，防路径穿越）
# ============================================================
prepare_source() {
  local python="$1"
  SOURCE_TMP="$(mktemp -d)"
  local src_archive="$SOURCE_TMP/source.tar.gz"
  download_with_retry redirect-follow "$SOURCE_URL" "$src_archive" "${TENON_SOURCE_CA:-}" \
    || die "源码包下载失败（已重试 $DOWNLOAD_MAX_ATTEMPTS 次）"
  verify_sha256 "$src_archive" "$SOURCE_SHA256"
  if tar -tzf "$src_archive" | grep -E '^/|\.\.' ; then
    die "源码包包含不安全路径成员"
  fi
  if ! "$python" -I -B - "$src_archive" <<'PY_ARCHIVE'
import pathlib, sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as archive:
    seen = set()
    for member in archive:
        name = pathlib.PurePosixPath(member.name)
        if name.is_absolute() or ".." in name.parts or not (member.isfile() or member.isdir()) or name in seen:
            raise SystemExit(1)
        seen.add(name)
PY_ARCHIVE
  then
    die "源码包成员不安全或格式非法"
  fi
  local staging="$SOURCE_TMP/staging"
  mkdir -p "$staging"
  tar -xzf "$src_archive" -C "$staging" || die "源码包解包失败"
  local top count
  top="$(find "$staging" -mindepth 1 -maxdepth 1 -type d | head -n1 || true)"
  count="$(find "$staging" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')"
  CONTENT_ROOT="$staging"
  if [[ "$count" -eq 1 && -n "$top" ]]; then
    CONTENT_ROOT="$top"
  fi
}

protected_source() {
  [[ -f "$CONTENT_ROOT/node_agent/plugins/identity_policy.py" || -f "$CONTENT_ROOT/scripts/managed_identity_preflight.py" ]]
}

preflight_source() {
  local python="$1" allow_new="${2:-0}"
  if protected_source; then
    [[ -f "$CONTENT_ROOT/scripts/managed_identity_preflight.py" ]] || die "目标发行版缺少受管身份策略前置校验入口"
    [[ ! -e "$CONTENT_ROOT/$CONFIG_NAME" ]] || die "目标源码包不得覆盖宿主配置"
    local args=("--config" "$CONFIG_PATH" "--release-sha256" "$SOURCE_SHA256")
    if [[ "$allow_new" == 1 ]]; then
      args+=("--allow-missing-new-config")
    fi
    "$python" -I -B "$CONTENT_ROOT/scripts/managed_identity_preflight.py" "${args[@]}" \
      || die "目标发行版受管身份策略前置校验失败"
  fi
}

deploy_source() {
  [[ -n "$CONTENT_ROOT" && -d "$CONTENT_ROOT" ]] || die "目标源码未准备"
  _sync_tree "$CONTENT_ROOT/" "$INSTALL_DIR/"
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
  if [[ -n "${TENON_OS_REPO_MANAGER:-}" ]] && ! command -v docker >/dev/null 2>&1; then
    case "$pkg_mgr" in
      apt) tenon_pkg apt-get install -y docker-ce docker-ce-cli containerd.io ;;
      dnf|yum) tenon_pkg "$pkg_mgr" install -y docker-ce docker-ce-cli containerd.io ;;
      *) return 65;;
    esac
    command -v docker >/dev/null 2>&1
    return
  fi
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
      tenon_pkg apk add --no-cache docker docker-cli-compose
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
# 工具：准备 mTLS gRPC 配置与 PKI 目录
# ============================================================
configure_mtls_grpc_config() {
  local pki_dir="${INSTALL_DIR}/data/pki"
  mkdir -p "$pki_dir"
  chmod 0700 "${INSTALL_DIR}/data" "$pki_dir"

  local default_ca="${pki_dir}/ca.crt"
  local default_cert="${pki_dir}/node.crt"
  local default_key="${pki_dir}/node.key"

  if [[ ! -f "$CONFIG_PATH" ]]; then
    if [[ -z "$BOOTSTRAP_TOKEN" && -z "$GATEWAY_ENDPOINT" ]]; then
      die "配置文件不存在: $CONFIG_PATH（请通过 Panel SFTP 写入或传入 --bootstrap-token / --gateway-endpoint）"
    fi
    local panel_host_val="${PANEL_HOST:-127.0.0.1}"
    local panel_port_val="${PANEL_PORT:-443}"
    local enable_ssl_val="true"
    [[ "${ENABLE_SSL,,}" == "false" || "$ENABLE_SSL" == "0" ]] && enable_ssl_val="false"
    (
      umask 077
      cat > "$CONFIG_PATH" <<EOF
[server]
# Panel 控制面地址（用于 CA 发现与 mTLS 证书签发）
server_host = "${panel_host_val}"
server_port = ${panel_port_val}
enable_SSL = ${enable_ssl_val}
# Go 网关 mTLS HTTP/2 gRPC 端点（host:port）
gateway_grpc_endpoint = "${GATEWAY_ENDPOINT}"
node_uuid = "${NODE_UUID}"
client_name = "${NODE_NAME:-node}"
client_token = ""
bootstrap_token = "${BOOTSTRAP_TOKEN}"
require_mtls = true
tls_ca_file = "${TLS_CA_FILE:-$default_ca}"
tls_client_cert_file = "${TLS_CLIENT_CERT_FILE:-$default_cert}"
tls_client_key_file = "${TLS_CLIENT_KEY_FILE:-$default_key}"
re_connect = true

[safe]
execute_command = false
connect_terminal = false
download_file = false
process_list = false
process_kill = false
load_plugins = false
file_manager = false
file_manager_read = true
file_manager_write = false
file_manager_delete = false
file_manager_chmod = false
file_manager_upload = false
remote_desktop = false
docker_manager = false
EOF
    )
    return 0
  fi

  # 已有 config.toml 时按需注入或更新 mTLS gRPC 引导字段
  if [[ -n "$BOOTSTRAP_TOKEN" || -n "$GATEWAY_ENDPOINT" || -n "$PANEL_HOST" || -n "$PANEL_PORT" || -n "$NODE_UUID" || -n "$NODE_NAME" || -n "$TLS_CA_FILE" || -n "$TLS_CLIENT_CERT_FILE" || -n "$TLS_CLIENT_KEY_FILE" ]]; then
    TENON_CFG_PATH="$CONFIG_PATH" \
    TENON_BOOTSTRAP_TOKEN="$BOOTSTRAP_TOKEN" \
    TENON_GATEWAY_ENDPOINT="$GATEWAY_ENDPOINT" \
    TENON_PANEL_HOST="$PANEL_HOST" \
    TENON_PANEL_PORT="$PANEL_PORT" \
    TENON_NODE_UUID="$NODE_UUID" \
    TENON_NODE_NAME="$NODE_NAME" \
    TENON_TLS_CA_FILE="${TLS_CA_FILE:-$default_ca}" \
    TENON_TLS_CERT_FILE="${TLS_CLIENT_CERT_FILE:-$default_cert}" \
    TENON_TLS_KEY_FILE="${TLS_CLIENT_KEY_FILE:-$default_key}" \
    "$VENV_PYTHON" - <<'PY'
import json, os, re
from pathlib import Path

cfg_path = Path(os.environ["TENON_CFG_PATH"])
raw = cfg_path.read_text(encoding="utf-8")

updates = {}
for env_key, toml_key, is_int in (
    ("TENON_GATEWAY_ENDPOINT", "gateway_grpc_endpoint", False),
    ("TENON_BOOTSTRAP_TOKEN", "bootstrap_token", False),
    ("TENON_PANEL_HOST", "server_host", False),
    ("TENON_PANEL_PORT", "server_port", True),
    ("TENON_NODE_UUID", "node_uuid", False),
    ("TENON_NODE_NAME", "client_name", False),
):
    val = os.environ.get(env_key, "").strip()
    if val:
        updates[toml_key] = int(val) if is_int else val

if "gateway_grpc_endpoint" in updates or "bootstrap_token" in updates:
    updates["require_mtls"] = True
    for env_key, toml_key in (
        ("TENON_TLS_CA_FILE", "tls_ca_file"),
        ("TENON_TLS_CERT_FILE", "tls_client_cert_file"),
        ("TENON_TLS_KEY_FILE", "tls_client_key_file"),
    ):
        val = os.environ.get(env_key, "").strip()
        if val and not re.search(rf"(?m)^\s*{re.escape(toml_key)}\s*=", raw):
            updates[toml_key] = val

def format_val(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    return json.dumps(str(v))

if "[server]" not in raw:
    lines = ["[server]"] + [f"{k} = {format_val(v)}" for k, v in updates.items()]
    raw = "\n".join(lines) + "\n\n" + raw
else:
    sec_match = re.search(r"(?ms)^\[server\]\s*\n(.*?)(?=^\[|\Z)", raw)
    body = sec_match.group(1)
    for k, v in updates.items():
        pat = re.compile(rf"(?m)^(\s*{re.escape(k)}\s*=).*$")
        if pat.search(body):
            body = pat.sub(f"{k} = {format_val(v)}", body, count=1)
        else:
            if body and not body.endswith("\n"):
                body += "\n"
            body += f"{k} = {format_val(v)}\n"
    raw = raw[:sec_match.start(1)] + body + raw[sec_match.end(1):]

cfg_path.write_text(raw, encoding="utf-8")
PY
  fi
}

# ============================================================
# 步骤 7：校验与准备配置文件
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
  local existing_install=0
  local template_path=""
  trap '[[ -n "${SOURCE_TMP:-}" ]] && rm -rf -- "$SOURCE_TMP"; [[ -z "${template_path:-}" ]] || rm -f -- "$template_path"' EXIT
  if [[ -e "$INSTALL_DIR/VERSION" || -d "$INSTALL_DIR/node_agent" || -f "$VENV_DIR/pyvenv.cfg" ]]; then
    existing_install=1
  fi
  if [[ "$existing_install" == 1 || "$PREFLIGHT_ONLY" == 1 ]]; then
    local check_python="$VENV_PYTHON"
    [[ -x "$check_python" ]] || check_python="$VENV_DIR/bin/python3"
    [[ -x "$check_python" ]] || check_python="$(command -v python3 || true)"
    [[ -x "$check_python" ]] || die "现有节点前置校验需要本机 Python"
    prepare_source "$check_python"
    preflight_source "$check_python"
    if [[ "$PREFLIGHT_ONLY" == 1 ]]; then
      log "前置校验通过；未修改现有服务"
      return 0
    fi
    if protected_source; then
      die "现有节点受管身份策略发行版须使用保留原配置与备份的 upgrade.sh"
    fi
  fi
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
  if [[ -z "$CONTENT_ROOT" ]]; then
    prepare_source "$py_bin"
  fi

  log "步骤3: 创建虚拟环境"
  log "pip 索引: $PIP_INDEX_URL"
  create_venv "$py_bin"

  log "步骤4: 下载并校验 requirements"
  local req_file="${INSTALL_DIR}/requirements.txt"
  download_with_retry redirect-follow "$REQUIREMENTS_URL" "$req_file" "${TENON_REQUIREMENTS_CA:-}" \
    || die "requirements 下载失败（已重试 $DOWNLOAD_MAX_ATTEMPTS 次）"
  verify_sha256 "$req_file" "$REQUIREMENTS_SHA256"

  log "步骤4.1: 安装依赖"
  install_deps "$req_file"

  if [[ "$INSTALL_DOCKER" == "auto" ]]; then
    log "步骤5: 自动安装 Docker"
    ensure_docker "$pkg_mgr" || warn "Docker 安装失败，已降级（docker 为可选模块）"
  else
    log "步骤5: 跳过 Docker 安装"
  fi

  log "步骤6: 前置校验并部署源码包"
  preflight_source "$VENV_PYTHON" "$((1-existing_install))"
  deploy_source

  log "步骤7: 校验并配置 mTLS gRPC 引导参数"
  configure_mtls_grpc_config
  chmod 0600 "$CONFIG_PATH"

  log "步骤8: 探测 init 系统"
  local init_sys
  init_sys="$(detect_init_system)"
  log "init 系统: $init_sys"

  log "步骤9: 渲染服务单元"
  local unit_path
  template_path="$(mktemp)"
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

# 被测试 source 时只执行参数解析与校验，不跑主流程
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
