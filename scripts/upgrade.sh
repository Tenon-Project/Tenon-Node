#!/usr/bin/env bash
# Tenon Node Client 升级脚本（由 mTLS gRPC node:upgrade handler 调用）
#
# 流程：下载新源码包 → sha256 校验 → 备份当前安装目录 → 解包新源码
#       → venv 内 pip install 更新依赖 → 原子替换安装目录（保留 venv / data / config.toml / PKI 证书）
#       → 写状态文件 → detached 重启 node-client 服务（systemd Restart=always 拉起新版本）
#
# 本脚本以 start_new_session=True 独立运行，重启会终止当前 node-client 进程，
# 因此由 Panel 侧通过节点重新建立 mTLS gRPC 隧道握手 + 版本号校验判定升级成败。
set -euo pipefail

# ---- 默认参数 ----
INSTALL_DIR="/opt/node-client"
VENV_DIR=""
SOURCE_URL=""
SOURCE_SHA256=""
REQUIREMENTS_URL=""
REQUIREMENTS_SHA256=""
WHEELHOUSE_URL=""
WHEELHOUSE_SHA256=""
# pip 索引源：--pip-index-url 参数 > 环境变量 PIP_INDEX_URL > 内置默认（国内镜像），
# 与 install.sh 保持一致；国内节点访问海外 PyPI 慢且易在下载中途断开
PIP_INDEX_URL_DEFAULT="https://pypi.tuna.tsinghua.edu.cn/simple"
PIP_INDEX_URL_ARG=""
SERVICE_NAME="node-client"
REQUEST_ID=""
VERSION=""
STATE_FILE=""
GATEWAY_ENDPOINT=""
BOOTSTRAP_TOKEN=""

log() { printf '[upgrade] %s\n' "$*" >&2; }
die() { printf '[upgrade][ERROR] %s\n' "$*" >&2; _write_state "failed" "$*"; exit 1; }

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
download_with_retry() {
  local mode="$1" url="$2" dest="$3" ca_file="${4:-${TENON_PANEL_CA:-}}"
  local curl_args
  if [[ "$mode" == "no-redirect" && -z "$ca_file" ]]; then
    curl_args=(-fsS --proto =https)
  elif [[ "$mode" == "no-redirect" ]]; then
    curl_args=(-fsS --cacert "$ca_file" --proto '=https')
  else
    return 1
  fi
  local attempt
  for ((attempt = 1; attempt <= DOWNLOAD_MAX_ATTEMPTS; attempt++)); do
    if curl "${curl_args[@]}" "$url" -o "$dest"; then
      return 0
    fi
    rm -f "$dest"
    if [[ $attempt -lt $DOWNLOAD_MAX_ATTEMPTS ]]; then
      log "下载失败，准备重试 ($attempt/$DOWNLOAD_MAX_ATTEMPTS)"
      sleep $((attempt * DOWNLOAD_RETRY_BASE_SECONDS))
    fi
  done
  log "下载失败，已重试 $DOWNLOAD_MAX_ATTEMPTS 次"
  return 1
}

# 带重试执行 pip install：下载中断/网络失败时按递增间隔自动重试，
# 最终失败返回非零，由调用方决定报错方式（回滚或 die）。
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
Usage: upgrade.sh [options]
  --install-dir PATH           安装目录（默认 /opt/node-client）
  --request-id UUID            Panel 请求标识（用于重启后回传终态）
  --version VERSION            目标版本（仅用于回传）
  --venv-dir PATH              虚拟环境目录（默认 <install-dir>/venv）
  --source-url URL             新源码包下载地址
  --source-sha256 HASH         新源码包 SHA-256
  --requirements-url URL       requirements.txt 下载地址
  --requirements-sha256 HASH   requirements.txt SHA-256
  --wheelhouse-url URL         离线 wheelhouse 下载地址（可选）
  --wheelhouse-sha256 HASH     wheelhouse SHA-256（可选）
  --pip-index-url URL          pip 索引源（默认：环境变量 PIP_INDEX_URL 或清华镜像）
  --service-name NAME          服务名（默认 node-client）
  --gateway-endpoint HOST:PORT 升级时写入/更新 Go 网关 mTLS gRPC 地址（可选）
  --bootstrap-token TOKEN      升级时写入一次性 PKI bootstrap_token（可选）
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --request-id) REQUEST_ID="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --venv-dir) VENV_DIR="${2:-}"; shift 2 ;;
    --source-url) SOURCE_URL="${2:-}"; shift 2 ;;
    --source-sha256) SOURCE_SHA256="${2:-}"; shift 2 ;;
    --requirements-url) REQUIREMENTS_URL="${2:-}"; shift 2 ;;
    --requirements-sha256) REQUIREMENTS_SHA256="${2:-}"; shift 2 ;;
    --wheelhouse-url) WHEELHOUSE_URL="${2:-}"; shift 2 ;;
    --wheelhouse-sha256) WHEELHOUSE_SHA256="${2:-}"; shift 2 ;;
    --pip-index-url) PIP_INDEX_URL_ARG="${2:-}"; shift 2 ;;
    --service-name) SERVICE_NAME="${2:-}"; shift 2 ;;
    --gateway-endpoint) GATEWAY_ENDPOINT="${2:-}"; shift 2 ;;
    --bootstrap-token) BOOTSTRAP_TOKEN="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unsupported argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$INSTALL_DIR" && -n "$SOURCE_URL" && -n "$SOURCE_SHA256" ]] || { usage >&2; exit 2; }
[[ -n "$REQUIREMENTS_URL" && -n "$REQUIREMENTS_SHA256" ]] || { usage >&2; exit 2; }
[[ "$REQUEST_ID" =~ ^[0-9a-fA-F-]{36}$ ]] || { printf 'request_id 非法\n' >&2; exit 2; }
[[ -z "$VENV_DIR" ]] && VENV_DIR="${INSTALL_DIR}/venv"
[[ -z "$STATE_FILE" ]] && STATE_FILE="${INSTALL_DIR}/data/upgrade.state"
VENV_PYTHON="${VENV_DIR}/bin/python"
[[ -x "$VENV_PYTHON" || -x "${VENV_DIR}/bin/python3" ]] || die "venv python 不存在: $VENV_DIR"
[[ -x "$VENV_PYTHON" ]] || VENV_PYTHON="${VENV_DIR}/bin/python3"

# pip 索引源最终取值：参数 > 环境变量 PIP_INDEX_URL > 内置国内镜像默认
PIP_INDEX_URL="${PIP_INDEX_URL_ARG:-${PIP_INDEX_URL:-$PIP_INDEX_URL_DEFAULT}}"

# ---- 工具 ----
verify_sha256() {
  local file="$1" expected="$2"
  [[ -n "$expected" ]] || return 0
  local actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  fi
  [[ "$actual" = "$expected" ]] || die "SHA-256 校验失败: $file"
}

_write_state() {
  local status="$1" message="$2"
  local escaped_message escaped_version temp_file
  escaped_message="${message//$'\n'/ }"
  escaped_message="${escaped_message//\\/\\\\}"
  escaped_message="${escaped_message//\"/\\\"}"
  escaped_version="${VERSION//\\/\\\\}"
  escaped_version="${escaped_version//\"/\\\"}"
  mkdir -p "$(dirname "$STATE_FILE")" 2>/dev/null || return 0
  temp_file="${STATE_FILE}.tmp.$$"
  (umask 077 && printf '{"request_id":"%s","version":"%s","status":"%s","message":"%s","timestamp":"%s"}\n' \
    "$REQUEST_ID" "$escaped_version" "$status" "$escaped_message" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$temp_file") 2>/dev/null || return 0
  mv -f "$temp_file" "$STATE_FILE" 2>/dev/null || rm -f "$temp_file"
}

# ---- 主流程 ----
main() {
  log "升级开始: $INSTALL_DIR"
  _write_state "running" "升级开始"
  [[ "$SERVICE_NAME" =~ ^[A-Za-z0-9_.@-]{1,128}$ ]] || die "服务名包含非法字符: $SERVICE_NAME"

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap "rm -rf -- $(printf '%q' "$tmp_dir")" EXIT
  if [[ "${TENON_PIP_STDIN:-}" == 1 ]]; then
    export NETRC="$tmp_dir/.netrc"
    (umask 077; cat > "$NETRC")
    [[ -s "$NETRC" ]] || die "缺少 pip 会话"
  fi

  # 1. 下载并校验源码包
  log "下载源码包"
  local src_archive="${tmp_dir}/source.tar.gz"
  # 不跟随重定向，避免初始 URL 校验后被跳转至未授权私网或元数据地址（download_with_retry no-redirect 保持该语义）
  download_with_retry no-redirect "$SOURCE_URL" "$src_archive" || die "源码包下载失败（已重试 $DOWNLOAD_MAX_ATTEMPTS 次）"
  verify_sha256 "$src_archive" "$SOURCE_SHA256"

  # 防路径穿越
  if tar -tzf "$src_archive" | grep -E '^/|\.\.' ; then
    die "源码包包含不安全路径成员"
  fi

  # 2. 下载并校验 requirements
  log "下载 requirements"
  local req_file="${tmp_dir}/requirements.txt"
  download_with_retry no-redirect "$REQUIREMENTS_URL" "$req_file" || die "requirements 下载失败（已重试 $DOWNLOAD_MAX_ATTEMPTS 次）"
  verify_sha256 "$req_file" "$REQUIREMENTS_SHA256"

  # 3. 可选 wheelhouse
  local wh_dir=""
  if [[ -n "$WHEELHOUSE_URL" ]]; then
    log "下载 wheelhouse"
    wh_dir="${tmp_dir}/wheelhouse"
    mkdir -p "$wh_dir"
    download_with_retry no-redirect "$WHEELHOUSE_URL" "${wh_dir}/wheelhouse.tar.gz" || die "wheelhouse 下载失败（已重试 $DOWNLOAD_MAX_ATTEMPTS 次）"
    verify_sha256 "${wh_dir}/wheelhouse.tar.gz" "$WHEELHOUSE_SHA256"
    tar -xzf "${wh_dir}/wheelhouse.tar.gz" -C "$wh_dir"
  fi

  # 4. 备份当前安装目录（排除 venv 与 data，避免备份过大）
  log "备份当前版本"
  local backup="${INSTALL_DIR}.bak"
  if [[ -d "$INSTALL_DIR" ]]; then
    rm -rf "$backup"
    cp -a "$INSTALL_DIR" "$backup"
  fi

  # 5. 解包新源码到临时目录
  log "解包新源码"
  local staging="${tmp_dir}/staging"
  mkdir -p "$staging"
  tar -xzf "$src_archive" -C "$staging"
  # 若解包后是单一顶层目录，提升其内容
  local top
  top="$(find "$staging" -mindepth 1 -maxdepth 1 -type d | head -n1 || true)"
  local count
  count="$(find "$staging" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')"
  local content_root="$staging"
  if [[ "$count" -eq 1 && -n "$top" ]]; then
    content_root="$top"
  fi

  # 6. 更新依赖（在新源码就位前，用现有 venv pip install 新 requirements）
  log "更新依赖"
  if [[ -n "$wh_dir" ]]; then
    pip_install_with_retry --no-index --find-links "$wh_dir" -r "$req_file" || {
      log "依赖更新失败，回滚备份"
      rm -rf "${INSTALL_DIR}.rollback" 2>/dev/null || true
      mv "$INSTALL_DIR" "${INSTALL_DIR}.rollback" 2>/dev/null || true
      mv "$backup" "$INSTALL_DIR" 2>/dev/null || true
      die "pip install 依赖失败"
    }
  else
    pip_install_with_retry --index-url "$PIP_INDEX_URL" -r "$req_file" || {
      log "依赖更新失败，回滚备份"
      rm -rf "${INSTALL_DIR}.rollback" 2>/dev/null || true
      mv "$INSTALL_DIR" "${INSTALL_DIR}.rollback" 2>/dev/null || true
      mv "$backup" "$INSTALL_DIR" 2>/dev/null || true
      die "pip install 依赖失败"
    }
  fi

  # 7. 原子替换安装目录（保留 venv / data / config.toml / logs / panel-ca.pem，只替换源码文件）
  log "替换源码文件"
  local preserve_dir="${tmp_dir}/preserved"
  mkdir -p "$preserve_dir"
  if [[ -d "${INSTALL_DIR}/venv" ]]; then
    cp -a "${INSTALL_DIR}/venv" "${preserve_dir}/venv"
  fi
  if [[ -d "${INSTALL_DIR}/data" ]]; then
    cp -a "${INSTALL_DIR}/data" "${preserve_dir}/data"
  fi
  if [[ -f "${INSTALL_DIR}/config.toml" ]]; then
    cp -a "${INSTALL_DIR}/config.toml" "${preserve_dir}/config.toml"
  fi
  if [[ -f "${INSTALL_DIR}/panel-ca.pem" ]]; then
    cp -a "${INSTALL_DIR}/panel-ca.pem" "${preserve_dir}/panel-ca.pem"
  fi
  # 用新源码替换安装目录（无 rsync 时先清除旧源码目录与 __pycache__，避免旧 .pyc 字节码 mtime 覆盖新源码）
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete \
      --exclude 'venv' \
      --exclude 'data' \
      --exclude 'config.toml' \
      --exclude 'logs' \
      --exclude 'panel-ca.pem' \
      "$content_root/" "$INSTALL_DIR/"
  else
    rm -rf "${INSTALL_DIR}/node_agent" "${INSTALL_DIR}/utils" "${INSTALL_DIR}/scripts" "${INSTALL_DIR}/preserved"
    cp -a "$content_root/." "$INSTALL_DIR/"
  fi
  # 清理所有旧/夹带的 Python 字节码缓存（排除 venv），确保重启后严格加载新源码
  find "$INSTALL_DIR" -path "${INSTALL_DIR}/venv" -prune -o -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
  find "$INSTALL_DIR" -path "${INSTALL_DIR}/venv" -prune -o -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete 2>/dev/null || true

  # 恢复保留项
  if [[ -d "${preserve_dir}/venv" ]]; then
    rm -rf "${INSTALL_DIR}/venv"
    cp -a "${preserve_dir}/venv" "${INSTALL_DIR}/venv"
  fi
  if [[ -d "${preserve_dir}/data" ]]; then
    rm -rf "${INSTALL_DIR}/data"
    cp -a "${preserve_dir}/data" "${INSTALL_DIR}/data"
  fi
  if [[ -f "${preserve_dir}/config.toml" ]]; then
    cp -a "${preserve_dir}/config.toml" "${INSTALL_DIR}/config.toml"
    chmod 0600 "${INSTALL_DIR}/config.toml"
  fi
  if [[ -f "${preserve_dir}/panel-ca.pem" ]]; then
    cp -a "${preserve_dir}/panel-ca.pem" "${INSTALL_DIR}/panel-ca.pem"
  fi
  if [[ -d "${INSTALL_DIR}/data/pki" ]]; then
    chmod 0700 "${INSTALL_DIR}/data/pki"
  fi

  # 若本次升级携带 mTLS gRPC 网关参数，安全写入 config.toml
  if [[ -f "${INSTALL_DIR}/config.toml" && ( -n "$GATEWAY_ENDPOINT" || -n "$BOOTSTRAP_TOKEN" ) ]]; then
    TENON_CFG_PATH="${INSTALL_DIR}/config.toml" \
    TENON_GATEWAY_ENDPOINT="$GATEWAY_ENDPOINT" \
    TENON_BOOTSTRAP_TOKEN="$BOOTSTRAP_TOKEN" \
    "$VENV_PYTHON" - <<'PY'
import json, os, re
from pathlib import Path

cfg_path = Path(os.environ["TENON_CFG_PATH"])
raw = cfg_path.read_text(encoding="utf-8")
updates = {}
if os.environ.get("TENON_GATEWAY_ENDPOINT", "").strip():
    updates["gateway_grpc_endpoint"] = os.environ["TENON_GATEWAY_ENDPOINT"].strip()
if os.environ.get("TENON_BOOTSTRAP_TOKEN", "").strip():
    updates["bootstrap_token"] = os.environ["TENON_BOOTSTRAP_TOKEN"].strip()
updates["require_mtls"] = True

def fmt(v):
    return ("true" if v else "false") if isinstance(v, bool) else json.dumps(str(v))

sec_match = re.search(r"(?ms)^\[server\]\s*\n(.*?)(?=^\[|\Z)", raw)
if sec_match:
    body = sec_match.group(1)
    for k, v in updates.items():
        pat = re.compile(rf"(?m)^(\s*{re.escape(k)}\s*=).*$")
        if pat.search(body):
            body = pat.sub(f"{k} = {fmt(v)}", body, count=1)
        else:
            if body and not body.endswith("\n"):
                body += "\n"
            body += f"{k} = {fmt(v)}\n"
    raw = raw[:sec_match.start(1)] + body + raw[sec_match.end(1):]
cfg_path.write_text(raw, encoding="utf-8")
PY
    chmod 0600 "${INSTALL_DIR}/config.toml"
  fi

  _write_state "completed" "升级完成，即将重启服务"
  log "升级完成，即将重启 ${SERVICE_NAME}"

  # 8. detached 重启服务（nohup + sleep 确保 systemctl restart 生效后脚本退出）
  # 用 setsid/nohup 脱离，避免 restart 杀掉 upgrade.sh 自身导致 restart 不执行
  if command -v systemctl >/dev/null 2>&1; then
    nohup bash -c 'sleep 1; systemctl restart "$1.service"' _ "$SERVICE_NAME" >/dev/null 2>&1 &
  elif command -v rc-service >/dev/null 2>&1; then
    nohup bash -c 'sleep 1; rc-service "$1" restart' _ "$SERVICE_NAME" >/dev/null 2>&1 &
  else
    die "不支持的 init 系统，无法重启服务"
  fi

  log "升级脚本结束"
}

# 被测试 source 时只执行参数解析与校验，不跑主流程
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
