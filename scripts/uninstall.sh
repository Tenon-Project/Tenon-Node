#!/usr/bin/env bash
# Tenon Node Client 保守卸载脚本：
# 停止并移除系统服务（systemd / OpenRC）及程序/虚拟环境文件，
# 严格保留 config.toml 与 data/ 日志和数据目录以便排查或原地恢复。
set -euo pipefail

INSTALL_DIR="/opt/node-client"
VENV_DIR=""
SERVICE_NAME="node-client"

log() { printf '[uninstall] %s\n' "$*" >&2; }
die() { printf '[uninstall][ERROR] %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --venv-dir) VENV_DIR="${2:-}"; shift 2 ;;
    --service-name) SERVICE_NAME="${2:-}"; shift 2 ;;
    *) die "未知参数: $1" ;;
  esac
done

[[ -n "$INSTALL_DIR" && "$INSTALL_DIR" != "/" && "$INSTALL_DIR" != "/opt" ]] || die "非法安装目录: $INSTALL_DIR"
[[ -n "$SERVICE_NAME" ]] || die "服务名不能为空"
[[ -n "$VENV_DIR" ]] || VENV_DIR="${INSTALL_DIR}/venv"

stop_and_remove_service() {
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    log "停止并移除 systemd 服务: ${SERVICE_NAME}"
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
    rm -f "/etc/systemd/system/${SERVICE_NAME}.service" "/lib/systemd/system/${SERVICE_NAME}.service"
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed "${SERVICE_NAME}" 2>/dev/null || true
  elif command -v rc-service >/dev/null 2>&1; then
    log "停止并移除 OpenRC 服务: ${SERVICE_NAME}"
    rc-service "${SERVICE_NAME}" stop 2>/dev/null || true
    rc-update del "${SERVICE_NAME}" default 2>/dev/null || true
    rm -f "/etc/init.d/${SERVICE_NAME}"
  else
    log "未检测到 systemd/OpenRC，跳过系统服务移除"
  fi
}

cleanup_program_files() {
  if [[ ! -d "$INSTALL_DIR" ]]; then
    log "安装目录不存在，跳过文件清理: ${INSTALL_DIR}"
    return 0
  fi
  if [[ -n "$VENV_DIR" && "$VENV_DIR" != "/" && "$VENV_DIR" != "$INSTALL_DIR" && -d "$VENV_DIR" ]]; then
    log "移除虚拟环境目录: ${VENV_DIR}"
    rm -rf "$VENV_DIR"
  fi
  log "保守清理程序文件（保留 config.toml 与 data/）: ${INSTALL_DIR}"
  local entry base
  shopt -s nullglob dotglob
  for entry in "${INSTALL_DIR}"/*; do
    base="$(basename "$entry")"
    case "$base" in
      config.toml|data)
        continue
        ;;
      *)
        rm -rf "$entry"
        ;;
    esac
  done
  shopt -u nullglob dotglob
}

stop_and_remove_service
cleanup_program_files
log "节点客户端保守卸载完成（已保留 config.toml 与 data/）"
