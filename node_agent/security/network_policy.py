"""节点所有 HTTP 制品下载共用的来源信任策略。"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from urllib.parse import urlparse

from utils.security import SecurityError, validate_http_url


def _normalized_host(value: object) -> str:
    """把 URL 或 host 配置规范化为精确主机名。"""
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urlparse(text if "://" in text else f"//{text}")
    host = parsed.hostname or text
    return str(host).strip().lower().rstrip(".")


def _configured_hosts(config: Mapping[str, object]) -> frozenset[str]:
    """读取统一下载 allowlist，并合并完整配置中的 Panel host。"""
    raw_safe = config.get("safe")
    safe = raw_safe if isinstance(raw_safe, Mapping) else config
    raw_hosts = safe.get("trusted_download_hosts") if isinstance(safe, Mapping) else ""
    if isinstance(raw_hosts, str):
        values: Sequence[object] = tuple(item.strip() for item in raw_hosts.split(","))
    elif isinstance(raw_hosts, (list, tuple, set, frozenset)):
        values = tuple(raw_hosts)
    else:
        values = ()
    server = config.get("server")
    panel_host = server.get("server_host") if isinstance(server, Mapping) else ""
    hosts = {_normalized_host(value) for value in (*values, panel_host)}
    hosts.discard("")
    return frozenset(hosts)


def validate_trusted_download_url(
    url: object,
    *,
    config_getter: Callable[[], Mapping[str, object]] | None,
    field: str = "download_url",
) -> str:
    """允许公网 URL；私网/回环 URL 仅允许精确命中统一 host allowlist。"""
    try:
        config = config_getter() if config_getter is not None else {}
    except Exception:
        config = {}
    if not isinstance(config, Mapping):
        config = {}
    text = str(url or "").strip()
    parsed = urlparse(text)
    host = _normalized_host(parsed.hostname)
    trusted = bool(host and host in _configured_hosts(config))
    raw_safe = config.get("safe")
    safe = raw_safe if isinstance(raw_safe, Mapping) else config
    allow_insecure_http = bool(
        safe.get("allow_insecure_trusted_download_http", False)
        if isinstance(safe, Mapping)
        else False
    )
    if parsed.scheme.lower() != "https" and not (trusted and allow_insecure_http):
        raise SecurityError(f"{field} 必须使用 HTTPS")
    return validate_http_url(
        text,
        field,
        allow_private_network=trusted,
        allow_loopback=trusted,
        allow_link_local=False,
    )


__all__ = ["validate_trusted_download_url"]
