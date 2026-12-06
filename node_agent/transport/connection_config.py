from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NodeConnectionConfig:
    ws_base_url: str
    http_base_url: str
    download_file_url: str
    auth_path: str
    auth_data: dict

    @classmethod
    def from_runtime_config(cls, runtime_config: dict) -> "NodeConnectionConfig":
        server = runtime_config.get("server") or {}
        ssl_enabled = bool(server.get("enable_SSL"))
        host = server.get("server_host")
        port = server.get("server_port")
        ws_scheme = "wss" if ssl_enabled else "ws"
        http_scheme = "https" if ssl_enabled else "http"
        base = f"{http_scheme}://{host}:{port}"
        return cls(
            ws_base_url=f"{ws_scheme}://{host}:{port}/ws/node/node_client",
            http_base_url=base,
            download_file_url=f"{base}/api/files/node/download",
            auth_path=f"{base}/api/auth/nodeAuth",
            auth_data={
                "node_name": server.get("client_name"),
                "signing_token": server.get("client_token"),
            },
        )

    def ws_url(self) -> str:
        return self.ws_base_url

    def ws_headers(self, access_token: str) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {access_token}",
            "Origin": self.http_base_url.rstrip("/"),
        }

    # ---- 多通道路由 URL ----

    def ws_url_for_channel(self, channel: str, *, session_id: str = "", task_uuid: str = "") -> str:
        """构建多通道 WS URL。

        Args:
            channel: control / telemetry / terminal / command
            session_id: 终端通道的会话 ID（仅 terminal 通道需要）
            task_uuid: 命令通道的任务 UUID（仅 command 通道需要）

        Returns:
            完整的 WS URL，含 conn_type 查询参数。
            例如: ws://host:port/ws/node/control?conn_type=control
        """
        # 从旧 base URL 提取 scheme://host:port
        # ws_base_url 格式: ws://host:port/ws/node/node_client
        base = self.ws_base_url.rsplit("/ws/node/", 1)[0]
        if channel == "terminal" and session_id:
            url = f"{base}/ws/node/terminal_stream/{session_id}/"
        elif channel == "command" and task_uuid:
            url = f"{base}/ws/node/command_stream/{task_uuid}/"
        elif channel == "telemetry":
            url = f"{base}/ws/node/telemetry"
        else:  # control
            url = f"{base}/ws/node/control"
        # 追加 conn_type 查询参数
        return f"{url}?conn_type={channel}"

    def ws_headers_for_channel(self, access_token: str, channel: str) -> dict[str, str]:
        """构建多通道 WS 请求头（与单通道相同）。"""
        return self.ws_headers(access_token)
