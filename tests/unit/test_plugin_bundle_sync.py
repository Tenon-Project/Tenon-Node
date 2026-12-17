"""Panel 下发节点插件 bundle 的通用安装契约测试。"""
from __future__ import annotations

import asyncio
import base64
import errno
import hashlib
import io
import json
import os
import tarfile
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from node_agent.gen.tenon_proto.tenon.node.v1 import plugin_pb2
from node_agent.plugins.bundle_installer import NodePluginBundleInstaller, NodePluginInstallResult
from node_agent.plugins.bundle_trust import canonical_bundle_signature_payload
from node_agent.protocol.parsers import parse_plugin_sync
from node_agent.protocol.signing import generate_grpc_signature
from node_agent.rpc.bootstrap import build_grpclib_mapping
from node_agent.rpc.context import GrpcOutboundBridge, RpcNodeContext
from utils.plugin_manager import NodePluginManager


_PRIVATE_KEY = MLDSA87PrivateKey.from_seed_bytes(bytes(range(32)))
_PUBLIC_KEY = base64.b64encode(_PRIVATE_KEY.public_key().public_bytes_raw()).decode("ascii")

pytestmark = pytest.mark.skipif(
    os.name == "nt",
    reason="Windows 无节点插件 OS 沙箱，插件运行时按设计不可用",
)
_CONFIG = {
    "safe": {"load_plugins": True},
    "plugin_runtime": {
        "trusted_signing_keys": [f"test-publisher:{_PUBLIC_KEY}"],
        "worker_require_os_sandbox": os.name != "nt",
    },
}


class _Websocket:
    """节点插件测试使用的最小 WebSocket 适配器。"""

    async def websocket_send_json(self, payload: dict[str, object]) -> None:
        """忽略插件运行时回传。"""
        del payload


def _bundle_bytes(
    *,
    plugin_id: str = "sample-runtime",
    version: str = "1.0.0",
    handler_source: str | None = None,
    permissions: tuple[str, ...] = ("node.action",),
    runtime_capabilities: tuple[str, ...] = (),
    extra_members: tuple[tuple[str, bytes], ...] = (),
) -> bytes:
    """构建内存 tar.gz 节点插件包。"""
    handler = handler_source or (
        "from utils.plugin_manager import NodePluginBase\n"
        "class SampleRuntime(NodePluginBase):\n"
        "    async def handle_ping(self, payload: dict):\n"
        "        return payload\n"
    )
    manifest = json.dumps({
        "id": plugin_id,
        "name": "Sample Runtime",
        "version": version,
        "permissions": list(permissions),
        "runtime_capabilities": list(runtime_capabilities),
        "node_actions": [{
            "name": "ping",
            "handler": "handle_ping",
            "direction": "panel_to_node",
            "critical": True,
        }],
    }).encode("utf-8")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        members = (("plugin.json", manifest), ("handler.py", handler.encode("utf-8")), *extra_members)
        for name, content in members:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o600
            archive.addfile(info, io.BytesIO(content))
    return output.getvalue()


def _payload(bundle: bytes, *, version: str = "1.0.0") -> dict[str, object]:
    """构建严格节点同步 payload。"""
    issued_at = int(time.time())
    payload = {
        "plugin_id": "sample-runtime",
        "version": version,
        "bundle_url": "https://objects.invalid/runtime.tar.gz",
        "sha256": hashlib.sha256(bundle).hexdigest(),
        "size_bytes": len(bundle),
        "archive_format": "tar.gz",
        "sync_request_id": "2ae19ef2-8df6-4a62-9ded-e6423cf7ed71",
        "signature_schema": "tenon.node-plugin-bundle.v2",
        "signature_scheme": "ml-dsa-87",
        "signing_key_id": "test-publisher",
        "bundle_signature": "",
        "signature_issued_at": issued_at,
        "signature_expires_at": issued_at + 3600,
    }
    parsed = parse_plugin_sync({**payload, "bundle_signature": base64.b64encode(bytes(4627)).decode("ascii")})
    payload["bundle_signature"] = base64.b64encode(
        _PRIVATE_KEY.sign(canonical_bundle_signature_payload(parsed))
    ).decode("ascii")
    return payload


def test_sync_installs_panel_bundle_and_loads_plugin(tmp_path: Path) -> None:
    """同步成功后应原子落盘并立即注册插件动作。"""
    bundle = _bundle_bytes()
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: bundle,
    )
    try:
        result = asyncio.run(installer.install(
            parse_plugin_sync(_payload(bundle)),
            manager=manager,
            websocket=_Websocket(),
            config_getter=lambda: _CONFIG,
        ))

        assert result.changed is True
        assert manager.get_plugin("sample-runtime") is not None
        assert (Path(manager._plugins_dir) / "sample-runtime" / "handler.py").is_file()
        assert "plugin:sample-runtime:ping" in manager.get_plugin_actions()
    finally:
        manager.unload_plugin("sample-runtime")
        NodePluginManager.reset()


def test_sync_rolls_back_when_new_plugin_fails_to_load(tmp_path: Path) -> None:
    """新版本加载失败时必须恢复旧目录和旧运行时。"""
    old_bundle = _bundle_bytes(version="1.0.0")
    bad_bundle = _bundle_bytes(
        version="2.0.0",
        handler_source=(
            "from utils.plugin_manager import NodePluginBase\n"
            "class BrokenRuntime(NodePluginBase):\n"
            "    def on_load(self):\n"
            "        raise RuntimeError('broken runtime')\n"
            "    async def handle_ping(self, payload: dict):\n"
            "        return payload\n"
        ),
    )
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    current_bundle = old_bundle
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: current_bundle,
    )
    try:
        asyncio.run(installer.install(
            parse_plugin_sync(_payload(old_bundle)),
            manager=manager,
            websocket=_Websocket(),
            config_getter=lambda: _CONFIG,
        ))
        current_bundle = bad_bundle

        with pytest.raises(RuntimeError, match="broken runtime"):
            asyncio.run(installer.install(
                parse_plugin_sync(_payload(bad_bundle, version="2.0.0")),
                manager=manager,
                websocket=_Websocket(),
                config_getter=lambda: _CONFIG,
            ))

        manifest = json.loads(
            (Path(manager._plugins_dir) / "sample-runtime" / "plugin.json").read_text(encoding="utf-8")
        )
        assert manifest["version"] == "1.0.0"
        assert manager.get_plugin("sample-runtime").version == "1.0.0"
    finally:
        manager.unload_plugin("sample-runtime")
        NodePluginManager.reset()


def test_sync_rollback_failure_preserves_original_root_cause(tmp_path: Path) -> None:
    """回滚恢复自身失败时，错误必须保留原始安装根因（不得掩盖）。"""
    old_bundle = _bundle_bytes(version="1.0.0")
    bad_bundle = _bundle_bytes(
        version="2.0.0",
        handler_source=(
            "from utils.plugin_manager import NodePluginBase\n"
            "class BrokenRuntime(NodePluginBase):\n"
            "    def on_load(self):\n"
            "        raise RuntimeError('broken runtime')\n"
            "    async def handle_ping(self, payload: dict):\n"
            "        return payload\n"
        ),
    )
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    current_bundle = old_bundle
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: current_bundle,
    )

    def failing_restore(*args: object, **kwargs: object) -> None:
        raise ValueError("旧版本恢复失败")

    try:
        asyncio.run(installer.install(
            parse_plugin_sync(_payload(old_bundle)),
            manager=manager,
            websocket=_Websocket(),
            config_getter=lambda: _CONFIG,
        ))
        current_bundle = bad_bundle
        installer._restore_previous_runtime = failing_restore  # type: ignore[method-assign]

        with pytest.raises(RuntimeError, match="回滚恢复亦失败") as exc_info:
            asyncio.run(installer.install(
                parse_plugin_sync(_payload(bad_bundle, version="2.0.0")),
                manager=manager,
                websocket=_Websocket(),
                config_getter=lambda: _CONFIG,
            ))

        message = str(exc_info.value)
        assert "broken runtime" in message, "原始安装根因丢失（掩盖性报错回归）"
        assert exc_info.value.__cause__ is not None, "异常链缺失（from original）"
        assert "broken runtime" in str(exc_info.value.__cause__)
    finally:
        manager.unload_plugin("sample-runtime")
        NodePluginManager.reset()


def test_sync_cross_device_backup_rolls_back_bad_upgrade(monkeypatch, tmp_path: Path) -> None:
    """OverlayFS 旧目录不能 rename 时，复制备份仍须支持完整回滚。"""
    old_bundle = _bundle_bytes(version="1.0.0")
    bad_bundle = _bundle_bytes(
        version="2.0.0",
        handler_source=(
            "from utils.plugin_manager import NodePluginBase\n"
            "class BrokenRuntime(NodePluginBase):\n"
            "    def on_load(self):\n"
            "        raise RuntimeError('broken overlay upgrade')\n"
            "    async def handle_ping(self, payload: dict):\n"
            "        return payload\n"
        ),
    )
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    current_bundle = old_bundle
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: current_bundle,
    )
    try:
        asyncio.run(installer.install(
            parse_plugin_sync(_payload(old_bundle)),
            manager=manager,
            websocket=_Websocket(),
            config_getter=lambda: _CONFIG,
        ))
        current_bundle = bad_bundle
        target = Path(manager._plugins_dir) / "sample-runtime"
        real_replace = os.replace

        def overlay_replace(source, destination):
            if Path(source) == target and Path(destination).name == "previous":
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            return real_replace(source, destination)

        monkeypatch.setattr("node_agent.plugins.bundle_installer.os.replace", overlay_replace)

        with pytest.raises(RuntimeError, match="broken overlay upgrade"):
            asyncio.run(installer.install(
                parse_plugin_sync(_payload(bad_bundle, version="2.0.0")),
                manager=manager,
                websocket=_Websocket(),
                config_getter=lambda: _CONFIG,
            ))

        manifest = json.loads((target / "plugin.json").read_text(encoding="utf-8"))
        assert manifest["version"] == "1.0.0"
        assert manager.get_plugin("sample-runtime").version == "1.0.0"
    finally:
        manager.unload_plugin("sample-runtime")
        NodePluginManager.reset()


def test_sync_rejects_archive_path_escape(tmp_path: Path) -> None:
    """节点同步包不得通过 tar member 逃逸插件目录。"""
    bundle = _bundle_bytes(extra_members=(("../outside.py", b"blocked\n"),))
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: bundle,
    )
    try:
        with pytest.raises(ValueError, match="路径"):
            asyncio.run(installer.install(
                parse_plugin_sync(_payload(bundle)),
                manager=manager,
                websocket=_Websocket(),
                config_getter=lambda: _CONFIG,
            ))
        assert not (tmp_path / "outside.py").exists()
    finally:
        NodePluginManager.reset()


def test_plugin_sync_parser_rejects_unknown_fields() -> None:
    """同步动作必须严格拒绝未声明字段。"""
    bundle = _bundle_bytes()
    payload = _payload(bundle)
    payload["unexpected"] = True
    with pytest.raises(ValueError, match="未知字段"):
        parse_plugin_sync(payload)


def test_sync_rejects_unknown_or_removed_manifest_permission(tmp_path: Path) -> None:
    """未知权限和已移除的宿主直连权限不得被忽略后继续加载。"""
    bundle = _bundle_bytes(permissions=("node.action", "network.access"))
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: bundle,
    )
    try:
        with pytest.raises(PermissionError, match="未知或禁用权限"):
            asyncio.run(installer.install(
                parse_plugin_sync(_payload(bundle)),
                manager=manager,
                websocket=_Websocket(),
                config_getter=lambda: _CONFIG,
            ))
    finally:
        NodePluginManager.reset()


def test_sync_rejects_runtime_capability_without_permission(tmp_path: Path) -> None:
    """声明 Runtime capability 但未声明底层权限时必须 fail closed。"""
    bundle = _bundle_bytes(runtime_capabilities=("workspace",))
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: bundle,
    )
    try:
        with pytest.raises(PermissionError, match="需要权限"):
            asyncio.run(installer.install(
                parse_plugin_sync(_payload(bundle)),
                manager=manager,
                websocket=_Websocket(),
                config_getter=lambda: _CONFIG,
            ))
    finally:
        NodePluginManager.reset()


def test_plugin_runtime_root_symlink_is_rejected(tmp_path: Path) -> None:
    """运行时根目录不得通过符号链接跳到宿主任意路径。"""
    real_root = tmp_path / "real-plugins"
    linked_root = tmp_path / "plugins"
    real_root.mkdir()
    linked_root.symlink_to(real_root, target_is_directory=True)
    with pytest.raises(ValueError, match="符号链接"):
        NodePluginBundleInstaller(plugins_root=linked_root)


def test_sync_rejects_tampered_bundle_identity_before_download(tmp_path: Path) -> None:
    """篡改已签名版本字段时必须在网络下载前失败。"""
    bundle = _bundle_bytes()
    payload = _payload(bundle)
    payload["version"] = "9.9.9"
    downloads: list[str] = []
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: downloads.append(url) or bundle,
    )
    try:
        with pytest.raises(PermissionError, match="签名验证失败"):
            asyncio.run(installer.install(
                parse_plugin_sync(payload),
                manager=manager,
                websocket=_Websocket(),
                config_getter=lambda: _CONFIG,
            ))
        assert downloads == []
    finally:
        NodePluginManager.reset()


def test_sync_rejects_unknown_publisher_before_download(tmp_path: Path) -> None:
    """未加入节点信任锚的发布密钥不得触发下载。"""
    bundle = _bundle_bytes()
    downloads: list[str] = []
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: downloads.append(url) or bundle,
    )
    try:
        with pytest.raises(PermissionError, match="可信插件发布公钥"):
            asyncio.run(installer.install(
                parse_plugin_sync(_payload(bundle)),
                manager=manager,
                websocket=_Websocket(),
                config_getter=lambda: {
                    "safe": {"load_plugins": True},
                    "plugin_runtime": {"trusted_signing_keys": []},
                },
            ))
        assert downloads == []
    finally:
        NodePluginManager.reset()


def test_installed_handler_tampering_is_rejected_on_reload(tmp_path: Path) -> None:
    """安装后篡改 handler.py 不得绕过原始签名归档。"""
    bundle = _bundle_bytes()
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: bundle,
    )
    try:
        asyncio.run(installer.install(
            parse_plugin_sync(_payload(bundle)),
            manager=manager,
            websocket=_Websocket(),
            config_getter=lambda: _CONFIG,
        ))
        manager.unload_plugin("sample-runtime")
        handler_path = Path(manager._plugins_dir) / "sample-runtime" / "handler.py"
        handler_path.write_text("raise RuntimeError('tampered')\n", encoding="utf-8")

        with pytest.raises(PermissionError, match="已被篡改"):
            manager.load_plugin("sample-runtime", _Websocket(), lambda: _CONFIG)
        assert manager.get_plugin("sample-runtime") is None
    finally:
        manager.unload_plugin("sample-runtime")
        NodePluginManager.reset()


def test_installed_archive_tampering_is_rejected_on_reload(tmp_path: Path) -> None:
    """原始归档本身被篡改时必须在执行插件代码前失败。"""
    bundle = _bundle_bytes()
    manager = NodePluginManager()
    manager._plugins_dir = str(tmp_path / "plugins")
    installer = NodePluginBundleInstaller(
        plugins_root=Path(manager._plugins_dir),
        download_bundle=lambda url, limit: bundle,
    )
    try:
        asyncio.run(installer.install(
            parse_plugin_sync(_payload(bundle)),
            manager=manager,
            websocket=_Websocket(),
            config_getter=lambda: _CONFIG,
        ))
        manager.unload_plugin("sample-runtime")
        archive_path = Path(manager._plugins_dir) / "sample-runtime" / ".panel-bundle.tar.gz"
        archive_path.write_bytes(archive_path.read_bytes() + b"tampered")

        with pytest.raises(PermissionError, match="大小不匹配"):
            manager.load_plugin("sample-runtime", _Websocket(), lambda: _CONFIG)
        assert manager.get_plugin("sample-runtime") is None
    finally:
        manager.unload_plugin("sample-runtime")
        NodePluginManager.reset()


def test_dispatcher_runs_sync_in_background_and_reports_result(monkeypatch) -> None:
    """SyncBundle gRPC RPC 应校验后触发同步安装并返回结构化响应。"""
    bundle = _bundle_bytes()
    raw = _payload(bundle)

    async def fake_sync(payload, ws, config_getter):
        """模拟通用安装器完成同步。"""
        assert payload.plugin_id == "sample-runtime"
        assert config_getter()["safe"]["load_plugins"] is True
        return NodePluginInstallResult(
            plugin_id=payload.plugin_id,
            version=payload.version,
            sha256=payload.sha256,
            changed=True,
        )

    monkeypatch.setattr(
        "utils.plugin_manager.node_plugin_manager.sync_plugin_bundle",
        fake_sync,
    )
    token = "plugin-sync-token"
    method = "/tenon.node.v1.PluginService/SyncBundle"
    ctx = RpcNodeContext(
        config_getter=lambda: _CONFIG,
        token_getter=lambda: token,
        outbound=GrpcOutboundBridge(lambda: "node-1"),
    )
    handler = build_grpclib_mapping(lambda: ctx)[method].func
    req = plugin_pb2.PluginSyncBundleRequest(**raw)
    meta = generate_grpc_signature(token, method, req.SerializeToString(deterministic=True))

    class _Stream:
        def __init__(self):
            self.metadata = meta
            self.peer = None
            self.deadline = None
            self.user_agent = None
            self.responses = []

        async def recv_message(self):
            return req

        async def send_message(self, message, *, end=False):
            self.responses.append(message)

    stream = _Stream()
    asyncio.run(handler(stream))
    resp = stream.responses[0]
    assert resp.plugin_id == "sample-runtime"
    assert resp.version == "1.0.0"
    assert resp.sha256 == hashlib.sha256(bundle).hexdigest()
    assert resp.ok is True
    assert resp.changed is True
    assert resp.sync_request_id == "2ae19ef2-8df6-4a62-9ded-e6423cf7ed71"


def test_plugin_invoke_method_deadline_covers_long_prepare() -> None:
    """PluginService/Invoke 方法级 deadline 必须覆盖长耗时 prepare。

    A12-E93 回归守护：旧值 60s 会在 Node 侧掐断单次同步 gRPC Invoke
    （venv prepare 含 2.7GiB wheelhouse 下载 + 41 个 pip 安装，耗时数分钟），
    以 DEADLINE_EXCEEDED 返回，Panel 补偿重试耗尽后任务 failed。注册 spec
    必须保持 1 小时上限（与网关 PluginService/Invoke limit 对齐），不得
    回退到短值。
    """
    from node_agent.rpc.handlers import plugins as plugins_handlers

    spec = plugins_handlers.REGISTRY.export()["/tenon.node.v1.PluginService/Invoke"]
    assert spec.timeout_seconds == 3600.0
    assert spec.critical is True
