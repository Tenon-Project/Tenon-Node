"""CLI 工具单元测试。

覆盖：version、status/info 的纯函数路径、config show/get/set 的行级写入与打码、
service 命令的 argv 构造（不真实执行）、入口分流。
"""
from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from typer.testing import CliRunner

from node_agent import __version__
from node_agent.cli import build_app
from node_agent.cli.commands import config as config_cmd
from node_agent.cli.commands import service as service_cmd
from node_agent.cli.shared import (
    build_capabilities,
    build_safe_flags_snapshot,
    mask_sensitive,
    mask_value,
    toml_scalar_repr,
)


class TestVersion(unittest.TestCase):
    """版本号单一来源。"""

    def test_version_constant_exists(self):
        self.assertIsInstance(__version__, str)
        self.assertTrue(__version__)

    def test_version_command_output(self):
        runner = CliRunner()
        result = runner.invoke(build_app(), ["version"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn(__version__, result.output)
        self.assertIn("协议版本", result.output)


class TestMasking(unittest.TestCase):
    """敏感字段打码。"""

    def test_mask_token(self):
        self.assertEqual(mask_value("client_token", "secret-abc"), "******(10 chars)")

    def test_mask_empty_token(self):
        self.assertEqual(mask_value("client_token", ""), "")

    def test_mask_non_sensitive_unchanged(self):
        self.assertEqual(mask_value("server_host", "1.2.3.4"), "1.2.3.4")

    def test_mask_sensitive_recursive(self):
        raw = {"server": {"client_token": "abc", "server_host": "h"}, "safe": {"execute_command": False}}
        masked = mask_sensitive(raw)
        self.assertIn("******", masked["server"]["client_token"])
        self.assertEqual(masked["server"]["server_host"], "h")
        self.assertEqual(masked["safe"]["execute_command"], False)


class TestTomlScalar(unittest.TestCase):
    def test_bool(self):
        self.assertEqual(toml_scalar_repr(True), "true")
        self.assertEqual(toml_scalar_repr(False), "false")

    def test_int(self):
        self.assertEqual(toml_scalar_repr(8080), "8080")

    def test_string_escape(self):
        self.assertEqual(toml_scalar_repr('a"b\\c'), '"a\\"b\\\\c"')


class TestCapabilitiesAndSafeFlags(unittest.TestCase):
    """能力/安全开关构造与握手逻辑对齐。"""

    def test_heartbeat_always_present(self):
        caps = build_capabilities({})
        self.assertIn("node:heartbeat", caps)

    def test_execute_command_unlocks_chain(self):
        caps = build_capabilities({"execute_command": True})
        for needed in ("execute:run_shell", "execute:run_shell_abort", "execute:stdout_chunk", "node:exec_shell_single"):
            self.assertIn(needed, caps)

    def test_safe_flags_snapshot_defaults(self):
        snap = build_safe_flags_snapshot({})
        self.assertTrue(snap["download_file"])  # 默认 True
        self.assertFalse(snap["execute_command"])
        self.assertFalse(snap["docker_manager"])


class TestConfigCommands(unittest.TestCase):
    """config show/get/set/validate/init 行级写入与打码。"""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.config_path = os.path.join(self.tmpdir, "config.toml")
        Path(self.config_path).write_text(config_cmd._DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
        self.runner = CliRunner()

    def test_show_masks_token_by_default(self):
        # 先塞入真实 token
        self.runner.invoke(build_app(), ["config", "set", "server.client_token", "real-secret-token",
                                          "--config", self.config_path, "--force"])
        result = self.runner.invoke(build_app(), ["config", "show", "--config", self.config_path])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn("real-secret-token", result.output)
        self.assertIn("******", result.output)

    def test_show_reveal_shows_token(self):
        self.runner.invoke(build_app(), ["config", "set", "server.client_token", "real-secret-token",
                                          "--config", self.config_path, "--force"])
        result = self.runner.invoke(build_app(), ["config", "show", "--config", self.config_path, "--reveal"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("real-secret-token", result.output)

    def test_get_existing_key(self):
        result = self.runner.invoke(build_app(), ["config", "get", "safe.execute_command",
                                                   "--config", self.config_path])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("false", result.output)

    def test_get_missing_key(self):
        result = self.runner.invoke(build_app(), ["config", "get", "safe.no_such_key",
                                                   "--config", self.config_path])
        self.assertEqual(result.exit_code, 2)

    def test_set_safe_bool_preserves_comments(self):
        result = self.runner.invoke(build_app(), ["config", "set", "safe.execute_command", "true",
                                                   "--config", self.config_path])
        self.assertEqual(result.exit_code, 0, result.output)
        content = Path(self.config_path).read_text(encoding="utf-8")
        # 注释保留
        self.assertIn("# 允许服务器执行命令（高风险，默认关闭）", content)
        # 值已更新
        self.assertIn("execute_command = true", content)

    def test_set_permissions_hardened_to_0600(self):
        self.runner.invoke(build_app(), ["config", "set", "safe.execute_command", "true",
                                          "--config", self.config_path])
        if os.name != "nt":
            mode = stat.S_IMODE(os.stat(self.config_path).st_mode)
            self.assertEqual(mode, 0o600)

    def test_set_rejects_unknown_field(self):
        result = self.runner.invoke(build_app(), ["config", "set", "server.re_connect_interval", "10",
                                                   "--config", self.config_path])
        self.assertNotEqual(result.exit_code, 0)

    def test_set_token_requires_force(self):
        result = self.runner.invoke(build_app(), ["config", "set", "server.client_token", "x",
                                                   "--config", self.config_path])
        self.assertNotEqual(result.exit_code, 0)
        # 带 force 成功
        result2 = self.runner.invoke(build_app(), ["config", "set", "server.client_token", "x",
                                                    "--config", self.config_path, "--force"])
        self.assertEqual(result2.exit_code, 0, result2.output)

    def test_set_server_port_coerced_int(self):
        result = self.runner.invoke(build_app(), ["config", "set", "server.server_port", "9000",
                                                   "--config", self.config_path])
        self.assertEqual(result.exit_code, 0, result.output)
        content = Path(self.config_path).read_text(encoding="utf-8")
        self.assertIn("server_port = 9000", content)

    def test_set_invalid_int_rejected(self):
        result = self.runner.invoke(build_app(), ["config", "set", "server.server_port", "not-a-number",
                                                   "--config", self.config_path])
        self.assertNotEqual(result.exit_code, 0)

    def test_validate_invalid_node_uuid(self):
        path = Path(self.config_path)
        content = path.read_text(encoding="utf-8")
        path.write_text(content.replace('node_uuid = ""', 'node_uuid = "gpu-node"'), encoding="utf-8")
        result = self.runner.invoke(build_app(), ["config", "validate", "--config", self.config_path])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("server.node_uuid", result.output)

    def test_validate_empty_config_fails(self):
        result = self.runner.invoke(build_app(), ["config", "validate", "--config", self.config_path])
        # 模板里 client_name/client_token 为空，应校验失败
        self.assertNotEqual(result.exit_code, 0)

    def test_init_refuses_existing_without_force(self):
        result = self.runner.invoke(build_app(), ["config", "init", "--config", self.config_path])
        self.assertNotEqual(result.exit_code, 0)


class TestConfigInitFresh(unittest.TestCase):
    def test_init_creates_default(self):
        tmpdir = tempfile.mkdtemp()
        cfg = os.path.join(tmpdir, "config.toml")
        runner = CliRunner()
        result = runner.invoke(build_app(), ["config", "init", "--config", cfg])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(os.path.exists(cfg))
        content = Path(cfg).read_text(encoding="utf-8")
        self.assertIn("[server]", content)
        self.assertIn('node_uuid = ""', content)
        self.assertIn("[safe]", content)
        if os.name != "nt":
            mode = stat.S_IMODE(os.stat(cfg).st_mode)
            self.assertEqual(mode, 0o600)


class TestServiceArgvConstruction(unittest.TestCase):
    """服务命令的 argv 构造（不真实执行）。"""

    def test_systemd_restart(self):
        argv = service_cmd._build_service_argv("restart", "node-client", "systemd")
        self.assertEqual(argv, ["systemctl", "restart", "node-client.service"])

    def test_systemd_enable(self):
        argv = service_cmd._build_service_argv("enable", "node-client", "systemd")
        self.assertEqual(argv, ["systemctl", "enable", "node-client.service"])

    def test_openrc_start(self):
        argv = service_cmd._build_service_argv("start", "node-client", "openrc")
        self.assertEqual(argv, ["rc-service", "node-client", "start"])

    def test_openrc_enable(self):
        argv = service_cmd._build_service_argv("enable", "node-client", "openrc")
        self.assertEqual(argv, ["rc-update", "add", "node-client", "default"])

    def test_windows_stop(self):
        argv = service_cmd._build_service_argv("stop", "TenonNode", "windows")
        self.assertIn("powershell", argv[0].lower() if argv else "")
        self.assertTrue(any("Stop-Service" in part for part in argv))

    def test_unsupported_init_raises(self):
        # _build_service_argv 在 init 不支持时通过 typer.Exit(RuntimeError 子类) 退出
        with self.assertRaises(RuntimeError):
            service_cmd._build_service_argv("start", "node-client", "none")


class TestCliHelp(unittest.TestCase):
    def test_top_help_lists_subcommands(self):
        runner = CliRunner()
        result = runner.invoke(build_app(), ["--help"])
        self.assertEqual(result.exit_code, 0, result.output)
        for cmd in ("version", "status", "info", "doctor", "config", "service", "logs"):
            self.assertIn(cmd, result.output)


if __name__ == "__main__":
    unittest.main()
