"""安装脚本安全边界测试。"""
from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


class InstallerScriptsSecurityTests(unittest.TestCase):
    def test_linux_script_avoids_shell_interpreter_bypass(self):
        text = (SCRIPTS / "install.sh").read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", text)
        self.assertNotIn("bash -c", text)
        self.assertNotIn("eval ", text)
        self.assertNotIn("curl | bash", text)
        self.assertNotIn("sh -c", text)

    def test_linux_script_has_path_traversal_guard(self):
        """源码包解包前必须校验路径穿越。"""
        text = (SCRIPTS / "install.sh").read_text(encoding="utf-8")
        self.assertIn("grep -E '^/|\\.\\.'", text)

    def test_linux_script_has_sha256_verification(self):
        """关键制品必须 sha256 校验。"""
        text = (SCRIPTS / "install.sh").read_text(encoding="utf-8")
        self.assertIn("verify_sha256", text)
        self.assertIn("sha256sum", text)

    def test_linux_script_supports_source_mode(self):
        """源码化运行模式必须接受相关参数。"""
        text = (SCRIPTS / "install.sh").read_text(encoding="utf-8")
        self.assertIn("--source-url", text)
        self.assertIn("--source-sha256", text)
        self.assertIn("--requirements-url", text)
        self.assertIn("--requirements-sha256", text)
        self.assertIn("--venv-dir", text)
        self.assertIn("--install-docker", text)

    def test_linux_script_has_package_manager_detection(self):
        text = (SCRIPTS / "install.sh").read_text(encoding="utf-8")
        self.assertIn("detect_pkg_manager", text)
        for mgr in ("apt-get", "dnf", "yum", "apk", "pacman"):
            self.assertIn(mgr, text)

    def test_linux_script_has_init_system_detection(self):
        text = (SCRIPTS / "install.sh").read_text(encoding="utf-8")
        self.assertIn("detect_init_system", text)
        self.assertIn("systemd", text)
        self.assertIn("openrc", text)

    def test_linux_template_keeps_execstart_absolute(self):
        text = (SCRIPTS / "node-client.service").read_text(encoding="utf-8")
        self.assertIn("ExecStart={{VENV_PYTHON}} {{ENTRYPOINT}}", text)
        self.assertIn("WorkingDirectory={{INSTALL_DIR}}", text)
        self.assertIn("Environment=NODE_CONFIG={{CONFIG_PATH}}", text)
        self.assertNotIn("ExecStart=/bin/sh", text)

    def test_upgrade_script_has_rollback(self):
        """升级脚本必须包含备份与失败回滚逻辑。"""
        text = (SCRIPTS / "upgrade.sh").read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", text)
        # 备份机制
        self.assertTrue(".bak" in text or "backup" in text)
        # 回滚机制（pip install 失败时回滚）
        self.assertIn("回滚", text)
        self.assertIn("verify_sha256", text)
        # 状态文件记录（供 Panel 排查）
        self.assertIn("_write_state", text)
        self.assertIn("SERVICE_NAME\" =~ ^[A-Za-z0-9_.@-]{1,128}$", text)
        self.assertIn("systemctl restart \"$1.service\"", text)
        self.assertIn("rc-service \"$1\" restart", text)
        self.assertIn("--proto '=https'", text)
        self.assertNotIn("curl -fsSL", text)
        self.assertNotIn("systemctl restart ${SERVICE_NAME}.service", text)
        self.assertNotIn("rc-service ${SERVICE_NAME} restart", text)

    def test_windows_script_avoids_powershell_expression_injection(self):
        text = (SCRIPTS / "install.ps1").read_text(encoding="utf-8")
        self.assertNotIn("Invoke-Expression", text)
        self.assertNotIn("Start-Job", text)
        self.assertIn("Set-Location -LiteralPath `$PSScriptRoot", text)
        self.assertIn("New-Service", text)


if __name__ == "__main__":
    unittest.main()
