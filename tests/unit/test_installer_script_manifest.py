"""安装脚本清单测试。"""
from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


class InstallerScriptManifestTests(unittest.TestCase):
    def test_install_scripts_exist(self):
        self.assertTrue((SCRIPTS / "install.sh").exists())
        self.assertTrue((SCRIPTS / "upgrade.sh").exists())
        self.assertTrue((SCRIPTS / "install.ps1").exists())
        self.assertTrue((SCRIPTS / "node-client.service").exists())

    def test_linux_install_script_uses_service_template_and_init(self):
        text = (SCRIPTS / "install.sh").read_text(encoding="utf-8")
        self.assertIn("--install-dir", text)
        self.assertIn("--service-template", text)
        self.assertIn("systemctl daemon-reload", text)
        self.assertIn("systemctl restart", text)
        self.assertIn("node-client.service", text)
        self.assertIn("render_service_unit", text)
        self.assertIn("rc-update", text)  # OpenRC 支持

    def test_linux_service_template_uses_source_mode_placeholders(self):
        text = (SCRIPTS / "node-client.service").read_text(encoding="utf-8")
        self.assertIn("WorkingDirectory={{INSTALL_DIR}}", text)
        self.assertIn("ExecStart={{VENV_PYTHON}} {{ENTRYPOINT}}", text)
        self.assertIn("Environment=NODE_CONFIG={{CONFIG_PATH}}", text)
        self.assertIn("Description=Tenon Node Client", text)

    def test_windows_install_script_creates_wrapper_service(self):
        text = (SCRIPTS / "install.ps1").read_text(encoding="utf-8")
        self.assertIn("New-Service", text)
        self.assertIn("Set-Location -LiteralPath `$PSScriptRoot", text)
        self.assertIn("node-client-launch.ps1", text)
        self.assertIn("Start-Service -Name $ServiceName", text)

    def test_upgrade_script_uses_source_mode(self):
        text = (SCRIPTS / "upgrade.sh").read_text(encoding="utf-8")
        self.assertIn("--source-url", text)
        self.assertIn("--source-sha256", text)
        self.assertIn("--requirements-url", text)
        self.assertIn("--venv-dir", text)


if __name__ == "__main__":
    unittest.main()
