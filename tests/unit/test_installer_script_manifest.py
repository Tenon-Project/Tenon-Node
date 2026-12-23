"""安装脚本清单测试。"""
from __future__ import annotations

import unittest
import os
import shutil
import subprocess
import sys
import tempfile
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

    @unittest.skipUnless(shutil.which("bash") and shutil.which("rsync"), "requires Bash and rsync")
    def test_upgrade_sync_preserves_runtime_and_backup_paths(self) -> None:
        """实际调用源码同步函数，验证 rsync 与无 rsync 两条路径均不覆盖运行时数据。"""
        for use_rsync in (True, False):
            with self.subTest(use_rsync=use_rsync), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                source, target, tools = (base / name for name in ("source", "target", "tools"))

                def write(root: Path, relative: str, value: str) -> None:
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(value, encoding="utf-8")

                protected = (
                    "data/pki/token", "plugins/signed-plugin/worker.py", "plugins/cached.pyc",
                    "logs/node.log", "config.toml", "panel-ca.pem", "venv/keep.pyc",
                    "node-client-service-ca-backup.old/storage.py", "custom-runtime.flag",
                )
                for relative in protected:
                    write(target, relative, "state")
                    write(source, relative, "do not install")
                for relative in ("node_agent/old.py", "utils/old.py", "scripts/old.sh", "node_agent/old.pyc"):
                    write(target, relative, "old")
                for relative in ("main.py", "VERSION", "node_agent/new.py", "utils/new.py", "scripts/upgrade.sh"):
                    write(source, relative, "new")
                write(source, "node_agent/__pycache__/stale.pyc", "old")
                tools.mkdir()
                for command in ("cp", "rm", "find", "mkdir") + (("rsync",) if use_rsync else ()):
                    executable = shutil.which(command)
                    self.assertIsNotNone(executable)
                    (tools / command).symlink_to(executable)
                venv_python = target / "venv" / "bin" / "python"
                venv_python.parent.mkdir(parents=True, exist_ok=True)
                venv_python.symlink_to(sys.executable)
                subprocess.run([
                    "bash", "-c", r'''script=$1; source_dir=$2; target_dir=$3; tool_path=$4
                    source "$script" --install-dir "$target_dir" --request-id 00000000-0000-0000-0000-000000000000 \
                      --source-url https://example.invalid/source --source-sha256 fake \
                      --requirements-url https://example.invalid/requirements --requirements-sha256 fake
                    export PATH="$tool_path"
                    replace_source_tree "$source_dir" "$target_dir"''',
                    "bash", str(SCRIPTS / "upgrade.sh"), str(source), str(target), str(tools),
                ], check=True, env=os.environ.copy(), capture_output=True, text=True)
                for relative in protected:
                    self.assertEqual((target / relative).read_text(encoding="utf-8"), "state", relative)
                for relative in ("main.py", "VERSION", "node_agent/new.py", "utils/new.py", "scripts/upgrade.sh"):
                    self.assertEqual((target / relative).read_text(encoding="utf-8"), "new", relative)
                for relative in ("node_agent/old.py", "utils/old.py", "scripts/old.sh", "node_agent/old.pyc", "node_agent/__pycache__"):
                    self.assertFalse((target / relative).exists(), relative)


if __name__ == "__main__":
    unittest.main()
