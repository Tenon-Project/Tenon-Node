from __future__ import annotations
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/upgrade.sh"
TARGET_VERSION = (ROOT / "VERSION").read_text().strip()
REQUEST = "00000000-0000-4000-8000-000000000015"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def fixture(tmp_path):
    install = tmp_path / "install"
    install.mkdir()
    for name in ("node_agent", "utils", "scripts", "data", "logs", "plugins", "venv"):
        (install / name).mkdir()
        (install / name / "old.txt").write_text("old-" + name)
    for name in ("main.py", "VERSION", "requirements.txt"):
        (install / name).write_text("old-" + name)
    (install / "venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    py = install / "venv" / "bin" / "python"
    py.parent.mkdir()
    py.write_text(f"""#!/bin/bash
if [ "${{1:-}}" = "-m" ] && [ "${{2:-}}" = "pip" ]; then
  printf 'pip\n' >> "$TENON_TEST_LOG"
  printf changed > "$(dirname "$0")/../old.txt"
  exit "${{TENON_TEST_PIP_EXIT:-0}}"
fi
exec {str(sys.executable)!r} "$@"
""")
    py.chmod(0o755)
    old_backup = tmp_path / "install.bak"
    old_backup.mkdir()
    (old_backup / "preserve").write_text("original backup")
    # Real protected parser + candidate wrapper, from this source tree.
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as out:
        for name in (
            "node_agent/__init__.py", "node_agent/plugins/identity_policy.py",
            "node_agent/plugins/managed_docker_identity.py", "utils/__init__.py",
            "utils/security.py", "scripts/managed_identity_preflight.py", "scripts/upgrade.sh",
            "main.py", "VERSION", "requirements.txt",
        ):
            out.add(ROOT / name, arcname="tenon-node-" + TARGET_VERSION + "/" + name)
    req = tmp_path / "requirements.txt"
    req.write_text("# test dependency file\n")
    log = tmp_path / "calls.log"
    tools = tmp_path / "tools"
    tools.mkdir()
    curl = tools / "curl"
    curl.write_text("""#!/bin/bash
set -e
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) dest="$2"; shift 2;;
    https://fixture.invalid/source) source="$TENON_TEST_ARCHIVE"; shift;;
    https://fixture.invalid/requirements) source="$TENON_TEST_REQ"; shift;;
    *) shift;;
  esac
done
printf 'download %s\n' "$(basename "$source")" >> "$TENON_TEST_LOG"
cp "$source" "$dest"
""")
    restart = tools / "systemctl"
    restart.write_text('#!/bin/bash\nprintf "restart %s\n" "$*" >> "$TENON_TEST_LOG"\n')
    for tool in (curl, restart):
        tool.chmod(0o755)
    env = {
        **os.environ,
        "PATH": str(tools) + ":" + os.environ["PATH"],
        "TENON_TEST_ARCHIVE": str(archive),
        "TENON_TEST_REQ": str(req),
        "TENON_TEST_LOG": str(log),
        "TENON_PIP_MAX_ATTEMPTS": "1",
        "TENON_DOWNLOAD_MAX_ATTEMPTS": "1",
    }
    def config(kind="missing"):
        path = install / "config.toml"
        if kind == "disabled":
            path.write_text("[safe]\nload_plugins = false\ndocker_manager = false\n")
        elif kind == "missing":
            path.write_text("[safe]\nload_plugins = true\ndocker_manager = true\n")
        else:
            target = "a" * 64 if kind == "wrong-release" else sha(archive)
            row = dict(owner="original-owner", owner_label="original.owner", job_label="original.job",
                       project_label="original.project", execution_label="original.execution",
                       generation_label="original.generation", container_name_prefix="original-",
                       log_capacity_config_key="original_log_limit")
            policy = tmp_path / "policy.json"
            doc = {"schema": 1, "release_sha256": target, "docker_profiles": [row],
                   "protected_workload_owners": ["original-venv-owner"]}
            if kind == "invalid":
                doc["docker_profiles"][0]["owner"] = "*"
            policy.write_text(json.dumps(doc))
            policy.chmod(0o600)
            path.write_text("[safe]\nload_plugins = true\ndocker_manager = true\n"
                            f'[managed_identity_policy]\npolicy_file = "{policy}"\n'
                            f'policy_sha256 = "{sha(policy)}"\nrelease_sha256 = "{target}"\n')
        path.chmod(0o600)
        return path.read_bytes()
    def run(*, preflight=False, changes=None):
        args = ["bash",str(SCRIPT),"--install-dir",str(install),"--request-id",REQUEST,"--version",TARGET_VERSION,
                "--source-url","https://fixture.invalid/source","--source-sha256",sha(archive),
                "--requirements-url","https://fixture.invalid/requirements","--requirements-sha256",sha(req)]
        if preflight: args.append("--preflight-only")
        return subprocess.run(args, env={**env,**(changes or {})}, capture_output=True, text=True, timeout=25)
    return install, old_backup, tools, log, config, run


@pytest.mark.parametrize("kind", ["missing", "wrong-release", "invalid"])
def test_invalid_existing_policy_fails_before_any_mutation(fixture,kind):
    install, old_backup, _, log, config, run = fixture
    raw = config(kind)
    ret = run()
    assert ret.returncode != 0 and "前置校验失败" in ret.stderr
    assert (install/"VERSION").read_text()=="old-VERSION"
    assert (install/"config.toml").read_bytes()==raw
    assert (old_backup/"preserve").read_text()=="original backup"
    assert not (install.parent/("install.bak."+REQUEST)).exists()
    assert "requirements" not in log.read_text() and "pip" not in log.read_text() and "restart" not in log.read_text()
    assert json.loads((install/"data/upgrade.state").read_text())["status"]=="failed"


@pytest.mark.parametrize("kind", ["valid","disabled"])
def test_readonly_preflight_accepts_valid_existing_config(fixture,kind):
    install, old_backup, _, log, config, run = fixture
    raw = config(kind)
    ret = run(preflight=True)
    assert ret.returncode==0,ret.stderr
    assert "MANAGED_IDENTITY_PREFLIGHT_OK" in ret.stdout
    assert (install/"VERSION").read_text()=="old-VERSION"
    assert (install/"config.toml").read_bytes()==raw
    assert not (install/"data/upgrade.state").exists()
    assert not (install.parent/("install.bak."+REQUEST)).exists()
    assert "requirements" not in log.read_text() and "pip" not in log.read_text()


def test_disk_capacity_refuses_without_touching_existing_backup(fixture):
    install, old_backup, tools, log, _, run = fixture
    fixture[4]("valid")
    df=tools/"df"
    df.write_text('#!/bin/bash\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted on\\nfixture 1000 999 1 99%% /fixture\\n"\n')
    df.chmod(0o755)
    ret=run()
    assert ret.returncode!=0 and "备份空间不足" in ret.stderr, ret.stderr
    assert (old_backup/"preserve").read_text()=="original backup"
    assert not (install.parent/("install.bak."+REQUEST)).exists()
    assert "pip" not in log.read_text()


def test_dependency_failure_restores_venv_without_moving_runtime(fixture):
    install, old_backup, _, log, config, run=fixture
    raw=config("valid")
    data=install/"data/old.txt"
    inode=data.stat().st_ino
    ret=run(changes={"TENON_TEST_PIP_EXIT":"1"})
    assert ret.returncode!=0 and "已恢复虚拟环境" in ret.stderr,ret.stderr
    assert (install/"venv/old.txt").read_text()=="old-venv"
    assert (install/("venv.rollback."+REQUEST)).exists()
    assert (install/"VERSION").read_text()=="old-VERSION"
    assert (install/"config.toml").read_bytes()==raw
    assert data.stat().st_ino==inode and data.read_text()=="old-data"
    assert (old_backup/"preserve").read_text()=="original backup"
    new_backup=install.parent/("install.bak."+REQUEST)
    assert (new_backup/"source/config.toml").read_bytes()==raw
    assert (new_backup/"venv/old.txt").read_text()=="old-venv"
    assert not (new_backup/"data").exists()
    assert "restart" not in log.read_text()


def test_source_failure_restores_scoped_paths_and_does_not_touch_runtime(fixture):
    install, old_backup, tools, log, config, run=fixture
    raw=config("valid")
    data=install/"data/old.txt"
    inode=data.stat().st_ino
    rsync=tools/"rsync"
    rsync.write_text("""#!/bin/bash
set -e
while [ "$#" -gt 2 ]; do shift; done
src="$1"; dst="$2"
if [[ "$src" == */utils/ ]]; then exit 1; fi
cp -a "$src/." "$dst/"
""")
    rsync.chmod(0o755)
    ret=run()
    assert ret.returncode!=0 and "已恢复受管源码与虚拟环境" in ret.stderr,ret.stderr
    for name in ("node_agent","utils","scripts","venv"):
        assert (install/name/"old.txt").read_text()=="old-"+name
    assert (install/"config.toml").read_bytes()==raw
    assert (install/"VERSION").read_text()=="old-VERSION"
    assert data.stat().st_ino==inode and data.read_text()=="old-data"
    assert (old_backup/"preserve").read_text()=="original backup"
    assert "restart" not in log.read_text()


def test_legacy_invocation_success_preserves_original_policy_and_runtime(fixture):
    install, old_backup, _, log, config, run=fixture
    raw=config("valid")
    data=install/"data/old.txt"
    inode=data.stat().st_ino
    ret=run()
    assert ret.returncode==0,ret.stdout+ret.stderr
    assert (install/"VERSION").read_text().strip()==TARGET_VERSION
    assert (install/"config.toml").read_bytes()==raw
    assert data.stat().st_ino==inode and data.read_text()=="old-data"
    assert (install/"plugins/old.txt").read_text()=="old-plugins"
    assert (old_backup/"preserve").read_text()=="original backup"
    new_backup=install.parent/("install.bak."+REQUEST)
    assert sorted(p.name for p in new_backup.iterdir())==["source","venv"]
    assert not any((new_backup/"source"/name).exists() for name in ("data","logs","plugins"))
    deadline=time.monotonic()+4
    while time.monotonic()<deadline and "restart" not in log.read_text(): time.sleep(0.05)
    assert "restart node-client.service" in log.read_text()


def test_missing_venv_fails_cleanly_before_state_writer_is_defined(fixture):
    install, old_backup, _, log, config, run=fixture
    raw=config("valid")
    (install/"venv/bin/python").unlink()
    ret=run(preflight=True)
    assert ret.returncode==1 and "venv python 不存在" in ret.stderr
    assert "command not found" not in ret.stderr
    assert not log.exists()
    assert (install/"config.toml").read_bytes()==raw
    assert not (install/"data/upgrade.state").exists()
    assert (old_backup/"preserve").read_text()=="original backup"
