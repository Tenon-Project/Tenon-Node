from pathlib import Path
import hashlib, subprocess, os
from tests.unit.test_managed_upgrade_preflight import fixture, sha

SCRIPT=Path(__file__).resolve().parents[2]/"scripts/install.sh"

def invoke(fixture, kind, preflight=False):
    install, oldbackup, tools, log, config, _=fixture
    raw=config(kind)
    archive=install.parent/"release.tar.gz"
    req=install.parent/"requirements.txt"
    args=["bash",str(SCRIPT),"--install-dir",str(install),"--source-url","https://fixture.invalid/source","--source-sha256",sha(archive),"--requirements-url","https://fixture.invalid/requirements","--requirements-sha256",sha(req)]
    if preflight: args.append("--preflight-only")
    for name in ("apt-get","dnf","yum","apk","pacman"):
        p=tools/name
        p.write_text('#!/bin/bash\nprintf "package-manager\\n" >> "$TENON_TEST_LOG"\nexit 1\n')
        p.chmod(0o755)
    env={**os.environ,"PATH":str(tools)+":"+os.environ["PATH"],"TENON_TEST_ARCHIVE":str(archive),"TENON_TEST_REQ":str(req),"TENON_TEST_LOG":str(log),"TENON_DOWNLOAD_MAX_ATTEMPTS":"1"}
    ret=subprocess.run(args,env=env,capture_output=True,text=True,timeout=20)
    assert (install/"VERSION").read_text()=="old-VERSION"
    assert (install/"config.toml").read_bytes()==raw
    assert (oldbackup/"preserve").read_text()=="original backup"
    assert "package-manager" not in log.read_text() and "restart" not in log.read_text() and "pip" not in log.read_text()
    return ret

def test_install_refuses_unprepared_existing_node(fixture):
    ret=invoke(fixture,"missing")
    assert ret.returncode!=0,ret.stdout+ret.stderr
    assert "MANAGED_IDENTITY_PREFLIGHT_FAILED" in ret.stdout+ret.stderr

def test_install_existing_preflight_only(fixture):
    ret=invoke(fixture,"valid",True)
    assert ret.returncode==0,ret.stdout+ret.stderr
    assert "MANAGED_IDENTITY_PREFLIGHT_OK" in ret.stdout

def test_install_refuses_reinstall_even_with_prepared_policy(fixture):
    ret=invoke(fixture,"valid")
    assert ret.returncode!=0,ret.stdout+ret.stderr
    assert "upgrade.sh" in ret.stdout+ret.stderr
