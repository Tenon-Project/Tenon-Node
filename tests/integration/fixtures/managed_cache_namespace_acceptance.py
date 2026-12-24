"""Run in an isolated root Linux container with CAP_SYS_ADMIN, never on a live node."""

import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True)


def main():
    assert sys.platform.startswith("linux") and os.geteuid() == 0
    launcher = Path(os.environ["TENON_NATIVE_LAUNCHER"])
    username = "sm-work-aaaaaaaaaaaa"
    run("useradd", "--system", "--no-create-home", username)
    account = pwd.getpwnam(username)
    root = Path(tempfile.mkdtemp(prefix="tenon-cache-namespace-", dir="/tmp"))
    root.chmod(0o755)
    private = root / "tenon-managed-cache"
    scope = private / "venv"
    private.mkdir(mode=0o700)
    scope.mkdir(mode=0o700)
    entry = scope / "ready-env"
    sibling = scope / "other-env"
    sibling.mkdir(mode=0o755)
    (sibling / "private-data").write_text("unrelated")
    other_owner = private / "other-owner"
    other_owner.mkdir(mode=0o700)
    (other_owner / "private-data").write_text("unrelated owner")
    run(sys.executable, "-m", "venv", "--copies", str(entry))
    entry.chmod(0o755)
    work = root / "work"
    work.mkdir(mode=0o700)
    os.chown(work, account.pw_uid, account.pw_gid)
    test = work / "train.py"
    test.write_text("import pathlib,sys\n"
                    "root=pathlib.Path(sys.prefix)\n"
                    f"assert root==pathlib.Path({str(entry)!r})\n"
                    f"assert not pathlib.Path({str(sibling)!r}).exists()\n"
                    f"assert not pathlib.Path({str(other_owner)!r}).exists()\n"
                    "try:\n root.joinpath('forbidden').write_text('no')\nexcept OSError:\n pass\nelse:\n raise AssertionError('cache became writable')\n"
                    "pathlib.Path('output.txt').write_text('trained')\nprint('actual unprivileged venv started',flush=True)\n")
    request = {"username": username, "argv": [str(entry / "bin/python"), str(test)],
               "cwd": str(work), "env": {"PATH": "/usr/local/bin:/usr/bin:/bin"},
               "cpu_percent": 100, "memory_bytes": 512 * 1024**2, "pids_limit": 64}
    stage_parent = root / "host-bind-private"
    stage_parent.mkdir(mode=0o700)
    stage = stage_parent / "source"
    stage.mkdir(mode=0o700)
    run("mount", "--bind", str(entry), str(stage))

    def launch():
        return subprocess.run(("setpriv", f"--reuid={account.pw_uid}", f"--regid={account.pw_gid}",
                               "--clear-groups", sys.executable, "-I", str(launcher)),
                              input=json.dumps(request) + "\n", text=True, capture_output=True, timeout=15)

    def masked(mask):
        # systemd uses a private temporary fs and exact read-only bind source.
        # Reproduce its mount layout in this container's own namespace.
        run("mount", "-t", "tmpfs", "-o", "mode=0711", "tmpfs", str(mask))
        try:
            entry.mkdir(parents=True, mode=0o755)
            run("mount", "--bind", str(stage), str(entry))
            try:
                run("mount", "-o", "remount,bind,ro", str(entry))
                run("mount", "-o", "remount,ro", str(mask))
                return launch()
            finally:
                run("umount", str(entry))
        finally:
            run("umount", str(mask))

    try:
        old = masked(scope)
        assert old.returncode == 126 and "SM_PROCESS_FAILED:permission_denied:13" in old.stderr, old
        print("old scope-only namespace: genuine PermissionDenied 13")
        fixed = masked(private)
        assert fixed.returncode == 0 and "SM_PROCESS_READY:" in fixed.stderr, fixed
        assert "actual unprivileged venv started" in fixed.stdout, fixed
        assert (work / "output.txt").read_text() == "trained"
        assert private.stat().st_mode & 0o777 == scope.stat().st_mode & 0o777 == 0o700
        assert not (entry / "forbidden").exists()
        assert (sibling / "private-data").read_text() == "unrelated"
        assert (other_owner / "private-data").read_text() == "unrelated owner"
        assert launch().returncode == 126  # no mount namespace, host remains inaccessible
        print("fixed ancestor namespace: genuine native Venv launch; selected cache read-only, sibling/owner hidden, host remains private")
    finally:
        run("umount", str(stage))
        shutil.rmtree(root)
        run("userdel", username)


if __name__ == "__main__":
    main()
