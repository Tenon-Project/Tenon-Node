"""Host-only durable proof of an exact managed Linux workload no longer computing."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import uuid
from pathlib import Path

from utils.security import SecurityError

_FIELDS = {"version", "workload_id", "exec_handle_id", "attempt_id", "generation",
           "pid", "finished_at", "status", "exit_code", "output_final_seq", "output_capture_incomplete"}
_UNIT_SUFFIX = r"[a-f0-9]{12}\.service"


def _identity(value: object) -> bool:
    if type(value) is not dict or set(value) != _FIELDS:
        return False
    from node_agent.plugins.workload_attempt_fence import WorkloadAttemptFence
    try:
        WorkloadAttemptFence.identity(value["workload_id"], value["attempt_id"], value["generation"])
    except SecurityError:
        return False
    return (type(value["version"]) is int and value["version"] == 1
            and value["exec_handle_id"] == value["attempt_id"]
            and type(value["pid"]) is int and value["pid"] > 0
            and type(value["finished_at"]) is int and value["finished_at"] > 0
            and value["status"] in ("completed", "failed", "killed", "timeout")
            and type(value["exit_code"]) is int
            and type(value["output_final_seq"]) is int and value["output_final_seq"] >= -1
            and type(value["output_capture_incomplete"]) is bool)


def _path(root: Path, job: str) -> Path:
    if not isinstance(job, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", job) or ".." in job:
        raise SecurityError("invalid workload quiescence identity")
    return root / (hashlib.sha256(job.encode()).hexdigest() + ".quiescence")


def read_receipt(root: Path, job: str) -> dict | None:
    """Read an owner-private immutable terminal receipt, never infer from a PID."""
    path = _path(root, job)
    if root.is_symlink():
        raise SecurityError("invalid workload quiescence directory")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1:
            raise SecurityError("invalid workload quiescence receipt owner")
        raw = os.read(fd, 8193)
        if len(raw) > 8192:
            raise SecurityError("invalid workload quiescence receipt size")
        value = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise SecurityError("invalid workload quiescence receipt") from exc
    finally:
        os.close(fd)
    if type(value) is not dict or set(value) != {"receipt", "ack"} or not _identity(value["receipt"]):
        raise SecurityError("invalid workload quiescence receipt")
    receipt = value["receipt"]
    if receipt["workload_id"] != job or type(value["ack"]) is not int or not -1 <= value["ack"] <= receipt["output_final_seq"]:
        raise SecurityError("invalid workload quiescence receipt binding")
    return value


def write_receipt(root: Path, receipt: dict, ack: int) -> None:
    """Caller holds the attempt lock and has verified the exact kernel workload."""
    if not _identity(receipt) or type(ack) is not int or not -1 <= ack <= receipt["output_final_seq"]:
        raise SecurityError("invalid workload quiescence receipt")
    path = _path(root, receipt["workload_id"])
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink():
        raise SecurityError("invalid workload quiescence directory")
    current = read_receipt(root, receipt["workload_id"])
    if current is not None:
        old = current["receipt"]
        if old == receipt:
            return
        if receipt["generation"] <= old["generation"]:
            raise SecurityError("workload quiescence receipt is immutable")
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"receipt": receipt, "ack": ack}, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def _systemctl(*args: str) -> str:
    result = subprocess.run(("systemctl", *args), capture_output=True, text=True, timeout=10)
    if result.returncode != 0:
        raise SecurityError("workload unit inspection failed")
    return result.stdout


def _read_group_empty(parent: int, unit: str) -> bool:
    try:
        child = os.open(unit, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    except FileNotFoundError:
        # Parent is the positively opened, kernel-mounted system.slice.
        return True
    try:
        try:
            fd = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=child)
        except OSError:
            return False
        try:
            value = os.read(fd, 4097).decode("ascii")
            if len(value) > 4096:
                return False
            entries = [line.split() for line in value.splitlines()]
            return [parts for parts in entries if parts and parts[0] == "populated"] == [["populated", "0"]]
        finally:
            os.close(fd)
    finally:
        os.close(child)


def verify_linux_workload_empty(owner: str, job: str, unit: str) -> bool:
    """Positive observation: systemd service stopped, subtree empty, exact task UID has no process."""
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return False
    prefix = "sm-workload-" + hashlib.sha256(f"{owner}:{job}".encode()).hexdigest()[:24] + "-"
    pattern = re.compile(re.escape(prefix) + _UNIT_SUFFIX)
    if not pattern.fullmatch(unit):
        return False
    try:
        import pwd
        from node_agent.services.system_users import registry
        from node_agent.services.system_users.backends import _linux_process_uids
        username = "sm-work-" + hashlib.sha256(job.encode()).hexdigest()[:12]
        record = registry.get_by_username(username)
        if (record is None or record.kind != "job" or record.owner_plugin_id != owner
                or record.external_key != f"job:{job}" or record.username != username
                or type(record.uid) is not int or record.uid <= 0):
            return False
        uid = pwd.getpwnam(username).pw_uid
        if uid != record.uid:
            return False
        # Require the actual unified kernel cgroup filesystem, not arbitrary paths.
        mounts = Path("/proc/self/mountinfo").read_text(encoding="ascii").splitlines()
        if not any(line.split(" - ", 1)[0].split()[4] == "/sys/fs/cgroup"
                   and line.split(" - ", 1)[1].split()[0] == "cgroup2"
                   for line in mounts if " - " in line):
            return False
        root = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            parent = os.open("system.slice", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
            try:
                listed = _systemctl("list-units", "--all", "--type=service", "--no-legend", "--plain", "--", prefix + "*.service")
                names = set()
                for line in listed.splitlines():
                    if not line.strip():
                        continue
                    name = line.split()[0]
                    if not pattern.fullmatch(name):
                        return False
                    names.add(name)
                # Any matching cgroup, even a disappeared unit, must be empty.
                kernel = {name for name in os.listdir(parent) if name.startswith(prefix)}
                if any(not pattern.fullmatch(name) for name in kernel):
                    return False
                for name in names:
                    shown = _systemctl("show", "--property=Id,User,ControlGroup,ActiveState,LoadState,MainPID,ControlPID", "--", name)
                    info = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
                    if (info.get("Id") != name or info.get("ActiveState") not in {"inactive", "failed"}
                            or info.get("MainPID") != "0" or info.get("ControlPID") != "0"
                            or info.get("ControlGroup") not in {"", f"/system.slice/{name}"}
                            or info.get("User") != username):
                        return False
                if not all(_read_group_empty(parent, name) for name in names | kernel | {unit}):
                    return False
            finally:
                os.close(parent)
        finally:
            os.close(root)
        # No other task-UID process may survive outside the service cgroup.
        return uid not in _linux_process_uids()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, SecurityError):
        return False
    except Exception:
        # Registry or kernel visibility unavailable is unknown, never positive.
        return False
