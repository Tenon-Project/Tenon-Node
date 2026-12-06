"""宿主受信的独立账户进程启动器。"""
from __future__ import annotations

import ctypes
import json
import math
import os
import re
import secrets
import selectors
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

READY_PREFIX = "SM_PROCESS_READY:"
_USERNAME = re.compile(r"^sm-work-[a-f0-9]{12}$")
_MAX_REQUEST_BYTES = 1024 * 1024


@dataclass(frozen=True)
class LaunchRequest:
    """经宿主验证并通过私有 stdin 传递的启动参数。"""

    username: str
    argv: tuple[str, ...]
    cwd: str
    env: dict[str, str]
    cpu_percent: int
    memory_bytes: int
    pids_limit: int

    @classmethod
    def from_data(cls, data: object) -> LaunchRequest:
        """严格解析内部启动协议。"""
        keys = {"username", "argv", "cwd", "env", "cpu_percent", "memory_bytes", "pids_limit"}
        if not isinstance(data, dict) or set(data) != keys:
            raise ValueError("invalid native launch fields")
        username = data["username"]
        argv = data["argv"]
        cwd = data["cwd"]
        env = data["env"]
        if not isinstance(username, str) or not _USERNAME.fullmatch(username):
            raise ValueError("native launch requires a managed job account")
        if not isinstance(argv, list) or not argv or any(not isinstance(v, str) or not v or "\0" in v for v in argv):
            raise ValueError("invalid native argv")
        if not isinstance(cwd, str) or not Path(cwd).is_absolute() or "\0" in cwd:
            raise ValueError("invalid native cwd")
        if not isinstance(env, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) or not k or "=" in k or "\0" in k or "\0" in v
            for k, v in env.items()
        ):
            raise ValueError("invalid native environment")
        for field, minimum, maximum in (("cpu_percent", 1, 100000), ("memory_bytes", 128 * 1024**2, 1024**5), ("pids_limit", 16, 65536)):
            value = data[field]
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise ValueError("invalid native resource limits")
        return cls(username, tuple(argv), cwd, dict(env), data["cpu_percent"], data["memory_bytes"], data["pids_limit"])

    def to_data(self) -> dict[str, object]:
        """编码内部启动协议。"""
        return {
            "username": self.username, "argv": list(self.argv), "cwd": self.cwd,
            "env": dict(self.env), "cpu_percent": self.cpu_percent,
            "memory_bytes": self.memory_bytes, "pids_limit": self.pids_limit,
        }


def _ready(pid: int) -> None:
    """通过独立 stderr 帧确认已降权并受控的真实进程。"""
    sys.stderr.write(READY_PREFIX + str(pid) + "\n")
    sys.stderr.flush()


def _run_systemd(request: LaunchRequest) -> int:
    """在已经降权的 service 中确认真实程序启动并转发输出。"""
    import pwd

    uid = pwd.getpwnam(request.username).pw_uid
    if uid == 0 or os.getuid() != uid or os.geteuid() != uid:
        raise PermissionError("systemd service account does not match the managed job")
    child = subprocess.Popen(
        request.argv, cwd=request.cwd, env=request.env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    output = selectors.DefaultSelector()
    output.register(child.stdout, selectors.EVENT_READ, sys.stdout.buffer)
    output.register(child.stderr, selectors.EVENT_READ, sys.stderr.buffer)
    _ready(child.pid)
    try:
        while child.poll() is None:
            for key, _events in output.select(0.05):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if chunk:
                    key.data.write(chunk)
                    key.data.flush()
                else:
                    output.unregister(key.fileobj)
        return int(child.wait())
    finally:
        # 其余后代由 service 的 KillMode=control-group 收尾；不能等待仍持有
        # 输出管道的后台孙进程，否则主任务已经结束却永远无法停用 service。
        for stream, destination in ((child.stdout, sys.stdout.buffer), (child.stderr, sys.stderr.buffer)):
            os.set_blocking(stream.fileno(), False)
            while True:
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    break
                if not chunk:
                    break
                destination.write(chunk)
            destination.flush()
        output.close()


def _run_macos(request: LaunchRequest) -> int:
    """使用独立 UID、内核进程数上限与账户资源监督执行任务。"""
    import pwd
    import resource
    import psutil

    account = pwd.getpwnam(request.username)
    if os.geteuid() != 0 or account.pw_uid < 1000:
        raise PermissionError("native launch requires root and an unprivileged job account")
    groups = os.getgrouplist(request.username, account.pw_gid)

    def child_limits() -> None:
        """在单线程启动器的子进程中设置不可提高的资源上限。"""
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NPROC, (request.pids_limit, request.pids_limit))
        resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))
        os.umask(0o007)

    child = subprocess.Popen(
        request.argv, cwd=request.cwd, env=request.env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        user=account.pw_uid, group=account.pw_gid, extra_groups=groups,
        preexec_fn=child_limits,
    )
    stopped = False
    previous: dict[tuple[int, float], float] = {}

    def stop(_number: int, _frame: object) -> None:
        """将终止请求交给账户清理路径。"""
        nonlocal stopped
        stopped = True

    def members() -> list[psutil.Process]:
        """账户是每任务独占的，因此跨 session 的子进程也属于本任务。"""
        output: list[psutil.Process] = []
        for process in psutil.process_iter(("uids",)):
            try:
                if process.uids().real == account.pw_uid:
                    output.append(process)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return output

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    _ready(child.pid)
    output = selectors.DefaultSelector()
    output.register(child.stdout, selectors.EVENT_READ, sys.stdout.buffer)
    output.register(child.stderr, selectors.EVENT_READ, sys.stderr.buffer)
    sampled_at = time.monotonic()
    try:
        while child.poll() is None and not stopped:
            current = members()
            now = time.monotonic()
            cpu_delta = 0.0
            memory = 0
            samples: dict[tuple[int, float], float] = {}
            for process in current:
                try:
                    key = (process.pid, process.create_time())
                    times = process.cpu_times()
                    cpu = times.user + times.system
                    cpu_delta += max(0.0, cpu - previous.get(key, cpu))
                    samples[key] = cpu
                    memory += process.memory_info().rss
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            if memory > request.memory_bytes or len(current) > request.pids_limit:
                return 137
            elapsed = now - sampled_at
            debt = cpu_delta * 100.0 / request.cpu_percent - elapsed
            previous = samples
            sampled_at = now
            if debt > 0:
                for process in current:
                    try:
                        process.suspend()
                    except psutil.NoSuchProcess:
                        continue
                time.sleep(min(debt, 0.5))
                for process in current:
                    try:
                        process.resume()
                    except psutil.NoSuchProcess:
                        continue
            for key, _events in output.select(0.05):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if chunk:
                    key.data.write(chunk)
                    key.data.flush()
                else:
                    output.unregister(key.fileobj)
        return int(child.wait()) if not stopped else 143
    finally:
        for process in members():
            try:
                process.kill()
            except psutil.NoSuchProcess:
                continue
        child.wait()
        stdout, stderr = child.communicate()
        sys.stdout.buffer.write(stdout)
        sys.stdout.buffer.flush()
        sys.stderr.buffer.write(stderr)
        sys.stderr.buffer.flush()
        output.close()


def _run_windows(request: LaunchRequest) -> int:
    """通过内存凭据登录账户，在运行线程前加入受限 Job Object。"""
    from ctypes import wintypes as W

    class PasswordInfo(ctypes.Structure):
        """NetUserSetInfo 的密码参数。"""
        _fields_ = [("password", W.LPWSTR)]

    class StartupInfo(ctypes.Structure):
        """CreateProcessAsUser 使用的标准启动结构。"""
        _fields_ = [
            ("cb", W.DWORD), ("reserved", W.LPWSTR), ("desktop", W.LPWSTR), ("title", W.LPWSTR),
            ("x", W.DWORD), ("y", W.DWORD), ("xsize", W.DWORD), ("ysize", W.DWORD),
            ("xchars", W.DWORD), ("ychars", W.DWORD), ("fill", W.DWORD), ("flags", W.DWORD),
            ("show", W.WORD), ("reserved_size", W.WORD), ("reserved_ptr", ctypes.POINTER(ctypes.c_byte)),
            ("stdin", W.HANDLE), ("stdout", W.HANDLE), ("stderr", W.HANDLE),
        ]

    class ProcessInfo(ctypes.Structure):
        """已创建的进程与主线程句柄。"""
        _fields_ = [("process", W.HANDLE), ("thread", W.HANDLE), ("pid", W.DWORD), ("tid", W.DWORD)]

    class BasicLimits(ctypes.Structure):
        """Job Object 的基础进程限制。"""
        _fields_ = [
            ("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64), ("flags", W.DWORD),
            ("working_min", ctypes.c_size_t), ("working_max", ctypes.c_size_t), ("active", W.DWORD),
            ("affinity", ctypes.c_size_t), ("priority", W.DWORD), ("scheduling", W.DWORD),
        ]

    class IoCounters(ctypes.Structure):
        """Job Object 的 IO 计数结构。"""
        _fields_ = [(name, ctypes.c_uint64) for name in ("reads", "writes", "others", "read_bytes", "write_bytes", "other_bytes")]

    class ExtendedLimits(ctypes.Structure):
        """包含整个任务内存上限的 Job Object 参数。"""
        _fields_ = [
            ("basic", BasicLimits), ("io", IoCounters), ("process_memory", ctypes.c_size_t),
            ("job_memory", ctypes.c_size_t), ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t),
        ]

    class CpuRate(ctypes.Structure):
        """Job Object 的 CPU 硬限参数。"""
        _fields_ = [("flags", W.DWORD), ("rate", W.DWORD)]

    class LsaString(ctypes.Structure):
        """本地安全策略使用的 Unicode 字符串。"""
        _fields_ = [("length", W.WORD), ("maximum", W.WORD), ("buffer", W.LPWSTR)]

    class LsaAttributes(ctypes.Structure):
        """打开本地安全策略的对象参数。"""
        _fields_ = [("length", W.DWORD), ("root", W.HANDLE), ("name", ctypes.c_void_p), ("attributes", W.DWORD), ("security", ctypes.c_void_p), ("quality", ctypes.c_void_p)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    netapi = ctypes.WinDLL("netapi32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = (ctypes.c_void_p, W.LPCWSTR)
    kernel.CreateJobObjectW.restype = W.HANDLE
    kernel.SetInformationJobObject.argtypes = (W.HANDLE, ctypes.c_int, ctypes.c_void_p, W.DWORD)
    kernel.SetInformationJobObject.restype = W.BOOL
    kernel.AssignProcessToJobObject.argtypes = (W.HANDLE, W.HANDLE)
    kernel.AssignProcessToJobObject.restype = W.BOOL
    kernel.CloseHandle.argtypes = (W.HANDLE,)
    kernel.GetStdHandle.argtypes = (W.DWORD,)
    kernel.GetStdHandle.restype = W.HANDLE
    kernel.SetHandleInformation.argtypes = (W.HANDLE, W.DWORD, W.DWORD)
    kernel.ResumeThread.argtypes = (W.HANDLE,)
    kernel.ResumeThread.restype = W.DWORD
    kernel.WaitForSingleObject.argtypes = (W.HANDLE, W.DWORD)
    kernel.GetExitCodeProcess.argtypes = (W.HANDLE, ctypes.POINTER(W.DWORD))
    kernel.TerminateProcess.argtypes = (W.HANDLE, W.UINT)
    advapi.LogonUserW.argtypes = (W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, W.DWORD, W.DWORD, ctypes.POINTER(W.HANDLE))
    advapi.LogonUserW.restype = W.BOOL
    advapi.CreateProcessAsUserW.argtypes = (
        W.HANDLE, W.LPCWSTR, W.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, W.BOOL,
        W.DWORD, ctypes.c_void_p, W.LPCWSTR, ctypes.POINTER(StartupInfo), ctypes.POINTER(ProcessInfo),
    )
    advapi.CreateProcessAsUserW.restype = W.BOOL
    netapi.NetUserSetInfo.argtypes = (W.LPCWSTR, W.LPCWSTR, W.DWORD, ctypes.c_void_p, ctypes.POINTER(W.DWORD))
    netapi.NetUserSetInfo.restype = W.DWORD
    advapi.LookupAccountNameW.argtypes = (W.LPCWSTR, W.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(W.DWORD), W.LPWSTR, ctypes.POINTER(W.DWORD), ctypes.POINTER(W.DWORD))
    advapi.LookupAccountNameW.restype = W.BOOL
    advapi.LsaOpenPolicy.argtypes = (ctypes.c_void_p, ctypes.POINTER(LsaAttributes), W.DWORD, ctypes.POINTER(W.HANDLE))
    advapi.LsaOpenPolicy.restype = W.LONG
    advapi.LsaAddAccountRights.argtypes = (W.HANDLE, ctypes.c_void_p, ctypes.POINTER(LsaString), W.DWORD)
    advapi.LsaAddAccountRights.restype = W.LONG
    advapi.LsaClose.argtypes = (W.HANDLE,)

    def require(ok: object) -> None:
        """只报告系统错误码，不输出凭据或命令载荷。"""
        if not ok:
            raise OSError(ctypes.get_last_error(), "native Windows operation failed")

    token = W.HANDLE()
    process = ProcessInfo()
    job = kernel.CreateJobObjectW(None, None)
    require(job)
    try:
        limits = ExtendedLimits()
        limits.basic.flags = 0x00000008 | 0x00000200 | 0x00002000
        limits.basic.active = request.pids_limit
        limits.job_memory = request.memory_bytes
        require(kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
        cpu = CpuRate(0x1 | 0x4, min(10000, max(1, math.ceil(request.cpu_percent * 100 / (os.cpu_count() or 1)))))
        require(kernel.SetInformationJobObject(job, 15, ctypes.byref(cpu), ctypes.sizeof(cpu)))
        password = ctypes.create_unicode_buffer("Aa1!" + secrets.token_urlsafe(40))
        info = PasswordInfo(ctypes.cast(password, W.LPWSTR))
        error = W.DWORD()
        status = netapi.NetUserSetInfo(None, request.username, 1003, ctypes.byref(info), ctypes.byref(error))
        if status:
            raise OSError(status, "managed account password rotation failed")
        try:
            sid_length = W.DWORD(256)
            domain_length = W.DWORD(256)
            sid = ctypes.create_string_buffer(sid_length.value)
            domain = ctypes.create_unicode_buffer(domain_length.value)
            use = W.DWORD()
            require(advapi.LookupAccountNameW(None, request.username, sid, ctypes.byref(sid_length), domain, ctypes.byref(domain_length), ctypes.byref(use)))
            policy = W.HANDLE()
            attributes = LsaAttributes()
            attributes.length = ctypes.sizeof(attributes)
            status = advapi.LsaOpenPolicy(None, ctypes.byref(attributes), 0x00000810, ctypes.byref(policy))
            if status:
                raise OSError(status, "managed account logon policy failed")
            try:
                right_name = ctypes.create_unicode_buffer("SeBatchLogonRight")
                right = LsaString(2 * len(right_name.value), 2 * (len(right_name.value) + 1), ctypes.cast(right_name, W.LPWSTR))
                status = advapi.LsaAddAccountRights(policy, sid, ctypes.byref(right), 1)
                if status:
                    raise OSError(status, "managed account logon policy failed")
            finally:
                advapi.LsaClose(policy)
            require(advapi.LogonUserW(request.username, ".", password, 4, 0, ctypes.byref(token)))
        finally:
            ctypes.memset(ctypes.addressof(password), 0, ctypes.sizeof(password))
        startup = StartupInfo()
        startup.cb = ctypes.sizeof(startup)
        startup.flags = 0x00000100
        startup.stdin = kernel.GetStdHandle(-10 & 0xFFFFFFFF)
        startup.stdout = kernel.GetStdHandle(-11 & 0xFFFFFFFF)
        startup.stderr = kernel.GetStdHandle(-12 & 0xFFFFFFFF)
        for handle in (startup.stdin, startup.stdout, startup.stderr):
            require(kernel.SetHandleInformation(handle, 1, 1))
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline(request.argv))
        environment = ctypes.create_unicode_buffer("\0".join(f"{key}={value}" for key, value in sorted(request.env.items(), key=lambda item: item[0].upper())) + "\0\0")
        require(advapi.CreateProcessAsUserW(
            token, request.argv[0], command, None, None, True,
            0x00000004 | 0x00000400 | 0x08000000, environment,
            request.cwd, ctypes.byref(startup), ctypes.byref(process),
        ))
        require(kernel.AssignProcessToJobObject(job, process.process))
        _ready(int(process.pid))
        if kernel.ResumeThread(process.thread) == 0xFFFFFFFF:
            require(False)
        kernel.WaitForSingleObject(process.process, 0xFFFFFFFF)
        code = W.DWORD()
        require(kernel.GetExitCodeProcess(process.process, ctypes.byref(code)))
        return int(code.value)
    finally:
        if process.process:
            kernel.TerminateProcess(process.process, 137)
        for handle in (process.thread, process.process, token, job):
            if handle:
                kernel.CloseHandle(handle)


def main() -> int:
    """读取单个私有请求并运行受控任务。"""
    try:
        raw = sys.stdin.buffer.readline(_MAX_REQUEST_BYTES + 1)
        if len(raw) > _MAX_REQUEST_BYTES or not raw.endswith(b"\n"):
            raise ValueError("invalid native launch request size")
        request = LaunchRequest.from_data(json.loads(raw))
        if sys.platform == "darwin":
            return _run_macos(request)
        if sys.platform == "win32":
            return _run_windows(request)
        if sys.platform.startswith("linux"):
            return _run_systemd(request)
        raise ValueError("native launcher platform is invalid")
    except Exception as exc:
        category = (
            "permission_denied" if isinstance(exc, PermissionError)
            else "operation_failed" if isinstance(exc, OSError)
            else "invalid_parameter" if isinstance(exc, ValueError)
            else "internal_error"
        )
        error_number = int(exc.errno or 0) if isinstance(exc, OSError) else 0
        sys.stderr.write(f"SM_PROCESS_FAILED:{category}:{error_number}\n")
        sys.stderr.flush()
        return 126


if __name__ == "__main__":
    raise SystemExit(main())
