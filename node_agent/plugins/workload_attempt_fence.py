"""Host-only durable, monotonic workload attempt fence for signed cancellation."""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import uuid
from pathlib import Path

from utils.security import SecurityError


_JOB = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_ATTEMPT = re.compile(r"dispatch-[0-9a-f]{64}\Z")


class WorkloadAttemptFence:
    """Serialize host-only attempt identity checks and durable updates."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.lock = threading.RLock()

    @staticmethod
    def identity(job: object, attempt: object, generation: object) -> tuple[str, str, int]:
        if type(job) is not str or _JOB.fullmatch(job) is None or ".." in job:
            raise SecurityError("invalid workload identity")
        if type(attempt) is not str or _ATTEMPT.fullmatch(attempt) is None:
            raise SecurityError("invalid workload attempt identity")
        if type(generation) is not int or not 1 <= generation <= 2**63 - 1:
            raise SecurityError("invalid workload attempt generation")
        return job, attempt, generation

    def _path(self, job: str) -> Path:
        if type(job) is not str or _JOB.fullmatch(job) is None or ".." in job:
            raise SecurityError("invalid workload identity")
        return self.root / hashlib.sha256(job.encode()).hexdigest()

    def _read_record(self, job: str) -> dict | None:
        path = self._path(job)
        if self.root.is_symlink():
            raise SecurityError("invalid workload attempt path")
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return None
        try:
            value = json.loads(os.read(fd, 4096))
        finally:
            os.close(fd)
        required={"attempt","generation","cancelled","cleaned"}
        if (type(value) is not dict or set(value)-{"output_mode"}!=required or type(value["cancelled"]) is not bool
                or type(value["cleaned"]) is not bool or value.get("output_mode") not in (None,"none","legacy","requested","admitted")):
            raise SecurityError("invalid durable workload attempt state")
        self.identity(job,value["attempt"],value["generation"])
        return value

    def read(self, job: str) -> tuple[str,int,bool,bool] | None:
        record=self._read_record(job)
        return (record["attempt"],record["generation"],record["cancelled"],record["cleaned"]) if record else None

    def output_mode(self, job: str, attempt: str, generation: int):
        record=self._read_record(job)
        if record is None or (record["attempt"],record["generation"])!=(attempt,generation):
            raise SecurityError("stale workload output mode identity")
        return record.get("output_mode")

    def mark_output_mode(self, job: str, attempt: str, generation: int, mode: str):
        if mode not in ("none","legacy","requested","admitted"):
            raise SecurityError("invalid workload output mode")
        with self.lock:
            record=self._read_record(job)
            if record is None or (record["attempt"],record["generation"])!=(attempt,generation) or record["cleaned"] or record["cancelled"]:
                raise SecurityError("closed or stale workload output mode")
            current=record.get("output_mode")
            if current==mode:
                return
            if (current,mode) not in ((None,"none"),(None,"legacy"),(None,"requested"),("none","legacy"),("none","requested"),("requested","admitted")):
                raise SecurityError("workload output mode cannot reopen")
            self.write(job,attempt,generation,record["cancelled"],record["cleaned"],output_mode=mode)

    def write(self, job: str, attempt: str, generation: int, cancelled: bool, cleaned: bool = False, *, output_mode=None) -> None:
        path = self._path(job)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.root.is_symlink() or path.is_symlink():
            raise SecurityError("invalid workload attempt path")
        previous=self._read_record(job)
        if output_mode is None and previous and (previous["attempt"],previous["generation"])==(attempt,generation):
            output_mode=previous.get("output_mode")
        data={"attempt":attempt,"generation":generation,"cancelled":cancelled,"cleaned":cleaned}
        if output_mode is not None:
            data["output_mode"]=output_mode
        temporary = path.with_name(path.name + "." + uuid.uuid4().hex)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
            if os.name == "posix":
                directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)

    def bind(self, job: str, attempt: str, generation: int, *, action: str, active: bool) -> None:
        self.identity(job, attempt, generation)
        with self.lock:
            old = self.read(job)
            if old is None or generation > old[1]:
                if action not in {"prepare", "cleanup"} or active or (old is not None and (old[2] or not old[3])):
                    raise SecurityError("workload attempt cannot replace active or closed execution")
                self.write(job, attempt, generation, False)
                return
            if generation != old[1] or attempt != old[0]:
                raise SecurityError("stale workload attempt")
            if (old[2] or old[3]) and action != "cleanup":
                raise SecurityError("closed workload attempt")

    def mark_cleaned(self, job: str, attempt: str, generation: int) -> None:
        self.identity(job, attempt, generation)
        with self.lock:
            old = self.read(job)
            if old is None or (attempt, generation) != old[:2]:
                raise SecurityError("stale workload cleanup proof")
            self.write(job, attempt, generation, old[2], True)

    def request_cancel(self, job: str, attempt: str, generation: int, *, active: bool) -> None:
        self.identity(job, attempt, generation)
        with self.lock:
            old = self.read(job)
            if old is not None and (generation < old[1] or (generation == old[1] and attempt != old[0])):
                raise SecurityError("stale cancellation attempt")
            if old is not None and generation > old[1] and (active or old[2] or not old[3]):
                raise SecurityError("different workload attempt lacks exact cleanup proof")
            self.write(job, attempt, generation, True, bool(old is not None and old[:2] == (attempt, generation) and old[3]))

    def begin_foreground(self, job: str) -> Path:
        """Persist uncertain host foreground ownership BEFORE creating a subprocess."""
        path = self._path(job)
        with self.lock:
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            if self.root.is_symlink():
                raise SecurityError("invalid workload attempt path")
            marker = path.with_name(path.name + ".foreground-" + uuid.uuid4().hex)
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            if os.name == "posix":
                fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            return marker

    def end_foreground(self, marker: Path) -> None:
        with self.lock:
            if marker.parent != self.root or self.root.is_symlink() or marker.is_symlink():
                raise SecurityError("invalid foreground ownership marker")
            marker.unlink(missing_ok=True)
            if os.name == "posix":
                fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)

    def foreground_unresolved(self, job: str) -> bool:
        path = self._path(job)
        with self.lock:
            if self.root.is_symlink():
                raise SecurityError("invalid workload attempt path")
            return any(self.root.glob(path.name + ".foreground-*"))
