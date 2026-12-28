"""Host-only Docker raw multiplex log following. No periodic snapshots."""
from __future__ import annotations
import asyncio
from contextlib import suppress
from dataclasses import dataclass
import re
import struct
from typing import Any, Callable, Iterator, Protocol
from uuid import UUID

MAX_PAYLOAD = 8192
MAX_ENGINE_FRAME = 16 * 1024 * 1024
from node_agent.plugins.managed_docker_identity import ManagedDockerIdentityProfile, profile_for_owner


class DockerFollowError(RuntimeError):
    """Controlled safe error, never contains raw process output."""
class DockerFollowIntegrityError(DockerFollowError):
    """Identity/replay cannot be proven; fail closed."""
class DockerFollowTransportError(DockerFollowError):
    """Transient Docker transport failure, may replay."""

def _canonical_uuid(value: str) -> str:
    try:
        parsed = UUID(value)
    except (TypeError, ValueError, AttributeError) as exc:
        raise DockerFollowIntegrityError("invalid execution UUID") from exc
    if str(parsed) != value:
        raise DockerFollowIntegrityError("non-canonical execution UUID")
    return value

@dataclass(frozen=True)
class DockerLogBinding:
    job_id: str
    project_id: str
    node_uuid: str
    exec_handle_id: str
    container_id: str
    started_at: str
    def __post_init__(self) -> None:
        for value in (self.job_id, self.project_id, self.node_uuid):
            _canonical_uuid(value)
        if type(self.exec_handle_id) is not str or re.fullmatch(r"dispatch-[0-9a-f]{64}", self.exec_handle_id) is None:
            raise DockerFollowIntegrityError("invalid formal dispatch identity")
        if type(self.container_id) is not str or re.fullmatch(r"[0-9a-f]{64}", self.container_id) is None:
            raise DockerFollowIntegrityError("full canonical container ID required")
        if (type(self.started_at) is not str or len(self.started_at) > 64
                or re.fullmatch(r"\d{4}-\d{2}-\d{2}T[0-9:.]+(?:Z|[+-][0-9:]+)", self.started_at) is None
                or self.started_at.startswith("0001-")):
            raise DockerFollowIntegrityError("started container identity required")

def validate_inspect(attrs: Any, binding: DockerLogBinding, *, profile) -> bool:
    """Verify exact container identity and return whether still running."""
    try:
        if type(profile) is not ManagedDockerIdentityProfile or profile_for_owner(profile.owner) != profile:
            raise ValueError("unknown profile")
    except Exception as exc:
        raise DockerFollowIntegrityError("untrusted Docker identity profile") from exc
    if not isinstance(attrs, dict) or attrs.get("Id") != binding.container_id:
        raise DockerFollowIntegrityError("container identity mismatch")
    config, host, state = attrs.get("Config"), attrs.get("HostConfig"), attrs.get("State")
    if any(not isinstance(x, dict) for x in (config, host, state)):
        raise DockerFollowIntegrityError("container metadata unavailable")
    labels = config.get("Labels")
    if not profile.matches_execution(labels, job_id=binding.job_id,
                                     project_id=binding.project_id, exec_handle_id=binding.exec_handle_id):
        raise DockerFollowIntegrityError("container owner/job/dispatch labels mismatch")
    if config.get("Tty") is not False or host.get("AutoRemove") is not False:
        raise DockerFollowIntegrityError("non-TTY retained container required")
    restart, log = host.get("RestartPolicy"), host.get("LogConfig")
    if (not isinstance(restart, dict) or restart.get("Name") not in ("", "no")
            or type(attrs.get("RestartCount")) is not int or attrs["RestartCount"] != 0
            or state.get("StartedAt") != binding.started_at or state.get("Restarting") is not False):
        raise DockerFollowIntegrityError("container execution restarted or identity changed")
    # Rotation cannot silently pass: full replay-chain validation is required.
    if not isinstance(log, dict) or log.get("Type") not in ("json-file", "local"):
        raise DockerFollowIntegrityError("unsupported durable log driver")
    status = state.get("Status")
    if state.get("Running") is True and status in ("running", "paused"):
        return True
    if state.get("Running") is False and status in ("exited", "dead"):
        return False
    raise DockerFollowIntegrityError("container is not an established execution")

def _read_exact(reader: Any, count: int, *, allow_eof: bool = False) -> bytes | None:
    result = bytearray()
    while len(result) < count:
        try:
            block = reader.read(count - len(result))
        except Exception as exc:
            raise DockerFollowTransportError("Docker log transport interrupted") from exc
        if not isinstance(block, (bytes, bytearray)) or len(block) > count - len(result):
            raise DockerFollowIntegrityError("invalid Docker transport bytes")
        if not block:
            if allow_eof and not result:
                return None
            raise DockerFollowTransportError("Docker multiplex frame truncated")
        result.extend(block)
    return bytes(result)

def multiplex_frames(reader: Any) -> Iterator[tuple[str, bytes]]:
    """Docker stdcopy multiplex framing; deterministic payload splits ≤8192."""
    while True:
        header = _read_exact(reader, 8, allow_eof=True)
        if header is None:
            return
        stream_code = header[0]
        if stream_code not in (1, 2) or header[1:4] != b"\0\0\0":
            raise DockerFollowIntegrityError("invalid or non-stdout/stderr multiplex header")
        length = struct.unpack(">I", header[4:8])[0]
        if length > MAX_ENGINE_FRAME:
            raise DockerFollowIntegrityError("Docker engine frame exceeds bounded maximum")
        stream = "stdout" if stream_code == 1 else "stderr"
        while length:
            size = min(length, MAX_PAYLOAD)
            payload = _read_exact(reader, size)
            assert payload is not None
            yield stream, payload
            length -= size

class EngineLogsStream:
    """One existing local Docker transport connection; raw stdcopy headers.

    Docker SDK 7.x logs strips stream tags. Use its existing local APIClient
    transport and fixed GET endpoint, never user-selected URL/path/socket.
    """
    def __init__(self, api: Any, binding: DockerLogBinding, follow: bool):
        response = None
        try:
            url = api._url("/containers/{0}/logs", binding.container_id)
            response = api._get(url,
                params={"stdout": 1, "stderr": 1, "timestamps": 0,
                        "follow": int(follow), "tail": "all"},
                stream=True, timeout=(3, None))
            api._raise_for_status(response)
        except Exception as exc:
            if response is not None:
                with suppress(Exception):
                    response.close()
            raise DockerFollowTransportError("Docker log stream open failed") from exc
        self.response = response
        self.frames = multiplex_frames(response.raw)
    def next_frame(self) -> tuple[str, bytes] | None:
        return next(self.frames, None)
    def abort(self) -> None:
        from docker.types.daemon import CancellableStream
        with suppress(Exception):
            CancellableStream(iter(()), self.response).close()
        with suppress(Exception):
            self.response.close()
    def close(self) -> None:
        with suppress(Exception):
            self.response.close()

class CaptureSpool(Protocol):
    def capture_checkpoint(self) -> tuple[int, int, int, str]: ...
    async def append(self, stream: str, data: bytes) -> int: ...

@dataclass
class ReplayCursor:
    checkpoint: tuple[int, int, int, str]
    chain_seed: str
    chain_step: Callable[[str, str, int, bytes], str]
    def __post_init__(self) -> None:
        self.next_seq = 0
        self.offsets = {"stdout": 0, "stderr": 0}
        self.chain = self.chain_seed
        self.verified = False
        if self.checkpoint[0] == 0:
            self._verify()
    def _verify(self) -> None:
        if (self.next_seq, self.offsets["stdout"], self.offsets["stderr"], self.chain) != self.checkpoint:
            raise DockerFollowIntegrityError("Docker replay prefix mismatch")
        self.verified = True
    async def accept(self, spool: CaptureSpool, stream: str, data: bytes) -> None:
        offset = self.offsets[stream]
        updated = self.chain_step(self.chain, stream, offset, data)
        if self.verified:
            seq = await spool.append(stream, data)
            if seq != self.next_seq:
                raise DockerFollowIntegrityError("concurrent/mismatched output spool append")
        self.next_seq += 1
        self.offsets[stream] += len(data)
        self.chain = updated
        if not self.verified and self.next_seq == self.checkpoint[0]:
            self._verify()
        if self.verified and spool.capture_checkpoint() != (
            self.next_seq, self.offsets["stdout"], self.offsets["stderr"], self.chain):
            raise DockerFollowIntegrityError("output spool checkpoint mismatch")
    def finish(self) -> None:
        if not self.verified:
            raise DockerFollowIntegrityError("Docker retained history shorter than durable capture")

async def _inspect(api: Any, binding: DockerLogBinding, rotation_guard=None, *, profile) -> tuple[bool, bool]:
    try:
        attrs = await asyncio.to_thread(api.inspect_container, binding.container_id)
    except Exception as exc:
        raise DockerFollowTransportError("Docker execution inspect failed") from exc
    running = validate_inspect(attrs, binding, profile=profile)
    proven = False
    if rotation_guard is not None:
        try:
            proven = await asyncio.to_thread(rotation_guard, api, attrs, binding) is True
        except (OSError, ValueError) as exc:
            raise DockerFollowIntegrityError("Docker log completeness metadata unsafe") from exc
    return running, proven

async def _consume(api: Any, binding: DockerLogBinding, spool: CaptureSpool, *,
                   follow: bool, chain_seed: str, chain_step: Callable, source_factory: Callable) -> None:
    cursor = ReplayCursor(spool.capture_checkpoint(), chain_seed, chain_step)
    opening = asyncio.create_task(asyncio.to_thread(source_factory, api, binding, follow))
    try:
        source = await asyncio.shield(opening)
    except BaseException:
        try:
            source = await opening
        except Exception:
            pass
        else:
            await asyncio.to_thread(source.abort)
        raise
    try:
        while True:
            frame = await asyncio.to_thread(source.next_frame)
            if frame is None:
                break
            await cursor.accept(spool, *frame)
        cursor.finish()
    except BaseException:
        await asyncio.to_thread(source.abort)
        raise
    else:
        await asyncio.to_thread(source.close)

async def follow_managed_logs(api: Any, binding: DockerLogBinding, spool: CaptureSpool, *,
        chain_seed: str, chain_step: Callable[[str, str, int, bytes], str],
        on_capture_closed: Callable[[], Any], source_factory: Callable = EngineLogsStream,
        retry_limit: int = 6, rotation_guard=None, profile) -> bool:
    """Continuous follow; reconnect only on break; finite terminal reconciliation.

    Durable global-chain verification prevents silently dropping or replaying
    a log prefix after Node or link restart. A clean terminal replay may add
    bytes not received at disconnect; ACK delivery remains a separate lane.
    """
    if type(retry_limit) is not int or not 1 <= retry_limit <= 12:
        raise ValueError("invalid reconnect limit")
    failures = 0
    incomplete = False
    while True:
        try:
            running, proven = await _inspect(api, binding, rotation_guard, profile=profile)
            incomplete = incomplete or not proven
            if running:
                previous_seq = spool.capture_checkpoint()[0]
                await _consume(api, binding, spool, follow=True, chain_seed=chain_seed,
                               chain_step=chain_step, source_factory=source_factory)
                still_running, end_proven = await _inspect(api, binding, rotation_guard, profile=profile)
                incomplete = incomplete or not end_proven
                if still_running:
                    if spool.capture_checkpoint()[0] > previous_seq:
                        failures = 0
                    raise DockerFollowTransportError("live follow ended before terminal")
                # Clean bound Engine EOF needs no redundant full replay.
                # Rotation or unreadable metadata never proves complete history.
                await on_capture_closed()
                return incomplete
            await _consume(api, binding, spool, follow=False, chain_seed=chain_seed,
                           chain_step=chain_step, source_factory=source_factory)
            still_running, end_proven = await _inspect(api, binding, rotation_guard, profile=profile)
            incomplete = incomplete or not end_proven
            if still_running:
                raise DockerFollowIntegrityError("container changed during terminal replay")
            await on_capture_closed()
            return incomplete
        except DockerFollowTransportError:
            failures += 1
            if failures > retry_limit:
                raise
            await asyncio.sleep(min(2 ** (failures - 1) * 0.25, 5.0))

class DockerLogFollowManager:
    """Own one capture supervisor per formally bound execution.

    The host constructs this manager, including the authenticated Node UUID,
    fixed trusted Docker API and private binding directory. Worker parameters
    cannot select arbitrary sockets, paths or source driver.
    """
    def __init__(self, api: Any, *, node_uuid: str, private_root: Any,
                 make_spool: Callable, chain_seed: str, chain_step: Callable,
                 source_factory: Callable = EngineLogsStream, rotation_guard=None, profile):
        from pathlib import Path
        from .docker_log_policy import verify_unrotated_metadata
        self.api = api
        self.profile = profile_for_owner(profile.owner)
        if self.profile != profile:
            raise DockerFollowIntegrityError("untrusted Docker identity profile")
        self.node_uuid = _canonical_uuid(node_uuid)
        self.private_root = Path(private_root)
        self.make_spool = make_spool
        self.chain_seed = chain_seed
        self.chain_step = chain_step
        self.source_factory = source_factory
        self.rotation_guard = rotation_guard or verify_unrotated_metadata
        self._entries: dict[tuple[str, str], tuple] = {}
        self._lock = asyncio.Lock()

    def _remember(self, binding: DockerLogBinding) -> Any:
        import hashlib
        import json
        import os
        import stat
        from dataclasses import asdict
        root = self.private_root
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        root_info = root.lstat()
        if (not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.geteuid()
                or stat.S_IMODE(root_info.st_mode) != 0o700):
            raise DockerFollowIntegrityError("untrusted private Docker follow directory")
        key = hashlib.sha256((binding.job_id + "\0" + binding.exec_handle_id).encode()).hexdigest()
        directory = root / key
        if not directory.exists() and sum(1 for _ in root.iterdir()) >= 16:
            raise DockerFollowIntegrityError("Docker binding retention limit reached")
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise DockerFollowIntegrityError("untrusted execution follow directory")
        path = directory / "binding.json"
        encoded = json.dumps(asdict(binding), sort_keys=True, separators=(",", ":")).encode()
        flags = os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(path, flags | os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            fd = os.open(path, flags | os.O_RDONLY)
            with os.fdopen(fd, "rb") as saved:
                info = os.fstat(saved.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or saved.read(4097) != encoded):
                    raise DockerFollowIntegrityError("changed persistent Docker execution identity")
        else:
            with os.fdopen(fd, "wb") as saved:
                saved.write(encoded)
                saved.flush()
                os.fsync(saved.fileno())
            dirfd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        return directory

    def _directory(self, job, handle):
        import hashlib
        _canonical_uuid(job)
        if not isinstance(handle,str) or not re.fullmatch(r"dispatch-[0-9a-f]{64}",handle):
            raise DockerFollowIntegrityError("invalid formal dispatch identity")
        return self.private_root / hashlib.sha256((job + "\0" + handle).encode()).hexdigest()

    @staticmethod
    def _read_private(path):
        import os,stat,json
        fd=os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        with os.fdopen(fd,"rb") as f:
            info=os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
                    or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1):
                raise DockerFollowIntegrityError("unsafe Docker capture metadata")
            raw=f.read(8193)
        if len(raw)>8192:
            raise DockerFollowIntegrityError("oversized Docker capture metadata")
        return json.loads(raw)

    def _released_receipt(self,directory):
        try:
            receipt=self._read_private(directory/"released.json")
        except FileNotFoundError:
            return None
        if (not isinstance(receipt,dict) or receipt.get("capture_closed") is not True
                or type(receipt.get("ack_seq")) is not int
                or receipt.get("ack_seq")!=receipt.get("final_seq")
                or type(receipt.get("logs_incomplete")) is not bool):
            raise DockerFollowIntegrityError("invalid Docker release receipt")
        return receipt

    def _record_release(self,directory,receipt):
        import json,os
        path=directory/"released.json"
        encoded=json.dumps(receipt,sort_keys=True,separators=(",",":")).encode()
        try:
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        except FileExistsError:
            if self._released_receipt(directory)!=receipt:
                raise DockerFollowIntegrityError("changed Docker release receipt")
            return
        with os.fdopen(fd,"wb") as f:
            f.write(encoded); f.flush(); os.fsync(f.fileno())
        fd=os.open(directory,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)

    async def _forget_if_removed(self,job,handle):
        from docker.errors import NotFound
        directory=self._directory(job,handle)
        receipt=await asyncio.to_thread(self._released_receipt,directory)
        if receipt is None:
            return False
        binding=DockerLogBinding(**await asyncio.to_thread(self._read_private,directory/"binding.json"))
        if binding.job_id!=job or binding.exec_handle_id!=handle or binding.node_uuid!=self.node_uuid:
            raise DockerFollowIntegrityError("Docker release identity mismatch")
        try:
            await asyncio.to_thread(self.api.inspect_container,binding.container_id)
        except NotFound:
            # Only two registered files, no arbitrary traversal or recursive remove.
            for name in ("released.json","binding.json"):
                (directory/name).unlink()
            directory.rmdir()
        return True

    async def start(self, workload_id: str, handle_id: str, container_id: str,
                    event_context: dict, outbound_action: str) -> dict:
        project_id = event_context.get("project_id")
        _canonical_uuid(workload_id)
        _canonical_uuid(project_id)
        if not isinstance(container_id, str) or re.fullmatch(r"[0-9a-f]{64}", container_id) is None:
            raise DockerFollowIntegrityError("full canonical container ID required")
        key = workload_id, handle_id
        async with self._lock:
            existing = self._entries.get(key)
            if existing is not None:
                binding, spool, task = existing
                if binding.container_id != container_id or binding.project_id != project_id:
                    raise DockerFollowIntegrityError("changed active Docker execution identity")
                return {"accepted": True, "capture_status": self._status(task), "receipt": spool.status()}
            try:
                attrs = await asyncio.to_thread(self.api.inspect_container, container_id)
            except Exception as exc:
                raise DockerFollowTransportError("Docker execution inspect failed") from exc
            state = attrs.get("State") if isinstance(attrs, dict) else None
            started_at = state.get("StartedAt") if isinstance(state, dict) else None
            binding = DockerLogBinding(workload_id, project_id, self.node_uuid, handle_id, container_id, started_at)
            validate_inspect(attrs, binding, profile=self.profile)
            directory = await asyncio.to_thread(self._remember, binding)
            released = await asyncio.to_thread(self._released_receipt, directory)
            if released is not None:
                return {"accepted":True,"capture_status":"closed","receipt":released}
            spool = await self.make_spool(binding, directory, event_context, outbound_action)
            async def capture():
                async def closed():
                    return None
                try:
                    incomplete = await follow_managed_logs(
                        self.api, binding, spool, chain_seed=self.chain_seed,
                        chain_step=self.chain_step, on_capture_closed=closed,
                        source_factory=self.source_factory, rotation_guard=self.rotation_guard, profile=self.profile)
                except asyncio.CancelledError:
                    await spool.stop_delivery()
                    raise
                except Exception:
                    await spool.finish_capture(incomplete=True)
                    raise
                else:
                    return await spool.finish_capture(incomplete=incomplete)
            task = asyncio.create_task(capture())
            task.add_done_callback(lambda completed: completed.exception() if not completed.cancelled() else None)
            self._entries[key] = (binding, spool, task)
            return {"accepted": True, "capture_status": self._status(task), "receipt": spool.status()}

    @staticmethod
    def _status(task: asyncio.Task) -> str:
        if not task.done():
            return "following"
        if task.cancelled() or task.exception() is not None:
            return "failed"
        return "closed"

    async def ack(self, workload_id: str, handle_id: str, through_seq: int) -> dict:
        async with self._lock:
            item = self._entries.get((workload_id, handle_id))
            if item is None:
                raise DockerFollowIntegrityError("unknown managed Docker log execution")
            ack = await item[1].acknowledge(through_seq)
            return {"acknowledged": True, "ack_seq": ack}

    async def _resume_closed(self,job,handle):
        directory=self._directory(job,handle)
        try:
            stored=await asyncio.to_thread(self._read_private,directory/"binding.json")
        except FileNotFoundError:
            return None
        binding=DockerLogBinding(**stored)
        if (binding.job_id,binding.exec_handle_id,binding.node_uuid)!=(job,handle,self.node_uuid):
            raise DockerFollowIntegrityError("Docker delivery recovery identity mismatch")
        spool=await self.make_spool(binding,directory,{"project_id":binding.project_id},
                                    self.profile.output_action)
        receipt=spool.status()
        if not receipt.get("capture_closed"):
            await spool.close_preserving_journal()
            raise DockerFollowIntegrityError("cannot resume removed Docker container before capture closed")
        # Already-captured encrypted raw bytes can be delivered independently
        # after resource release; never read vanished Docker logs.
        task=asyncio.create_task(spool.finish_capture(incomplete=receipt.get("capture_incomplete",False)))
        task.add_done_callback(lambda completed: completed.exception() if not completed.cancelled() else None)
        item=(binding,spool,task)
        self._entries[(job,handle)]=item
        return item

    async def status(self, workload_id: str, handle_id: str) -> dict:
        async with self._lock:
            item = self._entries.get((workload_id, handle_id))
            if item is None:
                receipt=await asyncio.to_thread(self._released_receipt,self._directory(workload_id,handle_id))
                if receipt is not None:
                    return {"capture_status":"closed","receipt":receipt}
                item=await self._resume_closed(workload_id,handle_id)
                if item is None:
                    return {"capture_status": "absent","receipt":{}}
            _, spool, task = item
            return {"capture_status": self._status(task), "receipt": spool.status()}

    async def stop(self, workload_id: str, handle_id: str) -> dict:
        """Release in-memory supervisor only once closed and durably ACKed."""
        async with self._lock:
            key = workload_id, handle_id
            item = self._entries.get(key)
            if item is None:
                return {"released":await self._forget_if_removed(workload_id,handle_id)}
            _, spool, task = item
            receipt=spool.status()
            if not task.done() or task.cancelled() or not receipt["capture_closed"]:
                raise DockerFollowIntegrityError("Docker log output not durably closed")
            if receipt["ack_seq"]!=receipt["final_seq"] or not await spool.cleanup_if_acked():
                raise DockerFollowIntegrityError("Docker log output not durably acknowledged")
            await asyncio.to_thread(self._record_release,self._directory(workload_id,handle_id),receipt)
            del self._entries[key]
            return {"released": True}

    def active_workload_ids(self) -> tuple[str,...]:
        """Protect resident and persisted log journals from storage migration.

        This accessor is storage-only; a closed log spool is not a running
        compute workload and must not prevent exact resource cancellation.
        """
        import os,stat
        ids={job for job,_ in self._entries}
        try:
            root_info=self.private_root.lstat()
        except FileNotFoundError:
            return tuple(sorted(ids))
        if (not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid!=os.geteuid()
                or stat.S_IMODE(root_info.st_mode)!=0o700):
            raise DockerFollowIntegrityError("untrusted Docker storage journal directory")
        for directory in self.private_root.iterdir():
            info=directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
                    or stat.S_IMODE(info.st_mode)!=0o700
                    or not re.fullmatch("[0-9a-f]{64}",directory.name)):
                raise DockerFollowIntegrityError("untrusted Docker storage journal binding")
            binding=DockerLogBinding(**self._read_private(directory/"binding.json"))
            if binding.node_uuid!=self.node_uuid or directory!=self._directory(binding.job_id,binding.exec_handle_id):
                raise DockerFollowIntegrityError("Docker storage binding identity mismatch")
            ids.add(binding.job_id)
        return tuple(sorted(ids))

    async def close(self) -> None:
        """Stop host tasks without deleting or finalizing open replay journals."""
        async with self._lock:
            entries=list(self._entries.values())
            self._entries.clear()
            for _,_,task in entries:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*(task for _,_,task in entries),return_exceptions=True)
            await asyncio.gather(*(spool.close_preserving_journal() for _,spool,_ in entries),return_exceptions=True)
