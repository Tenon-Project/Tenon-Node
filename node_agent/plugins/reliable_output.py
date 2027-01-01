"""Owner-private bounded host runtime process output spool."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import base64
import json
from pathlib import Path
import os
import sqlite3
import stat
from typing import Callable
import asyncio
import logging
import contextlib
import time
import tempfile
from itertools import islice
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STREAMS = ('stdout', 'stderr')
MAX_FRAME_BYTES = 8192
MAX_OVERLAP_BYTES = 65536
CHAIN_SEED = sha256(b"tenon-reliable-output-v8-chain").hexdigest()


class ProtocolError(Exception):
    pass


class SpoolFull(ProtocolError):
    """Caller must await ACK capacity or use an explicitly negotiated gap policy."""


class Gap(ProtocolError):
    pass


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def chain_step(previous_digest_hex: str, stream: str, offset: int, data: bytes) -> str:
    if stream not in STREAMS or type(offset) is not int or not 0 <= offset <= 2**63-1 or not data or len(data)>MAX_FRAME_BYTES:
        raise ProtocolError("invalid captured frame chain input")
    try:
        previous=bytes.fromhex(previous_digest_hex)
    except (ValueError,TypeError) as exc:
        raise ProtocolError("invalid frame chain") from exc
    if len(previous)!=32:
        raise ProtocolError("invalid frame chain")
    return sha256(b"tenon-frame-v8\0"+previous+(b"O" if stream=="stdout" else b"E")+
                  offset.to_bytes(8,"big")+len(data).to_bytes(8,"big")+sha256(data).digest()).hexdigest()


@dataclass(frozen=True)
class Execution:
    owner: str
    job: str
    handle: str

    def fields(self):
        return (self.owner, self.job, self.handle)


@dataclass(frozen=True)
class Frame:
    identity: Execution
    sequence: int
    stream: str
    stream_offset: int
    data: bytes
    overlap: bytes
    raw_digest: str

    def validate(self, expected: Execution) -> None:
        if self.identity != expected:
            raise ProtocolError('execution identity mismatch')
        if type(self.sequence) is not int or self.sequence < 0 or type(self.stream_offset) is not int or self.stream_offset < 0:
            raise ProtocolError('invalid sequence or stream offset')
        if self.stream not in STREAMS or type(self.data) is not bytes or not 0 < len(self.data) <= MAX_FRAME_BYTES:
            raise ProtocolError('invalid frame')
        if type(self.overlap) is not bytes or len(self.overlap) > MAX_OVERLAP_BYTES:
            raise ProtocolError('invalid overlap')
        if self.raw_digest != digest(self.data):
            raise ProtocolError('invalid frame digest')


@dataclass(frozen=True)
class GapFrame:
    identity: Execution
    sequence: int
    stream: str
    stream_offset: int
    gap_size: int
    observed_from_ms: int
    observed_to_ms: int

    def validate(self, expected: Execution) -> None:
        maximum = 2**53 - 1
        if (self.identity != expected or self.stream not in STREAMS
                or any(type(v) is not int or not 0 <= v <= maximum for v in
                       (self.sequence, self.stream_offset, self.gap_size,
                        self.observed_from_ms, self.observed_to_ms))
                or self.gap_size <= 0 or self.stream_offset + self.gap_size > maximum
                or not 0 < self.observed_from_ms <= self.observed_to_ms):
            raise ProtocolError("invalid observed output gap")


def canonical_wire(frame: Frame) -> bytes:
    """Every field is covered by the host's signed-action envelope.

    The prototype does not replace the actual ML-DSA/session gateway.
    """
    frame.validate(frame.identity)
    return json.dumps({
        "owner": frame.identity.owner, "job": frame.identity.job, "handle": frame.identity.handle,
        "sequence": frame.sequence, "stream": frame.stream, "stream_offset": frame.stream_offset,
        "data": base64.b64encode(frame.data).decode("ascii"),
        "overlap": base64.b64encode(frame.overlap).decode("ascii"),
        "raw_digest": frame.raw_digest, "overlap_digest": digest(frame.overlap),
    },sort_keys=True,separators=(",", ":"),ensure_ascii=True).encode("ascii")


def decode_verified_wire(encoded: bytes, authenticated_identity: Execution) -> Frame:
    # This API may be called only after the existing trusted host gateway has
    # authenticated the signature and bound it to this exact execution.
    if type(encoded) is not bytes or len(encoded) > 110_000:
        raise ProtocolError("wire frame exceeds bound")
    try:
        raw=json.loads(encoded)
        if type(raw) is not dict or set(raw)!={"owner","job","handle","sequence","stream",
            "stream_offset","data","overlap","raw_digest","overlap_digest"}:
            raise ProtocolError("wire fields invalid")
        identity=Execution(raw["owner"],raw["job"],raw["handle"])
        if identity!=authenticated_identity:
            raise ProtocolError("wire identity not gateway authenticated")
        data=base64.b64decode(raw["data"],validate=True)
        overlap=base64.b64decode(raw["overlap"],validate=True)
        if raw["overlap_digest"]!=digest(overlap):
            raise ProtocolError("wire overlap digest invalid")
        frame=Frame(identity,raw["sequence"],raw["stream"],raw["stream_offset"],data,overlap,raw["raw_digest"])
    except (ValueError, TypeError, KeyError) as exc:
        raise ProtocolError("wire decoding failed") from exc
    frame.validate(authenticated_identity)
    if canonical_wire(frame)!=encoded:
        raise ProtocolError("non-canonical wire encoding")
    return frame


def _private_database(root: Path, filename: str) -> sqlite3.Connection:
    # Caller supplies a verified private host-owned root. Production must bind
    # this to existing owner/workload root validation (no caller-chosen paths).
    root = Path(root)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ProtocolError('private owner-only spool directory required')
    path = root / filename
    flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    try:
        file_info = os.fstat(fd)
        if not stat.S_ISREG(file_info.st_mode) or file_info.st_uid != os.getuid() or stat.S_IMODE(file_info.st_mode) != 0o600 or file_info.st_nlink != 1:
            raise ProtocolError('private regular database required')
    finally:
        os.close(fd)
    con = sqlite3.connect(path, isolation_level=None, timeout=3.0, check_same_thread=False)
    # Retain rollback-journal/full-fsync crash durability. Capture batching
    # reduces commits without introducing an unbounded WAL sidecar.
    con.execute('PRAGMA journal_mode=DELETE')
    con.execute('PRAGMA synchronous=FULL')
    con.execute('PRAGMA secure_delete=ON')
    return con


def _private_key(root: Path) -> bytes:
    path = root / "output.key"
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags | os.O_RDONLY)
    except FileNotFoundError:
        if (root / "node-output.sqlite3").exists():
            raise ProtocolError("reliable output journal encryption key missing")
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            key = AESGCM.generate_key(bit_length=256)
            if os.write(fd, key) != len(key):
                raise ProtocolError("reliable output journal key write incomplete")
            os.fsync(fd)
        finally:
            os.close(fd)
        directory = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | flags)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return key
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
            raise ProtocolError("unsafe reliable output encryption key")
        key = os.read(fd, 33)
        if len(key) != 32:
            raise ProtocolError("invalid reliable output encryption key")
        return key
    finally:
        os.close(fd)


def _lock_journal(root: Path) -> int:
    import fcntl
    fd=os.open(root/"journal.lock",os.O_RDWR|os.O_CREAT|getattr(os,"O_NOFOLLOW",0),0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
            raise ProtocolError("unsafe reliable output journal lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise ProtocolError("reliable output journal is already active") from None


class DurableOutputSpool:
    """Node-side private, bounded, restartable raw spool.

    next total order is assigned within one durable transaction across
    concurrent stdout/stderr readers. A worker sends from replay(), marks
    accepted transport sends, and processes cumulative authenticated ACKs.
    The ACK handler must be the separate supervised fast lane in production.
    """
    def __init__(self, root: Path, identity: Execution, *, max_unacked: int,
                 overlap_bytes: int = MAX_OVERLAP_BYTES, max_frames: int = 8192):
        if not 1 <= overlap_bytes <= MAX_OVERLAP_BYTES or not 1 <= max_unacked or not 1 <= max_frames <= 8192:
            raise ProtocolError('invalid spool limits')
        self.identity = identity
        self.max_unacked = max_unacked
        self.overlap_bytes = overlap_bytes
        self.max_frames = max_frames
        root = Path(root)
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ProtocolError('private owner-only spool directory required')
        self._journal_lock_fd=_lock_journal(root)
        try:
            self._aead = AESGCM(_private_key(root))
            self.db = _private_database(root, 'node-output.sqlite3')
            page_size = int(self.db.execute('PRAGMA page_size').fetchone()[0])
            # Account for page/row overhead in addition to the payload/tail cap.
            # A rollback journal may temporarily require another equal-size file;
            # production storage policy must reserve both, not only unacked bytes.
            cap = max_unacked + 2 * overlap_bytes + max_frames * 1024 + 1024 * 1024
            self.db.execute(f'PRAGMA max_page_count={max(16,(cap+page_size-1)//page_size)}')
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS meta (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    owner TEXT NOT NULL, job TEXT NOT NULL, handle TEXT NOT NULL,
                    cap INTEGER NOT NULL, overlap_cap INTEGER NOT NULL, frame_cap INTEGER NOT NULL,
                    next_seq INTEGER NOT NULL, ack_seq INTEGER NOT NULL,
                    stdout_offset INTEGER NOT NULL, stderr_offset INTEGER NOT NULL,
                    stdout_ack INTEGER NOT NULL, stderr_ack INTEGER NOT NULL,
                    stdout_tail BLOB NOT NULL, stderr_tail BLOB NOT NULL,
                    unacked INTEGER NOT NULL, closed INTEGER NOT NULL,
                    capture_incomplete INTEGER NOT NULL, capture_closed_at INTEGER NOT NULL, chain_digest TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS frames (
                    seq INTEGER PRIMARY KEY, stream TEXT NOT NULL,
                    stream_offset INTEGER NOT NULL, payload BLOB NOT NULL,
                    raw_digest TEXT NOT NULL, sent INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS output_gaps (
                    seq INTEGER PRIMARY KEY, stream TEXT NOT NULL, stream_offset INTEGER NOT NULL,
                    gap_size INTEGER NOT NULL, observed_from_ms INTEGER NOT NULL,
                    observed_to_ms INTEGER NOT NULL, sent INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS pending_output_gaps (
                    stream TEXT PRIMARY KEY, stream_offset INTEGER NOT NULL, gap_size INTEGER NOT NULL,
                    observed_from_ms INTEGER NOT NULL, observed_to_ms INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS output_gap_history (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), acked INTEGER NOT NULL);
                INSERT OR IGNORE INTO output_gap_history VALUES (1,0);
                INSERT OR IGNORE INTO pending_output_gaps VALUES ('stdout',0,0,0,0),('stderr',0,0,0,0);
            """)
            self.db.execute('INSERT OR IGNORE INTO meta VALUES (1,?,?,?,?,?,?,0,-1,0,0,0,0,?,?,0,0,0,0,?)',
                            (*identity.fields(),max_unacked,overlap_bytes,max_frames,b'',b'',CHAIN_SEED))
            declared=self.db.execute('SELECT owner,job,handle,cap,overlap_cap,frame_cap FROM meta').fetchone()
            if declared != (*identity.fields(),max_unacked,overlap_bytes,max_frames):
                self.db.close()
                raise ProtocolError('spool identity or policy changed')
        except BaseException:
            if hasattr(self,"db"):
                with contextlib.suppress(Exception):
                    self.db.close()
            os.close(self._journal_lock_fd)
            self._journal_lock_fd=None
            raise

    def _aad(self, *parts):
        return json.dumps((*self.identity.fields(), *parts), ensure_ascii=True, separators=(",", ":")).encode("ascii")

    def _encrypt(self, data, *parts):
        if not data:
            return b""
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, data, self._aad(*parts))

    def _decrypt(self, value, *parts):
        value = bytes(value)
        if not value:
            return b""
        try:
            return self._aead.decrypt(value[:12], value[12:], self._aad(*parts))
        except Exception:
            raise ProtocolError("reliable output journal authentication failed") from None

    def close_db(self):
        try:
            self.db.close()
        finally:
            if self._journal_lock_fd is not None:
                os.close(self._journal_lock_fd)
                self._journal_lock_fd=None

    def _transaction(self, fn):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            result=fn()
            self.db.execute('COMMIT')
            return result
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def _pending_gaps(self):
        return self.db.execute(
            "SELECT stream,stream_offset,gap_size,observed_from_ms,observed_to_ms "
            "FROM pending_output_gaps WHERE gap_size>0 ORDER BY observed_from_ms,stream"
        ).fetchall()

    def _promote_pending_gaps(self, *, force=False):
        rows = self._pending_gaps()
        if not rows:
            return True
        seq, ack, out, err, chain = self.db.execute(
            "SELECT next_seq,ack_seq,stdout_offset,stderr_offset,chain_digest FROM meta"
        ).fetchone()
        if not force and seq - ack - 1 + len(rows) > self.max_frames:
            return False
        for stream, offset, size, first, last in rows:
            item = GapFrame(self.identity,seq,stream,offset,size,first,last)
            item.validate(self.identity)
            if offset != (out if stream == "stdout" else err):
                raise Gap("pending gap is not at the observed stream head")
            self.db.execute("INSERT INTO output_gaps VALUES(?,?,?,?,?,?,0)",
                            (seq,stream,offset,size,first,last))
            if stream == "stdout":
                out += size
            else:
                err += size
            chain = digest(json.dumps(["gap",chain,stream,offset,size,first,last],
                                      separators=(",",":")).encode("ascii"))
            seq += 1
            self.db.execute("UPDATE pending_output_gaps SET stream_offset=0,gap_size=0,"
                            "observed_from_ms=0,observed_to_ms=0 WHERE stream=?", (stream,))
        self.db.execute("UPDATE meta SET next_seq=?,stdout_offset=?,stderr_offset=?,chain_digest=?,"
                        "capture_incomplete=1", (seq,out,err,chain))
        return True

    def _accumulate_gap(self, stream, size, observed_from_ms, observed_to_ms):
        seq,out,err,closed = self.db.execute(
            "SELECT next_seq,stdout_offset,stderr_offset,closed FROM meta").fetchone()
        if closed:
            raise ProtocolError("output capture already closed")
        offset, previous, first, last = self.db.execute(
            "SELECT stream_offset,gap_size,observed_from_ms,observed_to_ms "
            "FROM pending_output_gaps WHERE stream=?", (stream,)).fetchone()
        if not previous:
            offset = out if stream == "stdout" else err
            first, last = observed_from_ms, observed_to_ms
        else:
            first, last = min(first,observed_from_ms), max(last,observed_to_ms)
        value = GapFrame(self.identity,seq,stream,offset,previous+size,first,last)
        value.validate(self.identity)
        self.db.execute("UPDATE pending_output_gaps SET stream_offset=?,gap_size=?,"
                        "observed_from_ms=?,observed_to_ms=? WHERE stream=?",
                        (offset,value.gap_size,first,last,stream))
        self.db.execute("UPDATE meta SET capture_incomplete=1")

    def append_or_gap(self, stream, data, observed_from_ms, observed_to_ms=None):
        """Persist bytes or their exact observed loss in a bounded per-stream slot."""
        if stream not in STREAMS or type(data) is not bytes or not 0 < len(data) <= MAX_FRAME_BYTES:
            raise ProtocolError("invalid captured frame")
        observed_to_ms = observed_from_ms if observed_to_ms is None else observed_to_ms
        if (type(observed_from_ms) is not int or type(observed_to_ms) is not int
                or not 0 < observed_from_ms <= observed_to_ms <= 2**53-1):
            raise ProtocolError("invalid observation time")
        def op():
            seq,out,err,unacked,closed,ack,chain = self.db.execute(
                "SELECT next_seq,stdout_offset,stderr_offset,unacked,closed,ack_seq,chain_digest FROM meta"
            ).fetchone()
            if closed:
                raise ProtocolError("output capture already closed")
            pending = self._pending_gaps()
            if unacked + len(data) > self.max_unacked or seq - ack + len(pending) > self.max_frames:
                self._accumulate_gap(stream,len(data),observed_from_ms,observed_to_ms)
                return None
            if pending:
                if not self._promote_pending_gaps():
                    self._accumulate_gap(stream,len(data),observed_from_ms,observed_to_ms)
                    return None
                seq,out,err,chain = self.db.execute(
                    "SELECT next_seq,stdout_offset,stderr_offset,chain_digest FROM meta").fetchone()
            offset = out if stream == "stdout" else err
            self.db.execute("INSERT INTO frames(seq,stream,stream_offset,payload,raw_digest) VALUES(?,?,?,?,?)",
                            (seq,stream,offset,self._encrypt(data,"frame",seq,stream,offset),digest(data)))
            self.db.execute("UPDATE meta SET next_seq=?,stdout_offset=?,stderr_offset=?,unacked=?,chain_digest=?",
                            (seq+1,out+(len(data) if stream=="stdout" else 0),
                             err+(len(data) if stream=="stderr" else 0),unacked+len(data),
                             chain_step(chain,stream,offset,data)))
            return seq
        try:
            return self._transaction(op)
        except sqlite3.OperationalError as exc:
            if getattr(exc,"sqlite_errorcode",None) != sqlite3.SQLITE_FULL:
                raise
            # The raw write has rolled back. Use only the pre-existing metadata
            # slots, and propagate failure if even that update cannot persist.
            self._transaction(lambda: self._accumulate_gap(stream,len(data),observed_from_ms,observed_to_ms))
            return None

    def append(self, stream: str, data: bytes) -> int:
        if stream not in STREAMS or type(data) is not bytes or not 0 < len(data) <= MAX_FRAME_BYTES:
            raise ProtocolError('invalid captured frame')
        def op():
            seq, out, err, unacked, closed, ack, chain, incomplete = self.db.execute(
                'SELECT next_seq,stdout_offset,stderr_offset,unacked,closed,ack_seq,chain_digest,capture_incomplete FROM meta').fetchone()
            if closed:
                raise ProtocolError('output capture already closed')
            if incomplete and self._pending_gaps():
                raise Gap('legacy append cannot cross pending output gap')
            if unacked+len(data)>self.max_unacked or seq-ack-1>=self.max_frames:
                raise SpoolFull('durable spool full; pause producer until ACK')
            offset=out if stream=='stdout' else err
            self.db.execute('INSERT INTO frames(seq,stream,stream_offset,payload,raw_digest) VALUES(?,?,?,?,?)',
                            (seq,stream,offset,self._encrypt(data,"frame",seq,stream,offset),digest(data)))
            self.db.execute('UPDATE meta SET next_seq=?,stdout_offset=?,stderr_offset=?,unacked=?,chain_digest=?',
                            (seq+1,out+(len(data) if stream=='stdout' else 0),
                             err+(len(data) if stream=='stderr' else 0),unacked+len(data),
                             chain_step(chain,stream,offset,data)))
            return seq
        try:
            return self._transaction(op)
        except sqlite3.OperationalError as exc:
            if getattr(exc,'sqlite_errorcode',None)==sqlite3.SQLITE_FULL:
                raise SpoolFull('physical database page cap reached') from exc
            raise

    def append_many(self, items: list[tuple[str, bytes]] | tuple[tuple[str, bytes], ...]) -> list[int]:
        """Coalesce adjacent same-stream small writes and persist them in one transaction."""
        if not items:
            return []
        if len(items) > 128:
            raise ProtocolError('captured frame batch exceeds bounded maximum')
        merged: list[tuple[str, bytes]] = []
        input_bytes = 0
        for stream, data in items:
            if stream not in STREAMS or type(data) is not bytes or not 0 < len(data) <= MAX_FRAME_BYTES:
                raise ProtocolError('invalid captured frame')
            input_bytes += len(data)
            if input_bytes > min(self.max_unacked, 128 * MAX_FRAME_BYTES):
                raise SpoolFull('captured frame batch exceeds spool capacity')
            if merged and merged[-1][0] == stream and len(merged[-1][1]) + len(data) <= MAX_FRAME_BYTES:
                merged[-1] = (stream, merged[-1][1] + data)
            else:
                merged.append((stream, data))
        def op():
            seq, out, err, unacked, closed, ack, chain = self.db.execute(
                'SELECT next_seq,stdout_offset,stderr_offset,unacked,closed,ack_seq,chain_digest FROM meta').fetchone()
            if closed:
                raise ProtocolError('output capture already closed')
            total_bytes = sum(len(data) for _, data in merged)
            if unacked + total_bytes > self.max_unacked or (seq - ack - 1) + len(merged) > self.max_frames:
                raise SpoolFull('durable spool full; pause producer until ACK')
            seqs: list[int] = []
            for stream, data in merged:
                offset = out if stream == 'stdout' else err
                self.db.execute(
                    'INSERT INTO frames(seq,stream,stream_offset,payload,raw_digest) VALUES(?,?,?,?,?)',
                    (seq, stream, offset, self._encrypt(data, "frame", seq, stream, offset), digest(data)),
                )
                chain = chain_step(chain, stream, offset, data)
                if stream == 'stdout':
                    out += len(data)
                else:
                    err += len(data)
                unacked += len(data)
                seqs.append(seq)
                seq += 1
            self.db.execute(
                'UPDATE meta SET next_seq=?,stdout_offset=?,stderr_offset=?,unacked=?,chain_digest=?',
                (seq, out, err, unacked, chain),
            )
            return seqs
        try:
            return self._transaction(op)
        except sqlite3.OperationalError as exc:
            if getattr(exc, 'sqlite_errorcode', None) == sqlite3.SQLITE_FULL:
                raise SpoolFull('physical database page cap reached') from exc
            raise

    def replay(self, *, frame_limit=8, byte_limit=1024*1024) -> tuple[Frame,...]:
        if not 1 <= frame_limit <= 128 or not MAX_FRAME_BYTES+self.overlap_bytes <= byte_limit <= 16*1024*1024:
            raise ProtocolError('invalid replay bounds')
        def op():
            out,err,ack,out_off,err_off = self.db.execute('SELECT stdout_tail,stderr_tail,ack_seq,stdout_ack,stderr_ack FROM meta').fetchone()
            tails={'stdout':self._decrypt(out,'tail','stdout',out_off),'stderr':self._decrypt(err,'tail','stderr',err_off)}
            result=[]; used=0
            for seq,stream,offset,data,checksum,size,first,last in self.db.execute(
                    "SELECT seq,stream,stream_offset,payload,raw_digest,NULL,NULL,NULL FROM frames WHERE seq>? "
                    "UNION ALL SELECT seq,stream,stream_offset,NULL,NULL,gap_size,observed_from_ms,observed_to_ms "
                    "FROM output_gaps WHERE seq>? ORDER BY seq LIMIT ?", (ack,ack,frame_limit)):
                if size is not None:
                    if result:
                        break
                    item = GapFrame(self.identity,seq,stream,offset,size,first,last)
                    item.validate(self.identity)
                    result.append(item)
                    break
                data=self._decrypt(data,"frame",seq,stream,offset)
                if digest(data)!=checksum:
                    raise ProtocolError("reliable output frame digest mismatch")
                prefix=tails[stream]
                wire_size=len(data)+len(prefix)
                if used+wire_size>byte_limit:
                    break  # bounded by caller; caller can request sufficient capacity
                result.append(Frame(self.identity,seq,stream,offset,data,prefix,checksum))
                tails[stream]=(prefix+data)[-self.overlap_bytes:]
                used+=wire_size
            return tuple(result)
        return self._transaction(op)

    def mark_transport_sent(self, frame: Frame) -> None:
        frame.validate(self.identity)
        def op():
            row=self.db.execute('SELECT stream,stream_offset,raw_digest FROM frames WHERE seq=?',(frame.sequence,)).fetchone()
            if row is None or row!=(frame.stream,frame.stream_offset,frame.raw_digest):
                raise ProtocolError('sent frame identity mismatch')
            self.db.execute('UPDATE frames SET sent=1 WHERE seq=?',(frame.sequence,))
        self._transaction(op)

    def mark_batch_sent(self, frames):
        def op():
            for frame in frames:
                frame.validate(self.identity)
                if isinstance(frame,GapFrame):
                    if len(frames) != 1:
                        raise ProtocolError("a gap must be sent independently")
                    updated = self.db.execute(
                        "UPDATE output_gaps SET sent=1 WHERE seq=? AND stream=? AND stream_offset=? "
                        "AND gap_size=? AND observed_from_ms=? AND observed_to_ms=?",
                        (frame.sequence,frame.stream,frame.stream_offset,frame.gap_size,
                         frame.observed_from_ms,frame.observed_to_ms))
                else:
                    updated = self.db.execute(
                        'UPDATE frames SET sent=1 WHERE seq=? AND stream=? AND stream_offset=? AND raw_digest=?',
                        (frame.sequence, frame.stream, frame.stream_offset, frame.raw_digest),
                    )
                if updated.rowcount != 1:
                    raise ProtocolError('sent batch identity mismatch')
        self._transaction(op)

    def acknowledge(self, authenticated_identity: Execution, through_seq: int) -> int:
        # authenticated_identity must come from the host-verified signed ACK,
        # not from an untrusted user payload.
        if authenticated_identity != self.identity or type(through_seq) is not int or through_seq < -1:
            raise ProtocolError('invalid ACK identity')
        def op():
            ack, next_seq, out_off, err_off, out, err, unacked=self.db.execute(
                'SELECT ack_seq,next_seq,stdout_ack,stderr_ack,stdout_tail,stderr_tail,unacked FROM meta').fetchone()
            if through_seq<=ack:
                return ack
            if through_seq>=next_seq:
                raise ProtocolError('ACK beyond captured sequence')
            tails={'stdout':self._decrypt(out,'tail','stdout',out_off),'stderr':self._decrypt(err,'tail','stderr',err_off)}
            offsets={'stdout':out_off,'stderr':err_off}
            rows=self.db.execute(
                "SELECT seq,stream,stream_offset,payload,sent,NULL FROM frames WHERE seq>? AND seq<=? "
                "UNION ALL SELECT seq,stream,stream_offset,NULL,sent,gap_size FROM output_gaps "
                "WHERE seq>? AND seq<=? ORDER BY seq", (ack,through_seq,ack,through_seq)).fetchall()
            if len(rows)!=through_seq-ack:
                raise Gap('ACK missing durable frame')
            dropped=0
            for expected,(seq,stream,offset,data,sent,gap_size) in enumerate(rows,ack+1):
                if seq!=expected or sent!=1 or offsets[stream]!=offset:
                    raise ProtocolError('ACK skips an unsent or discontinuous frame')
                if gap_size is not None:
                    offsets[stream] += gap_size
                    tails[stream] = b''
                    self.db.execute("UPDATE output_gap_history SET acked=1")
                    continue
                data=self._decrypt(data,"frame",seq,stream,offset);dropped+=len(data)
                offsets[stream]+=len(data)
                tails[stream]=(tails[stream]+data)[-self.overlap_bytes:]
            self.db.execute('DELETE FROM frames WHERE seq<=?',(through_seq,))
            self.db.execute('DELETE FROM output_gaps WHERE seq<=?',(through_seq,))
            self.db.execute('UPDATE meta SET ack_seq=?,stdout_ack=?,stderr_ack=?,stdout_tail=?,stderr_tail=?,unacked=?',
                            (through_seq,offsets['stdout'],offsets['stderr'],
                             self._encrypt(tails['stdout'],'tail','stdout',offsets['stdout']),
                             self._encrypt(tails['stderr'],'tail','stderr',offsets['stderr']),unacked-dropped))
            self._promote_pending_gaps()
            return through_seq
        return self._transaction(op)

    def capture_checkpoint(self) -> tuple[int,int,int,str]:
        return tuple(self.db.execute('SELECT next_seq,stdout_offset,stderr_offset,chain_digest FROM meta').fetchone())

    def finish_capture(self, *, incomplete: bool=False) -> int:
        """Confirm pipe drainage, preserving explicit partial-capture outcome."""
        def op():
            self._promote_pending_gaps(force=True)
            self.db.execute('UPDATE meta SET closed=1,capture_incomplete=MAX(capture_incomplete,?),capture_closed_at=CASE WHEN capture_closed_at=0 THEN ? ELSE capture_closed_at END',(int(incomplete),int(time.time())))
            return int(self.db.execute('SELECT next_seq-1 FROM meta').fetchone()[0])
        return self._transaction(op)

    def status(self):
        closed,ack,last,partial,closed_at=self.db.execute('SELECT closed,ack_seq,next_seq-1,capture_incomplete,capture_closed_at FROM meta').fetchone()
        return {"capture_closed":bool(closed),"ack_seq":int(ack),"final_seq":int(last),
                "capture_incomplete":bool(partial), "capture_closed_at":int(closed_at), "logs_incomplete":bool(partial or (closed and ack!=last)),
                "gap_acked":bool(self.db.execute("SELECT acked FROM output_gap_history").fetchone()[0])}

    def terminal_ready(self) -> bool:
        result=self.status()
        return bool(result["capture_closed"] and result["ack_seq"]==result["final_seq"])



_DEFAULT_MAX_UNACKED = 64*1024*1024
_MAX_OWNER_SPOOLS = 16
_RETRY_MIN_SECONDS = 0.5
_ACK_RETRY_MIN_SECONDS = 2.0
_RETRY_MAX_SECONDS = 5.0
# Core 端 ReliableLogStore 严格要求全局序号连续 (seq == next_sequence)，
# 且宿主机网关采用 Redis Stream 多 worker 并行消费。保持单帧在途可避免
# 并发乱序触发 Conflict 丢帧与退避抖动；吞吐由 WAL + 小写聚合 + Core 去冗余读保障。
_WINDOW_FRAMES = 1


def _private_subdir(parent: Path, name: str) -> Path:
    if not name or name in ('.','..') or '/' in name or '\\' in name:
        raise ProtocolError('invalid spool directory identity')
    parent=Path(parent)
    info=parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)&0o022:
        raise ProtocolError('unsafe host state directory')
    path=parent/name
    try:
        os.mkdir(path,0o700)
    except FileExistsError:
        pass
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
        raise ProtocolError('unsafe private reliable output directory')
    return path


def _identity_token(identity: Execution) -> str:
    if not all(type(x) is str and x and len(x) <= 128 and "\0" not in x for x in identity.fields()):
        raise ProtocolError("invalid execution binding")
    return sha256(("\0".join(identity.fields())).encode()).hexdigest()


def _receipt_path(host_root: Path, identity: Execution, *, create: bool):
    parent = Path(host_root) / "reliable_output_receipts"
    if create:
        parent = _private_subdir(Path(host_root), "reliable_output_receipts")
    else:
        try:
            info = parent.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ProtocolError("unsafe reliable output receipt directory")
    return parent / _identity_token(identity)


def completed_output_status(host_root: Path, identity: Execution) -> dict | None:
    path = _receipt_path(host_root, identity, create=False)
    if path is None:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os,"O_NOFOLLOW",0))
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
            raise ProtocolError("unsafe reliable output receipt")
        raw = os.read(fd, 4097)
        value = json.loads(raw)
        if (len(raw)>4096 or type(value) is not dict or set(value)!={"identity","ack","expires","capture_incomplete"}
                or value["identity"] != list(identity.fields()) or type(value["ack"]) is not int
                or value["ack"] < -1 or type(value["expires"]) is not int or type(value["capture_incomplete"]) is not bool):
            raise ProtocolError("invalid reliable output completion receipt")
        return ({"capture_closed":True,"final_seq":value["ack"],"ack_seq":value["ack"],
                 "capture_incomplete":value["capture_incomplete"],"logs_incomplete":value["capture_incomplete"]}
                if value["expires"]>=int(time.time()) else None)
    finally:
        os.close(fd)


def completed_output_receipt(host_root: Path, identity: Execution) -> int | None:
    status=completed_output_status(host_root,identity)
    return status["ack_seq"] if status is not None else None


def _retain_completion_receipt(host_root: Path, identity: Execution, ack: int, capture_incomplete: bool):
    path = _receipt_path(host_root, identity, create=True)
    current = completed_output_status(host_root, identity)
    if current is not None and (current["ack_seq"]!=ack or current["capture_incomplete"]!=capture_incomplete):
        raise ProtocolError("reliable output completion receipt changed")
    if current is not None:
        return
    import fcntl
    lock=os.open(path.parent/".lock",os.O_RDWR|os.O_CREAT|getattr(os,"O_NOFOLLOW",0),0o600)
    try:
        info=os.fstat(lock)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
            raise ProtocolError("unsafe completion receipt lock")
        fcntl.flock(lock,fcntl.LOCK_EX)
        for entry in islice(path.parent.iterdir(),1026):
            if entry==path or entry.name==".lock":
                continue
            info=entry.lstat()
            if (stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o600
                    and info.st_nlink==1 and time.time()-info.st_mtime>7*24*3600):
                entry.unlink()
        if len(tuple(islice(path.parent.iterdir(),1026)))>=1025:
            raise SpoolFull("owner completion receipt capacity reached")
        fd,temporary=tempfile.mkstemp(prefix=".receipt-",dir=path.parent)
        try:
            with os.fdopen(fd,"wb") as handle:
                handle.write(json.dumps({"identity":list(identity.fields()),"ack":ack,
                         "expires":int(time.time())+7*24*3600,"capture_incomplete":capture_incomplete},separators=(",",":")).encode("ascii"))
                handle.flush();os.fsync(handle.fileno())
            os.replace(temporary,path)
            directory=os.open(path.parent,os.O_RDONLY|getattr(os,"O_DIRECTORY",0)|getattr(os,"O_NOFOLLOW",0))
            try: os.fsync(directory)
            finally: os.close(directory)
        finally:
            Path(temporary).unlink(missing_ok=True)
    finally:
        os.close(lock)


def prune_completed_journal(host_root: Path, identity: Execution) -> bool:
    # Crash between persisting exact final ACK and cleanup cannot retain raw
    # encrypted pages forever. Tombstone proves this exact execution delivered.
    if completed_output_receipt(host_root,identity) is None:
        return False
    leaf=Path(host_root)/"reliable_output"/_identity_token(identity)
    try:
        info=leaf.lstat()
    except FileNotFoundError:
        return True
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
        raise ProtocolError("unsafe completed reliable journal")
    fd=_lock_journal(leaf)
    try:
        allowed={"node-output.sqlite3","node-output.sqlite3-journal","node-output.sqlite3-wal",
                 "node-output.sqlite3-shm","output.key","journal.lock"}
        items=tuple(islice(leaf.iterdir(),len(allowed)+1))
        for path in items:
            info=path.lstat()
            if path.name not in allowed or not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
                raise ProtocolError("unsafe completed reliable journal file")
        for path in items:
            path.unlink()
        leaf.rmdir()
        return True
    finally:
        os.close(fd)


def _completed_remnant_identity(host_root: Path, owner: str, token: str) -> Execution | None:
    # Resolve only the token corresponding to an enumerated private journal.
    # A crash after unlinking SQLite may leave its key/lock file behind.
    if len(token) != 64 or any(c not in "0123456789abcdef" for c in token):
        return None
    parent=Path(host_root)/"reliable_output_receipts"
    try:
        info=parent.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
        raise ProtocolError("unsafe reliable output receipt directory")
    try:
        fd=os.open(parent/token,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    except FileNotFoundError:
        return None
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
            raise ProtocolError("unsafe reliable output receipt")
        raw=os.read(fd,4097)
        if len(raw)>4096:
            raise ProtocolError("invalid reliable output receipt")
        value=json.loads(raw)
        fields=value.get("identity") if type(value) is dict else None
        if not isinstance(fields,list) or len(fields)!=3:
            raise ProtocolError("invalid reliable output receipt identity")
        identity=Execution(*fields)
        if identity.owner!=owner or _identity_token(identity)!=token:
            raise ProtocolError("reliable output receipt owner mismatch")
        return identity if completed_output_receipt(host_root,identity) is not None else None
    finally:
        os.close(fd)


def existing_output_executions(host_root: Path, owner: str) -> tuple[Execution, ...]:
    root = Path(host_root) / "reliable_output"
    try:
        info=root.lstat()
    except FileNotFoundError:
        return ()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
        raise ProtocolError("unsafe reliable output recovery root")
    results=[]
    for index,leaf in enumerate(root.iterdir()):
        if index>_MAX_OWNER_SPOOLS:
            raise ProtocolError("reliable output recovery admission bound exceeded")
        if leaf.name==".admission.lock":
            continue
        try:
            info=leaf.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
                raise ProtocolError("unsafe reliable output recovery journal")
            completed=_completed_remnant_identity(host_root,owner,leaf.name)
            if completed is not None:
                results.append(completed)
                continue
            db=leaf/"node-output.sqlite3"
            db_info=db.lstat()
            if (not stat.S_ISREG(db_info.st_mode) or db_info.st_uid!=os.getuid()
                    or stat.S_IMODE(db_info.st_mode)!=0o600 or db_info.st_nlink!=1):
                raise ProtocolError("unsafe reliable output recovery journal")
            con=sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=3)
            try:
                row=con.execute("SELECT owner,job,handle FROM meta WHERE singleton=1").fetchone()
            finally:
                con.close()
            if row is None:
                raise ProtocolError("reliable output recovery identity missing")
            identity=Execution(*row)
            if identity.owner!=owner or _identity_token(identity)!=leaf.name:
                raise ProtocolError("reliable output recovery owner mismatch")
            results.append(identity)
        except Exception:
            logging.getLogger(__name__).warning("one private reliable output journal quarantined by validation")
            continue
    return tuple(results)


class ReliableProcessOutput:
    """Event-driven host-owned sender; no periodic reading from process.

    The only timed operation is ACK retransmission for an outstanding frame.
    A single ordered batch is in flight per execution to preserve capture order and
    bound gateway queue pressure. Producer backpressure awaits ACK; control
    RPCs must call acknowledge independently of the signed plugin worker lock.
    """
    def __init__(self, spool: DurableOutputSpool, root: Path, *, outbound_action: str, emit,
                 write_gate=None, write_lease=None):
        self.spool=spool;self.root=root;self.identity=spool.identity
        self.emit_batch = None
        self.batch_allowed = None
        self.gap_allowed = None
        self.capture_gap_enabled = False
        self.action=outbound_action;self.emit=emit;self.write_gate=write_gate or (lambda:None)
        self.write_lease=write_lease or contextlib.nullcontext
        self._lock=asyncio.Lock()
        self._condition=asyncio.Condition(self._lock)
        self._generation=0
        self._checkpoint=spool.capture_checkpoint()
        self._status=spool.status()
        self._stopped=False
        self._sender: asyncio.Task | None=None
        self._closed_db=False

    @classmethod
    async def open(cls, host_state_root: Path, identity: Execution, *, outbound_action: str, emit,
                   max_unacked=_DEFAULT_MAX_UNACKED, overlap_bytes=MAX_OVERLAP_BYTES, write_gate=None, write_lease=None,start_delivery=True,emit_batch=None,batch_allowed=None,gap_allowed=None,capture_gap_enabled=False):
        if not all(type(x) is str and x and len(x)<=128 for x in identity.fields()):
            raise ProtocolError('invalid execution binding')
        if outbound_action!=f'plugin:{identity.owner}:output_frame':
            raise ProtocolError('invalid owner-bound reliable output action')
        gate=write_gate or (lambda:None)
        def create():
            gate()
            root=Path(host_state_root)
            root.mkdir(mode=0o700,parents=True,exist_ok=True)
            common=_private_subdir(root,'reliable_output')
            token=_identity_token(identity)
            # Admission is serialized across host threads/processes. The
            # prototype targets POSIX GPU nodes; do not silently weaken ACLs
            # or locking on another native platform.
            import fcntl
            lock_path=common/'.admission.lock'
            fd=os.open(lock_path,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
            try:
                info=os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
                    raise ProtocolError('unsafe reliable output admission lock')
                fcntl.flock(fd,fcntl.LOCK_EX)
                if completed_output_receipt(root,identity) is not None:
                    raise ProtocolError("reliable output execution already completed")
                # Unfinished spools are never evicted by pressure.
                if not (common/token).exists():
                    count=sum(1 for path in common.iterdir() if path.name!='.admission.lock')
                    if count>=_MAX_OWNER_SPOOLS:
                        raise SpoolFull('owner reliable output retention limit reached')
                leaf=_private_subdir(common,token)
                return DurableOutputSpool(leaf,identity,max_unacked=max_unacked,overlap_bytes=overlap_bytes),leaf
            finally:
                os.close(fd)
        def admitted():
            with (write_lease or contextlib.nullcontext)():
                return create()
        admission=asyncio.create_task(asyncio.to_thread(admitted))
        try:
            spool,leaf=await asyncio.shield(admission)
        except asyncio.CancelledError:
            result=await asyncio.gather(admission,return_exceptions=True)
            if result and isinstance(result[0],tuple):
                await cls._io(result[0][0].close_db)
            raise
        obj=cls(spool,leaf,outbound_action=outbound_action,emit=emit,write_gate=write_gate,write_lease=write_lease)
        obj.emit_batch = emit_batch
        obj.batch_allowed = batch_allowed
        obj.gap_allowed = gap_allowed
        obj.capture_gap_enabled = capture_gap_enabled
        if start_delivery:
            obj.start_delivery()
        return obj

    def start_delivery(self):
        self._check()
        if self._stopped or self._sender is not None:
            raise ProtocolError("reliable output delivery is not restartable on this open handle")
        self._sender=asyncio.create_task(self._delivery_loop())
        def observe(task):
            if not task.cancelled() and task.exception() is not None:
                logging.getLogger(__name__).warning("reliable output delivery halted; encrypted journal retained")
        self._sender.add_done_callback(observe)

    def _check(self):
        if self._closed_db:
            raise ProtocolError('output journal already closed')

    @staticmethod
    async def _io(call,*args,**kwargs):
        # Cancellation of an asyncio.to_thread Future cannot cancel SQLite
        # work already running. Hold the owning async lock until the actual
        # thread completes; independent process-control fast lane stays free.
        task=asyncio.create_task(asyncio.to_thread(call,*args,**kwargs))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await asyncio.gather(task,return_exceptions=True)
            raise

    async def _write_io(self, call, *args, **kwargs):
        def operation():
            with self.write_lease():
                self.write_gate()
                return call(*args, **kwargs)
        return await self._io(operation)

    def _notify(self):
        self._generation+=1
        self._condition.notify_all()

    def capture_checkpoint(self):
        self._check();return self._checkpoint

    def status(self):
        return {k:v for k,v in self._status.items() if k != 'gap_acked'}

    async def append(self, stream: str, data: bytes, *, capacity_wait_seconds: float=60) -> int:
        """Wait boundedly for ACK capacity, never cancel an in-flight durable write."""
        if type(capacity_wait_seconds) not in (int,float) or not 0<capacity_wait_seconds<=600:
            raise ProtocolError("invalid reliable output capacity wait")
        until=asyncio.get_running_loop().time()+capacity_wait_seconds
        while True:
            self._check()
            async with self._condition:
                if self._stopped:
                    raise ProtocolError('reliable output delivery stopped')
                try:
                    result=await self._write_io(self.spool.append,stream,data)
                except SpoolFull:
                    generation=self._generation
                    remaining=until-asyncio.get_running_loop().time()
                    if remaining<=0:
                        raise SpoolFull("reliable output capacity wait expired") from None
                    try:
                        await asyncio.wait_for(self._condition.wait_for(
                            lambda:self._stopped or self._generation!=generation),timeout=remaining)
                    except asyncio.TimeoutError:
                        raise SpoolFull("reliable output capacity wait expired") from None
                else:
                    self._checkpoint=await self._io(self.spool.capture_checkpoint)
                    self._status=await self._io(self.spool.status)
                    self._notify()
                    return result

    async def append_observed(self, stream: str, data: bytes, observed_from_ms: int, observed_to_ms=None):
        if not self.capture_gap_enabled:
            return await self.append(stream,data)
        self._check()
        async with self._condition:
            if self._stopped:
                raise ProtocolError("reliable output delivery stopped")
            result = await self._write_io(self.spool.append_or_gap, stream,data,observed_from_ms,observed_to_ms)
            self._checkpoint = await self._io(self.spool.capture_checkpoint)
            self._status = await self._io(self.spool.status)
            self._notify()
            return result

    async def append_many(self, items: list[tuple[str, bytes]] | tuple[tuple[str, bytes], ...], *, capacity_wait_seconds: float=60) -> list[int]:
        """Coalesce and persist a batch of frames in one durable transaction."""
        if not items:
            return []
        if type(capacity_wait_seconds) not in (int, float) or not 0 < capacity_wait_seconds <= 600:
            raise ProtocolError("invalid reliable output capacity wait")
        until = asyncio.get_running_loop().time() + capacity_wait_seconds
        while True:
            self._check()
            async with self._condition:
                if self._stopped:
                    raise ProtocolError('reliable output delivery stopped')
                try:
                    result = await self._write_io(self.spool.append_many, items)
                except SpoolFull:
                    generation = self._generation
                    remaining = until - asyncio.get_running_loop().time()
                    if remaining <= 0:
                        raise SpoolFull("reliable output capacity wait expired") from None
                    try:
                        await asyncio.wait_for(self._condition.wait_for(
                            lambda: self._stopped or self._generation != generation), timeout=remaining)
                    except asyncio.TimeoutError:
                        raise SpoolFull("reliable output capacity wait expired") from None
                else:
                    self._checkpoint = await self._io(self.spool.capture_checkpoint)
                    self._status = await self._io(self.spool.status)
                    self._notify()
                    return result

    async def acknowledge(self, through_seq: int) -> int:
        self._check()
        async with self._condition:
            ack=await self._write_io(self.spool.acknowledge,self.identity,through_seq)
            self._status=await self._io(self.spool.status)
            self._notify()
            return ack

    def _payload(self,frame: Frame, *, explicit_prefix=False) -> dict[str,object]:
        if isinstance(frame,GapFrame):
            return {"request_id":self.identity.handle,"job_id":self.identity.job,
                    "phase":"launch","seq":frame.sequence,"stream":frame.stream,
                    "stream_offset":frame.stream_offset,"record_type":"gap",
                    "gap_size":frame.gap_size,"observed_from_ms":frame.observed_from_ms,
                    "observed_to_ms":frame.observed_to_ms}
        return {**({"prefix_length":len(frame.overlap)} if explicit_prefix else {}),
                "request_id":self.identity.handle,"job_id":self.identity.job,"phase":"launch",
                "seq":frame.sequence,"stream":frame.stream,"stream_offset":frame.stream_offset,
                "bytes_b64":base64.b64encode(frame.data).decode("ascii"),
                "tail_digest":digest((frame.overlap + frame.data)[-MAX_OVERLAP_BYTES:]),
                "raw_digest":frame.raw_digest,"overlap_digest":digest(frame.overlap)}

    async def _batch_delivery_loop(self):
        delay = _RETRY_MIN_SECONDS
        while not self._stopped:
            if self.batch_allowed is not None and not self.batch_allowed(self.identity.job, self.identity.handle):
                return True
            async with self._condition:
                frames = await self._io(self.spool.replay, frame_limit=8, byte_limit=8 * (MAX_FRAME_BYTES + MAX_OVERLAP_BYTES))
                if not frames:
                    if await self._io(self.spool.terminal_ready):
                        self._notify()
                        return
                    await self._condition.wait()
                    continue
                if isinstance(frames[0],GapFrame) or self._status["gap_acked"]:
                    if self.gap_allowed is None or not self.gap_allowed(self.identity.job,self.identity.handle):
                        try:
                            await asyncio.wait_for(self._condition.wait(),timeout=0.5)
                        except asyncio.TimeoutError:
                            pass
                        continue
                elif len(frames) < 8 and not self._status["capture_closed"]:
                    try:
                        await asyncio.wait_for(self._condition.wait_for(
                            lambda: self._stopped or self._status["capture_closed"]
                            or self._status["final_seq"] >= frames[0].sequence + 7
                        ), timeout=0.02)
                    except asyncio.TimeoutError:
                        pass
                    frames = await self._io(self.spool.replay, frame_limit=8, byte_limit=8 * (MAX_FRAME_BYTES + MAX_OVERLAP_BYTES))
                if self._stopped or not frames:
                    continue
                if (isinstance(frames[0],GapFrame) or self._status["gap_acked"]) and (self.gap_allowed is None or
                        not self.gap_allowed(self.identity.job,self.identity.handle)):
                    continue
                await self._io(self.write_gate)
                await self._write_io(self.spool.mark_batch_sent, frames)
            try:
                prefix = bool(self.gap_allowed is not None and self.gap_allowed(self.identity.job,self.identity.handle))
                await asyncio.wait_for(self.emit_batch(self.action, [self._payload(f, explicit_prefix=prefix) for f in frames]), timeout=10)
                delay = _RETRY_MIN_SECONDS
                timeout = _ACK_RETRY_MIN_SECONDS
            except Exception as exc:
                logging.getLogger(__name__).warning("output batch deferred: %s", type(exc).__name__)
                timeout = delay
                delay = min(delay * 2, _RETRY_MAX_SECONDS)
            async with self._condition:
                try:
                    await asyncio.wait_for(self._condition.wait_for(
                        lambda: self._stopped or self._status["ack_seq"] >= frames[-1].sequence
                    ), timeout=timeout)
                except asyncio.TimeoutError:
                    continue

    async def _delivery_loop(self):
        while not self._stopped:
            eligible = self.emit_batch is not None and (self.batch_allowed is None or
                         self.batch_allowed(self.identity.job,self.identity.handle))
            switched = await (self._batch_delivery_loop() if eligible else self._single_delivery_loop())
            if not switched:
                return

    async def _single_delivery_loop(self):
        transport_delay=_RETRY_MIN_SECONDS
        ack_delay=_ACK_RETRY_MIN_SECONDS
        head_seq=None
        highest_sent_seq=-1
        retry_at=0.0
        loop=asyncio.get_running_loop()
        while not self._stopped:
            if self.emit_batch is not None and self.batch_allowed is not None and self.batch_allowed(self.identity.job,self.identity.handle):
                return True
            async with self._condition:
                frames=await self._io(self.spool.replay,frame_limit=_WINDOW_FRAMES)
                ready=await self._io(self.spool.terminal_ready)
                if ready and not frames:
                    self._notify()
                    return
                if not frames:
                    head_seq=None
                    retry_at=0.0
                    generation=self._generation
                    await self._condition.wait_for(lambda: self._stopped or self._generation!=generation)
                    continue
                if isinstance(frames[0],GapFrame) or self._status["gap_acked"]:
                    try:
                        await asyncio.wait_for(self._condition.wait(),timeout=0.5)
                    except asyncio.TimeoutError:
                        pass
                    continue
                first_seq=frames[0].sequence
                now=loop.time()
                if first_seq!=head_seq:
                    head_seq=first_seq
                    transport_delay=_RETRY_MIN_SECONDS
                    ack_delay=_ACK_RETRY_MIN_SECONDS
                    # 仅当新的窗口头尚未发送过时才置 retry_at=0.0；若已在途则刷新超时，
                    # 防止窗口滑动时重复重传所有已在途帧。
                    retry_at=0.0 if first_seq > highest_sent_seq else now + ack_delay
                retransmit = retry_at > 0.0 and now >= retry_at
                if retransmit:
                    to_send=frames
                else:
                    to_send=tuple(frame for frame in frames if frame.sequence > highest_sent_seq)
            send_failed=False
            if to_send:
                for frame in to_send:
                    if self._stopped:
                        break
                    try:
                        async with self._condition:
                            await self._io(self.write_gate)
                            # Mark the exact frame delegated to the transport before
                            # sending; an authenticated receipt can arrive immediately.
                            # This is NOT a delivery ACK and no bytes are pruned here.
                            if self._status["ack_seq"] < frame.sequence:
                                await self._write_io(self.spool.mark_transport_sent,frame)
                        await asyncio.wait_for(self.emit(self.action,self._payload(frame)),timeout=10)
                        if frame.sequence > highest_sent_seq:
                            highest_sent_seq = frame.sequence
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        logging.getLogger(__name__).warning("reliable process output send deferred: %s",type(exc).__name__)
                        send_failed=True
                        break
                now=loop.time()
                if send_failed:
                    retry_at=now+transport_delay
                    transport_delay=min(transport_delay*2,_RETRY_MAX_SECONDS)
                    ack_delay=_ACK_RETRY_MIN_SECONDS
                elif retransmit or retry_at == 0.0:
                    # A locally accepted send is not a durable ACK. Allow the
                    # normal receiver latency before retrying the same frame.
                    retry_at=now+ack_delay
                    ack_delay=min(ack_delay*2,_RETRY_MAX_SECONDS)
                    transport_delay=_RETRY_MIN_SECONDS
            while not self._stopped:
                async with self._condition:
                    status=await self._io(self.spool.status)
                    if status["ack_seq"] >= head_seq:
                        break
                    if not send_failed and status["final_seq"] > highest_sent_seq and len(frames) < _WINDOW_FRAMES:
                        break
                    remain=retry_at-loop.time()
                    if remain<=0:
                        break
                    generation=self._generation
                    try:
                        await asyncio.wait_for(self._condition.wait_for(
                            lambda: self._stopped or self._generation!=generation),timeout=remain)
                    except asyncio.TimeoutError:
                        break

    async def finish_capture(self, *, incomplete: bool=False, timeout_seconds: float=60) -> dict:
        self._check()
        async with self._condition:
            await self._write_io(self.spool.finish_capture,incomplete=incomplete)
            self._checkpoint=await self._io(self.spool.capture_checkpoint)
            self._status=await self._io(self.spool.status)
            self._notify()
        until=asyncio.get_running_loop().time()+timeout_seconds
        while True:
            async with self._condition:
                result=await self._io(self.spool.status)
                self._status=result
                if self._stopped or await self._io(self.spool.terminal_ready):
                    return self.status()
                remain=until-asyncio.get_running_loop().time()
                if remain<=0:
                    return self.status()
                generation=self._generation
                try:
                    await asyncio.wait_for(self._condition.wait_for(
                        lambda: self._stopped or self._generation!=generation),timeout=remain)
                except asyncio.TimeoutError:
                    self._status=await self._io(self.spool.status)
                    return self.status()

    async def stop_delivery(self):
        async with self._condition:
            self._stopped=True
            self._notify()
        if self._sender is not None:
            self._sender.cancel()
            await asyncio.gather(self._sender,return_exceptions=True)
            self._sender=None

    async def close_preserving_journal(self):
        await self.stop_delivery()
        async with self._condition:
            if not self._closed_db:
                await self._io(self.spool.close_db)
                self._closed_db=True

    async def cleanup_if_acked(self) -> bool:
        """Only delete the owner-private encrypted journal after every captured frame ACK."""
        if self._closed_db:
            return False
        async with self._condition:
            if not await self._io(self.spool.terminal_ready):
                return False
        await self.stop_delivery()
        async with self._condition:
            def cleanup():
                _retain_completion_receipt(self.root.parent.parent,self.identity,self._status["ack_seq"],self._status["capture_incomplete"])
                self.spool.close_db()
                self._closed_db=True
                for name in ('node-output.sqlite3','node-output.sqlite3-journal','node-output.sqlite3-wal','node-output.sqlite3-shm','output.key','journal.lock'):
                    path=self.root/name
                    try:
                        info=path.lstat()
                    except FileNotFoundError:
                        continue
                    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
                        raise ProtocolError('unsafe reliable output cleanup file')
                    path.unlink()
                self.root.rmdir()
            await self._write_io(cleanup)
        return True
