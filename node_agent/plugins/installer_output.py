"""Bounded, redacted live output for verified offline package installation only."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import re
import unicodedata
from collections.abc import Awaitable, Callable, Mapping, Sequence

# Panel preparation history caps each write at 2048 bytes. Reserve headroom.
MAX_EVENT_BYTES = 1900
MAX_LINE_BYTES = 16 * 1024
MAX_SEQUENCE = 69_999_999
_READ_BYTES = 4096
_FLUSH_SECONDS = 0.25
# Bounded backoff (~15s total across 5 retries) before degrading to local-only
# drain so transient WS blips never abort an ongoing pip/uv installation.
_SEND_RETRY_DELAYS: tuple[float, ...] = (0.5, 1.0, 2.0, 4.0, 7.5)
_REDACTED = "[REDACTED]"
_LONG_LINE = "[output line exceeded 16384 bytes; truncated]"
_URL = re.compile(r"(?i)\b(?:[a-z][a-z0-9+.-]{1,20}://|https?%3a%2f%2f|file:(?=[/\\]))[^\s<>\"']+")
# Quoted absolute paths may contain whitespace. Generic unquoted path redaction
# includes POSIX, Windows drives/UNC, and home/traversal paths.
_QUOTED_PATH = re.compile(r'''(["'])(?:[A-Za-z]:[/\\]|[/\\]|~[/\\]|\.\.[/\\])[^\r\n]*?\1''')
_PATH = re.compile(r'''(?<![A-Za-z0-9_])(?:[A-Za-z]:[/\\]|\\\\|/|~[/\\]|\.\.[/\\])[^\s<>"']+''')
_SECRET_KEY = re.compile(r"(?i)(?<![A-Za-z0-9])(?:authorization|proxy-authorization|(?:set-)?cookie|password|passwd|token|access[_-]?key(?:[_-]?id)?|secret(?:[_-]?key)?|api[_-]?key|client[_-]?secret|signature|credential|x-amz-[a-z0-9-]+|x-goog-[a-z0-9-]+)\s*[:=]\s*")
_AUTH = re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_QUERY_SECRET = re.compile(r"(?i)\b(?:token|secret|password|signature|credential|x-amz-signature)%3d[^\s]+")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----")
_WHEEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,190}\.whl\Z")


def _plain(text: str, initial: str = "text") -> tuple[str, str]:
    """Strip visible terminal controls, retaining state across lines/chunks."""
    out: list[str] = []
    state = initial
    for ch in text:
        if state == "text":
            if ch == "\x1b":
                state = "escape"
            elif ch == "\x9b":
                state = "csi"
            elif ch in ("\x9d", "\x90", "\x9e", "\x9f"):
                state = "string"
            elif ch == "\t" or ch in ("\u2028", "\u2029"):
                out.append(" ")
            elif not unicodedata.category(ch).startswith("C"):
                out.append(ch)
        elif state == "escape":
            state = "csi" if ch == "[" else "string" if ch in "]P^_X" else "text"
        elif state == "csi":
            if 0x40 <= ord(ch) <= 0x7E:
                state = "text"
        elif state == "string":
            if ch in ("\x07", "\x9c"):
                state = "text"
            elif ch == "\x1b":
                state = "string_escape"
        elif state == "string_escape":
            state = "text" if ch in ("\\", "\x07", "\x9c") else "string_escape" if ch == "\x1b" else "string"
    return "".join(out), state


class LineRedactor:
    """Line-level redaction: no partial raw lines leave the Node."""
    def __init__(self, *, secret_values: Sequence[str] = (), wheel_names: Sequence[str] = (), private_paths: Sequence[str] = ()) -> None:
        self._secrets = tuple(sorted({v for v in secret_values if 4 <= len(v) <= 16384}, key=len, reverse=True))
        self._wheels = frozenset(name for name in wheel_names if _WHEEL_NAME.fullmatch(name))
        self._private_paths = tuple(sorted({p for p in private_paths if len(p) > 1}, key=len, reverse=True))
        self._pem = False
        self._terminal = "text"
        self._continuation = False

    def redact(self, raw: bytes) -> str:
        # Decode after complete line assembly, so multibyte UTF-8 and escaped
        # credentials cannot bypass matching at arbitrary pipe chunk borders.
        text, self._terminal = _plain(raw.decode("utf-8", errors="replace"), self._terminal)
        if self._pem:
            self._pem = _PEM_END.search(text) is None
            return _REDACTED
        if _PEM_BEGIN.search(text):
            self._pem = _PEM_END.search(text) is None
            return _REDACTED
        if self._continuation and text.startswith(" "):
            return _REDACTED
        self._continuation = False
        for value in self._secrets:
            text = text.replace(value, _REDACTED)
        match = _SECRET_KEY.search(text)
        if match:
            # Header/value can contain whitespace, folded continuations or a
            # list. Redact the entire value, not just the first word.
            self._continuation = True
            text = text[:match.end()] + _REDACTED
        text = _AUTH.sub(_REDACTED, text)
        text = _QUERY_SECRET.sub(_REDACTED, text)
        text = _URL.sub("[REDACTED_URL]", text)
        def path(match: re.Match[str]) -> str:
            value = match.group(0).strip("\"'")
            name = re.split(r"[/\\]", value)[-1].rstrip(",:;)")
            return "[WHEELHOUSE] " + name if name in self._wheels else "[REDACTED_PATH]"
        text = _QUOTED_PATH.sub(path, text)
        for private in self._private_paths:
            # Exact known roots may contain spaces. Redact root and path suffix
            # together, keeping only an independently verified wheel basename.
            text = re.sub(re.escape(private) + r"(?:[/\\][^\s<>\"']+)?", path, text)
        text = _PATH.sub(path, text)
        return text


class BoundedLines:
    def __init__(self, redactor: LineRedactor):
        self._redactor = redactor
        self._pending = bytearray()
        self._oversize = False
        self._last_cr = False
        self._oversize_suffix = ""

    def _observe_oversize(self, part: bytes) -> None:
        # Keep only a small rolling tail plus current read so PEM boundaries
        # spanning arbitrary pipe chunks still update multiline redaction.
        clean, self._redactor._terminal = _plain(part.decode("utf-8", errors="replace"), self._redactor._terminal)
        text = self._oversize_suffix + clean
        matches = [(match.start(), True) for match in _PEM_BEGIN.finditer(text)]
        matches.extend((match.start(), False) for match in _PEM_END.finditer(text))
        if matches:
            self._redactor._pem = max(matches)[1]
        if _SECRET_KEY.search(text):
            self._redactor._continuation = True
        self._oversize_suffix = text[-512:]

    def _end(self) -> str:
        output = _LONG_LINE if self._oversize else self._redactor.redact(bytes(self._pending))
        self._pending.clear()
        self._oversize = False
        self._oversize_suffix = ""
        return output

    def feed(self, chunk: bytes) -> list[str]:
        result: list[str] = []
        for part in re.split(b"([\\r\\n])", chunk):
            if not part:
                continue
            if part in (b"\r", b"\n"):
                previous_cr, self._last_cr = self._last_cr, part == b"\r"
                if part == b"\n" and previous_cr:
                    continue
                result.append(self._end())
            else:
                self._last_cr = False
                if not self._oversize:
                    if len(self._pending) + len(part) > MAX_LINE_BYTES:
                        # Detect multiline secret boundaries before discarding
                        # text; the next line must remain protected.
                        self._observe_oversize(bytes(self._pending))
                        self._pending.clear()
                        self._oversize = True
                        self._observe_oversize(part)
                    else:
                        self._pending.extend(part)
                else:
                    self._observe_oversize(part)
        return result

    def finish(self) -> list[str]:
        return [self._end()] if self._pending or self._oversize else []


def framed_lines(installer: str, line: str) -> Sequence[bytes]:
    """Keep normal lines intact. Long safe lines are continued without loss."""
    prefix = f"[{installer}] ".encode("ascii")
    continuation = prefix + b"... "
    result: list[bytes] = []
    pending = bytearray(prefix)
    credential = _SECRET_KEY.search(line)
    protected = credential.start() if credential else None
    for index, char in enumerate(line):
        if protected == index and len(pending) > len(prefix):
            rest = line[index:].encode("utf-8")
            if len(pending) + len(rest) + 1 > MAX_EVENT_BYTES:
                result.append(bytes(pending) + b"\n")
                pending = bytearray(continuation)
        data = char.encode("utf-8")
        if len(pending) + len(data) + 1 > MAX_EVENT_BYTES:
            result.append(bytes(pending) + b"\n")
            pending = bytearray(continuation)
        pending.extend(data)
    result.append(bytes(pending) + b"\n")
    return result


async def stream_installer(process, *, installer: str, action: str, context: Mapping[str, object],
                           send: Callable[[dict[str, object]], Awaitable[None]],
                           secret_values: Sequence[str], wheel_names: Sequence[str], private_paths: Sequence[str] = (),
                           timeout_seconds: int, terminate: Callable[..., Awaitable[None]]) -> dict[str, object]:
    """Single ordered sender, bounded queue, explicit failure rather than silent loss."""
    if installer not in {"pip", "uv"}:
        raise ValueError("installer output mode requires verified package installer")
    queue: asyncio.Queue[tuple[str, bytes | None]] = asyncio.Queue(maxsize=32)
    tail = bytearray()
    sequence = 0
    output_truncated = False
    async def reader_task(stream: str, reader) -> None:
        redactor = BoundedLines(LineRedactor(secret_values=secret_values, wheel_names=wheel_names, private_paths=private_paths))
        async def publish(line: str):
            for framed in framed_lines(installer, line):
                await queue.put((stream, framed))
        if reader is not None:
            while data := await reader.read(_READ_BYTES):
                for line in redactor.feed(data):
                    await publish(line)
            for line in redactor.finish():
                await publish(line)
        await queue.put((stream, None))

    async def emit(stream: str, data: bytes):
        nonlocal sequence, output_truncated
        if stream == "stderr":
            tail.extend(data)
            del tail[:-4096]
        if output_truncated:
            return
        if sequence > MAX_SEQUENCE:
            output_truncated = True
            logging.getLogger(__name__).warning(
                "installer output exceeded bounded sequence range; degrading to local drain installer=%s",
                installer,
            )
            return
        payload = dict(context)
        payload.update(installer=installer, stream=stream, seq=sequence,
                       bytes_b64=base64.b64encode(data).decode("ascii"))
        # Retry the identical event/seq on transport failure, so persistence is
        # idempotent. When retries are exhausted, degrade non-fatally and keep
        # draining pipes so pip/uv installation is never aborted by a WS blip.
        max_attempts = len(_SEND_RETRY_DELAYS) + 1
        for attempt in range(max_attempts):
            try:
                await asyncio.wait_for(send({"action": action, "data": payload}), timeout=10)
                sequence += 1
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if attempt >= len(_SEND_RETRY_DELAYS):
                    output_truncated = True
                    logging.getLogger(__name__).warning(
                        "installer output delivery failed after %d attempts (%s); "
                        "continuing %s process with output_truncated=True",
                        max_attempts,
                        type(exc).__name__,
                        installer,
                    )
                    return
                await asyncio.sleep(_SEND_RETRY_DELAYS[attempt])

    async def sender() -> None:
        finished = 0
        stream = ""
        batch = bytearray()
        loop = asyncio.get_running_loop()
        deadline = 0.0
        async def flush():
            if batch:
                await emit(stream, bytes(batch))
                batch.clear()
        while finished < 2:
            try:
                if batch and loop.time() >= deadline:
                    await flush()
                item = await asyncio.wait_for(queue.get(), max(0.001, deadline - loop.time())) if batch else await queue.get()
            except asyncio.TimeoutError:
                await flush()
                continue
            source, data = item
            if data is None:
                finished += 1
                continue
            if batch and (source != stream or len(batch) + len(data) > MAX_EVENT_BYTES):
                await flush()
            stream = source
            if not batch:
                deadline = loop.time() + _FLUSH_SECONDS
            batch.extend(data)
        await flush()

    tasks = [asyncio.create_task(reader_task("stdout", process.stdout)),
             asyncio.create_task(reader_task("stderr", process.stderr)),
             asyncio.create_task(sender()), asyncio.create_task(process.wait())]
    lifetime = asyncio.gather(*tasks)
    timed_out = False

    async def cancel_tasks() -> None:
        # gather.done() after a child exception does not cancel siblings; the
        # bounded queue could otherwise retain reader tasks indefinitely.
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(lifetime, return_exceptions=True)

    async def discard(reader) -> None:
        if reader is not None:
            while await reader.read(_READ_BYTES):
                pass

    async def abort_process() -> None:
        # Drain pipe buffers concurrently with termination: a cancelled reader
        # may have left an asyncio transport paused with the child blocked.
        drains = [asyncio.create_task(discard(process.stdout)),
                  asyncio.create_task(discard(process.stderr))]
        try:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.gather(terminate(process), *drains), timeout=10)
        finally:
            for drain in drains:
                if not drain.done():
                    drain.cancel()
            await asyncio.gather(*drains, return_exceptions=True)

    try:
        try:
            await asyncio.wait_for(asyncio.shield(lifetime), timeout=timeout_seconds)
        except asyncio.TimeoutError:
            timed_out = True
            await terminate(process)
            await asyncio.wait_for(asyncio.shield(lifetime), timeout=30)
    except BaseException:
        await cancel_tasks()
        await abort_process()
        raise
    finally:
        await cancel_tasks()
    return {"pid": process.pid, "exit_code": process.returncode, "timed_out": timed_out,
            "stderr_tail": tail.decode("utf-8", errors="replace"),
            "output_truncated": output_truncated}
