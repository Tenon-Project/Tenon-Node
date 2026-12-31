"""训练日志批量传输编解码（transport.md：低等级 Zstandard，小批次自动跳过）。

约束：
- 首版最多 8 帧，单帧 <= 8192 字节，总解压正文 <= 65536 字节。
- 正文不足 4096 字节或压缩后节省不足 10% 时自动使用 ``codec="none"``。
- 解压端严格校验帧数、长度之和、声明大小，拒绝截断、尾随数据与超限炸弹。
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Sequence

MAX_BATCH_FRAMES = 8
MAX_FRAME_BYTES = 8192
MAX_BATCH_RAW_BYTES = 65536
ZSTD_MIN_BYTES = 4096
ZSTD_MIN_SAVING_RATIO = 0.10


@dataclass(frozen=True)
class EncodedOutputBatch:
    """编码后的单执行有序批量载荷。"""

    codec: str  # "none" | "zstd"
    raw_len: int
    encoded_len: int
    frame_lengths: tuple[int, ...]
    payload_b64: str


def encode_output_batch(frames: Sequence[bytes]) -> EncodedOutputBatch:
    """将单执行内有序帧连接并按阈值执行 Zstandard level-1 压缩。"""
    if not frames or len(frames) > MAX_BATCH_FRAMES:
        raise ValueError(f"batch frame count must be in [1, {MAX_BATCH_FRAMES}]")
    lengths: list[int] = []
    buf = bytearray()
    for frame in frames:
        if not isinstance(frame, (bytes, bytearray, memoryview)):
            raise TypeError("frame must be bytes-like")
        b = bytes(frame)
        if len(b) > MAX_FRAME_BYTES:
            raise ValueError(f"frame exceeds {MAX_FRAME_BYTES} bytes")
        lengths.append(len(b))
        buf.extend(b)
    raw = bytes(buf)
    if len(raw) > MAX_BATCH_RAW_BYTES:
        raise ValueError(f"batch raw payload exceeds {MAX_BATCH_RAW_BYTES} bytes")

    codec = "none"
    encoded = raw
    if len(raw) >= ZSTD_MIN_BYTES:
        try:
            import zstandard

            compressed = zstandard.ZstdCompressor(level=1).compress(raw)
            if len(compressed) <= int(len(raw) * (1.0 - ZSTD_MIN_SAVING_RATIO)):
                codec = "zstd"
                encoded = compressed
        except ImportError:
            codec = "none"
            encoded = raw

    return EncodedOutputBatch(
        codec=codec,
        raw_len=len(raw),
        encoded_len=len(encoded),
        frame_lengths=tuple(lengths),
        payload_b64=base64.b64encode(encoded).decode("ascii"),
    )


def decode_output_batch(batch: EncodedOutputBatch | dict) -> list[bytes]:
    """严格有界解码并切回原始逐帧字节列表。"""
    if isinstance(batch, dict):
        codec = str(batch.get("codec", ""))
        raw_len = int(batch.get("raw_len", -1))
        encoded_len = int(batch.get("encoded_len", -1))
        frame_lengths = tuple(int(x) for x in (batch.get("frame_lengths") or ()))
        payload_b64 = str(batch.get("payload_b64", ""))
    else:
        codec = batch.codec
        raw_len = batch.raw_len
        encoded_len = batch.encoded_len
        frame_lengths = batch.frame_lengths
        payload_b64 = batch.payload_b64

    if codec not in {"none", "zstd"}:
        raise ValueError(f"unsupported codec: {codec}")
    if not frame_lengths or len(frame_lengths) > MAX_BATCH_FRAMES:
        raise ValueError("invalid frame_lengths count")
    if any(n < 0 or n > MAX_FRAME_BYTES for n in frame_lengths):
        raise ValueError("frame length out of bounds")
    if raw_len < 0 or raw_len > MAX_BATCH_RAW_BYTES or sum(frame_lengths) != raw_len:
        raise ValueError("raw_len does not match sum(frame_lengths)")

    encoded = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    if len(encoded) != encoded_len:
        raise ValueError("encoded_len mismatch")

    if codec == "none":
        raw = encoded
    else:
        import zstandard

        decompressor = zstandard.ZstdDecompressor()
        raw = decompressor.decompress(encoded, max_output_size=max(raw_len, 1))
        # 验证无尾随多余数据
        if len(raw) != raw_len:
            raise ValueError("decompressed length mismatch")

    if len(raw) != raw_len:
        raise ValueError("raw length mismatch")

    frames: list[bytes] = []
    pos = 0
    for flen in frame_lengths:
        frames.append(raw[pos : pos + flen])
        pos += flen
    return frames
