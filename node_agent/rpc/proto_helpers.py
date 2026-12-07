"""Protobuf 通用转换与 JsonFallback / Struct / Ack 辅助函数。"""
from __future__ import annotations

import json
from typing import Any

from google.protobuf import json_format, struct_pb2

from node_agent.gen.tenon_proto.tenon.common.v1.common_pb2 import (
    Ack,
    JsonFallback,
    KeyValue,
)


def json_fallback_from_obj(value: Any) -> JsonFallback:
    """将任意 JSON-safe Python 对象编码为 ``JsonFallback``（同时填充 ``json_bytes`` 与字典 ``data``）。"""
    if value is None:
        return JsonFallback()
    raw_json = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    fb = JsonFallback(json_bytes=raw_json.encode("utf-8"))
    try:
        clean = json.loads(raw_json)
    except Exception:
        clean = None
    if isinstance(clean, dict):
        try:
            fb.data.update(clean)
        except Exception:
            pass
    return fb


def json_fallback_to_obj(fallback: JsonFallback | None, default: Any = None) -> Any:
    """从 ``JsonFallback`` 解码 Python 对象（优先读取 ``json_bytes``，其次 ``data`` Struct）。"""
    if fallback is None:
        return {} if default is None else default
    if fallback.json_bytes:
        try:
            return json.loads(fallback.json_bytes.decode("utf-8"))
        except Exception:
            pass
    if fallback.HasField("data") and len(fallback.data.fields) > 0:
        return json_format.MessageToDict(fallback.data, preserving_proto_field_name=True)
    return {} if default is None else default


def struct_from_dict(data: dict[str, Any] | None) -> struct_pb2.Struct:
    """将字典安全转换为 ``google.protobuf.Struct``。"""
    struct = struct_pb2.Struct()
    if data:
        struct.update(data)
    return struct


def struct_to_dict(struct: struct_pb2.Struct | None) -> dict[str, Any]:
    """将 ``google.protobuf.Struct`` 转换为 Python dict。"""
    if struct is None:
        return {}
    return json_format.MessageToDict(struct, preserving_proto_field_name=True)


def kv_list_to_dict(items: Any) -> dict[str, str]:
    """将 ``repeated KeyValue`` 转换为 ``dict[str, str]``。"""
    out: dict[str, str] = {}
    if not items:
        return out
    for item in items:
        key = item.key
        if key:
            out[str(key)] = str(item.value)
    return out


def dict_to_kv_list(data: dict[str, str] | None) -> list[KeyValue]:
    if not data:
        return []
    return [KeyValue(key=str(k), value=str(v)) for k, v in data.items()]


def ack_ok(message: str = "ok", code: str = "OK") -> Ack:
    return Ack(ok=True, code=code, message=message)


def ack_fail(message: str, code: str = "ERROR") -> Ack:
    return Ack(ok=False, code=code, message=message)
