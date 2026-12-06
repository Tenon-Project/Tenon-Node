"""Wire-protocol envelope dataclasses for inbound/outbound WebSocket messages."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class InboundEnvelope:
    """Parsed inbound WebSocket message from the Panel."""
    action: str
    data: dict[str, Any] = field(default_factory=dict)
    sign: dict[str, str] | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_raw(cls, raw: dict[str, Any]) -> InboundEnvelope:
        action = str(raw.get("action") or "")
        data = raw.get("data")
        if not isinstance(data, dict):
            data = {}
        sign = raw.get("_sign")
        if not isinstance(sign, dict):
            sign = None
        return cls(action=action, data=data, sign=sign, raw=raw)


@dataclass(frozen=True)
class OutboundEnvelope:
    """Outbound WebSocket message to the Panel."""
    action: str
    data: dict[str, Any] = field(default_factory=dict)
    sign: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        msg: dict[str, Any] = {"action": self.action, "data": self.data}
        if self.sign:
            msg["_sign"] = self.sign
        return msg
