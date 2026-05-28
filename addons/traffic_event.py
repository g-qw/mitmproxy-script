from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class TrafficEvent:
    timestamp: str
    event_type: str
    protocol: str
    flow_id: str
    client_addr: str
    url: str | None = None
    method: str | None = None
    status_code: int | None = None
    direction: str | None = None
    message_type: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body_text: str | None = None
    body_size: int | None = None
    is_binary: bool = False
    extra: dict[str, Any] = field(default_factory=dict)
