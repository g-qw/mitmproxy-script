from __future__ import annotations

import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Protocol

from traffic_event import TrafficEvent

MAX_LOG_BODY_TEXT_LEN = 500


class EventSink(Protocol):
    def write(self, event: TrafficEvent) -> None:
        ...

    def close(self) -> None:
        ...


class ConsoleLogSink:
    def __init__(self, sink_logger: logging.Logger) -> None:
        self._logger = sink_logger

    def write(self, event: TrafficEvent) -> None:
        tag, message = self._format_event(event)
        self._logger.info("[%s] %s %s", tag, event.timestamp, message)

    def close(self) -> None:
        return None

    def _clip_for_log(self, text: str | None, max_len: int = MAX_LOG_BODY_TEXT_LEN) -> str:
        if text is None:
            return "None"

        if len(text) > max_len:
            return text[:max_len] + "..."

        return text

    def _format_event(self, event: TrafficEvent) -> tuple[str, str]:
        if event.event_type == "http_request":
            return (
                "HTTP REQUEST",
                (
                    f"flow_id={event.flow_id} client={event.client_addr} "
                    f"method={event.method} url={event.url}\n"
                    f"  headers={self._format_selected_headers(event.headers)}\n"
                    f"  body={self._clip_for_log(event.body_text)}"
                ),
            )

        if event.event_type == "http_response":
            return (
                "HTTP RESPONSE",
                (
                    f"flow_id={event.flow_id} client={event.client_addr} "
                    f"status={event.status_code} url={event.url}\n"
                    f"  headers={self._format_selected_headers(event.headers)}\n"
                    f"  body={self._clip_for_log(event.body_text)}"
                ),
            )

        if event.event_type == "ws_start":
            return (
                "WS START",
                f"flow_id={event.flow_id} url={event.url} client={event.client_addr}",
            )

        if event.event_type == "ws_message":
            size_label = (
                f"{event.body_size} bytes" if event.body_size is not None else "unknown"
            )
            return (
                "WS MESSAGE",
                (
                    f"flow_id={event.flow_id} direction={event.direction} "
                    f"type={event.message_type} injected={event.extra.get('injected')} "
                    f"dropped={event.extra.get('dropped')} size={size_label}"
                ),
            )

        if event.event_type == "ws_end":
            return (
                "WS END",
                (
                    f"flow_id={event.flow_id} messages={event.extra.get('message_count')} "
                    f"closed_by_client={event.extra.get('closed_by_client')} "
                    f"close_code={event.extra.get('close_code')} "
                    f"close_reason={event.extra.get('close_reason')!r}"
                ),
            )

        return ("TRAFFIC", f"flow_id={event.flow_id} event_type={event.event_type}")

    def _format_selected_headers(self, headers: dict[str, str]) -> str:
        if not headers:
            return "-"

        items = []
        for name in ("Host", "Content-Type", "Authorization", "Cookie", "Set-Cookie"):
            value = self._lookup_header(headers, name)
            if value is not None:
                items.append(f"{name}={value}")

        if not items:
            return "-"

        return ", ".join(items)

    def _lookup_header(self, headers: dict[str, str], target_name: str) -> str | None:
        target_lower = target_name.lower()
        for name, value in headers.items():
            if name.lower() == target_lower:
                return value

        return None


class SqliteSink:
    def __init__(self, db_path: str = "traffic_logs.db") -> None:
        self._db_path = Path(__file__).with_name(db_path)
        self._conn = sqlite3.connect(self._db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS traffic_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                protocol TEXT NOT NULL,
                flow_id TEXT NOT NULL,
                client_addr TEXT NOT NULL,
                url TEXT,
                method TEXT,
                status_code INTEGER,
                direction TEXT,
                message_type TEXT,
                headers_json TEXT,
                body_text TEXT,
                body_size INTEGER,
                is_binary INTEGER NOT NULL DEFAULT 0,
                extra_json TEXT
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_traffic_events_flow_id ON traffic_events(flow_id)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_traffic_events_event_type ON traffic_events(event_type)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_traffic_events_timestamp ON traffic_events(timestamp)"
        )
        self._conn.commit()

    def write(self, event: TrafficEvent) -> None:
        self._conn.execute(
            """
            INSERT INTO traffic_events (
                timestamp, event_type, protocol, flow_id, client_addr,
                url, method, status_code, direction, message_type,
                headers_json, body_text, body_size, is_binary, extra_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.timestamp,
                event.event_type,
                event.protocol,
                event.flow_id,
                event.client_addr,
                event.url,
                event.method,
                event.status_code,
                event.direction,
                event.message_type,
                json.dumps(event.headers, ensure_ascii=True),
                event.body_text,
                event.body_size,
                1 if event.is_binary else 0,
                json.dumps(event.extra, ensure_ascii=True),
            ),
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()


class PostgresSink:
    def __init__(self) -> None:
        database_url = os.environ.get("DATABASE_URL")
        if not database_url:
            raise RuntimeError("DATABASE_URL is required for PostgresSink")

        import psycopg

        self._conn = psycopg.connect(database_url)
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS traffic_events (
                id BIGSERIAL PRIMARY KEY,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                protocol TEXT NOT NULL,
                flow_id TEXT NOT NULL,
                client_addr TEXT NOT NULL,
                url TEXT,
                method TEXT,
                status_code INTEGER,
                direction TEXT,
                message_type TEXT,
                headers_json TEXT,
                body_text TEXT,
                body_size INTEGER,
                is_binary BOOLEAN NOT NULL DEFAULT FALSE,
                extra_json TEXT
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_traffic_events_flow_id ON traffic_events(flow_id)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_traffic_events_event_type ON traffic_events(event_type)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_traffic_events_timestamp ON traffic_events(timestamp)"
        )
        self._conn.commit()

    def write(self, event: TrafficEvent) -> None:
        self._conn.execute(
            """
            INSERT INTO traffic_events (
                timestamp, event_type, protocol, flow_id, client_addr,
                url, method, status_code, direction, message_type,
                headers_json, body_text, body_size, is_binary, extra_json
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                event.timestamp,
                event.event_type,
                event.protocol,
                event.flow_id,
                event.client_addr,
                event.url,
                event.method,
                event.status_code,
                event.direction,
                event.message_type,
                json.dumps(event.headers, ensure_ascii=True),
                event.body_text,
                event.body_size,
                event.is_binary,
                json.dumps(event.extra, ensure_ascii=True),
            ),
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()
