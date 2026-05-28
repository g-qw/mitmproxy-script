import logging
import sqlite3
import sys
import types
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ADDONS_DIR = ROOT / "addons"

if str(ADDONS_DIR) not in sys.path:
    sys.path.insert(0, str(ADDONS_DIR))

mitmproxy_module = types.ModuleType("mitmproxy")
http_module = types.ModuleType("mitmproxy.http")
http_module.HTTPFlow = object
mitmproxy_module.http = http_module
sys.modules.setdefault("mitmproxy", mitmproxy_module)
sys.modules.setdefault("mitmproxy.http", http_module)

from logger import TrafficLogger  # noqa: E402
from traffic_event import TrafficEvent  # noqa: E402
from traffic_sinks import ConsoleLogSink, SqliteSink  # noqa: E402


def test_http_body_is_not_truncated_before_persistence() -> None:
    traffic_logger = TrafficLogger.__new__(TrafficLogger)
    long_text = "x" * 600

    body_text, body_size, is_binary = traffic_logger._extract_http_body(
        long_text.encode("utf-8"), "application/json"
    )

    assert body_text == long_text
    assert body_size == 600
    assert is_binary is False


def test_ws_message_is_not_truncated_before_persistence() -> None:
    traffic_logger = TrafficLogger.__new__(TrafficLogger)
    long_text = "y" * 700

    class Message:
        is_text = True
        content = long_text

    message_type, body_text, body_size, is_binary = traffic_logger._extract_ws_message(
        Message()
    )

    assert message_type == "text"
    assert body_text == long_text
    assert body_size == 700
    assert is_binary is False


def test_console_log_sink_truncates_only_log_output() -> None:
    sink = ConsoleLogSink(logging.getLogger("test-console"))
    long_text = "z" * 600
    event = TrafficEvent(
        timestamp="2026-05-28 00:00:00.000",
        event_type="http_request",
        protocol="http",
        flow_id="flow-1",
        client_addr="127.0.0.1:12345",
        url="https://example.com",
        method="POST",
        body_text=long_text,
    )

    tag, message = sink._format_event(event)

    assert tag == "HTTP REQUEST"
    assert f"body={'z' * 500}..." in message
    assert long_text not in message
    assert event.body_text == long_text


def test_sqlite_sink_persists_full_body_text() -> None:
    db_name = f"test-traffic-{uuid.uuid4().hex}.db"
    sink = SqliteSink(db_name)
    db_path = ADDONS_DIR / db_name
    long_text = "payload-" * 120
    event = TrafficEvent(
        timestamp="2026-05-28 00:00:00.000",
        event_type="http_response",
        protocol="http",
        flow_id="flow-2",
        client_addr="127.0.0.1:23456",
        url="https://example.com/data",
        status_code=200,
        body_text=long_text,
        body_size=len(long_text.encode("utf-8")),
    )

    try:
        sink.write(event)
        conn = sqlite3.connect(db_path)
        try:
            stored = conn.execute(
                "SELECT body_text FROM traffic_events WHERE flow_id = ?",
                ("flow-2",),
            ).fetchone()
        finally:
            conn.close()
    finally:
        sink.close()
        if db_path.exists():
            db_path.unlink()

    assert stored == (long_text,)
