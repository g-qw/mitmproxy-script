import logging
from datetime import datetime

from mitmproxy import http

from traffic_event import TrafficEvent
from traffic_sinks import ConsoleLogSink, PostgresSink

logger = logging.getLogger(__name__)

MAX_TEXT_LEN = 500

# Headers in this set are masked before they are written to logs.
SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
}


# mitmproxy addon that logs HTTP and WebSocket traffic.
class TrafficLogger:
    def __init__(self) -> None:
        self._sinks = [
            ConsoleLogSink(logger),
            PostgresSink(),
        ]
        self._log("INIT", "TrafficLogger addon initialized")

    def done(self) -> None:
        self._log("SHUTDOWN", "TrafficLogger addon shutting down")
        for sink in self._sinks:
            try:
                sink.close()
            except Exception:
                logger.exception("Failed to close traffic sink")

    def _now(self) -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    def _log(self, tag: str, message: str) -> None:
        logger.info("[%s] %s %s", tag, self._now(), message)

    def _emit(self, event: TrafficEvent) -> None:
        for sink in self._sinks:
            try:
                sink.write(event)
            except Exception:
                logger.exception(
                    "Failed to write traffic event: event_type=%s flow_id=%s",
                    event.event_type,
                    event.flow_id,
                )

    def _get_client_addr(self, flow: http.HTTPFlow) -> str:
        client = getattr(flow, "client_conn", None)
        address = getattr(client, "address", None)

        if address and len(address) >= 2:
            return f"{address[0]}:{address[1]}"

        return "unknown"

    def _clip_text(self, text: str, max_len: int = MAX_TEXT_LEN) -> str:
        if len(text) > max_len:
            return text[:max_len] + "..."

        return text

    def _is_text_content_type(self, content_type: str) -> bool:
        if not content_type:
            return False

        value = content_type.lower()
        return (
            value.startswith("text/")
            or "json" in value
            or "xml" in value
            or "javascript" in value
            or "x-www-form-urlencoded" in value
        )

    def _extract_http_body(
        self, content: bytes | None, content_type: str
    ) -> tuple[str, int, bool]:
        if not content:
            return "<empty>", 0, False

        if not self._is_text_content_type(content_type):
            return "<binary data>", len(content), True

        text = content.decode("utf-8", errors="replace")
        return self._clip_text(text), len(content), False

    def _extract_ws_message(self, message) -> tuple[str, str, int, bool]:
        size = len(message.content)
        if message.is_text:
            text = message.content
            if isinstance(text, bytes):
                text = text.decode("utf-8", errors="replace")
            return "text", self._clip_text(text), size, False

        return "binary", "<binary data>", size, True

    def _mask_header_value(self, name: str, value: str) -> str:
        if name.lower() in SENSITIVE_HEADERS:
            return "***"

        return value

    def _extract_masked_headers(self, headers) -> dict[str, str]:
        if not headers:
            return {}

        result: dict[str, str] = {}
        for name, value in headers.items(multi=True):
            result[name] = self._mask_header_value(name, value)

        return result

    def _build_http_request_event(self, flow: http.HTTPFlow) -> TrafficEvent:
        request = flow.request
        content_type = request.headers.get("Content-Type", "")
        body_text, body_size, is_binary = self._extract_http_body(
            request.content, content_type
        )

        return TrafficEvent(
            timestamp=self._now(),
            event_type="http_request",
            protocol="http",
            flow_id=flow.id,
            client_addr=self._get_client_addr(flow),
            url=request.pretty_url,
            method=request.method,
            headers=self._extract_masked_headers(request.headers),
            body_text=body_text,
            body_size=body_size,
            is_binary=is_binary,
        )

    def _build_http_response_event(self, flow: http.HTTPFlow) -> TrafficEvent:
        response = flow.response
        assert response is not None

        content_type = response.headers.get("Content-Type", "")
        body_text, body_size, is_binary = self._extract_http_body(
            response.content, content_type
        )

        return TrafficEvent(
            timestamp=self._now(),
            event_type="http_response",
            protocol="http",
            flow_id=flow.id,
            client_addr=self._get_client_addr(flow),
            url=flow.request.pretty_url,
            status_code=response.status_code,
            headers=self._extract_masked_headers(response.headers),
            body_text=body_text,
            body_size=body_size,
            is_binary=is_binary,
        )

    def _build_ws_start_event(self, flow: http.HTTPFlow) -> TrafficEvent:
        return TrafficEvent(
            timestamp=self._now(),
            event_type="ws_start",
            protocol="websocket",
            flow_id=flow.id,
            client_addr=self._get_client_addr(flow),
            url=flow.request.pretty_url,
        )

    def _build_ws_message_event(self, flow: http.HTTPFlow) -> TrafficEvent:
        message = flow.websocket.messages[-1]
        message_type, body_text, body_size, is_binary = self._extract_ws_message(message)

        return TrafficEvent(
            timestamp=self._now(),
            event_type="ws_message",
            protocol="websocket",
            flow_id=flow.id,
            client_addr=self._get_client_addr(flow),
            url=flow.request.pretty_url,
            direction="client->server" if message.from_client else "server->client",
            message_type=message_type,
            body_text=body_text,
            body_size=body_size,
            is_binary=is_binary,
            extra={
                "injected": message.injected,
                "dropped": message.dropped,
            },
        )

    def _build_ws_end_event(self, flow: http.HTTPFlow) -> TrafficEvent:
        ws = flow.websocket
        assert ws is not None

        return TrafficEvent(
            timestamp=self._now(),
            event_type="ws_end",
            protocol="websocket",
            flow_id=flow.id,
            client_addr=self._get_client_addr(flow),
            url=flow.request.pretty_url,
            extra={
                "message_count": len(ws.messages),
                "closed_by_client": ws.closed_by_client,
                "close_code": ws.close_code,
                "close_reason": ws.close_reason,
            },
        )

    def request(self, flow: http.HTTPFlow) -> None:
        self._emit(self._build_http_request_event(flow))

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.response is None:
            return

        self._emit(self._build_http_response_event(flow))

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        if flow.websocket is None:
            return

        self._emit(self._build_ws_start_event(flow))

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        if flow.websocket is None or not flow.websocket.messages:
            return

        self._emit(self._build_ws_message_event(flow))

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        if flow.websocket is None:
            return

        self._emit(self._build_ws_end_event(flow))


addons = [TrafficLogger()]
