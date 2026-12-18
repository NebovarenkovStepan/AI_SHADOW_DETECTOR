from __future__ import annotations

from dataclasses import dataclass
import re
import socketserver
import threading
import uuid


ISTAG = '"ai-traffic-control-1"'
HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


class ProtocolError(ValueError):
    pass


def _readline(stream, maximum: int) -> bytes:
    line = stream.readline(maximum + 1)
    if not line:
        raise EOFError
    if len(line) > maximum or not line.endswith(b"\r\n"):
        raise ProtocolError("invalid_or_oversized_line")
    return line


def _read_exact(stream, size: int) -> bytes:
    data = stream.read(size)
    if data is None or len(data) != size:
        raise ProtocolError("truncated_encapsulated_data")
    return data


def _headers(stream, maximum: int) -> tuple[str, dict[str, str]]:
    total = 0
    first = _readline(stream, maximum)
    total += len(first)
    try:
        start = first[:-2].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProtocolError("non_ascii_start_line") from exc
    headers: dict[str, str] = {}
    while True:
        line = _readline(stream, maximum)
        total += len(line)
        if total > maximum:
            raise ProtocolError("header_limit_exceeded")
        if line == b"\r\n":
            return start, headers
        if line[:1] in b" \t":
            raise ProtocolError("obsolete_header_folding")
        try:
            text = line[:-2].decode("iso-8859-1")
            name, value = text.split(":", 1)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProtocolError("malformed_header") from exc
        lower = name.lower()
        if not HEADER_NAME.fullmatch(name) or lower in headers:
            raise ProtocolError("invalid_or_duplicate_header")
        headers[lower] = value.strip()


def _encapsulated(value: str) -> dict[str, int]:
    result: dict[str, int] = {}
    for item in value.split(","):
        try:
            name, raw = item.strip().split("=", 1)
            offset = int(raw)
        except ValueError as exc:
            raise ProtocolError("invalid_encapsulated_header") from exc
        if name not in {"req-hdr", "req-body", "null-body"} or offset < 0 or name in result:
            raise ProtocolError("unsupported_encapsulated_section")
        result[name] = offset
    if result.get("req-hdr") != 0:
        raise ProtocolError("req_hdr_must_start_at_zero")
    if ("req-body" in result) == ("null-body" in result):
        raise ProtocolError("exactly_one_body_section_required")
    return result


def _parse_http(data: bytes, body: bytes) -> dict:
    if not data.endswith(b"\r\n\r\n"):
        raise ProtocolError("invalid_http_header_boundary")
    lines = data[:-4].split(b"\r\n")
    try:
        method, target, version = lines[0].decode("ascii").split(" ", 2)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProtocolError("invalid_http_request_line") from exc
    if version not in {"HTTP/1.0", "HTTP/1.1"} or not method.isalpha():
        raise ProtocolError("unsupported_http_request_line")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if line[:1] in b" \t":
            raise ProtocolError("obsolete_http_header_folding")
        try:
            name, value = line.decode("iso-8859-1").split(":", 1)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProtocolError("malformed_http_header") from exc
        lower = name.lower()
        if not HEADER_NAME.fullmatch(name) or lower in headers:
            raise ProtocolError("invalid_or_duplicate_http_header")
        if lower not in {"authorization", "proxy-authorization", "cookie", "set-cookie"}:
            headers[lower] = value.strip()
    return {"method": method.upper(), "target": target, "version": version, "headers": headers, "body": body}


def _chunks(stream, maximum: int) -> tuple[bytes, bool]:
    result = bytearray()
    ieof = False
    while True:
        line = _readline(stream, 4096)[:-2]
        pieces = line.split(b";", 1)
        try:
            size = int(pieces[0], 16)
        except ValueError as exc:
            raise ProtocolError("invalid_chunk_size") from exc
        if pieces[1:] and b"ieof" in pieces[1].lower().split(b";"):
            ieof = True
        if size == 0:
            while _readline(stream, 8192) != b"\r\n":
                pass
            return bytes(result), ieof
        if len(result) + size > maximum:
            raise ProtocolError("request_body_limit_exceeded")
        result.extend(_read_exact(stream, size))
        if _read_exact(stream, 2) != b"\r\n":
            raise ProtocolError("invalid_chunk_terminator")


def _write(stream, payload: bytes) -> None:
    stream.write(payload)
    stream.flush()


def response_options(preview: int, max_connections: int) -> bytes:
    return (
        "ICAP/1.0 200 OK\r\n"
        f"ISTag: {ISTAG}\r\n"
        "Methods: REQMOD\r\n"
        "Service: AI Traffic Control request analyzer\r\n"
        "Options-TTL: 3600\r\n"
        f"Preview: {preview}\r\n"
        f"Max-Connections: {max_connections}\r\n"
        "Allow: 204\r\n"
        "Encapsulated: null-body=0\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")


def response_allow(event_id: str) -> bytes:
    return (
        "ICAP/1.0 204 No Content\r\n"
        f"ISTag: {ISTAG}\r\n"
        f"X-AI-Event-ID: {event_id}\r\n"
        "Encapsulated: null-body=0\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")


def response_error(code: int, message: str) -> bytes:
    reason = {400: "Bad Request", 405: "Method Not Allowed", 500: "Server Error"}.get(code, "Error")
    safe = "".join(c for c in message if c.isalnum() or c in "_- ")[:120]
    return (
        f"ICAP/1.0 {code} {reason}\r\nISTag: {ISTAG}\r\n"
        f"X-Error: {safe}\r\nEncapsulated: null-body=0\r\nConnection: close\r\n\r\n"
    ).encode("ascii")


class IcapHandler(socketserver.StreamRequestHandler):
    def handle(self):
        acquired = self.server.connection_slots.acquire(blocking=False)
        if not acquired:
            self.server.health.add("errors")
            _write(self.wfile, response_allow(str(uuid.uuid4())))
            return
        try:
            self.connection.settimeout(self.server.config["server"]["socket_timeout_seconds"])
            self._handle_one()
        except (ProtocolError, EOFError) as exc:
            self.server.health.add("errors")
            print(f"ICAP request skipped: {exc}", flush=True)
            _write(self.wfile, response_allow(str(uuid.uuid4())))
        except Exception as exc:
            self.server.health.add("errors")
            print(f"ICAP internal error: {type(exc).__name__}", flush=True)
            _write(self.wfile, response_allow(str(uuid.uuid4())))
        finally:
            self.server.connection_slots.release()

    def _handle_one(self):
        limit = self.server.config["server"]["max_header_bytes"]
        start, headers = _headers(self.rfile, limit)
        parts = start.split(" ")
        if len(parts) != 3 or parts[2] != "ICAP/1.0":
            raise ProtocolError("invalid_icap_request_line")
        method = parts[0]
        if method == "OPTIONS":
            _write(self.wfile, response_options(
                self.server.config["server"]["preview_bytes"],
                self.server.config["server"]["max_connections"]))
            return
        if method != "REQMOD":
            _write(self.wfile, response_error(405, "reqmod_only"))
            return
        sections = _encapsulated(headers.get("encapsulated", ""))
        body_offset = sections.get("req-body", sections.get("null-body"))
        if body_offset is None or body_offset > limit:
            raise ProtocolError("invalid_request_header_offset")
        http_header = _read_exact(self.rfile, body_offset)
        body = b""
        if "req-body" in sections:
            body, ieof = _chunks(self.rfile, self.server.config["server"]["max_body_bytes"])
            if "preview" in headers and not ieof:
                _write(self.wfile, b"ICAP/1.0 100 Continue\r\n\r\n")
                remainder, _ = _chunks(
                    self.rfile, self.server.config["server"]["max_body_bytes"] - len(body))
                body += remainder
        request = _parse_http(http_header, body)
        _decision, events, _reason = self.server.analyzer.analyze(request, headers)
        event_id = events[0]["event_id"]
        _write(self.wfile, response_allow(event_id))


class IcapServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, config, analyzer, health):
        self.config = config
        self.analyzer = analyzer
        self.health = health
        self.connection_slots = threading.BoundedSemaphore(config["server"]["max_connections"])
        super().__init__(address, IcapHandler)
