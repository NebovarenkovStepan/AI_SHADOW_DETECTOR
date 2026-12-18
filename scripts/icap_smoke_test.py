from __future__ import annotations

import argparse
import socket
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Send a synthetic REQMOD request to ICAP")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1344)
    parser.add_argument("--client-ip", default="192.0.2.10")
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()
    body = b'{"prompt":"synthetic docker smoke test"}'
    http = (
        b"POST https://chat.deepseek.com/api/chat HTTP/1.1\r\n"
        b"Host: chat.deepseek.com\r\n"
        b"Content-Type: application/json\r\n\r\n"
    )
    request = (
        b"REQMOD icap://127.0.0.1:1344/reqmod ICAP/1.0\r\n"
        b"Host: 127.0.0.1\r\n"
        + f"X-Client-IP: {args.client_ip}\r\n".encode("ascii")
        + f"Encapsulated: req-hdr=0, req-body={len(http)}\r\n\r\n".encode("ascii")
        + http
        + f"{len(body):X}\r\n".encode("ascii")
        + body
        + b"\r\n0; ieof\r\n\r\n"
    )
    try:
        with socket.create_connection((args.host, args.port), timeout=args.timeout) as connection:
            connection.sendall(request)
            response = connection.recv(4096)
    except OSError as exc:
        print(f"ICAP smoke test failed: {exc}", file=sys.stderr)
        return 1
    if not response.startswith(b"ICAP/1.0 204 No Content\r\n"):
        print(response.decode("iso-8859-1", errors="replace"), file=sys.stderr)
        return 1
    print(response.decode("iso-8859-1", errors="replace").strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
