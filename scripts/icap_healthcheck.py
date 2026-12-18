from __future__ import annotations

import argparse
import socket
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the local ICAP OPTIONS response")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1344)
    parser.add_argument("--timeout", type=float, default=3.0)
    args = parser.parse_args()
    request = (
        f"OPTIONS icap://{args.host}:{args.port}/reqmod ICAP/1.0\r\n"
        f"Host: {args.host}\r\n\r\n"
    ).encode("ascii")
    try:
        with socket.create_connection((args.host, args.port), timeout=args.timeout) as connection:
            connection.sendall(request)
            response = connection.recv(4096)
    except OSError as exc:
        print(f"ICAP healthcheck failed: {exc}", file=sys.stderr)
        return 1
    if not response.startswith(b"ICAP/1.0 200 OK\r\n") or b"Allow: 204\r\n" not in response:
        print("ICAP healthcheck received an unexpected response", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
