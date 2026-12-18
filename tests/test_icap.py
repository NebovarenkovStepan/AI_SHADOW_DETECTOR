from __future__ import annotations

import socket
from pathlib import Path
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from analyzer import Analyzer
from config import load_config
from health import Health
from icap import IcapServer
from writer import JsonlWriter


class IcapTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        config = load_config(ROOT / "config.example.yaml")
        output = Path(self.temporary.name)
        config["logging"]["path"] = str(output / "events.jsonl")
        config["logging"]["health_path"] = str(output / "health.json")
        writer = JsonlWriter(config["logging"]["path"], 10_000_000, 1)
        health = Health(config["logging"]["health_path"])
        analyzer = Analyzer(config, writer, health)
        self.server = IcapServer(("127.0.0.1", 0), config, analyzer, health)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def connect(self):
        return socket.create_connection(self.server.server_address, timeout=2)

    def test_options_advertises_preview_and_204(self):
        with self.connect() as client:
            client.sendall(b"OPTIONS icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            response = client.recv(8192)
        self.assertIn(b"ICAP/1.0 200 OK", response)
        self.assertIn(b"Preview: 4096", response)
        self.assertIn(b"Allow: 204", response)

    def test_reqmod_returns_204_not_block(self):
        body = b'{"prompt":"integration"}'
        http = (
            b"POST https://chat.deepseek.com/api/chat HTTP/1.1\r\n"
            b"Host: chat.deepseek.com\r\nContent-Type: application/json\r\n\r\n")
        icap = (
            b"REQMOD icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: 127.0.0.1\r\n"
            b"X-Client-IP: 192.0.2.20\r\n"
            + f"Encapsulated: req-hdr=0, req-body={len(http)}\r\n\r\n".encode()
            + http + f"{len(body):X}\r\n".encode() + body + b"\r\n0; ieof\r\n\r\n")
        with self.connect() as client:
            client.sendall(icap)
            response = client.recv(8192)
        self.assertIn(b"ICAP/1.0 204 No Content", response)
        self.assertIn(b"X-AI-Event-ID:", response)
        self.assertNotIn(b"403", response)

    def test_preview_continue_then_204(self):
        body = b'{"prompt":"preview integration"}'
        split = 8
        http = (
            b"POST https://chat.deepseek.com/api/chat HTTP/1.1\r\n"
            b"Host: chat.deepseek.com\r\nContent-Type: application/json\r\n\r\n")
        initial = (
            b"REQMOD icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: 127.0.0.1\r\n"
            + f"Preview: {split}\r\nEncapsulated: req-hdr=0, req-body={len(http)}\r\n\r\n".encode()
            + http + f"{split:X}\r\n".encode() + body[:split] + b"\r\n0\r\n\r\n")
        remainder = body[split:]
        with self.connect() as client:
            client.sendall(initial)
            interim = client.recv(1024)
            self.assertIn(b"100 Continue", interim)
            client.sendall(f"{len(remainder):X}\r\n".encode() + remainder + b"\r\n0; ieof\r\n\r\n")
            response = client.recv(8192)
        self.assertIn(b"204 No Content", response)

    def test_protocol_error_fails_open(self):
        malformed = (
            b"REQMOD icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: 127.0.0.1\r\n"
            b"Encapsulated: req-hdr=3, null-body=3\r\n\r\nBAD")
        with self.connect() as client:
            client.sendall(malformed)
            response = client.recv(8192)
        self.assertIn(b"ICAP/1.0 204 No Content", response)
        self.assertNotIn(b"403", response)
        self.assertNotIn(b"500", response)


if __name__ == "__main__":
    unittest.main()
