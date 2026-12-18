from __future__ import annotations

import argparse
from pathlib import Path
import signal
import sys
import threading

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from analyzer import Analyzer
from config import load_config
from health import Health
from icap import IcapServer
from writer import JsonlWriter
from web import create_web_server


def components(config: dict):
    logging = config["logging"]
    writer = JsonlWriter(logging["path"], logging["max_bytes"], logging["backups"])
    health = Health(logging["health_path"])
    return Analyzer(config, writer, health), health


def run(config: dict) -> None:
    analyzer, health = components(config)
    address = (config["server"]["host"], config["server"]["port"])
    with IcapServer(address, config, analyzer, health) as server:
        web_server = None
        web_thread = None
        if config["web"]["enabled"]:
            web_server = create_web_server(config, analyzer.file_store)
            web_thread = threading.Thread(target=web_server.serve_forever, daemon=True)
            web_thread.start()
            scheme = "https" if config["web"]["tls"]["enabled"] else "http"
            web_address = web_server.server_address
            print(f"WEB listening on {scheme}://{web_address[0]}:{web_address[1]}", flush=True)
        def stop(*_):
            threading.Thread(target=server.shutdown, daemon=True).start()
            if web_server:
                threading.Thread(target=web_server.shutdown, daemon=True).start()
        signal.signal(signal.SIGINT, stop)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, stop)
        print(f"ICAP listening on {address[0]}:{address[1]} (REQMOD /reqmod)", flush=True)
        try:
            server.serve_forever(poll_interval=0.25)
        finally:
            if web_server:
                web_server.shutdown()
                web_server.server_close()
            if web_thread:
                web_thread.join(timeout=2)


def main() -> int:
    parser = argparse.ArgumentParser(description="Squid ICAP analyzer for AI prompts and uploads")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--check-config", action="store_true")
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        if args.check_config:
            components(config)
            print("Configuration OK")
            return 0
        run(config)
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
