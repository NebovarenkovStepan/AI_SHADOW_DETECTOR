from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import ipaddress
import re

import yaml


DEFAULTS = {
    "sensor_id": "squid-lab-01",
    "server": {
        "host": "127.0.0.1",
        "port": 1344,
        "max_connections": 32,
        "socket_timeout_seconds": 30,
        "max_header_bytes": 65536,
        # A 128 MiB request budget leaves room for multipart framing around a
        # single 100 MiB uploaded file.
        "max_body_bytes": 128 * 1024 * 1024,
        "preview_bytes": 4096,
    },
    "policy": {
        "id": "ai-upload-policy",
        "version": "1",
        "mode": "analyze_only",
    },
    "logging": {
        "path": "ai_traffic_events.jsonl",
        "health_path": "state/health.json",
        "max_bytes": 10 * 1024 * 1024,
        "backups": 5,
    },
    "file_content": {
        "enabled": True,
        "max_file_bytes": 100 * 1024 * 1024,
        "max_characters": 200000,
        "max_request_characters": 300000,
        "max_pdf_pages": 50,
        "timeout_ms": 2000,
        "legacy_text_encoding": "cp1251",
    },
    "request_body": {
        "enabled": True,
        "max_characters": 200000,
        "legacy_text_encoding": "cp1251",
    },
    "stored_files": {
        "enabled": False,
        "directory": "/etc/AI_Proxy/files",
        "max_file_bytes": 100 * 1024 * 1024,
        "max_total_bytes": 512 * 1024 * 1024,
        "retention_days": 7,
    },
    "web": {
        "enabled": False,
        "host": "127.0.0.1",
        "port": 8080,
        "username": "admin",
        "password": "CHANGE_ME_BEFORE_ENABLING_WEB",
        "session_timeout_seconds": 3600,
        "max_scan_events": 10000,
        "hidden_domains_file": "/etc/AI_Proxy/acl/dashboard_hidden_domains.txt",
        "hidden_domain_regex": [
            r"^login\.microsoftonline\.com$",
            r"^substrate\.office\.com$",
            r"(?:^|.*\.)events\.data\.microsoft\.com$",
            r"(?:^|.*\.)aria\.microsoft\.com$",
        ],
        "tls": {
            "enabled": False,
            "cert_file": None,
            "key_file": None,
        },
    },
    "device_identity": {
        "arp_lookup_enabled": True,
        "arp_table_path": "/proc/net/arp",
        "cache_ttl_seconds": 60,
    },
    "extraction_limits": {
        "archive_entries": 256,
        "archive_bytes": 16 * 1024 * 1024,
        "archive_ratio": 100,
        "max_nodes": 100000,
    },
}


def _merge(base: dict, overlay: dict) -> dict:
    result = deepcopy(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(path: str | Path) -> dict:
    path = Path(path).resolve()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError("Configuration root must be a mapping")
    config = _merge(DEFAULTS, data)
    server = config["server"]
    try:
        address = ipaddress.ip_address(server["host"])
    except ValueError as exc:
        raise ValueError("server.host must be an IP address") from exc
    if not address.is_loopback:
        raise ValueError("ICAP must listen on loopback; use 127.0.0.1 or ::1")
    for name in ("port", "max_connections", "socket_timeout_seconds", "max_header_bytes", "max_body_bytes"):
        if not isinstance(server[name], int) or server[name] <= 0:
            raise ValueError(f"server.{name} must be a positive integer")
    if server["port"] > 65535:
        raise ValueError("server.port is out of range")
    if config["policy"].get("mode") != "analyze_only":
        raise ValueError("Only policy.mode=analyze_only is supported")
    request_body = config["request_body"]
    if not isinstance(request_body.get("enabled"), bool):
        raise ValueError("request_body.enabled must be a boolean")
    if not isinstance(request_body.get("max_characters"), int) or request_body["max_characters"] <= 0:
        raise ValueError("request_body.max_characters must be a positive integer")
    stored_files = config["stored_files"]
    if not isinstance(stored_files.get("enabled"), bool):
        raise ValueError("stored_files.enabled must be a boolean")
    for name in ("max_file_bytes", "max_total_bytes", "retention_days"):
        if not isinstance(stored_files.get(name), int) or stored_files[name] <= 0:
            raise ValueError(f"stored_files.{name} must be a positive integer")
    directory = Path(stored_files["directory"])
    if not directory.is_absolute():
        stored_files["directory"] = str((path.parent / directory).resolve())
    device_identity = config["device_identity"]
    if not isinstance(device_identity.get("arp_lookup_enabled"), bool):
        raise ValueError("device_identity.arp_lookup_enabled must be a boolean")
    arp_path = device_identity.get("arp_table_path")
    if not isinstance(arp_path, str) or not arp_path:
        raise ValueError("device_identity.arp_table_path must be a non-empty path")
    if not Path(arp_path).is_absolute():
        device_identity["arp_table_path"] = str((path.parent / arp_path).resolve())
    if (not isinstance(device_identity.get("cache_ttl_seconds"), int) or
            device_identity["cache_ttl_seconds"] <= 0):
        raise ValueError("device_identity.cache_ttl_seconds must be a positive integer")
    web = config["web"]
    if not isinstance(web.get("enabled"), bool):
        raise ValueError("web.enabled must be a boolean")
    try:
        web_address = ipaddress.ip_address(web["host"])
    except ValueError as exc:
        raise ValueError("web.host must be an IP address") from exc
    if not isinstance(web.get("port"), int) or not 1 <= web["port"] <= 65535:
        raise ValueError("web.port must be between 1 and 65535")
    for name in ("session_timeout_seconds", "max_scan_events"):
        if not isinstance(web.get(name), int) or web[name] <= 0:
            raise ValueError(f"web.{name} must be a positive integer")
    hidden_patterns = web.get("hidden_domain_regex")
    if not isinstance(hidden_patterns, list) or not all(
            isinstance(item, str) and item for item in hidden_patterns):
        raise ValueError("web.hidden_domain_regex must be a list of non-empty strings")
    for item in hidden_patterns:
        try:
            re.compile(item, re.I)
        except re.error as exc:
            raise ValueError(f"Invalid web.hidden_domain_regex: {item}") from exc
    hidden_file = web.get("hidden_domains_file")
    if hidden_file is not None and not isinstance(hidden_file, str):
        raise ValueError("web.hidden_domains_file must be a path or null")
    if web["enabled"]:
        if not isinstance(web.get("username"), str) or not web["username"].strip():
            raise ValueError("web.username must be non-empty")
        password = web.get("password")
        if not isinstance(password, str) or len(password) < 12 or password.startswith("CHANGE_ME"):
            raise ValueError("web.password must be changed and contain at least 12 characters")
    tls = web.get("tls")
    if not isinstance(tls, dict) or not isinstance(tls.get("enabled"), bool):
        raise ValueError("web.tls.enabled must be a boolean")
    if tls["enabled"]:
        if not web["enabled"]:
            raise ValueError("web.tls requires web.enabled=true")
        for name in ("cert_file", "key_file"):
            candidate = tls.get(name)
            if not isinstance(candidate, str) or not Path(candidate).is_absolute():
                raise ValueError(f"web.tls.{name} must be an absolute path")
    services = config.get("catalog", {}).get("services")
    if not isinstance(services, list) or not services:
        raise ValueError("catalog.services must be a non-empty list")
    config["_base_dir"] = str(path.parent)
    for key in ("path", "health_path"):
        candidate = Path(config["logging"][key])
        if not candidate.is_absolute():
            config["logging"][key] = str((path.parent / candidate).resolve())
    return config
