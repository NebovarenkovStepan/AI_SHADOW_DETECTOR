"""Best-effort device identity enrichment for directly connected IPv4 clients."""
from __future__ import annotations

import ipaddress
from pathlib import Path
import re
import threading
import time


MAC_ADDRESS = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$", re.I)


class DeviceIdentityResolver:
    """Resolve client IPv4 addresses through the host ARP table.

    The lookup is deliberately read-only.  It only returns an entry whose IP is an
    exact match, so a routed client is reported as unknown instead of being assigned
    the router's MAC address.
    """

    def __init__(self, config: dict):
        self.enabled = config["arp_lookup_enabled"]
        self.path = Path(config["arp_table_path"])
        self.ttl = config["cache_ttl_seconds"]
        self.cache: dict[str, tuple[float, str | None]] = {}
        self.lock = threading.Lock()

    @staticmethod
    def _valid_ipv4(value: str | None) -> str | None:
        if not value:
            return None
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        return str(address) if address.version == 4 else None

    def _read(self, address: str) -> str | None:
        try:
            lines = self.path.read_text(encoding="ascii", errors="strict").splitlines()
        except (OSError, UnicodeError):
            return None
        for line in lines[1:]:
            columns = line.split()
            if len(columns) < 4 or columns[0] != address:
                continue
            try:
                flags = int(columns[2], 0)
            except ValueError:
                continue
            mac = columns[3].casefold()
            if flags and MAC_ADDRESS.fullmatch(mac) and mac != "00:00:00:00:00:00":
                return mac
        return None

    def mac_for(self, device_ip: str | None) -> str | None:
        address = self._valid_ipv4(device_ip)
        if not self.enabled or not address:
            return None
        now = time.monotonic()
        with self.lock:
            cached = self.cache.get(address)
            if cached and cached[0] > now:
                return cached[1]
            mac = self._read(address)
            self.cache[address] = (now + self.ttl, mac)
            if len(self.cache) > 4096:
                self.cache = {
                    key: value for key, value in self.cache.items() if value[0] > now
                }
            return mac
