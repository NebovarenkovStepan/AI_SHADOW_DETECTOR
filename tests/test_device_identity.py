from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from device_identity import DeviceIdentityResolver


class DeviceIdentityTests(unittest.TestCase):
    def resolver(self, content: str) -> DeviceIdentityResolver:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "arp"
        path.write_text(content, encoding="ascii")
        return DeviceIdentityResolver({
            "arp_lookup_enabled": True,
            "arp_table_path": str(path),
            "cache_ttl_seconds": 60,
        })

    def test_resolves_exact_ipv4_entry(self):
        resolver = self.resolver(
            "IP address HW type Flags HW address Mask Device\n"
            "192.168.1.5 0x1 0x2 AA:BB:CC:DD:EE:FF * eth0\n")
        self.assertEqual(resolver.mac_for("192.168.1.5"), "aa:bb:cc:dd:ee:ff")

    def test_does_not_return_router_or_incomplete_entry(self):
        resolver = self.resolver(
            "IP address HW type Flags HW address Mask Device\n"
            "192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:01 * eth0\n"
            "192.168.1.5 0x1 0x0 00:00:00:00:00:00 * eth0\n")
        self.assertIsNone(resolver.mac_for("192.168.1.5"))
        self.assertIsNone(resolver.mac_for("192.168.2.50"))

    def test_ignores_ipv6_and_disabled_lookup(self):
        resolver = self.resolver("IP address HW type Flags HW address Mask Device\n")
        self.assertIsNone(resolver.mac_for("2001:db8::1"))
        resolver.enabled = False
        self.assertIsNone(resolver.mac_for("192.168.1.5"))


if __name__ == "__main__":
    unittest.main()
