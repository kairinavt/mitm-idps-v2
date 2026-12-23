"""Unit tests for FirewallManager and ARPDetector (in-memory packets, dry-run firewall)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scapy.layers.l2 import ARP, Ether

from detector import ARPDetector
from firewall import FirewallManager, ProtectedMacError
from models import VALID_ACTIONS, VALID_ALERT_TYPES, VALID_SEVERITIES


REQUIRED_ALERT_KEYS = {
    "id",
    "timestamp",
    "type",
    "severity",
    "risk_score",
    "source_mac",
    "affected_ip",
    "detail",
    "action_taken",
}


class TestFirewallManager(unittest.TestCase):
    def setUp(self) -> None:
        self.fw = FirewallManager(
            protected_macs=["02:42:0a:0a:00:10", "02:42:0a:0a:00:30"],
            dry_run=True,
        )

    def test_valid_block_already_blocked_and_unblock(self) -> None:
        mac = "02:42:0a:0a:00:20"
        self.assertEqual(self.fw.block_mac(mac, reason="ARP spoof"), "BLOCKED_BY_IPTABLES")
        self.assertTrue(self.fw.is_blocked(mac))
        self.assertEqual(self.fw.block_mac(mac, reason="duplicate"), "ALREADY_BLOCKED")
        self.assertEqual(len(self.fw.get_blocked_macs()), 1)
        self.assertTrue(self.fw.unblock_mac(mac))
        self.assertFalse(self.fw.is_blocked(mac))
        self.assertFalse(self.fw.unblock_mac(mac))

        # Upgrading a temporary TTL quarantine to a permanent block clears expiry
        self.assertEqual(
            self.fw.block_mac(mac, reason="ML quarantine", ttl_seconds=60, now=100.0),
            "BLOCKED_BY_IPTABLES",
        )
        self.assertIsNotNone(self.fw.get_blocked_macs(now=100.0)[0]["expires_at"])
        self.assertEqual(
            self.fw.block_mac(mac, reason="Deterministic ARP spoof", ttl_seconds=None, now=110.0),
            "ALREADY_BLOCKED",
        )
        self.assertIsNone(self.fw.get_blocked_macs(now=110.0)[0]["expires_at"])
        self.assertEqual(self.fw.prune_expired(now=500.0), [])
        self.assertTrue(self.fw.is_blocked(mac))
        self.assertTrue(self.fw.unblock_mac(mac))

    def test_self_lockout_protection(self) -> None:
        for trusted in ("02:42:0a:0a:00:30", "02:42:0a:0a:00:10", "02:42:0A:0A:00:30"):
            with self.assertRaises(ProtectedMacError):
                self.fw.block_mac(trusted, reason="should fail")
            self.assertFalse(self.fw.is_blocked(trusted))

    def test_invalid_mac_and_injection_rejected(self) -> None:
        bad_inputs = [
            "not-a-mac",
            "02:42:0a:0a:00:20; rm -rf /",
            "02:42:0a:0a:00:20 && id",
            "02-42-0a-0a-00-20",
            "zz:42:0a:0a:00:20",
            "",
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError):
                self.fw.block_mac(bad)
            with self.assertRaises(ValueError):
                self.fw.unblock_mac(bad)

    def test_parse_iptables_blocked_macs(self) -> None:
        sample = (
            "-P FORWARD ACCEPT\n"
            "-A FORWARD -m mac --mac-source 02:42:0A:0A:00:20 -j DROP\n"
            "-A FORWARD -m mac --mac-source 02:42:0a:0a:00:99 -j ACCEPT\n"
            "-A INPUT -m mac --mac-source 02:42:0a:0a:00:21 -j DROP\n"
        )
        parsed = FirewallManager.parse_iptables_blocked_macs(sample)
        self.assertEqual(parsed, {"02:42:0a:0a:00:20", "02:42:0a:0a:00:21"})

        arp_sample = (
            "-P INPUT ACCEPT\n"
            "-A INPUT -j DROP --src-mac 02:42:0a:0a:00:20\n"
            "-A INPUT --source-mac 02:42:0A:0A:00:21 -j DROP\n"
        )
        arp_parsed = FirewallManager.parse_arptables_blocked_macs(arp_sample)
        self.assertEqual(arp_parsed, {"02:42:0a:0a:00:20", "02:42:0a:0a:00:21"})

    def test_quarantine_ttl_auto_unblocks_after_expiry(self) -> None:
        mac = "02:42:0a:0a:00:25"
        self.assertEqual(
            self.fw.block_mac(mac, reason="Temp quarantine", ttl_seconds=10.0, now=100.0),
            "BLOCKED_BY_IPTABLES",
        )
        entries = self.fw.get_blocked_macs(now=103.0)
        self.assertEqual(len(entries), 1)
        self.assertIsNotNone(entries[0]["expires_at"])
        self.assertEqual(entries[0]["remaining_seconds"], 7)

        self.assertEqual(self.fw.prune_expired(now=109.0), [])
        self.assertTrue(self.fw.is_blocked(mac))

        removed = self.fw.prune_expired(now=111.0)
        self.assertEqual(removed, [mac])
        self.assertFalse(self.fw.is_blocked(mac))


class TestARPDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = ARPDetector(
            trusted_hosts={
                "10.10.0.10": "02:42:0a:0a:00:10",
                "10.10.0.30": "02:42:0a:0a:00:30",
            },
            arp_rate_limit_per_sec=15,
            window_seconds=1.0,
            rate_alert_cooldown=1.0,
        )

    def _assert_valid_alert_schema(self, alert: dict) -> None:
        self.assertEqual(set(alert.keys()), REQUIRED_ALERT_KEYS)
        self.assertIn(alert["type"], VALID_ALERT_TYPES)
        self.assertIn(alert["severity"], VALID_SEVERITIES)
        self.assertIn(alert["action_taken"], VALID_ACTIONS)
        self.assertIsInstance(alert["risk_score"], int)

    def test_clean_trusted_arp_produces_no_alerts(self) -> None:
        pkt = Ether(src="02:42:0a:0a:00:30", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2,
            hwsrc="02:42:0a:0a:00:30",
            psrc="10.10.0.30",
            hwdst="02:42:0a:0a:00:10",
            pdst="10.10.0.10",
        )
        self.assertEqual(self.detector.process_packet(pkt, now=100.0), [])

    def test_arp_ip_mac_mismatch(self) -> None:
        pkt = Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:10") / ARP(
            op=2,
            hwsrc="02:42:0a:0a:00:20",
            psrc="10.10.0.30",
            hwdst="02:42:0a:0a:00:10",
            pdst="10.10.0.10",
        )
        alerts = self.detector.process_packet(pkt, now=100.0)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self._assert_valid_alert_schema(alert)
        self.assertEqual(alert["type"], "ARP_IP_MAC_MISMATCH")
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertEqual(alert["source_mac"], "02:42:0a:0a:00:20")
        self.assertEqual(alert["affected_ip"], "10.10.0.30")

    def test_arp_header_inconsistency(self) -> None:
        pkt = Ether(src="02:42:0a:0a:00:20", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2,
            hwsrc="02:42:0a:0a:00:30",
            psrc="10.10.0.30",
        )
        alerts = self.detector.process_packet(pkt, now=100.0)
        types = {a["type"] for a in alerts}
        self.assertIn("ARP_HEADER_INCONSISTENCY", types)
        self.assertIn("ARP_IP_MAC_MISMATCH", types)
        for alert in alerts:
            self._assert_valid_alert_schema(alert)

    def test_arp_rate_anomaly_and_window_reset(self) -> None:
        pkt = Ether(src="02:42:0a:0a:00:20", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=1,
            hwsrc="02:42:0a:0a:00:20",
            psrc="10.10.0.20",
            pdst="10.10.0.10",
        )
        # First 15 packets within 1s are allowed
        for i in range(15):
            self.assertEqual(self.detector.process_packet(pkt, now=100.0 + i * 0.01), [])

        # 16th packet within same 1s triggers ARP_RATE_ANOMALY
        alerts = self.detector.process_packet(pkt, now=100.20)
        self.assertEqual(len(alerts), 1)
        self._assert_valid_alert_schema(alerts[0])
        self.assertEqual(alerts[0]["type"], "ARP_RATE_ANOMALY")
        self.assertEqual(alerts[0]["severity"], "HIGH")

        # After sliding window clears, single packet is clean again
        self.assertEqual(self.detector.process_packet(pkt, now=105.0), [])

    def test_dynamic_arp_flip_and_host_discovery(self) -> None:
        p1 = Ether(src="02:42:0a:0a:00:55", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2,
            hwsrc="02:42:0a:0a:00:55",
            psrc="10.10.0.55",
        )
        self.assertEqual(self.detector.process_packet(p1, now=200.0), [])

        # Dynamic flip on non-baseline IP 10.10.0.55
        p2 = Ether(src="02:42:0a:0a:00:20", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2,
            hwsrc="02:42:0a:0a:00:20",
            psrc="10.10.0.55",
        )
        alerts = self.detector.process_packet(p2, now=201.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "ARP_IP_MAC_MISMATCH")
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertIn("Dynamic ARP flip", alerts[0]["detail"])

        hosts = self.detector.get_discovered_hosts()
        self.assertTrue(any(h["ip"] == "10.10.0.55" and not h["trusted"] for h in hosts))

    def test_spoofed_arp_does_not_poison_trusted_host_discovery(self) -> None:
        # Legitimate trusted host observed first
        clean_pkt = Ether(src="02:42:0a:0a:00:10", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, hwsrc="02:42:0a:0a:00:10", psrc="10.10.0.10"
        )
        self.assertEqual(self.detector.process_packet(clean_pkt, now=300.0), [])

        # Attacker spoofs 10.10.0.10 -> must alert and NOT overwrite discovered host MAC
        spoof_pkt = Ether(src="02:42:0a:0a:00:20", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, hwsrc="02:42:0a:0a:00:20", psrc="10.10.0.10"
        )
        alerts = self.detector.process_packet(spoof_pkt, now=301.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "ARP_IP_MAC_MISMATCH")

        hosts = {h["ip"]: h for h in self.detector.get_discovered_hosts()}
        self.assertEqual(hosts["10.10.0.10"]["mac"], "02:42:0a:0a:00:10")
        self.assertTrue(hosts["10.10.0.10"]["trusted"])


if __name__ == "__main__":
    unittest.main()
