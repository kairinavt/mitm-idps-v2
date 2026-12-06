"""Unit tests for LANMitMDetector (Rogue DHCP, ICMP Redirect, HTTP Downgrade)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from lan_detector import LANMitMDetector


class TestLANMitMDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = LANMitMDetector(
            trusted_hosts={
                "10.10.0.10": "02:42:0a:0a:00:10",
                "10.10.0.30": "02:42:0a:0a:00:30",
            },
            trusted_tls_certs={"lab.internal": "a" * 64},
            trusted_dhcp_servers=["10.10.0.1", "10.10.0.30"],
        )

    def test_rogue_dhcp_offer_detected_and_trusted_ignored(self) -> None:
        rogue_offer = (
            Ether(src="02:42:0a:0a:00:20", dst="ff:ff:ff:ff:ff:ff")
            / IP(src="10.10.0.20", dst="255.255.255.255")
            / UDP(sport=67, dport=68)
            / BOOTP(op=2, yiaddr="10.10.0.99", siaddr="10.10.0.20")
            / DHCP(options=[("message-type", "offer"), ("router", "10.10.0.20"), "end"])
        )
        alerts = self.detector.process_packet(rogue_offer, now=1.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "DHCP_ROGUE_SERVER")
        self.assertEqual(alerts[0]["severity"], "CRITICAL")

        trusted_ack = (
            Ether(src="02:42:0a:0a:00:30", dst="ff:ff:ff:ff:ff:ff")
            / IP(src="10.10.0.30", dst="255.255.255.255")
            / UDP(sport=67, dport=68)
            / BOOTP(op=2, yiaddr="10.10.0.10", siaddr="10.10.0.30")
            / DHCP(options=[("message-type", "ack"), "end"])
        )
        self.assertEqual(self.detector.process_packet(trusted_ack, now=2.0), [])

    def test_icmp_redirect_from_untrusted_mac_detected(self) -> None:
        redir = (
            Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:10")
            / IP(src="10.10.0.20", dst="10.10.0.10")
            / ICMP(type=5, code=1, gw="10.10.0.20")
        )
        alerts = self.detector.process_packet(redir, now=3.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "ICMP_REDIRECT")
        self.assertEqual(alerts[0]["severity"], "HIGH")

        trusted_redir = (
            Ether(src="02:42:0a:0a:00:30", dst="02:42:0a:0a:00:10")
            / IP(src="10.10.0.30", dst="10.10.0.10")
            / ICMP(type=5, code=1, gw="10.10.0.30")
        )
        self.assertEqual(self.detector.process_packet(trusted_redir, now=4.0), [])

    def test_http_downgrade_ssl_strip_on_pinned_domain(self) -> None:
        http_pkt = (
            Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:30")
            / IP(src="10.10.0.20", dst="10.10.0.30")
            / TCP(sport=54321, dport=80, flags="PA")
            / Raw(load=b"GET / HTTP/1.1\r\nHost: lab.internal\r\n\r\n")
        )
        alerts = self.detector.process_packet(http_pkt, now=5.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "HTTP_DOWNGRADE")
        self.assertIn("lab.internal", alerts[0]["detail"])


if __name__ == "__main__":
    unittest.main()
