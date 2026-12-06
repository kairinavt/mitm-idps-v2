"""Unit tests for DNSDetector (baseline mismatch, TXID conflict, TTL expiration)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from dns_detector import DNSDetector


def _make_dns_reply(
    txid: int,
    qname: str,
    rdata_ip: str,
    src_mac: str = "02:42:0a:0a:00:30",
    dst_ip: str = "10.10.0.10",
):
    return (
        Ether(src=src_mac, dst="02:42:0a:0a:00:10")
        / IP(src="10.10.0.30", dst=dst_ip)
        / UDP(sport=53, dport=53535)
        / DNS(
            id=txid,
            qr=1,
            qd=DNSQR(qname=qname),
            an=DNSRR(rrname=qname, type="A", rdata=rdata_ip),
        )
    )


class TestDNSDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = DNSDetector(
            trusted_dns={"lab.internal": ["10.10.0.30"]},
            tx_ttl_seconds=10.0,
        )

    def test_clean_trusted_dns_response(self) -> None:
        pkt = _make_dns_reply(txid=0x1111, qname="lab.internal.", rdata_ip="10.10.0.30")
        self.assertEqual(self.detector.process_packet(pkt, now=10.0), [])

    def test_baseline_ip_mismatch_emits_dns_spoof(self) -> None:
        pkt = _make_dns_reply(
            txid=0x2222,
            qname="lab.internal",
            rdata_ip="10.10.0.20",
            src_mac="02:42:0a:0a:00:20",
        )
        alerts = self.detector.process_packet(pkt, now=10.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "DNS_SPOOF")
        self.assertEqual(alerts[0]["severity"], "CRITICAL")
        self.assertEqual(alerts[0]["source_mac"], "02:42:0a:0a:00:20")
        self.assertEqual(alerts[0]["affected_ip"], "10.10.0.10")

    def test_txid_conflict_emits_dns_spoof(self) -> None:
        # Unknown domain, two conflicting answers for the same TXID within TTL
        legit = _make_dns_reply(txid=0x3333, qname="example.org", rdata_ip="93.184.216.34")
        spoof = _make_dns_reply(
            txid=0x3333,
            qname="example.org",
            rdata_ip="10.10.0.20",
            src_mac="02:42:0a:0a:00:20",
        )
        self.assertEqual(self.detector.process_packet(legit, now=10.0), [])
        alerts = self.detector.process_packet(spoof, now=10.2)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "DNS_SPOOF")
        self.assertEqual(alerts[0]["risk_score"], 95)

    def test_matching_duplicate_reply_has_no_false_positive(self) -> None:
        pkt1 = _make_dns_reply(txid=0x4444, qname="example.org", rdata_ip="93.184.216.34")
        pkt2 = _make_dns_reply(txid=0x4444, qname="example.org", rdata_ip="93.184.216.34")
        self.assertEqual(self.detector.process_packet(pkt1, now=10.0), [])
        self.assertEqual(self.detector.process_packet(pkt2, now=10.5), [])

    def test_wire_parsed_dns_spoof_packet(self) -> None:
        raw_bytes = bytes(
            _make_dns_reply(
                txid=0x6666,
                qname="lab.internal",
                rdata_ip="10.10.0.20",
                src_mac="02:42:0a:0a:00:20",
            )
        )
        parsed = Ether(raw_bytes)
        alerts = self.detector.process_packet(parsed, now=30.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "DNS_SPOOF")

    def test_tx_cache_ttl_expiration(self) -> None:
        pkt1 = _make_dns_reply(txid=0x5555, qname="example.org", rdata_ip="1.1.1.1")
        pkt2 = _make_dns_reply(txid=0x5555, qname="example.org", rdata_ip="8.8.8.8")
        self.assertEqual(self.detector.process_packet(pkt1, now=10.0), [])
        # After 10s TTL expires, same TXID for a new query does not conflict
        self.assertEqual(self.detector.process_packet(pkt2, now=25.0), [])


if __name__ == "__main__":
    unittest.main()
