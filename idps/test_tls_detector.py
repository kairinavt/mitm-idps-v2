"""Unit tests for TLSDetector (SNI parsing, fragmented/out-of-order TCP reassembly, SHA-256, TTL)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from tls_detector import TLSDetector, extract_leaf_cert_der, extract_sni


def build_tls_client_hello(sni: str) -> bytes:
    """Build a valid binary TLS 1.2 ClientHello record containing an SNI extension."""
    host_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + len(host_bytes).to_bytes(2, "big") + host_bytes
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext_sni = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    extensions = len(ext_sni).to_bytes(2, "big") + ext_sni

    body = (
        b"\x03\x03"  # legacy_version TLS 1.2
        + (b"\x11" * 32)  # random
        + b"\x00"  # session_id_len = 0
        + b"\x00\x02\x13\x01"  # cipher_suites (TLS_AES_128_GCM_SHA256)
        + b"\x01\x00"  # compression_methods (null)
        + extensions
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def build_tls_server_cert_stream(leaf_cert_der: bytes) -> bytes:
    """Build a TLS ServerHello + Certificate handshake record stream."""
    server_hello_body = b"\x03\x03" + (b"\x22" * 32) + b"\x00\x13\x01\x00"
    server_hello_hs = b"\x02" + len(server_hello_body).to_bytes(3, "big") + server_hello_body
    rec_sh = b"\x16\x03\x03" + len(server_hello_hs).to_bytes(2, "big") + server_hello_hs

    cert_entry = len(leaf_cert_der).to_bytes(3, "big") + leaf_cert_der
    cert_body = len(cert_entry).to_bytes(3, "big") + cert_entry
    cert_hs = b"\x0b" + len(cert_body).to_bytes(3, "big") + cert_body
    rec_cert = b"\x16\x03\x03" + len(cert_hs).to_bytes(2, "big") + cert_hs
    return rec_sh + rec_cert


class TestTLSDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.trusted_cert_der = b"\x30\x82\x01\x20TRUSTED_DER_CERT_BYTES_" + (b"A" * 64)
        self.trusted_sha = hashlib.sha256(self.trusted_cert_der).hexdigest().lower()
        self.rogue_cert_der = b"\x30\x82\x01\x20ROGUE_MITM_DER_CERT_" + (b"B" * 64)
        self.detector = TLSDetector(
            trusted_tls_certs={"lab.internal": self.trusted_sha},
            session_ttl_seconds=15.0,
        )

    def test_binary_helpers_extract_sni_and_leaf_cert(self) -> None:
        ch = build_tls_client_hello("lab.internal")
        self.assertEqual(extract_sni(ch), "lab.internal")

        stream = build_tls_server_cert_stream(self.trusted_cert_der)
        self.assertEqual(extract_leaf_cert_der(stream), self.trusted_cert_der)

    def test_matching_cert_produces_no_alert(self) -> None:
        ch_pkt = (
            Ether(src="02:42:0a:0a:00:10", dst="02:42:0a:0a:00:30")
            / IP(src="10.10.0.10", dst="10.10.0.30")
            / TCP(sport=50001, dport=443, seq=100, flags="PA")
            / Raw(load=build_tls_client_hello("lab.internal"))
        )
        self.assertEqual(self.detector.process_packet(ch_pkt, now=10.0), [])

        stream = build_tls_server_cert_stream(self.trusted_cert_der)
        cert_pkt = (
            Ether(src="02:42:0a:0a:00:30", dst="02:42:0a:0a:00:10")
            / IP(src="10.10.0.30", dst="10.10.0.10")
            / TCP(sport=443, dport=50001, seq=1000, flags="PA")
            / Raw(load=stream)
        )
        self.assertEqual(self.detector.process_packet(cert_pkt, now=10.1), [])

    def test_fragmented_out_of_order_rogue_cert_emits_cert_mismatch(self) -> None:
        ch_pkt = (
            Ether(src="02:42:0a:0a:00:10", dst="02:42:0a:0a:00:20")
            / IP(src="10.10.0.10", dst="10.10.0.30")
            / TCP(sport=50002, dport=443, seq=200, flags="PA")
            / Raw(load=build_tls_client_hello("lab.internal"))
        )
        self.assertEqual(self.detector.process_packet(ch_pkt, now=20.0), [])

        stream = build_tls_server_cert_stream(self.rogue_cert_der)
        cut1 = len(stream) // 3
        cut2 = (2 * len(stream)) // 3
        seg1 = stream[:cut1]
        seg2 = stream[cut1:cut2]
        seg3 = stream[cut2:]

        def srv_pkt(seq_offset: int, data: bytes):
            return (
                Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:10")
                / IP(src="10.10.0.30", dst="10.10.0.10")
                / TCP(sport=443, dport=50002, seq=5000 + seq_offset, flags="PA")
                / Raw(load=data)
            )

        # Deliver seg1, then seg3 (out-of-order), then seg2 (completes stream)
        self.assertEqual(self.detector.process_packet(srv_pkt(0, seg1), now=20.1), [])
        self.assertEqual(self.detector.process_packet(srv_pkt(cut2, seg3), now=20.2), [])
        alerts = self.detector.process_packet(srv_pkt(cut1, seg2), now=20.3)

        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["type"], "CERT_MISMATCH")
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertEqual(alert["source_mac"], "02:42:0a:0a:00:20")
        self.assertEqual(alert["affected_ip"], "10.10.0.10")
        self.assertIn("lab.internal", alert["detail"])

    def test_unknown_sni_ignored_and_ttl_cleanup_works(self) -> None:
        ch_pkt = (
            Ether(src="02:42:0a:0a:00:10", dst="02:42:0a:0a:00:30")
            / IP(src="10.10.0.10", dst="10.10.0.30")
            / TCP(sport=50003, dport=443, seq=300, flags="PA")
            / Raw(load=build_tls_client_hello("unknown.example"))
        )
        self.assertEqual(self.detector.process_packet(ch_pkt, now=100.0), [])
        self.assertEqual(self.detector.active_session_count(), 1)

        # Before TTL expires (10s <= 15s)
        self.assertEqual(self.detector.cleanup_expired_sessions(now=110.0), 0)
        self.assertEqual(self.detector.active_session_count(), 1)

        # After 15s TTL expires (116s - 100s = 16s > 15s)
        removed = self.detector.cleanup_expired_sessions(now=116.0)
        self.assertEqual(removed, 1)
        self.assertEqual(self.detector.active_session_count(), 0)

    def test_max_sessions_bounds_memory_under_client_hello_flood(self) -> None:
        bounded = TLSDetector(
            trusted_tls_certs={"lab.internal": self.trusted_sha},
            session_ttl_seconds=60.0,
            max_sessions=32,
        )
        ch = build_tls_client_hello("lab.internal")
        for idx in range(60):
            pkt = (
                Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:30")
                / IP(src="10.10.0.20", dst="10.10.0.30")
                / TCP(sport=40000 + idx, dport=443, seq=100, flags="PA")
                / Raw(load=ch)
            )
            bounded.process_packet(pkt, now=200.0 + idx * 0.01)
        self.assertLessEqual(bounded.active_session_count(), 32)


if __name__ == "__main__":
    unittest.main()
