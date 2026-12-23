"""TLS Certificate Mismatch detector with SNI extraction and TCP segment reassembly."""

from __future__ import annotations

import hashlib
import threading
import time
from typing import Any

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from models import make_alert


def extract_sni(data: bytes) -> str | None:
    """Parse a TLS ClientHello record and return the lowercase SNI hostname, if present."""
    if len(data) < 9 or data[0] != 0x16:
        return None
    record_len = int.from_bytes(data[3:5], "big")
    if len(data) < 5 + record_len:
        return None

    hs = data[5 : 5 + record_len]
    if len(hs) < 4 or hs[0] != 0x01:
        return None
    hs_len = int.from_bytes(hs[1:4], "big")
    if len(hs) < 4 + hs_len:
        return None

    pos = 4
    # legacy_version (2) + random (32)
    if pos + 34 > len(hs):
        return None
    pos += 34

    # session_id
    if pos + 1 > len(hs):
        return None
    session_id_len = hs[pos]
    pos += 1 + session_id_len

    # cipher_suites
    if pos + 2 > len(hs):
        return None
    cipher_suites_len = int.from_bytes(hs[pos : pos + 2], "big")
    pos += 2 + cipher_suites_len

    # compression_methods
    if pos + 1 > len(hs):
        return None
    comp_len = hs[pos]
    pos += 1 + comp_len

    # extensions
    if pos + 2 > len(hs):
        return None
    ext_total_len = int.from_bytes(hs[pos : pos + 2], "big")
    pos += 2
    ext_end = min(len(hs), pos + ext_total_len)

    while pos + 4 <= ext_end:
        ext_type = int.from_bytes(hs[pos : pos + 2], "big")
        ext_len = int.from_bytes(hs[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 2:
            list_len = int.from_bytes(hs[pos : pos + 2], "big")
            sub = pos + 2
            sub_end = min(pos + ext_len, sub + list_len)
            while sub + 3 <= sub_end:
                name_type = hs[sub]
                name_len = int.from_bytes(hs[sub + 1 : sub + 3], "big")
                sub += 3
                if sub + name_len > sub_end:
                    break
                if name_type == 0x00 and name_len > 0:
                    return hs[sub : sub + name_len].decode("ascii", errors="ignore").strip().lower()
                sub += name_len
        pos += ext_len

    return None


def extract_leaf_cert_der(stream: bytes) -> bytes | None:
    """Extract the first (leaf) X.509 certificate DER bytes from a TLS record stream."""
    offset = 0
    handshake_buf = bytearray()

    while offset + 5 <= len(stream):
        content_type = stream[offset]
        major_ver = stream[offset + 1]
        rec_len = int.from_bytes(stream[offset + 3 : offset + 5], "big")
        if major_ver != 0x03:
            break
        if offset + 5 + rec_len > len(stream):
            # Incomplete TLS record; wait for additional TCP segments
            break
        if content_type == 0x16:
            handshake_buf.extend(stream[offset + 5 : offset + 5 + rec_len])
        offset += 5 + rec_len

    hs_off = 0
    hs_bytes = bytes(handshake_buf)
    while hs_off + 4 <= len(hs_bytes):
        msg_type = hs_bytes[hs_off]
        msg_len = int.from_bytes(hs_bytes[hs_off + 1 : hs_off + 4], "big")
        if hs_off + 4 + msg_len > len(hs_bytes):
            # Incomplete handshake message
            return None
        if msg_type == 0x0B:
            body = hs_bytes[hs_off + 4 : hs_off + 4 + msg_len]
            if len(body) < 6:
                return None
            total_certs_len = int.from_bytes(body[0:3], "big")
            if total_certs_len < 3 or len(body) < 3 + total_certs_len:
                return None
            leaf_len = int.from_bytes(body[3:6], "big")
            if leaf_len == 0 or len(body) < 6 + leaf_len:
                return None
            return body[6 : 6 + leaf_len]
        hs_off += 4 + msg_len

    return None


def _reassemble_segments(segments: dict[int, bytes], base_seq: int) -> bytes:
    """Reassemble contiguous TCP bytes starting at base_seq, handling out-of-order & overlaps."""
    if not segments:
        return b""
    out = bytearray()
    cursor = base_seq
    for seq in sorted(segments):
        chunk = segments[seq]
        if seq > cursor:
            # Contiguous gap reached
            break
        overlap = cursor - seq
        if overlap < len(chunk):
            out.extend(chunk[overlap:])
            cursor += len(chunk) - overlap
    return bytes(out)


class TLSDetector:
    """Tracks TLS handshakes, reassembles Certificate TCP segments, and checks SHA-256."""

    def __init__(
        self,
        trusted_tls_certs: dict[str, str] | None = None,
        session_ttl_seconds: float = 15.0,
        max_buffer_bytes: int = 65536,
        max_sessions: int = 2048,
    ) -> None:
        self._lock = threading.RLock()
        self.session_ttl_seconds = float(session_ttl_seconds)
        self.max_buffer_bytes = int(max_buffer_bytes)
        self.max_sessions = max(32, int(max_sessions))
        self._trusted_certs: dict[str, str] = {}
        self._sessions: dict[tuple[str, int, str, int], dict[str, Any]] = {}
        self.update_baseline(trusted_tls_certs or {})

    def update_baseline(self, trusted_tls_certs: dict[str, str]) -> None:
        """Normalize trusted SNI domain -> SHA-256 lowercase hex mappings."""
        normalized = {
            str(domain).strip().rstrip(".").lower(): str(sha).strip().lower()
            for domain, sha in trusted_tls_certs.items()
            if str(domain).strip() and str(sha).strip()
        }
        with self._lock:
            self._trusted_certs = normalized

    def active_session_count(self) -> int:
        """Return the number of currently tracked TLS sessions."""
        with self._lock:
            return len(self._sessions)

    def cleanup_expired_sessions(self, now: float | None = None) -> int:
        """Remove sessions idle longer than session_ttl_seconds and return count removed."""
        ts = float(now if now is not None else time.monotonic())
        with self._lock:
            expired = [
                key
                for key, session in self._sessions.items()
                if (ts - session["last_seen"]) > self.session_ttl_seconds
            ]
            for key in expired:
                del self._sessions[key]
            return len(expired)

    def process_packet(self, packet: Any, now: float | None = None) -> list[dict]:
        """Inspect TCP/TLS packets for ClientHello SNI and Certificate SHA-256 mismatch."""
        ts = float(now if now is not None else time.monotonic())
        self.cleanup_expired_sessions(now=ts)

        if IP not in packet or TCP not in packet:
            return []

        ip_layer = packet[IP]
        tcp_layer = packet[TCP]
        payload = bytes(tcp_layer.payload)

        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        flags = int(tcp_layer.flags)
        seq = int(tcp_layer.seq)

        alerts: list[dict] = []

        with self._lock:
            # 1. Detect ClientHello and register reverse 4-tuple for server->client Certificate
            if payload:
                sni = extract_sni(payload)
                if sni is not None:
                    server_flow_key = (dst_ip, dst_port, src_ip, src_port)
                    if server_flow_key not in self._sessions and len(self._sessions) >= self.max_sessions:
                        oldest_key = min(self._sessions.items(), key=lambda kv: kv[1]["last_seen"])[0]
                        self._sessions.pop(oldest_key, None)
                    self._sessions[server_flow_key] = {
                        "sni": sni,
                        "client_ip": src_ip,
                        "server_ip": dst_ip,
                        "last_seen": ts,
                        "segments": {},
                        "buffered_bytes": 0,
                        "base_seq": None,
                        "checked": False,
                    }
                    return []

            # 2. Match server -> client stream for tracked sessions
            flow_key = (src_ip, src_port, dst_ip, dst_port)
            session = self._sessions.get(flow_key)
            if session is None:
                return []

            session["last_seen"] = ts

            if payload and not session["checked"]:
                existing = session["segments"].get(seq)
                if existing is None or len(payload) > len(existing):
                    delta = len(payload) - (len(existing) if existing is not None else 0)
                    if session["buffered_bytes"] + delta <= self.max_buffer_bytes:
                        session["segments"][seq] = payload
                        session["buffered_bytes"] += delta
                        if session["base_seq"] is None or seq < session["base_seq"]:
                            session["base_seq"] = seq

                if session["base_seq"] is not None:
                    reassembled = _reassemble_segments(session["segments"], session["base_seq"])
                    leaf_der = extract_leaf_cert_der(reassembled)
                    if leaf_der is not None:
                        session["checked"] = True
                        got_sha256 = hashlib.sha256(leaf_der).hexdigest().lower()
                        expected_sha256 = self._trusted_certs.get(session["sni"])
                        if expected_sha256 is not None and got_sha256 != expected_sha256:
                            source_mac = (
                                packet[Ether].src.strip().lower()
                                if Ether in packet and packet[Ether].src
                                else "00:00:00:00:00:00"
                            )
                            alerts.append(
                                make_alert(
                                    alert_type="CERT_MISMATCH",
                                    severity="CRITICAL",
                                    risk_score=95,
                                    source_mac=source_mac,
                                    affected_ip=session["client_ip"],
                                    detail=(
                                        f"TLS certificate SHA-256 mismatch for SNI {session['sni']}: "
                                        f"got {got_sha256}, expected {expected_sha256}"
                                    ),
                                )
                            )

            # Clean up closed TCP flows
            if flags & 0x05:  # FIN (0x01) or RST (0x04)
                self._sessions.pop(flow_key, None)

        return alerts
