"""LAN L2/L3/L7 MitM detectors: Rogue DHCP, ICMP Redirect, and HTTP Downgrade."""

from __future__ import annotations

import re
import threading
from typing import Any, Iterable

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether

from models import make_alert, normalize_mac

_HOST_HEADER_RE = re.compile(rb"(?im)^host:\s*([a-z0-9.\-]+)")
_LOC_HTTP_RE = re.compile(rb"(?im)^location:\s*http://([a-z0-9.\-]+)")


class LANMitMDetector:
    """Detects Rogue DHCP Offers/ACKs, ICMP Redirects, and HTTP Downgrade attacks."""

    def __init__(
        self,
        trusted_hosts: dict[str, str] | None = None,
        trusted_tls_certs: dict[str, str] | None = None,
        trusted_dhcp_servers: Iterable[str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._trusted_macs: set[str] = set()
        self._trusted_dhcp_ips: set[str] = set()
        self._pinned_domains: set[str] = set()
        self.update_baseline(trusted_hosts or {}, trusted_tls_certs or {}, trusted_dhcp_servers)

    def update_baseline(
        self,
        trusted_hosts: dict[str, str],
        trusted_tls_certs: dict[str, str],
        trusted_dhcp_servers: Iterable[str] | None = None,
    ) -> None:
        """Update trusted hosts, pinned TLS domains, and allowed DHCP server IPs."""
        macs: set[str] = set()
        for mac in (trusted_hosts or {}).values():
            try:
                macs.add(normalize_mac(mac))
            except ValueError:
                continue

        dhcp_ips: set[str] = {"10.10.0.1", "10.10.0.30"}
        if trusted_dhcp_servers is not None:
            dhcp_ips = {str(ip).strip() for ip in trusted_dhcp_servers if str(ip).strip()}

        domains = {str(dom).strip().rstrip(".").lower() for dom in (trusted_tls_certs or {}) if str(dom).strip()}

        with self._lock:
            self._trusted_macs = macs
            self._trusted_dhcp_ips = dhcp_ips
            self._pinned_domains = domains

    @staticmethod
    def _extract_src_mac(packet: Any) -> str:
        if Ether in packet and getattr(packet[Ether], "src", None):
            try:
                return normalize_mac(str(packet[Ether].src))
            except ValueError:
                return "00:00:00:00:00:00"
        return "00:00:00:00:00:00"

    @staticmethod
    def _dhcp_message_type(dhcp_layer: Any) -> int | None:
        mapping = {"2": 2, "offer": 2, "5": 5, "ack": 5}
        for opt in getattr(dhcp_layer, "options", []) or []:
            if isinstance(opt, tuple) and len(opt) >= 2 and opt[0] == "message-type":
                val = str(opt[1]).strip().lower()
                if val in mapping:
                    return mapping[val]
                try:
                    return int(opt[1])
                except (TypeError, ValueError):
                    return None
        return None

    def process_packet(self, packet: Any, now: float | None = None) -> list[dict[str, Any]]:
        """Inspect a packet for Rogue DHCP, ICMP Redirect, or HTTP Downgrade attacks."""
        _ = now
        alerts: list[dict[str, Any]] = []
        src_mac = self._extract_src_mac(packet)
        src_ip = str(packet[IP].src) if IP in packet else ""

        with self._lock:
            trusted_macs = set(self._trusted_macs)
            trusted_dhcp_ips = set(self._trusted_dhcp_ips)
            pinned_domains = set(self._pinned_domains)

        # 1. Rogue DHCP Server (UDP 67 -> 68 OFFER=2 or ACK=5 from untrusted IP/MAC)
        if UDP in packet and int(packet[UDP].sport) == 67 and int(packet[UDP].dport) == 68:
            if DHCP in packet or BOOTP in packet:
                msg_type = self._dhcp_message_type(packet[DHCP]) if DHCP in packet else 2
                if msg_type in (2, 5):
                    trusted_ip = bool(src_ip and src_ip in trusted_dhcp_ips)
                    trusted_mac = src_mac != "00:00:00:00:00:00" and src_mac in trusted_macs
                    if not (trusted_ip and trusted_mac):
                        alerts.append(
                            make_alert(
                                alert_type="DHCP_ROGUE_SERVER",
                                severity="CRITICAL",
                                risk_score=95,
                                source_mac=src_mac,
                                affected_ip=src_ip or "255.255.255.255",
                                detail=(
                                    f"Rogue DHCP response (type={msg_type}) from "
                                    f"IP={src_ip or 'unknown'} MAC={src_mac}"
                                ),
                            )
                        )

        # 2. ICMP Redirect (ICMP Type 5) from untrusted MAC
        if ICMP in packet and int(getattr(packet[ICMP], "type", -1)) == 5:
            if src_mac == "00:00:00:00:00:00" or src_mac not in trusted_macs:
                gw_ip = str(getattr(packet[ICMP], "gw", "") or src_ip)
                alerts.append(
                    make_alert(
                        alert_type="ICMP_REDIRECT",
                        severity="HIGH",
                        risk_score=85,
                        source_mac=src_mac,
                        affected_ip=gw_ip,
                        detail=(
                            f"Untrusted ICMP Redirect (type=5) from MAC={src_mac} "
                            f"advertising gateway {gw_ip}"
                        ),
                    )
                )

        # 3. HTTP Downgrade / SSL-strip targeting a pinned TLS domain on TCP port 80
        if TCP in packet and (int(packet[TCP].sport) == 80 or int(packet[TCP].dport) == 80) and pinned_domains:
            payload = bytes(packet[TCP].payload)
            if payload:
                matched_domain = None
                for match in (_HOST_HEADER_RE.search(payload), _LOC_HTTP_RE.search(payload)):
                    if match:
                        dom = match.group(1).decode("ascii", errors="ignore").strip().rstrip(".").lower()
                        if dom in pinned_domains:
                            matched_domain = dom
                            break
                if matched_domain and (src_mac == "00:00:00:00:00:00" or src_mac not in trusted_macs):
                    dst_ip = str(packet[IP].dst) if IP in packet else ""
                    alerts.append(
                        make_alert(
                            alert_type="HTTP_DOWNGRADE",
                            severity="HIGH",
                            risk_score=80,
                            source_mac=src_mac,
                            affected_ip=src_ip or dst_ip,
                            detail=(
                                f"Plaintext HTTP traffic/downgrade for TLS-pinned domain "
                                f"'{matched_domain}' via MAC={src_mac}"
                            ),
                        )
                    )

        return alerts
