"""Layer-2 ARP spoofing & anomaly detector."""

from __future__ import annotations

from collections import defaultdict, deque
import ipaddress
import threading
import time
from typing import Any

from scapy.layers.inet import IP
from scapy.layers.l2 import ARP, Ether

from models import is_valid_mac, make_alert, utc_now_iso


def _is_unicast_host_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_multicast or addr.is_loopback)


class ARPDetector:
    """Detects ARP IP-MAC mismatches, Ethernet/ARP header inconsistencies, and ARP floods."""

    def __init__(
        self,
        trusted_hosts: dict[str, str] | None = None,
        arp_rate_limit_per_sec: int = 15,
        window_seconds: float = 1.0,
        rate_alert_cooldown: float = 1.0,
        max_tracked_hosts: int = 4096,
    ) -> None:
        self._lock = threading.RLock()
        self.window_seconds = float(window_seconds)
        self.rate_alert_cooldown = float(rate_alert_cooldown)
        self.max_tracked_hosts = max(64, int(max_tracked_hosts))
        self._trusted_hosts: dict[str, str] = {}
        self._arp_rate_limit = 15
        self._packet_times: dict[str, deque[float]] = defaultdict(deque)
        self._last_rate_alert: dict[str, float] = {}
        self._observed_hosts: dict[str, dict[str, Any]] = {}
        self._dynamic_ip_mac: dict[str, str] = {}
        self.update_baseline(trusted_hosts or {}, arp_rate_limit_per_sec)

    def _record_observed_host(self, ip: str, mac: str) -> None:
        if not _is_unicast_host_ip(ip) or not is_valid_mac(mac) or mac == "ff:ff:ff:ff:ff:ff":
            return
        expected = self._trusted_hosts.get(ip)
        if expected is not None and expected != mac:
            # Never let a spoofed frame poison trusted host discovery records
            return
        now_iso = utc_now_iso()
        entry = self._observed_hosts.get(ip)
        if entry is None:
            if len(self._observed_hosts) >= self.max_tracked_hosts:
                oldest_ip = next(iter(self._observed_hosts))
                self._observed_hosts.pop(oldest_ip, None)
            self._observed_hosts[ip] = {
                "ip": ip,
                "mac": mac,
                "first_seen": now_iso,
                "last_seen": now_iso,
                "packets": 1,
            }
        else:
            entry["mac"] = mac
            entry["last_seen"] = now_iso
            entry["packets"] += 1

    def observe_ip_packet(self, packet: Any) -> None:
        """Observe non-ARP IPv4/Ethernet frames to keep host discovery inventory fresh."""
        if ARP in packet or IP not in packet or Ether not in packet:
            return
        ip_src = str(packet[IP].src or "").strip()
        eth_src = str(packet[Ether].src or "").strip().lower()
        with self._lock:
            self._record_observed_host(ip_src, eth_src)

    def get_discovered_hosts(self) -> list[dict[str, Any]]:
        """Return observed network hosts annotated with baseline trust status."""
        with self._lock:
            hosts: list[dict[str, Any]] = []
            for ip, entry in sorted(self._observed_hosts.items()):
                expected = self._trusted_hosts.get(ip)
                hosts.append(
                    {
                        **entry,
                        "trusted": expected is not None and expected == entry["mac"],
                    }
                )
            return hosts

    def update_baseline(
        self,
        trusted_hosts: dict[str, str],
        arp_rate_limit_per_sec: int,
    ) -> None:
        """Update trusted IP->MAC mappings and per-second rate limit."""
        normalized_hosts = {
            str(ip).strip(): str(mac).strip().lower()
            for ip, mac in trusted_hosts.items()
        }
        limit = max(1, int(arp_rate_limit_per_sec))
        with self._lock:
            self._trusted_hosts = normalized_hosts
            self._arp_rate_limit = limit

    def process_packet(self, packet: Any, now: float | None = None) -> list[dict]:
        """Inspect a Scapy packet for ARP spoofing or anomalous ARP traffic."""
        if ARP not in packet:
            return []

        arp_layer = packet[ARP]
        eth_src = packet[Ether].src.strip().lower() if Ether in packet and packet[Ether].src else ""
        arp_hwsrc = str(arp_layer.hwsrc or "").strip().lower()
        arp_psrc = str(arp_layer.psrc or "").strip()
        source_mac = eth_src or arp_hwsrc or "00:00:00:00:00:00"
        ts = float(now if now is not None else time.monotonic())

        alerts: list[dict] = []

        with self._lock:
            # 1. Ethernet source vs ARP sender hardware address mismatch
            header_inconsistent = bool(eth_src and arp_hwsrc and eth_src != arp_hwsrc)
            if header_inconsistent:
                alerts.append(
                    make_alert(
                        alert_type="ARP_HEADER_INCONSISTENCY",
                        severity="HIGH",
                        risk_score=80,
                        source_mac=eth_src,
                        affected_ip=arp_psrc,
                        detail=(
                            f"Ethernet src ({eth_src}) does not match ARP hwsrc "
                            f"({arp_hwsrc}) for IP {arp_psrc}"
                        ),
                    )
                )

            # 2. IP-MAC mismatch against trusted_hosts baseline or dynamic ARP flip
            trusted_mismatch = False
            expected_mac = self._trusted_hosts.get(arp_psrc)
            if expected_mac is not None:
                mismatched_arp = bool(arp_hwsrc and arp_hwsrc != expected_mac)
                mismatched_eth = bool(eth_src and eth_src != expected_mac)
                if mismatched_arp or mismatched_eth:
                    trusted_mismatch = True
                    offender_mac = eth_src if mismatched_eth else arp_hwsrc
                    alerts.append(
                        make_alert(
                            alert_type="ARP_IP_MAC_MISMATCH",
                            severity="CRITICAL",
                            risk_score=95,
                            source_mac=offender_mac,
                            affected_ip=arp_psrc,
                            detail=(
                                f"Trusted IP {arp_psrc} (expected {expected_mac}) "
                                f"claimed by ARP hwsrc={arp_hwsrc}, eth_src={eth_src or 'n/a'}"
                            ),
                        )
                    )
            elif _is_unicast_host_ip(arp_psrc) and is_valid_mac(arp_hwsrc) and not header_inconsistent:
                prev_mac = self._dynamic_ip_mac.get(arp_psrc)
                if prev_mac is not None and prev_mac != arp_hwsrc:
                    offender = eth_src or arp_hwsrc
                    alerts.append(
                        make_alert(
                            alert_type="ARP_IP_MAC_MISMATCH",
                            severity="HIGH",
                            risk_score=85,
                            source_mac=offender,
                            affected_ip=arp_psrc,
                            detail=(
                                f"Dynamic ARP flip detected for {arp_psrc}: "
                                f"previously {prev_mac}, now claimed by {arp_hwsrc}"
                            ),
                        )
                    )
                if len(self._dynamic_ip_mac) >= self.max_tracked_hosts and arp_psrc not in self._dynamic_ip_mac:
                    oldest_dyn = next(iter(self._dynamic_ip_mac))
                    self._dynamic_ip_mac.pop(oldest_dyn, None)
                self._dynamic_ip_mac[arp_psrc] = arp_hwsrc

            if not header_inconsistent and not trusted_mismatch:
                self._record_observed_host(arp_psrc, arp_hwsrc)

            # 3. Sliding-window ARP packet rate anomaly (bounded tracker against MAC-spoof flood)
            if source_mac not in self._packet_times and len(self._packet_times) >= self.max_tracked_hosts:
                stale_macs = [
                    m for m, dq in self._packet_times.items() if not dq or dq[-1] <= ts - self.window_seconds
                ]
                for m in stale_macs[: max(1, len(stale_macs))]:
                    self._packet_times.pop(m, None)
                    self._last_rate_alert.pop(m, None)
                if len(self._packet_times) >= self.max_tracked_hosts:
                    oldest_mac = next(iter(self._packet_times))
                    self._packet_times.pop(oldest_mac, None)
                    self._last_rate_alert.pop(oldest_mac, None)
            history = self._packet_times[source_mac]
            history.append(ts)
            cutoff = ts - self.window_seconds
            while history and history[0] <= cutoff:
                history.popleft()

            if len(history) > self._arp_rate_limit:
                last_alert_ts = self._last_rate_alert.get(source_mac, float("-inf"))
                if (ts - last_alert_ts) >= self.rate_alert_cooldown:
                    self._last_rate_alert[source_mac] = ts
                    alerts.append(
                        make_alert(
                            alert_type="ARP_RATE_ANOMALY",
                            severity="HIGH",
                            risk_score=75,
                            source_mac=source_mac,
                            affected_ip=arp_psrc,
                            detail=(
                                f"ARP rate {len(history)} pkt/{self.window_seconds:.1f}s "
                                f"from {source_mac} exceeded limit {self._arp_rate_limit}"
                            ),
                        )
                    )

        return alerts
