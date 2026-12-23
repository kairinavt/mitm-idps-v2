"""Layer-7 DNS spoofing detector (baseline mismatch & Transaction ID conflict)."""

from __future__ import annotations

import threading
import time
from typing import Any

from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether

from models import make_alert


def _normalize_domain(name: Any) -> str:
    if isinstance(name, bytes):
        text = name.decode("utf-8", errors="ignore")
    else:
        text = str(name or "")
    return text.strip().rstrip(".").lower()


def _extract_qname(dns_layer: Any) -> str:
    """Extract normalized query name across PacketListField and single-DNSQR forms."""
    qd = (
        dns_layer.getfieldval("qd")
        if hasattr(dns_layer, "getfieldval")
        else getattr(dns_layer, "qd", None)
    )
    if qd is None:
        return ""
    if isinstance(qd, list):
        if not qd:
            return ""
        first_q = qd[0]
    else:
        first_q = qd
    return _normalize_domain(getattr(first_q, "qname", ""))


def _iter_dns_answers(dns_layer: Any) -> list[Any]:
    """Iterate DNS answer RRs across both Scapy linked-list and list representations."""
    ancount = int(getattr(dns_layer, "ancount", 0) or 0)
    an = dns_layer.getfieldval("an") if hasattr(dns_layer, "getfieldval") else getattr(dns_layer, "an", None)
    if an is None:
        return []

    seeds = an if isinstance(an, list) else [an]
    records: list[Any] = []
    limit = ancount if ancount > 0 else 64
    for item in seeds:
        current = item
        while current is not None and len(records) < limit:
            if isinstance(current, DNSRR) or hasattr(current, "rdata"):
                records.append(current)
                current = getattr(current, "payload", None)
                if current is None or type(current).__name__ == "NoPayload":
                    break
            else:
                break
    return records


class DNSDetector:
    """Detects DNS responses conflicting with baseline or prior Transaction ID answers."""

    def __init__(
        self,
        trusted_dns: dict[str, list[str]] | None = None,
        tx_ttl_seconds: float = 10.0,
        max_tx_entries: int = 10_000,
    ) -> None:
        self._lock = threading.RLock()
        self.tx_ttl_seconds = float(tx_ttl_seconds)
        self.max_tx_entries = max(128, int(max_tx_entries))
        self._trusted_dns: dict[str, set[str]] = {}
        self._seen_tx: dict[tuple[int, str], tuple[float, set[str]]] = {}
        self.update_baseline(trusted_dns or {})

    def update_baseline(self, trusted_dns: dict[str, list[str]]) -> None:
        """Normalize and store trusted domain -> allowed IP set mappings."""
        normalized: dict[str, set[str]] = {}
        for domain, ips in trusted_dns.items():
            dom = _normalize_domain(domain)
            if not dom:
                continue
            normalized[dom] = {str(ip).strip() for ip in ips if str(ip).strip()}
        with self._lock:
            self._trusted_dns = normalized

    def _prune_expired(self, now: float) -> None:
        cutoff = now - self.tx_ttl_seconds
        expired = [key for key, (ts, _) in self._seen_tx.items() if ts < cutoff]
        for key in expired:
            del self._seen_tx[key]

    def process_packet(self, packet: Any, now: float | None = None) -> list[dict]:
        """Inspect DNS response packets for baseline violations or TXID conflicts."""
        if DNS not in packet:
            return []

        dns_layer = packet[DNS]
        if int(getattr(dns_layer, "qr", 0)) != 1:
            return []

        qname = _extract_qname(dns_layer)
        if not qname:
            return []

        answer_ips: set[str] = set()
        for rr in _iter_dns_answers(dns_layer):
            rr_type = getattr(rr, "type", None)
            if rr_type in (1, 28, "A", "AAAA"):
                rdata = getattr(rr, "rdata", None)
                if isinstance(rdata, bytes):
                    rdata_str = rdata.decode("utf-8", errors="ignore").strip()
                else:
                    rdata_str = str(rdata or "").strip()
                if rdata_str:
                    answer_ips.add(rdata_str)

        if not answer_ips:
            return []

        txid = int(getattr(dns_layer, "id", 0))
        source_mac = (
            packet[Ether].src.strip().lower()
            if Ether in packet and packet[Ether].src
            else "00:00:00:00:00:00"
        )
        affected_ip = str(packet[IP].dst) if IP in packet and packet[IP].dst else ""
        ts = float(now if now is not None else time.monotonic())

        alerts: list[dict] = []

        with self._lock:
            self._prune_expired(ts)

            # 1. Baseline check
            expected_ips = self._trusted_dns.get(qname)
            if expected_ips is not None and not answer_ips.issubset(expected_ips):
                unexpected = sorted(answer_ips - expected_ips)
                alerts.append(
                    make_alert(
                        alert_type="DNS_SPOOF",
                        severity="CRITICAL",
                        risk_score=90,
                        source_mac=source_mac,
                        affected_ip=affected_ip,
                        detail=(
                            f"DNS baseline mismatch for {qname} (txid={txid}): "
                            f"got {sorted(answer_ips)}, expected subset of {sorted(expected_ips)} "
                            f"(unexpected: {unexpected})"
                        ),
                    )
                )

            # 2. Transaction ID conflict check (e.g. race condition spoofing)
            tx_key = (txid, qname)
            prior = self._seen_tx.get(tx_key)
            if prior is not None:
                _, prior_ips = prior
                if prior_ips != answer_ips:
                    alerts.append(
                        make_alert(
                            alert_type="DNS_SPOOF",
                            severity="CRITICAL",
                            risk_score=95,
                            source_mac=source_mac,
                            affected_ip=affected_ip,
                            detail=(
                                f"DNS Transaction ID conflict for {qname} (txid={txid}): "
                                f"previously {sorted(prior_ips)}, conflicting {sorted(answer_ips)}"
                            ),
                        )
                    )

            if tx_key not in self._seen_tx and len(self._seen_tx) >= self.max_tx_entries:
                oldest_key = min(self._seen_tx.items(), key=lambda kv: kv[1][0])[0]
                self._seen_tx.pop(oldest_key, None)
            self._seen_tx[tx_key] = (ts, set(answer_ips))

        return alerts
