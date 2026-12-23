"""Central IDPS orchestrator coordinating detectors, firewall, storage, and metrics."""

from __future__ import annotations

from collections import deque
import copy
import difflib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any, Callable

from scapy.layers.dns import DNS
from scapy.layers.inet import TCP
from scapy.layers.l2 import ARP, Ether

from anomaly_detector import BehavioralAnomalyDetector
from detector import ARPDetector
from dns_detector import DNSDetector
from firewall import FirewallManager, ProtectedMacError
from lan_detector import LANMitMDetector
from models import (
    SHA256_HEX_REGEX,
    VALID_MODES,
    VALID_SEVERITIES,
    is_valid_mac,
    make_alert,
    normalize_mac,
    utc_now_iso,
)
from notifier import WebhookNotifier
from pcap_store import PcapEvidenceStore
from storage import AlertStorage
from tls_detector import TLSDetector

VALID_TICKET_STATUSES = {"OPEN", "INVESTIGATING", "CONTAINED", "CLOSED"}
VALID_TICKET_PRIORITIES = {"P1", "P2", "P3", "P4"}
VALID_CHAT_ROLES = {"ADMIN", "ANALYST", "VIEWER", "NETOPS", "LEAD", "MEMBER", "SYSTEM"}

MAX_PCAP_REPLAY_BYTES = 10 * 1024 * 1024
MAX_PCAP_REPLAY_PACKETS = 5000
MAX_PCAP_PACE_MS = 2000
MAX_PCAP_UPLOAD_BYTES = max(10, int(os.environ.get("IDPS_MAX_PCAP_UPLOAD_MB", "200"))) * 1024 * 1024
MAX_PCAP_STREAM_PACKETS = max(5000, int(os.environ.get("IDPS_MAX_PCAP_STREAM_PACKETS", "200000")))
PCAP_RESULT_ALERT_PREVIEW_LIMIT = 200
DETERMINISTIC_AUTO_BLOCK_TYPES = frozenset(
    {
        "ARP_IP_MAC_MISMATCH",
        "ARP_HEADER_INCONSISTENCY",
        "ARP_RATE_ANOMALY",
        "DNS_SPOOF",
        "CERT_MISMATCH",
        "DHCP_ROGUE_SERVER",
        "ICMP_REDIRECT",
        "HTTP_DOWNGRADE",
    }
)
BEHAVIORAL_ML_ALERT_TYPES = frozenset(
    {
        "ML_ISOLATION_ANOMALY",
        "ML_RF_CLASSIFICATION",
    }
)
PCAP_MAGIC_PREFIXES = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)


def is_valid_pcap_magic(header: bytes) -> bool:
    """Return True if header begins with a recognized libpcap or pcapng magic number."""
    return isinstance(header, (bytes, bytearray)) and len(header) >= 4 and bytes(header[:4]) in PCAP_MAGIC_PREFIXES


DEFAULT_BASELINE: dict[str, Any] = {
    "interface": "eth0",
    "mode": "IPS",
    "arp_rate_limit_per_sec": 15,
    "trusted_hosts": {
        "10.10.0.10": "02:42:0a:0a:00:10",
        "10.10.0.30": "02:42:0a:0a:00:30",
    },
    "trusted_dns": {
        "lab.internal": ["10.10.0.30"],
    },
    "trusted_tls_certs": {
        "lab.internal": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    "trusted_dhcp_servers": ["10.10.0.1", "10.10.0.30"],
}


class IDPSEngine:
    """Coordinates packet inspection, prevention policy, persistence, and live metrics."""

    def __init__(
        self,
        baseline_path: str | Path | None = None,
        db_path: str | Path | None = None,
        dry_run: bool = False,
        persist_baseline: bool = True,
        status_window_seconds: float = 120.0,
        dedup_window_seconds: float = 3.0,
        correlation_window_seconds: float = 60.0,
        ml_artifacts_dir: str | Path | None = None,
        ml_policy: dict[str, Any] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.baseline_path = (
            Path(baseline_path)
            if baseline_path is not None
            else Path(__file__).resolve().parent / "baseline.json"
        )
        self.persist_baseline = bool(persist_baseline)
        self.status_window_seconds = float(status_window_seconds)
        self.dedup_window_seconds = float(dedup_window_seconds)
        self.correlation_window_seconds = float(correlation_window_seconds)

        self._baseline = self._load_baseline(self.baseline_path)
        self._mode = self._baseline["mode"]

        self.storage = AlertStorage(db_path=db_path)
        self.storage.seed_default_groups()
        if self.persist_baseline:
            pcap_base = (
                self.baseline_path.parent
                if self.storage.backend == "postgresql"
                else Path(self.storage.db_path).parent
            )
            pcap_dir = pcap_base / "pcaps"
        else:
            pcap_dir = None
        self.pcap_store = PcapEvidenceStore(storage_dir=pcap_dir)
        self.notifier = WebhookNotifier(storage=self.storage)
        self.firewall = FirewallManager(
            protected_macs=self._baseline["trusted_hosts"].values(),
            dry_run=dry_run,
            storage=self.storage,
        )
        self.arp_detector = ARPDetector(
            trusted_hosts=self._baseline["trusted_hosts"],
            arp_rate_limit_per_sec=self._baseline["arp_rate_limit_per_sec"],
        )
        self.dns_detector = DNSDetector(
            trusted_dns=self._baseline["trusted_dns"],
        )
        self.tls_detector = TLSDetector(
            trusted_tls_certs=self._baseline["trusted_tls_certs"],
        )
        self.lan_detector = LANMitMDetector(
            trusted_hosts=self._baseline["trusted_hosts"],
            trusted_tls_certs=self._baseline["trusted_tls_certs"],
            trusted_dhcp_servers=self._baseline.get("trusted_dhcp_servers"),
        )
        persisted_policy = self.storage.get_config("ml_policy")
        effective_policy = ml_policy if ml_policy is not None else persisted_policy
        self.anomaly_detector = BehavioralAnomalyDetector(
            ml_artifacts_dir=ml_artifacts_dir,
            ml_policy=effective_policy,
        )

        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._ticket_listeners: list[Callable[[str, dict[str, Any]], None]] = []
        self._pkt_times: dict[str, deque[float]] = {
            "arp": deque(),
            "dns": deque(),
            "tls": deque(),
            "total": deque(),
        }
        self._recent_alerts: deque[tuple[float, str, str, int]] = deque()
        self._last_emitted: dict[tuple[str, str, str], float] = {}
        self._suppressed_duplicates = 0
        self._mac_stages: dict[str, deque[tuple[float, str]]] = {}
        self._total_packets = 0

    @staticmethod
    def _validate_and_normalize_baseline(raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise ValueError("Baseline payload must be a JSON object")

        interface = str(raw.get("interface", "eth0")).strip() or "eth0"
        mode = str(raw.get("mode", "IPS")).strip().upper()
        if mode not in VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(VALID_MODES)}")

        try:
            arp_limit = int(raw.get("arp_rate_limit_per_sec", 15))
        except (TypeError, ValueError) as exc:
            raise ValueError("arp_rate_limit_per_sec must be an integer") from exc
        if arp_limit < 1:
            raise ValueError("arp_rate_limit_per_sec must be >= 1")

        raw_hosts = raw.get("trusted_hosts", {})
        if not isinstance(raw_hosts, dict):
            raise ValueError("trusted_hosts must be an object mapping IP -> MAC")
        trusted_hosts: dict[str, str] = {}
        for ip, mac in raw_hosts.items():
            ip_str = str(ip).strip()
            if not ip_str:
                raise ValueError("trusted_hosts IP key cannot be empty")
            trusted_hosts[ip_str] = normalize_mac(str(mac))

        raw_dns = raw.get("trusted_dns", {})
        if not isinstance(raw_dns, dict):
            raise ValueError("trusted_dns must be an object mapping domain -> list of IPs")
        trusted_dns: dict[str, list[str]] = {}
        for domain, ips in raw_dns.items():
            dom = str(domain).strip().rstrip(".").lower()
            if not dom:
                raise ValueError("trusted_dns domain cannot be empty")
            if not isinstance(ips, list):
                raise ValueError(f"trusted_dns[{domain!r}] must be a list of IP strings")
            cleaned_ips = [str(item).strip() for item in ips if str(item).strip()]
            trusted_dns[dom] = cleaned_ips

        raw_certs = raw.get("trusted_tls_certs", {})
        if not isinstance(raw_certs, dict):
            raise ValueError("trusted_tls_certs must be an object mapping domain -> SHA-256 hex")
        trusted_tls_certs: dict[str, str] = {}
        for domain, sha in raw_certs.items():
            dom = str(domain).strip().rstrip(".").lower()
            if not dom:
                raise ValueError("trusted_tls_certs domain cannot be empty")
            sha_str = str(sha).strip().lower()
            if not SHA256_HEX_REGEX.match(sha_str):
                raise ValueError(
                    f"Invalid SHA-256 hex fingerprint for {dom!r}: expected 64 lowercase hex chars"
                )
            trusted_tls_certs[dom] = sha_str

        raw_dhcp = raw.get("trusted_dhcp_servers", ["10.10.0.1", "10.10.0.30"])
        if not isinstance(raw_dhcp, list):
            raise ValueError("trusted_dhcp_servers must be a list of IP strings")
        trusted_dhcp_servers = [str(ip).strip() for ip in raw_dhcp if str(ip).strip()]

        return {
            "interface": interface,
            "mode": mode,
            "arp_rate_limit_per_sec": arp_limit,
            "trusted_hosts": trusted_hosts,
            "trusted_dns": trusted_dns,
            "trusted_tls_certs": trusted_tls_certs,
            "trusted_dhcp_servers": trusted_dhcp_servers,
        }

    def _load_baseline(self, path: Path) -> dict[str, Any]:
        if path.exists():
            with path.open("r", encoding="utf-8") as fh:
                raw = json.load(fh)
            return self._validate_and_normalize_baseline(raw)
        return self._validate_and_normalize_baseline(copy.deepcopy(DEFAULT_BASELINE))

    def register_alert_listener(self, callback: Callable[[dict[str, Any]], None]) -> None:
        """Register a listener invoked whenever an alert is processed."""
        with self._lock:
            self._listeners.append(callback)

    def register_ticket_listener(self, callback: Callable[[str, dict[str, Any]], None]) -> None:
        """Register a listener invoked on ticket_update and ticket_message events."""
        with self._lock:
            self._ticket_listeners.append(callback)

    def _notify_ticket_listeners(self, event_name: str, payload: dict[str, Any]) -> None:
        with self._lock:
            listeners = list(self._ticket_listeners)
        for callback in listeners:
            try:
                callback(event_name, dict(payload))
            except Exception:
                pass

    @staticmethod
    def _alert_stage(alert_type: str) -> str | None:
        if alert_type.startswith("ARP_"):
            return "L2_ARP"
        if alert_type == "DHCP_ROGUE_SERVER":
            return "L2_DHCP"
        if alert_type == "ICMP_REDIRECT":
            return "L3_ICMP"
        if alert_type == "DNS_SPOOF":
            return "L7_DNS"
        if alert_type == "TLS_CERT_MISMATCH" or alert_type == "CERT_MISMATCH":
            return "L7_TLS"
        if alert_type == "HTTP_DOWNGRADE":
            return "L7_HTTP"
        if alert_type in ("ML_ISOLATION_ANOMALY", "ML_RF_CLASSIFICATION"):
            return "ML_ANOMALY"
        return None

    def _record_packet_metric(self, packet: Any, now: float) -> None:
        cutoff = now - 1.0
        is_tls = False
        if TCP in packet:
            tcp_layer = packet[TCP]
            sport = int(getattr(tcp_layer, "sport", 0) or 0)
            dport = int(getattr(tcp_layer, "dport", 0) or 0)
            # Exclude Dashboard HTTP/WebSocket traffic on port 8000 from telemetry
            if 8000 in (sport, dport):
                return
            payload = bytes(tcp_layer.payload)
            if 443 in (sport, dport) or (
                len(payload) >= 2 and payload[0] in (0x16, 0x17) and payload[1] == 0x03
            ):
                is_tls = True

        with self._lock:
            self._total_packets += 1
            buckets = ["total"]
            if ARP in packet:
                buckets.append("arp")
            if DNS in packet:
                buckets.append("dns")
            if is_tls:
                buckets.append("tls")
            for key in buckets:
                dq = self._pkt_times[key]
                dq.append(now)
                while dq and dq[0] < cutoff:
                    dq.popleft()

    def process_packet(self, packet: Any, now: float | None = None) -> list[dict[str, Any]]:
        """Run packet through ARP, DNS, and TLS detectors and enforce policy."""
        ts = float(now if now is not None else time.monotonic())
        self.prune_expired_quarantines(now=ts)
        self._record_packet_metric(packet, ts)
        self.arp_detector.observe_ip_packet(packet)

        if Ether in packet and packet[Ether].src:
            self.pcap_store.record_packet(str(packet[Ether].src), packet)

        detected: list[dict[str, Any]] = []
        detected.extend(self.arp_detector.process_packet(packet, now=ts))
        detected.extend(self.dns_detector.process_packet(packet, now=ts))
        detected.extend(self.tls_detector.process_packet(packet, now=ts))
        detected.extend(self.lan_detector.process_packet(packet, now=ts))
        detected.extend(self.anomaly_detector.process_packet(packet, now=ts))

        handled: list[dict[str, Any]] = []
        for alert in detected:
            dedup_key = (
                str(alert.get("type", "")),
                str(alert.get("source_mac", "")),
                str(alert.get("affected_ip", "")),
            )
            with self._lock:
                last_ts = self._last_emitted.get(dedup_key)
                if last_ts is not None and (ts - last_ts) < self.dedup_window_seconds:
                    self._suppressed_duplicates += 1
                    continue
                if len(self._last_emitted) >= 2048:
                    dedup_cutoff = ts - self.dedup_window_seconds
                    stale_keys = [k for k, v in self._last_emitted.items() if v < dedup_cutoff]
                    for k in stale_keys:
                        self._last_emitted.pop(k, None)
                    if len(self._last_emitted) >= 2048:
                        self._last_emitted.clear()
                self._last_emitted[dedup_key] = ts
            handled.append(self.handle_alert(alert, now=ts, packet=packet))
        return handled

    def _update_mac_correlation(self, enriched: dict[str, Any], ts: float) -> None:
        mac = str(enriched.get("source_mac", ""))
        stage = self._alert_stage(str(enriched.get("type", "")))
        if not mac or mac == "00:00:00:00:00:00" or stage is None:
            return
        dq = self._mac_stages.setdefault(mac, deque())
        dq.append((ts, stage))
        cutoff = ts - self.correlation_window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        stages = sorted({st for _, st in dq})
        if len(stages) >= 2:
            enriched["risk_score"] = 100
            enriched["severity"] = "CRITICAL"
            tag = f" [CORRELATED MULTI-STAGE MitM: {', '.join(stages)}]"
            if tag not in enriched["detail"]:
                enriched["detail"] = f"{enriched['detail']}{tag}"

    def _get_correlated_threats(self, ts: float) -> list[dict[str, Any]]:
        cutoff = ts - self.correlation_window_seconds
        threats: list[dict[str, Any]] = []
        stale_macs: list[str] = []
        for mac, dq in self._mac_stages.items():
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                stale_macs.append(mac)
                continue
            stages = sorted({st for _, st in dq})
            if len(stages) >= 2:
                threats.append({"mac": mac, "stages": stages})
        for stale_mac in stale_macs:
            del self._mac_stages[stale_mac]
        return threats

    def _decide_ips_action(
        self,
        alert: dict[str, Any],
        *,
        is_correlated: bool,
    ) -> tuple[bool, int | None, str]:
        """Hybrid IPS policy: deterministic rules block permanently; ML enforces 3-tier confidence policy."""
        alert_type = str(alert.get("type", "")).strip().upper()
        if alert_type in DETERMINISTIC_AUTO_BLOCK_TYPES:
            return True, None, "deterministic_rule"
        if alert_type in BEHAVIORAL_ML_ALERT_TYPES:
            policy = self.anomaly_detector.get_policy()
            if not policy.get("auto_prevent", True):
                return False, None, "ml_auto_prevent_disabled"
            conf = float(alert.get("risk_score", 0) or 0) / 100.0
            if alert_type == "ML_RF_CLASSIFICATION":
                if conf >= float(policy["block_confidence"]):
                    return True, None, "ml_rf_permanent_block"
                if conf >= float(policy["quarantine_confidence"]):
                    return True, int(policy["quarantine_ttl_seconds"]), "ml_rf_quarantine_ttl"
                return False, None, "ml_rf_alert_only"
            if conf >= 0.65:
                return True, int(policy["quarantine_ttl_seconds"]), "ml_iforest_quarantine_ttl"
            return False, None, "ml_iforest_alert_only"
        if is_correlated:
            return True, None, "multistage_correlated"
        return False, None, "alert_only"

    def handle_alert(
        self,
        alert: dict[str, Any],
        now: float | None = None,
        packet: Any = None,
    ) -> dict[str, Any]:
        """Apply IPS/IDS prevention policy, correlate multi-stage attacks, persist, and notify."""
        ts = float(now if now is not None else time.monotonic())
        enriched = dict(alert)

        with self._lock:
            self._update_mac_correlation(enriched, ts)
            is_correlated = "CORRELATED MULTI-STAGE MitM" in str(enriched.get("detail", ""))
            ev_mac = str(enriched.get("source_mac", "")).strip().lower()
            if ev_mac and ev_mac != "00:00:00:00:00:00":
                self.anomaly_detector.record_threat_event(
                    ev_mac,
                    float(enriched.get("risk_score", 50)),
                    str(enriched.get("type", "")),
                    now=ts,
                    event_id=str(enriched.get("id", "")),
                )

            mode = self._mode
            ttl_sec: int | None = None
            if mode == "IPS":
                mac = enriched.get("source_mac", "")
                should_block, ttl_sec, _ = self._decide_ips_action(
                    enriched, is_correlated=is_correlated
                )
                if should_block and mac and mac != "00:00:00:00:00:00":
                    try:
                        enriched["action_taken"] = self.firewall.block_mac(
                            mac,
                            reason=f"{enriched.get('type')}: {enriched.get('detail', '')}",
                            ttl_seconds=ttl_sec,
                        )
                        if enriched["action_taken"] == "BLOCKED_BY_IPTABLES":
                            audit_detail = (
                                f"Auto-quarantined for {ttl_sec}s on {enriched.get('type')}: {enriched.get('detail', '')}"
                                if ttl_sec is not None
                                else f"Auto-blocked permanently on {enriched.get('type')}: {enriched.get('detail', '')}"
                            )
                            self.storage.record_audit(
                                "IDPS Engine",
                                "SYSTEM",
                                "AUTO_BLOCK",
                                mac,
                                audit_detail,
                            )
                    except (ProtectedMacError, ValueError):
                        # Self-lockout protection or unidentifiable MAC -> never block
                        enriched["action_taken"] = "ALERT_ONLY"
                else:
                    enriched["action_taken"] = "ALERT_ONLY"
            else:
                enriched["action_taken"] = "ALERT_ONLY"

            self.storage.save_alert(enriched)
            if packet is not None:
                self.pcap_store.record_alert_packet(
                    str(enriched["id"]),
                    str(enriched.get("source_mac", "")),
                    packet,
                )
            self._recent_alerts.append(
                (ts, str(enriched["id"]), str(enriched["severity"]).upper(), int(enriched["risk_score"]))
            )
            cutoff = ts - self.status_window_seconds
            while self._recent_alerts and self._recent_alerts[0][0] < cutoff:
                self._recent_alerts.popleft()

            ticket_events: list[tuple[str, dict[str, Any]]] = []
            src_mac = str(enriched.get("source_mac", "")).strip().lower()
            if src_mac and src_mac != "00:00:00:00:00:00" and is_valid_mac(src_mac):
                ticket, created = self.storage.get_or_create_attacker_ticket(
                    attacker_mac=src_mac,
                    alert_type=str(enriched["type"]),
                    severity=str(enriched["severity"]),
                    action_taken=str(enriched["action_taken"]),
                )
                if created:
                    sys_msg = self.storage.add_ticket_message(
                        ticket["id"],
                        sender_name="IDPS Engine",
                        sender_role="SYSTEM",
                        message=(
                            f"Ticket opened automatically on {enriched['type']} "
                            f"({enriched['severity']}). Action: {enriched['action_taken']}."
                        ),
                    )
                    ticket = self.storage.get_ticket(ticket["id"]) or ticket
                    ticket_events.append(("ticket_message", sys_msg))
                elif enriched["action_taken"] == "BLOCKED_BY_IPTABLES":
                    auto_msg = (
                        f"IPS temporarily quarantined attacker MAC for {ttl_sec}s via iptables (high-confidence ML)."
                        if ttl_sec is not None
                        else "IPS automatically isolated attacker MAC via iptables."
                    )
                    sys_msg = self.storage.add_ticket_message(
                        ticket["id"],
                        sender_name="IDPS Engine",
                        sender_role="SYSTEM",
                        message=auto_msg,
                    )
                    ticket = self.storage.get_ticket(ticket["id"]) or ticket
                    ticket_events.append(("ticket_message", sys_msg))
                ticket_events.append(("ticket_update", ticket))

            listeners = list(self._listeners)

        for callback in listeners:
            try:
                callback(dict(enriched))
            except Exception:
                # Never let a UI/WS listener crash packet processing
                pass

        self.notifier.notify_alert(
            enriched,
            is_correlated=("CORRELATED MULTI-STAGE MitM" in str(enriched.get("detail", ""))),
        )

        for event_name, payload in ticket_events:
            self._notify_ticket_listeners(event_name, payload)

        return enriched

    def prune_expired_quarantines(self, now: float | None = None) -> list[str]:
        """Expire temporary MAC quarantines and log automatic unblocks."""
        removed = self.firewall.prune_expired(now=now)
        for mac in removed:
            self.storage.record_audit(
                "IDPS Engine",
                "SYSTEM",
                "AUTO_UNBLOCK",
                mac,
                "Temporary quarantine TTL expired",
            )
        return removed

    def resolve_alert(self, alert_id: str, actor: str = "operator", role: str = "ANALYST") -> bool:
        """Acknowledge/resolve an alert so it no longer elevates active network status."""
        aid = str(alert_id).strip()
        if not aid:
            return False
        with self._lock:
            before = len(self._recent_alerts)
            self._recent_alerts = deque(
                item for item in self._recent_alerts if item[1] != aid
            )
            removed_recent = len(self._recent_alerts) < before
            marked_db = self.storage.mark_alert_resolved(aid, utc_now_iso())
            if removed_recent or marked_db:
                self.storage.record_audit(actor, role, "RESOLVE_ALERT", aid, "Alert acknowledged")
            return removed_recent or marked_db

    def resolve_all_active(self, actor: str = "operator", role: str = "ANALYST") -> int:
        """Resolve all active alerts in the status window and return network status to SAFE."""
        with self._lock:
            ids = [item[1] for item in self._recent_alerts]
            count = self.storage.mark_all_resolved(ids, utc_now_iso())
            self._recent_alerts.clear()
            self._mac_stages.clear()
            self.storage.record_audit(
                actor,
                role,
                "RESOLVE_ALL",
                "status",
                f"Marked {count} active alert(s) resolved",
            )
            return count

    def _compute_network_status(self, now: float) -> str:
        cutoff = now - self.status_window_seconds
        while self._recent_alerts and self._recent_alerts[0][0] < cutoff:
            self._recent_alerts.popleft()

        status = "SAFE"
        for _, _, severity, risk_score in self._recent_alerts:
            if severity == "CRITICAL" or risk_score >= 80:
                return "CRITICAL"
            if severity in ("HIGH", "MEDIUM") or risk_score >= 40:
                status = "SUSPICIOUS"
        return status

    def get_status(self, now: float | None = None) -> dict[str, Any]:
        """Return current network health, mode, firewall count, and packets/sec."""
        ts = float(now if now is not None else time.monotonic())
        cutoff = ts - 1.0
        with self._lock:
            self.prune_expired_quarantines(now=ts)
            pps: dict[str, int] = {}
            for key, dq in self._pkt_times.items():
                while dq and dq[0] < cutoff:
                    dq.popleft()
                pps[key] = len(dq)

            blocked_entries = self.firewall.get_blocked_macs(now=ts)
            network_status = self._compute_network_status(ts)
            correlated_threats = self._get_correlated_threats(ts)

            return {
                "network_status": network_status,
                "mode": self._mode,
                "database_backend": self.storage.backend,
                "interface": self._baseline["interface"],
                "blocked_mac_count": len(blocked_entries),
                "blocked_macs": [entry["mac"] for entry in blocked_entries],
                "total_alerts": self.storage.count_alerts(),
                "unresolved_recent_count": len(self._recent_alerts),
                "suppressed_duplicates": self._suppressed_duplicates,
                "correlated_threats": correlated_threats,
                "total_packets": self._total_packets,
                "packets_per_sec": pps,
                "active_tls_sessions": self.tls_detector.active_session_count(),
                "ml_summary": self.anomaly_detector.get_summary(now=ts),
                "prevention_policy": self.anomaly_detector.get_policy(),
            }

    def get_analytics(self, now: float | None = None) -> dict[str, Any]:
        """Return full ML model metrics, dataset stats, policy, and per-MAC risk profiles."""
        ts = float(now if now is not None else time.monotonic())
        return self.anomaly_detector.get_analytics(now=ts)

    def get_ml_policy(self) -> dict[str, Any]:
        """Return the active ML detection & 3-tier prevention policy."""
        return self.anomaly_detector.get_policy()

    def update_ml_policy(
        self,
        payload: dict[str, Any],
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Validate, apply, and persist ML prevention thresholds."""
        updated = self.anomaly_detector.update_policy(payload)
        self.storage.set_config("ml_policy", updated)
        self.storage.record_audit(
            actor,
            role,
            "ML_POLICY_UPDATE",
            "ml_policy",
            (
                f"enabled={updated['enabled']}, auto_prevent={updated['auto_prevent']}, "
                f"alert>={updated['alert_confidence']}, quarantine>={updated['quarantine_confidence']}, "
                f"block>={updated['block_confidence']}, ttl={updated['quarantine_ttl_seconds']}s"
            ),
        )
        return updated

    def retrain_ml_model(
        self,
        *,
        n_estimators: int = 100,
        max_depth: int | None = 10,
        min_samples_leaf: int = 1,
        max_features: str | float = "sqrt",
        iforest_contamination: float = 0.08,
        samples_per_class: int = 350,
        include_synthetic: bool = True,
        reset_custom_data: bool = False,
        tune_hyperparameters: bool = False,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Retrain the Hybrid Random Forest + Isolation Forest models and log an audit record."""
        model_info = self.anomaly_detector.retrain(
            n_estimators=n_estimators,
            max_depth=max_depth,
            min_samples_leaf=min_samples_leaf,
            max_features=max_features,
            iforest_contamination=iforest_contamination,
            samples_per_class=samples_per_class,
            include_synthetic=include_synthetic,
            reset_custom_data=reset_custom_data,
            tune_hyperparameters=tune_hyperparameters,
        )
        metrics = model_info.get("metrics") or {}
        action_name = "ML_AUTOTUNE" if tune_hyperparameters else "ML_RETRAIN"
        self.storage.record_audit(
            actor,
            role,
            action_name,
            "hybrid_rf_iforest",
            (
                f"Retrained Hybrid ML (tuned={tune_hyperparameters}, "
                f"trees={model_info.get('n_estimators')}, depth={model_info.get('max_depth')}, "
                f"leaf={model_info.get('min_samples_leaf')}, macro_f1={metrics.get('macro_f1', 0.0):.4f}, "
                f"cv_f1={metrics.get('cv_f1_mean', 0.0):.4f}, "
                f"custom={model_info.get('custom_samples', 0)}, "
                f"train={model_info.get('train_samples', 0)})"
            ),
        )
        return self.get_analytics()

    def add_ml_pcap_dataset(
        self,
        label: str,
        pcap_bytes: bytes,
        filename: str = "labeled.pcap",
        *,
        retrain: bool = True,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Extract labeled 10D flow windows from uploaded PCAP bytes and optionally retrain."""
        res = self.anomaly_detector.ml_classifier.add_pcap_samples(
            label=label,
            pcap_bytes=pcap_bytes,
            filename=filename,
            retrain_after=retrain,
        )
        self.storage.record_audit(
            actor,
            role,
            "ML_DATASET_ADD",
            Path(str(filename)).name or "labeled.pcap",
            f"Added {res['added_samples']} labeled PCAP windows ({res['label']}), retrain={bool(retrain)}",
        )
        res["analytics"] = self.get_analytics()
        return res

    def add_ml_csv_dataset(
        self,
        csv_text: str,
        filename: str = "dataset.csv",
        *,
        retrain: bool = True,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Import labeled CSV flow vectors into the persistent training set and optionally retrain."""
        res = self.anomaly_detector.ml_classifier.add_csv_samples(
            csv_text=csv_text,
            filename=filename,
            retrain_after=retrain,
        )
        self.storage.record_audit(
            actor,
            role,
            "ML_DATASET_ADD",
            Path(str(filename)).name or "dataset.csv",
            f"Added {res['added_samples']} CSV rows, retrain={bool(retrain)}",
        )
        res["analytics"] = self.get_analytics()
        return res

    def clear_ml_dataset(
        self,
        *,
        retrain: bool = True,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Clear stored custom PCAP/CSV training samples and optionally retrain on bootstrap."""
        res = self.anomaly_detector.ml_classifier.clear_custom_dataset(retrain_after=retrain)
        self.storage.record_audit(
            actor,
            role,
            "ML_DATASET_CLEAR",
            "custom_samples",
            f"Cleared {res['removed_samples']} custom samples, retrain={bool(retrain)}",
        )
        res["analytics"] = self.get_analytics()
        return res

    def set_mode(self, mode: str, actor: str = "operator", role: str = "ADMIN") -> str:
        """Switch IDPS enforcement mode between 'IDS' and 'IPS'."""
        normalized = str(mode or "").strip().upper()
        if normalized not in VALID_MODES:
            raise ValueError(f"Unsupported mode {mode!r}; expected IDS or IPS")
        with self._lock:
            self._mode = normalized
            self._baseline["mode"] = normalized
            self.storage.set_config("mode", normalized)
            if self.persist_baseline:
                self._write_baseline_file()
            self.storage.record_audit(actor, role, "SET_MODE", normalized, f"Mode set to {normalized}")
        return normalized

    def get_baseline(self) -> dict[str, Any]:
        """Return a deep copy of the active baseline configuration."""
        with self._lock:
            return copy.deepcopy(self._baseline)

    def _write_baseline_file(self) -> None:
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        with self.baseline_path.open("w", encoding="utf-8") as fh:
            json.dump(self._baseline, fh, indent=2)
            fh.write("\n")

    def update_baseline(
        self,
        new_baseline: dict[str, Any],
        actor: str = "operator",
        role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Validate, apply, reload into detectors/firewall, and optionally persist baseline."""
        validated = self._validate_and_normalize_baseline(new_baseline)
        with self._lock:
            for mac in validated["trusted_hosts"].values():
                if self.firewall.is_blocked(mac):
                    raise ValueError(
                        f"Cannot mark currently blocked MAC {mac} as trusted; unblock it first"
                    )
            self._baseline = validated
            self._mode = validated["mode"]
            self.firewall.update_protected_macs(validated["trusted_hosts"].values())
            self.arp_detector.update_baseline(
                validated["trusted_hosts"],
                validated["arp_rate_limit_per_sec"],
            )
            self.dns_detector.update_baseline(validated["trusted_dns"])
            self.tls_detector.update_baseline(validated["trusted_tls_certs"])
            self.lan_detector.update_baseline(
                validated["trusted_hosts"],
                validated["trusted_tls_certs"],
                validated["trusted_dhcp_servers"],
            )
            if self.persist_baseline:
                self._write_baseline_file()
            self.storage.record_audit(
                actor,
                role,
                "UPDATE_BASELINE",
                "baseline.json",
                f"{len(validated['trusted_hosts'])} trusted hosts",
            )
            return copy.deepcopy(self._baseline)

    def block_mac_manual(
        self,
        mac: str,
        reason: str = "Manual block from Dashboard",
        ttl_seconds: float | None = None,
        actor: str = "operator",
        role: str = "ADMIN",
    ) -> str:
        """Manually block or temporarily quarantine a MAC address via FirewallManager."""
        action = self.firewall.block_mac(mac, reason=reason, ttl_seconds=ttl_seconds)
        ttl_desc = f" (TTL={int(ttl_seconds)}s)" if ttl_seconds and float(ttl_seconds) > 0 else " (permanent)"
        self.storage.record_audit(
            actor,
            role,
            "BLOCK_MAC",
            normalize_mac(mac),
            f"{action}{ttl_desc}: {reason}",
        )
        return action

    def unblock_mac_manual(
        self,
        mac: str,
        actor: str = "operator",
        role: str = "ADMIN",
    ) -> bool:
        """Manually unblock a MAC address via FirewallManager."""
        removed = self.firewall.unblock_mac(mac)
        if removed:
            self.storage.record_audit(
                actor,
                role,
                "UNBLOCK_MAC",
                normalize_mac(mac),
                "Removed iptables DROP rule",
            )
        return removed

    def get_discovered_hosts(self) -> list[dict[str, Any]]:
        """Return hosts observed on the local network."""
        return self.arp_detector.get_discovered_hosts()

    def trust_discovered_host(
        self,
        ip: str,
        mac: str,
        actor: str = "operator",
        role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Add an observed IP->MAC host to trusted_hosts and reload detectors."""
        clean_ip = str(ip or "").strip()
        if not clean_ip:
            raise ValueError("Host IP cannot be empty")
        norm_mac = normalize_mac(mac)
        with self._lock:
            updated = copy.deepcopy(self._baseline)
            updated.setdefault("trusted_hosts", {})[clean_ip] = norm_mac
            result = self.update_baseline(updated, actor=actor, role=role)
            self.storage.record_audit(
                actor,
                role,
                "TRUST_HOST",
                f"{clean_ip}->{norm_mac}",
                "Added discovered host to trusted baseline",
            )
            return result

    def get_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent operator and system audit entries."""
        return self.storage.get_audit_logs(limit=limit)

    def list_tickets(
        self,
        status: str | None = None,
        attacker_mac: str | None = None,
        severity: str | None = None,
        priority: str | None = None,
        assignee: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return incident tickets filtered by status, attacker MAC, severity, priority, assignee, or search."""
        norm_status = status.strip().upper() if status else None
        if norm_status and norm_status not in VALID_TICKET_STATUSES:
            raise ValueError(f"Unsupported ticket status {status!r}")
        norm_sev = severity.strip().upper() if severity else None
        if norm_sev and norm_sev not in VALID_SEVERITIES:
            raise ValueError(f"Unsupported severity {severity!r}")
        norm_prio = priority.strip().upper() if priority else None
        if norm_prio and norm_prio not in VALID_TICKET_PRIORITIES:
            raise ValueError(f"Unsupported ticket priority {priority!r}")
        norm_mac = normalize_mac(attacker_mac) if attacker_mac else None
        return self.storage.list_tickets(
            status=norm_status,
            attacker_mac=norm_mac,
            severity=norm_sev,
            priority=norm_prio,
            assignee=assignee,
            search=search,
        )

    def create_ticket(
        self,
        attacker_mac: str,
        title: str,
        severity: str = "HIGH",
        assignee: str = "",
        priority: str | None = None,
        notes: str = "",
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Manually open an incident ticket & group chat room for an attacker MAC."""
        mac = normalize_mac(attacker_mac)
        clean_title = str(title or "").strip()
        if not clean_title:
            raise ValueError("Ticket title cannot be empty")
        sev = str(severity or "HIGH").strip().upper()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Unsupported severity {severity!r}")
        norm_prio = str(priority).strip().upper() if priority else None
        if norm_prio is not None and norm_prio not in VALID_TICKET_PRIORITIES:
            raise ValueError(f"Unsupported ticket priority {priority!r}")

        initial_status = "CONTAINED" if self.firewall.is_blocked(mac) else "OPEN"
        ticket = self.storage.create_ticket(
            attacker_mac=mac,
            title=clean_title,
            severity=sev,
            status=initial_status,
            alert_count=0,
            assignee=assignee,
            priority=norm_prio,
            notes=notes,
            tags=tags,
        )
        sys_msg = self.storage.add_ticket_message(
            ticket["id"],
            sender_name="IDPS Engine",
            sender_role="SYSTEM",
            message=f"Ticket created manually for attacker {mac} ({initial_status}).",
        )
        ticket = self.storage.get_ticket(ticket["id"]) or ticket
        self._notify_ticket_listeners("ticket_update", ticket)
        self._notify_ticket_listeners("ticket_message", sys_msg)
        return ticket

    def update_ticket_status(
        self,
        ticket_id: str,
        status: str,
        actor_name: str = "SOC Member",
    ) -> dict[str, Any] | None:
        """Update ticket status and post a SYSTEM audit entry in the ticket group chat."""
        return self.update_ticket(
            ticket_id=ticket_id,
            status=status,
            actor_name=actor_name,
        )

    def update_ticket(
        self,
        ticket_id: str,
        *,
        status: str | None = None,
        severity: str | None = None,
        priority: str | None = None,
        assignee: str | None = None,
        title: str | None = None,
        notes: str | None = None,
        tags: list[str] | None = None,
        actor_name: str = "SOC Member",
        actor_role: str = "ANALYST",
    ) -> dict[str, Any] | None:
        """Update ticket metadata/status, post a SYSTEM audit summary, and broadcast updates."""
        new_status = str(status).strip().upper() if status is not None else None
        if new_status is not None and new_status not in VALID_TICKET_STATUSES:
            raise ValueError(
                f"Unsupported ticket status {status!r}; expected {sorted(VALID_TICKET_STATUSES)}"
            )
        new_sev = str(severity).strip().upper() if severity is not None else None
        if new_sev is not None and new_sev not in VALID_SEVERITIES:
            raise ValueError(f"Unsupported severity {severity!r}")
        new_prio = str(priority).strip().upper() if priority is not None else None
        if new_prio is not None and new_prio not in VALID_TICKET_PRIORITIES:
            raise ValueError(f"Unsupported ticket priority {priority!r}")
        new_title = str(title).strip() if title is not None else None
        if title is not None and not new_title:
            raise ValueError("Ticket title cannot be empty")
        if all(
            v is None
            for v in (new_status, new_sev, new_prio, assignee, new_title, notes, tags)
        ):
            raise ValueError("No updatable ticket fields provided")

        updated = self.storage.update_ticket(
            ticket_id,
            status=new_status,
            severity=new_sev,
            priority=new_prio,
            assignee=assignee,
            title=new_title,
            notes=notes,
            tags=tags,
        )
        if updated is None:
            return None

        changes: list[str] = []
        if new_status is not None:
            changes.append(f"status -> {updated['status']}")
        if new_prio is not None:
            changes.append(f"priority -> {updated['priority']}")
        if new_sev is not None:
            changes.append(f"severity -> {updated['severity']}")
        if assignee is not None:
            changes.append(f"assignee -> {updated['assignee'] or 'Unassigned'}")
        if new_title is not None:
            changes.append(f"title -> {updated['title']}")
        if notes is not None:
            changes.append("updated triage notes")
        if tags is not None:
            changes.append(f"tags -> [{', '.join(updated['tags'])}]")

        actor = str(actor_name or "SOC Member").strip() or "SOC Member"
        summary = ", ".join(changes)
        sys_msg = self.storage.add_ticket_message(
            updated["id"],
            sender_name="IDPS Engine",
            sender_role="SYSTEM",
            message=f"{actor} updated ticket: {summary}.",
        )
        self.storage.record_audit(
            actor,
            actor_role,
            "UPDATE_TICKET",
            updated["id"],
            summary,
        )
        updated = self.storage.get_ticket(updated["id"]) or updated
        self._notify_ticket_listeners("ticket_message", sys_msg)
        self._notify_ticket_listeners("ticket_update", updated)
        return updated

    def bulk_update_tickets(
        self,
        ticket_ids: list[str],
        *,
        status: str | None = None,
        assignee: str | None = None,
        priority: str | None = None,
        delete: bool = False,
        actor_name: str = "operator",
        actor_role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Apply bulk status/assignee/priority updates or deletion to multiple tickets."""
        cleaned_ids = [str(tid).strip() for tid in (ticket_ids or []) if str(tid).strip()]
        if not cleaned_ids:
            raise ValueError("ticket_ids cannot be empty")
        if delete:
            deleted_ids: list[str] = []
            for tid in cleaned_ids:
                if self.delete_ticket(tid, actor=actor_name, role=actor_role):
                    deleted_ids.append(tid)
            return {"deleted_ids": deleted_ids, "updated": []}

        updated_tickets: list[dict[str, Any]] = []
        for tid in cleaned_ids:
            res = self.update_ticket(
                tid,
                status=status,
                assignee=assignee,
                priority=priority,
                actor_name=actor_name,
                actor_role=actor_role,
            )
            if res is not None:
                updated_tickets.append(res)
        return {"deleted_ids": [], "updated": updated_tickets}

    def get_ticket_messages(
        self,
        ticket_id: str,
        limit: int = 200,
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Return (ticket, messages) for ticket_id, or (None, []) if missing."""
        ticket = self.storage.get_ticket(ticket_id)
        if ticket is None:
            return None, []
        return ticket, self.storage.get_ticket_messages(ticket_id, limit=limit)

    def post_ticket_message(
        self,
        ticket_id: str,
        sender_name: str,
        sender_role: str,
        message: str,
    ) -> dict[str, Any]:
        """Post a group chat message from any team member into an attacker ticket."""
        ticket = self.storage.get_ticket(ticket_id)
        if ticket is None:
            raise KeyError(f"Ticket {ticket_id} not found")
        clean_sender = str(sender_name or "").strip()
        clean_message = str(message or "").strip()
        if not clean_sender:
            raise ValueError("sender_name cannot be empty")
        if not clean_message:
            raise ValueError("message cannot be empty")
        role = str(sender_role or "MEMBER").strip().upper()
        if role not in VALID_CHAT_ROLES:
            raise ValueError(f"Unsupported sender_role {sender_role!r}")

        saved = self.storage.add_ticket_message(
            ticket_id=ticket["id"],
            sender_name=clean_sender,
            sender_role=role,
            message=clean_message,
        )
        refreshed_ticket = self.storage.get_ticket(ticket["id"]) or ticket
        self._notify_ticket_listeners("ticket_message", saved)
        self._notify_ticket_listeners("ticket_update", refreshed_ticket)

        if clean_message.startswith("/"):
            self._handle_chat_command(refreshed_ticket, clean_sender, clean_message)

        return saved

    @staticmethod
    def resolve_slash_command(raw_command: str) -> tuple[str, str]:
        """Collapse optional spaces after '/' and split into (command, arg)."""
        collapsed = re.sub(r"^/\s+", "/", raw_command.strip())
        parts = collapsed.split(maxsplit=1)
        cmd = parts[0].lower() if parts else "/"
        arg = parts[1].strip() if len(parts) > 1 else ""
        return cmd, arg

    @classmethod
    def is_firewall_slash_command(cls, raw_command: str) -> bool:
        """Return True if raw_command targets or fuzzy-matches a firewall command."""
        if not str(raw_command or "").strip().startswith("/"):
            return False
        cmd, _ = cls.resolve_slash_command(raw_command)
        fw_cmds = {"/block", "/unblock", "/unlock"}
        if cmd in fw_cmds:
            return True
        matches = difflib.get_close_matches(cmd, ["/block", "/unblock", "/unlock", "/status", "/close", "/help"], n=1, cutoff=0.6)
        return bool(matches and matches[0] in fw_cmds)

    @classmethod
    def is_status_slash_command(cls, raw_command: str) -> bool:
        """Return True if raw_command targets or fuzzy-matches a ticket status mutation command."""
        if not str(raw_command or "").strip().startswith("/"):
            return False
        cmd, _ = cls.resolve_slash_command(raw_command)
        status_cmds = {"/status", "/close"}
        if cmd in status_cmds:
            return True
        matches = difflib.get_close_matches(cmd, ["/block", "/unblock", "/unlock", "/status", "/close", "/help"], n=1, cutoff=0.6)
        return bool(matches and matches[0] in status_cmds)

    def _handle_chat_command(
        self,
        ticket: dict[str, Any],
        actor_name: str,
        raw_command: str,
    ) -> dict[str, Any] | None:
        cmd, arg = self.resolve_slash_command(raw_command)
        mac = ticket["attacker_mac"]
        known_cmds = ["/block", "/unblock", "/unlock", "/status", "/close", "/help"]

        if cmd == "/block":
            reason = arg or f"Chat command /block by {actor_name} on {ticket['id']}"
            try:
                action = self.firewall.block_mac(mac, reason=reason)
                if action == "BLOCKED_BY_IPTABLES":
                    self.storage.update_ticket_status(ticket["id"], "CONTAINED")
                    self.storage.record_audit(actor_name, "ADMIN", "BLOCK_MAC", mac, reason)
                    reply_text = f"{actor_name} ran /block: isolated {mac} via iptables (status -> CONTAINED)."
                else:
                    reply_text = f"{actor_name} ran /block: {mac} is already blocked."
            except ProtectedMacError as exc:
                reply_text = f"{actor_name} ran /block: DENIED by self-lockout protection ({exc})."
            except ValueError as exc:
                reply_text = f"{actor_name} ran /block: invalid MAC ({exc})."
        elif cmd in ("/unblock", "/unlock"):
            removed = self.firewall.unblock_mac(mac)
            if removed:
                self.storage.record_audit(
                    actor_name,
                    "ADMIN",
                    "UNBLOCK_MAC",
                    mac,
                    f"Chat command {cmd} on {ticket['id']}",
                )
            reply_text = (
                f"{actor_name} ran {cmd}: removed iptables DROP rule for {mac}."
                if removed
                else f"{actor_name} ran {cmd}: {mac} is not currently blocked."
            )
        elif cmd == "/close":
            self.update_ticket_status(ticket["id"], "CLOSED", actor_name=actor_name)
            return None
        elif cmd == "/status":
            target = arg.upper()
            if target in VALID_TICKET_STATUSES:
                self.update_ticket_status(ticket["id"], target, actor_name=actor_name)
                return None
            reply_text = (
                f"Usage: /status <{'|'.join(sorted(VALID_TICKET_STATUSES))}>"
            )
        elif cmd == "/help":
            reply_text = (
                "Available group chat commands: "
                "/block [reason] | /unblock | /status <OPEN|INVESTIGATING|CONTAINED|CLOSED> | /close | /help"
            )
        else:
            matches = difflib.get_close_matches(cmd, known_cmds, n=1, cutoff=0.6)
            hint = f"Did you mean '{matches[0]}'? " if matches else ""
            reply_text = f"Unknown command {cmd!r}. {hint}Type /help for supported commands."

        sys_msg = self.storage.add_ticket_message(
            ticket["id"],
            sender_name="IDPS Engine",
            sender_role="SYSTEM",
            message=reply_text,
        )
        updated_ticket = self.storage.get_ticket(ticket["id"]) or ticket
        self._notify_ticket_listeners("ticket_message", sys_msg)
        self._notify_ticket_listeners("ticket_update", updated_ticket)
        return sys_msg

    def build_ticket_report(
        self,
        ticket_id: str,
        fmt: str = "md",
    ) -> tuple[str, str] | None:
        """Generate a downloadable Markdown or JSON incident report for a ticket."""
        ticket = self.storage.get_ticket(ticket_id)
        if ticket is None:
            return None
        messages = self.storage.get_ticket_messages(ticket_id, limit=500)
        linked_alerts = self.storage.get_alerts(source_mac=ticket["attacker_mac"], limit=200)
        is_blocked = self.firewall.is_blocked(ticket["attacker_mac"])

        norm_fmt = fmt.strip().lower()
        if norm_fmt == "json":
            payload = {
                "generated_at": utc_now_iso(),
                "ticket": ticket,
                "firewall_blocked": is_blocked,
                "linked_alerts": linked_alerts,
                "chat_transcript": messages,
            }
            return json.dumps(payload, indent=2), "application/json"

        if norm_fmt in ("md", "markdown"):
            lines = [
                f"# Incident Report: {ticket['id']} — {ticket['title']}",
                "",
                "## Summary",
                f"- **Attacker MAC:** `{ticket['attacker_mac']}`",
                f"- **Status:** `{ticket['status']}`",
                f"- **Priority:** `{ticket.get('priority', 'P2')}`",
                f"- **Severity:** `{ticket['severity']}`",
                f"- **Assignee:** `{ticket.get('assignee') or 'Unassigned'}`",
                f"- **Tags:** `{', '.join(ticket.get('tags') or []) or 'None'}`",
                f"- **Firewall Isolated:** `{is_blocked}`",
                f"- **Alert Count:** {ticket['alert_count']}",
                f"- **Created:** {ticket['created_at']}",
                f"- **Updated:** {ticket['updated_at']}",
                *(
                    [f"- **Triage Notes:** {ticket['notes']}"]
                    if ticket.get("notes")
                    else []
                ),
                "",
                f"## Linked Alerts ({len(linked_alerts)})",
            ]
            if linked_alerts:
                lines.append("| Timestamp | Severity | Type | Score | Affected IP | Action | Detail |")
                lines.append("|---|---|---|---|---|---|---|")
                for a in linked_alerts:
                    detail_clean = str(a["detail"]).replace("|", "\\|")
                    lines.append(
                        f"| {a['timestamp']} | {a['severity']} | {a['type']} | {a['risk_score']} "
                        f"| {a['affected_ip']} | {a['action_taken']} | {detail_clean} |"
                    )
            else:
                lines.append("_No linked alerts recorded._")

            lines.extend(["", f"## SOC Group Chat Transcript ({len(messages)} messages)"])
            for m in messages:
                lines.append(
                    f"- **[{m['timestamp']}] [{m['sender_role']}] {m['sender_name']}:** {m['message']}"
                )
            lines.append("")
            return "\n".join(lines), "text/markdown; charset=utf-8"

        raise ValueError("format must be 'md' or 'json'")

    def get_alert_pcap(self, alert_id: str) -> bytes:
        """Return raw libpcap bytes for a specific alert ID (or empty bytes if unavailable)."""
        return self.pcap_store.export_pcap_bytes(alert_id=alert_id)

    def inspect_alert_packet(self, alert_id: str) -> dict[str, Any] | None:
        """Return decoded packet layers and hex dump for a specific alert ID."""
        return self.pcap_store.inspect_alert_packet(alert_id)

    def get_notification_config(self) -> dict[str, Any]:
        """Return active external webhook notification settings."""
        return self.notifier.get_config()

    def update_notification_config(
        self,
        raw_config: dict[str, Any],
        actor: str = "operator",
        role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Validate, save, and audit external webhook notification settings."""
        updated = self.notifier.update_config(raw_config)
        self.storage.record_audit(
            actor,
            role,
            "UPDATE_NOTIFICATIONS",
            "webhook",
            f"enabled={updated['enabled']} min_severity={updated['min_severity']}",
        )
        return updated

    def test_notification(self) -> dict[str, Any]:
        """Send a test webhook payload and return delivery outcome."""
        return self.notifier.send_test()

    # --- Message Groups & Room Moderation ---

    def list_groups(self) -> list[dict[str, Any]]:
        """List all message groups with member overrides and counts."""
        return self.storage.list_groups()

    def get_group(self, group_id: str) -> dict[str, Any] | None:
        """Return a message group by ID."""
        return self.storage.get_group(group_id)

    def create_group(
        self,
        name: str,
        description: str = "",
        allowed_roles: list[str] | None = None,
        is_locked: bool = False,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> dict[str, Any]:
        """Create a new message group and broadcast group_update."""
        created = self.storage.create_group(
            name=name,
            description=description,
            allowed_roles=allowed_roles,
            is_locked=is_locked,
            created_by=actor,
        )
        self.storage.record_audit(actor, role, "CREATE_GROUP", created["id"], created["name"])
        self._notify_ticket_listeners("group_update", created)
        return created

    def update_group(
        self,
        group_id: str,
        name: str | None = None,
        description: str | None = None,
        allowed_roles: list[str] | None = None,
        is_locked: bool | None = None,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> dict[str, Any] | None:
        """Update message group metadata, role access, or lock status."""
        updated = self.storage.update_group(
            group_id=group_id,
            name=name,
            description=description,
            allowed_roles=allowed_roles,
            is_locked=is_locked,
        )
        if updated is None:
            return None
        self.storage.record_audit(
            actor,
            role,
            "UPDATE_GROUP",
            updated["id"],
            f"locked={updated['is_locked']} roles={','.join(updated['allowed_roles'])}",
        )
        self._notify_ticket_listeners("group_update", updated)
        return updated

    def delete_group(self, group_id: str, actor: str = "admin", role: str = "ADMIN") -> bool:
        """Delete a message group and record audit event."""
        removed = self.storage.delete_group(group_id)
        if removed:
            self.storage.record_audit(actor, role, "DELETE_GROUP", group_id, "Deleted message group")
            self._notify_ticket_listeners("group_update", {"id": group_id, "deleted": True})
        return removed

    def set_group_member(
        self,
        group_id: str,
        username: str,
        can_post: bool = True,
        is_moderator: bool = False,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> dict[str, Any] | None:
        """Assign or update a user's posting/moderator override in a group."""
        updated = self.storage.set_group_member(
            group_id=group_id,
            username=username,
            can_post=can_post,
            is_moderator=is_moderator,
        )
        if updated is None:
            return None
        self.storage.record_audit(
            actor,
            role,
            "SET_GROUP_MEMBER",
            f"{group_id}/{username}",
            f"can_post={can_post} moderator={is_moderator}",
        )
        self._notify_ticket_listeners("group_update", updated)
        return updated

    def remove_group_member(
        self,
        group_id: str,
        username: str,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> dict[str, Any] | None:
        """Remove a user's override from a group."""
        updated = self.storage.remove_group_member(group_id=group_id, username=username)
        if updated is None:
            return None
        self.storage.record_audit(
            actor,
            role,
            "REMOVE_GROUP_MEMBER",
            f"{group_id}/{username}",
            "Removed group member override",
        )
        self._notify_ticket_listeners("group_update", updated)
        return updated

    def get_group_messages(
        self,
        group_id: str,
        limit: int = 200,
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Return (group, messages) for group_id, or (None, []) if missing."""
        grp = self.storage.get_group(group_id)
        if grp is None:
            return None, []
        return grp, self.storage.get_group_messages(group_id, limit=limit)

    def post_group_message(
        self,
        group_id: str,
        sender_name: str,
        sender_role: str,
        message: str,
    ) -> dict[str, Any]:
        """Persist a group chat message and broadcast live WS events."""
        grp = self.storage.get_group(group_id)
        if grp is None:
            raise KeyError(f"Group {group_id} not found")
        clean_sender = str(sender_name or "").strip()
        clean_msg = str(message or "").strip()
        if not clean_sender:
            raise ValueError("sender_name cannot be empty")
        if not clean_msg:
            raise ValueError("message cannot be empty")
        role = str(sender_role or "MEMBER").strip().upper()
        if role not in VALID_CHAT_ROLES:
            raise ValueError(f"Unsupported sender_role {sender_role!r}")
        saved = self.storage.add_group_message(grp["id"], clean_sender, role, clean_msg)
        refreshed = self.storage.get_group(grp["id"]) or grp
        self._notify_ticket_listeners("group_message", saved)
        self._notify_ticket_listeners("group_update", refreshed)
        return saved

    def clear_group_messages(
        self,
        group_id: str,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> int | None:
        """Clear all messages in a message group."""
        grp = self.storage.get_group(group_id)
        if grp is None:
            return None
        cleared = self.storage.clear_group_messages(group_id)
        self.storage.record_audit(
            actor,
            role,
            "CLEAR_GROUP_MESSAGES",
            grp["id"],
            f"Cleared {cleared} message(s)",
        )
        refreshed = self.storage.get_group(grp["id"]) or grp
        self._notify_ticket_listeners("group_update", refreshed)
        return cleared

    def clear_ticket_messages(
        self,
        ticket_id: str,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> int | None:
        """Clear chat history inside a ticket room while preserving the ticket."""
        ticket = self.storage.get_ticket(ticket_id)
        if ticket is None:
            return None
        cleared = self.storage.clear_ticket_messages(ticket_id)
        self.storage.record_audit(
            actor,
            role,
            "CLEAR_TICKET_MESSAGES",
            ticket["id"],
            f"Cleared {cleared} message(s)",
        )
        refreshed = self.storage.get_ticket(ticket["id"]) or ticket
        self._notify_ticket_listeners("ticket_update", refreshed)
        return cleared

    def delete_ticket(
        self,
        ticket_id: str,
        actor: str = "admin",
        role: str = "ADMIN",
    ) -> bool:
        """Delete an attacker ticket room and record audit event."""
        removed = self.storage.delete_ticket(ticket_id)
        if removed:
            self.storage.record_audit(actor, role, "DELETE_TICKET", ticket_id, "Deleted ticket room")
            self._notify_ticket_listeners("ticket_update", {"id": str(ticket_id).strip().upper(), "deleted": True})
        return removed

    def get_ticket_pcap(self, ticket_id: str) -> tuple[dict[str, Any] | None, bytes]:
        """Return (ticket, libpcap bytes) for all captured frames from ticket's attacker MAC."""
        ticket = self.storage.get_ticket(ticket_id)
        if ticket is None:
            return None, b""
        return ticket, self.pcap_store.export_pcap_bytes(source_mac=ticket["attacker_mac"])

    def replay_pcap_file(
        self,
        file_path: str | Path,
        *,
        filename: str | None = None,
        max_packets: int = 0,
        pace_ms: int = 0,
        preserve_timestamps: bool = False,
        actor: str = "SYSTEM",
        role: str = "SYSTEM",
        max_bytes: int | None = None,
        progress_cb: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Stream packets from a disk PCAP/PCAPNG capture through the detection pipeline in O(1) RAM."""
        path = Path(file_path)
        if not path.is_file():
            raise ValueError(f"PCAP file not found: {path}")

        file_size = path.stat().st_size
        if file_size <= 0:
            raise ValueError("PCAP payload is empty")

        byte_limit = MAX_PCAP_UPLOAD_BYTES if max_bytes is None else int(max_bytes)
        if file_size > byte_limit:
            limit_mb = max(1, byte_limit // (1024 * 1024))
            raise ValueError(f"PCAP file exceeds {limit_mb} MB limit")

        raw_limit = int(max_packets)
        if raw_limit == 0:
            limit = MAX_PCAP_STREAM_PACKETS
        elif 1 <= raw_limit <= MAX_PCAP_STREAM_PACKETS:
            limit = raw_limit
        else:
            raise ValueError(f"max_packets must be 0 or between 1 and {MAX_PCAP_STREAM_PACKETS}")

        pace = int(pace_ms)
        if pace < 0 or pace > MAX_PCAP_PACE_MS:
            raise ValueError(f"pace_ms must be between 0 and {MAX_PCAP_PACE_MS}")

        safe_name = Path(str(filename or path.name or "capture.pcap")).name or "capture.pcap"

        with path.open("rb") as fh:
            magic = fh.read(4)
        if not is_valid_pcap_magic(magic):
            raise ValueError("Invalid PCAP/PCAPNG file: unsupported magic header")

        from scapy.utils import PcapReader

        base_mono = time.monotonic()
        first_ts: float | None = None
        processed = 0
        truncated = False
        cancelled = False
        alerts_triggered = 0
        alert_types: set[str] = set()
        preview_alerts: list[dict[str, Any]] = []
        last_progress_mono = time.monotonic()

        def _emit_progress(force: bool = False) -> None:
            nonlocal last_progress_mono
            if progress_cb is None:
                return
            now_mono = time.monotonic()
            if not force and (processed % 200 != 0) and (now_mono - last_progress_mono < 0.25):
                return
            last_progress_mono = now_mono
            try:
                progress_cb(
                    {
                        "packets_processed": processed,
                        "alerts_triggered": alerts_triggered,
                        "alert_types": sorted(alert_types),
                        "alerts": list(preview_alerts),
                    }
                )
            except Exception:
                pass

        try:
            with PcapReader(str(path)) as reader:
                for pkt in reader:
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled = True
                        break
                    if processed >= limit:
                        truncated = True
                        break

                    if pace > 0 and processed > 0:
                        if cancel_event is not None:
                            if cancel_event.wait(pace / 1000.0):
                                cancelled = True
                                break
                        else:
                            time.sleep(pace / 1000.0)

                    if first_ts is None:
                        first_ts = float(getattr(pkt, "time", 0.0) or 0.0)

                    if preserve_timestamps:
                        pkt_ts = float(getattr(pkt, "time", first_ts) or first_ts)
                        now_ts = base_mono + max(0.0, pkt_ts - first_ts)
                    else:
                        now_ts = time.monotonic()

                    emitted = self.process_packet(pkt, now=now_ts)
                    if emitted:
                        alerts_triggered += len(emitted)
                        for alert in emitted:
                            atype = str(alert.get("type", "")).strip()
                            if atype:
                                alert_types.add(atype)
                            if len(preview_alerts) < PCAP_RESULT_ALERT_PREVIEW_LIMIT:
                                preview_alerts.append(alert)
                    processed += 1
                    _emit_progress(force=False)
        except Exception as exc:
            raise ValueError(f"Invalid PCAP/PCAPNG file: {exc}") from exc

        if processed == 0 and not cancelled:
            raise ValueError("PCAP file contains no packets")

        _emit_progress(force=True)

        notes = [f"Stream-replayed {processed} packets -> {alerts_triggered} alert(s)"]
        if truncated:
            notes.append(f"truncated at {limit}")
        if cancelled:
            notes.append("cancelled")

        self.storage.record_audit(
            actor,
            role,
            "PCAP_REPLAY",
            safe_name,
            " | ".join(notes),
        )

        return {
            "filename": safe_name,
            "file_size": file_size,
            "packets_total": processed if (not truncated and not cancelled) else None,
            "packets_processed": processed,
            "truncated": truncated,
            "cancelled": cancelled,
            "alerts_triggered": alerts_triggered,
            "alert_types": sorted(alert_types),
            "alerts": preview_alerts,
            "status": self.get_status(),
        }

    def replay_pcap_bytes(
        self,
        pcap_bytes: bytes,
        *,
        filename: str = "capture.pcap",
        max_packets: int = MAX_PCAP_REPLAY_PACKETS,
        pace_ms: int = 0,
        preserve_timestamps: bool = False,
        actor: str = "SYSTEM",
        role: str = "SYSTEM",
    ) -> dict[str, Any]:
        """Replay packets from an in-memory PCAP/PCAPNG capture via streaming reader."""
        if not isinstance(pcap_bytes, (bytes, bytearray)) or len(pcap_bytes) == 0:
            raise ValueError("PCAP payload is empty")
        if len(pcap_bytes) > MAX_PCAP_REPLAY_BYTES:
            raise ValueError(f"PCAP file exceeds {MAX_PCAP_REPLAY_BYTES // (1024 * 1024)} MB limit")

        limit = int(max_packets)
        if limit < 1 or limit > MAX_PCAP_REPLAY_PACKETS:
            raise ValueError(f"max_packets must be between 1 and {MAX_PCAP_REPLAY_PACKETS}")

        pace = int(pace_ms)
        if pace < 0 or pace > MAX_PCAP_PACE_MS:
            raise ValueError(f"pace_ms must be between 0 and {MAX_PCAP_PACE_MS}")

        safe_name = Path(str(filename or "capture.pcap")).name or "capture.pcap"

        tmp_fd, tmp_name = tempfile.mkstemp(prefix="idps_pcap_bytes_", suffix=".pcap")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(tmp_fd, "wb") as fh:
                fh.write(bytes(pcap_bytes))

            with tmp_path.open("rb") as fh:
                magic = fh.read(4)
            if not is_valid_pcap_magic(magic):
                raise ValueError("Invalid PCAP/PCAPNG file: unsupported magic header")

            from scapy.utils import PcapReader

            base_mono = time.monotonic()
            first_ts: float | None = None
            all_alerts: list[dict[str, Any]] = []
            processed = 0
            total = 0

            try:
                with PcapReader(str(tmp_path)) as reader:
                    for pkt in reader:
                        total += 1
                        if processed >= limit:
                            continue
                        if pace > 0 and processed > 0:
                            time.sleep(pace / 1000.0)
                        if first_ts is None:
                            first_ts = float(getattr(pkt, "time", 0.0) or 0.0)
                        if preserve_timestamps:
                            pkt_ts = float(getattr(pkt, "time", first_ts) or first_ts)
                            now_ts = base_mono + max(0.0, pkt_ts - first_ts)
                        else:
                            now_ts = time.monotonic()

                        emitted = self.process_packet(pkt, now=now_ts)
                        if emitted:
                            all_alerts.extend(emitted)
                        processed += 1
            except Exception as exc:
                raise ValueError(f"Invalid PCAP/PCAPNG file: {exc}") from exc

            if total == 0:
                raise ValueError("PCAP file contains no packets")

            self.storage.record_audit(
                actor,
                role,
                "PCAP_REPLAY",
                safe_name,
                f"Replayed {processed}/{total} packets -> {len(all_alerts)} alert(s)",
            )

            return {
                "filename": safe_name,
                "packets_total": total,
                "packets_processed": processed,
                "truncated": total > limit,
                "alerts_triggered": len(all_alerts),
                "alert_types": sorted({str(a.get("type", "")) for a in all_alerts if a.get("type")}),
                "alerts": all_alerts,
                "status": self.get_status(),
            }
        finally:
            tmp_path.unlink(missing_ok=True)

    def create_mock_alert(
        self,
        alert_type: str | None = None,
        severity: str | None = None,
        source_mac: str | None = None,
        affected_ip: str | None = None,
        detail: str | None = None,
    ) -> dict[str, Any]:
        """Generate a realistic simulated alert through handle_alert() for UI/API testing."""
        chosen_type = (alert_type or "ARP_IP_MAC_MISMATCH").strip().upper()
        defaults = {
            "ARP_IP_MAC_MISMATCH": (
                "CRITICAL",
                95,
                "02:42:0a:0a:00:20",
                "10.10.0.30",
                "Simulated ARP Spoof: 10.10.0.30 claimed by rogue MAC 02:42:0a:0a:00:20",
            ),
            "ARP_HEADER_INCONSISTENCY": (
                "HIGH",
                80,
                "02:42:0a:0a:00:20",
                "10.10.0.10",
                "Simulated Header Mismatch: Ethernet src differs from ARP hwsrc",
            ),
            "ARP_RATE_ANOMALY": (
                "HIGH",
                75,
                "02:42:0a:0a:00:20",
                "10.10.0.10",
                "Simulated ARP Flood: 42 packets/1.0s exceeded threshold 15",
            ),
            "DNS_SPOOF": (
                "CRITICAL",
                90,
                "02:42:0a:0a:00:20",
                "10.10.0.10",
                "Simulated DNS Spoof: lab.internal resolved to 10.10.0.20 instead of 10.10.0.30",
            ),
            "CERT_MISMATCH": (
                "CRITICAL",
                95,
                "02:42:0a:0a:00:20",
                "10.10.0.10",
                "Simulated TLS Cert Mismatch for SNI lab.internal: SHA-256 fingerprint mismatch",
            ),
            "DHCP_ROGUE_SERVER": (
                "CRITICAL",
                95,
                "02:42:0a:0a:00:20",
                "10.10.0.20",
                "Simulated Rogue DHCP Offer (type=2) from unauthorized server 10.10.0.20",
            ),
            "ICMP_REDIRECT": (
                "HIGH",
                85,
                "02:42:0a:0a:00:20",
                "10.10.0.20",
                "Simulated ICMP Redirect (type=5) advertising rogue gateway 10.10.0.20",
            ),
            "HTTP_DOWNGRADE": (
                "HIGH",
                80,
                "02:42:0a:0a:00:20",
                "10.10.0.20",
                "Simulated HTTP Downgrade (SSL-strip) for TLS-pinned domain lab.internal",
            ),
        }
        def_sev, def_score, def_mac, def_ip, def_detail = defaults.get(
            chosen_type,
            (
                "HIGH",
                75,
                "02:42:0a:0a:00:20",
                "10.10.0.10",
                f"Simulated alert ({chosen_type})",
            ),
        )

        final_sev = (severity or def_sev).strip().upper()
        score_map = {"LOW": 25, "MEDIUM": 55, "HIGH": 80, "CRITICAL": 95}
        final_score = score_map.get(final_sev, def_score)

        alert = make_alert(
            alert_type=chosen_type,
            severity=final_sev,
            risk_score=final_score,
            source_mac=source_mac or def_mac,
            affected_ip=affected_ip or def_ip,
            detail=detail or def_detail,
        )
        synthetic_pkt = self.pcap_store.build_synthetic_evidence_packet(alert)
        return self.handle_alert(alert, packet=synthetic_pkt)
