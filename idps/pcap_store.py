"""Disk-backed bounded forensic PCAP capture store and Scapy packet decoder."""

from __future__ import annotations

from collections import OrderedDict, deque
import io
from pathlib import Path
import threading
from typing import Any

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import NoPayload, Raw
from scapy.utils import PcapWriter, rdpcap

from models import normalize_mac


def _safe_filename_part(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in str(value))


class PcapEvidenceStore:
    """Thread-safe bounded ring buffer with optional disk PCAP persistence and packet decoder."""

    def __init__(
        self,
        max_packets_per_mac: int = 100,
        max_alert_entries: int = 200,
        storage_dir: str | Path | None = None,
        max_tracked_macs: int = 1024,
    ) -> None:
        self._lock = threading.RLock()
        self.max_packets_per_mac = max(1, int(max_packets_per_mac))
        self.max_alert_entries = max(1, int(max_alert_entries))
        self.max_tracked_macs = max(16, int(max_tracked_macs))
        self.storage_dir = Path(storage_dir) if storage_dir is not None else None
        self._by_mac: OrderedDict[str, deque[Any]] = OrderedDict()
        self._by_alert: OrderedDict[str, list[Any]] = OrderedDict()
        self._writes_since_disk_prune = 0
        if self.storage_dir is not None:
            self.storage_dir.mkdir(parents=True, exist_ok=True)
            self.prune_disk_alert_pcaps()

    def prune_disk_alert_pcaps(self) -> int:
        """Enforce max_alert_entries across persisted alert_*.pcap files on disk (survives restarts)."""
        if self.storage_dir is None or not self.storage_dir.is_dir():
            return 0
        with self._lock:
            files = [p for p in self.storage_dir.glob("alert_*.pcap") if p.is_file()]
            excess = len(files) - self.max_alert_entries
            if excess <= 0:
                return 0
            files.sort(key=lambda p: p.stat().st_mtime)
            removed = 0
            for old_file in files[:excess]:
                try:
                    old_file.unlink(missing_ok=True)
                    removed += 1
                except OSError:
                    continue
            return removed

    @staticmethod
    def _packets_to_pcap_bytes(packets: list[Any]) -> bytes:
        if not packets:
            return b""
        buf = io.BytesIO()
        writer = PcapWriter(buf, sync=True)
        try:
            for pkt in packets:
                writer.write(pkt)
            writer.flush()
            return buf.getvalue()
        finally:
            writer.close()

    def _alert_pcap_path(self, alert_id: str) -> Path | None:
        if self.storage_dir is None:
            return None
        return self.storage_dir / f"alert_{_safe_filename_part(alert_id)}.pcap"

    def _mac_pcap_path(self, mac: str) -> Path | None:
        if self.storage_dir is None:
            return None
        return self.storage_dir / f"mac_{mac.replace(':', '')}.pcap"

    def record_packet(self, source_mac: str, packet: Any) -> None:
        """Record a packet into the bounded per-MAC ring buffer."""
        if packet is None:
            return
        try:
            mac = normalize_mac(source_mac)
        except ValueError:
            return
        with self._lock:
            dq = self._by_mac.get(mac)
            if dq is None:
                if len(self._by_mac) >= self.max_tracked_macs:
                    self._by_mac.popitem(last=False)
                dq = deque(maxlen=self.max_packets_per_mac)
                self._by_mac[mac] = dq
            else:
                self._by_mac.move_to_end(mac)
            dq.append(packet)

    def record_alert_packet(self, alert_id: str, source_mac: str, packet: Any) -> None:
        """Associate an offending packet with both an alert ID and its attacker MAC."""
        if packet is None or not alert_id:
            return
        self.record_packet(source_mac, packet)
        with self._lock:
            aid = str(alert_id)
            pkts = self._by_alert.setdefault(aid, [])
            pkts.append(packet)
            self._by_alert.move_to_end(aid)
            while len(self._by_alert) > self.max_alert_entries:
                evicted_id, _ = self._by_alert.popitem(last=False)
                evicted_path = self._alert_pcap_path(evicted_id)
                if evicted_path and evicted_path.exists():
                    evicted_path.unlink(missing_ok=True)

            alert_path = self._alert_pcap_path(aid)
            if alert_path is not None:
                alert_path.write_bytes(self._packets_to_pcap_bytes(pkts))
                self._writes_since_disk_prune += 1
                if self._writes_since_disk_prune >= 20:
                    self._writes_since_disk_prune = 0
                    self.prune_disk_alert_pcaps()
            try:
                norm = normalize_mac(source_mac)
                mac_path = self._mac_pcap_path(norm)
                if mac_path is not None and norm in self._by_mac:
                    mac_path.write_bytes(self._packets_to_pcap_bytes(list(self._by_mac[norm])))
            except ValueError:
                pass

    def _load_alert_packets(self, alert_id: str) -> list[Any]:
        with self._lock:
            pkts = list(self._by_alert.get(str(alert_id), []))
        if pkts:
            return pkts
        alert_path = self._alert_pcap_path(str(alert_id))
        if alert_path is not None and alert_path.is_file():
            try:
                return list(rdpcap(str(alert_path)))
            except Exception:
                return []
        return []

    def export_pcap_bytes(
        self,
        alert_id: str | None = None,
        source_mac: str | None = None,
    ) -> bytes:
        """Serialize captured packets for an alert or MAC into standard libpcap bytes."""
        if alert_id is not None:
            alert_path = self._alert_pcap_path(str(alert_id))
            with self._lock:
                packets = list(self._by_alert.get(str(alert_id), []))
            if packets:
                return self._packets_to_pcap_bytes(packets)
            if alert_path is not None and alert_path.is_file():
                return alert_path.read_bytes()
            return b""

        if source_mac is not None:
            try:
                mac = normalize_mac(source_mac)
            except ValueError:
                return b""
            with self._lock:
                packets = list(self._by_mac.get(mac, ()))
            if packets:
                return self._packets_to_pcap_bytes(packets)
            mac_path = self._mac_pcap_path(mac)
            if mac_path is not None and mac_path.is_file():
                return mac_path.read_bytes()
        return b""

    def inspect_alert_packet(self, alert_id: str) -> dict[str, Any] | None:
        """Decode captured packet layers and hex dump for UI forensic inspection."""
        packets = self._load_alert_packets(alert_id)
        if not packets:
            return None
        pkt = packets[0]
        raw_bytes = bytes(pkt)

        layers: list[dict[str, Any]] = []
        cur = pkt
        while cur is not None and not isinstance(cur, NoPayload) and getattr(cur, "name", None):
            fields: dict[str, Any] = {}
            for k, v in getattr(cur, "fields", {}).items():
                if isinstance(v, bytes):
                    fields[str(k)] = v[:64].decode("utf-8", errors="replace")
                elif isinstance(v, (list, tuple)):
                    fields[str(k)] = [str(item) for item in v[:12]]
                else:
                    fields[str(k)] = str(v)
            layers.append({"name": str(cur.name), "fields": fields})
            nxt = getattr(cur, "payload", None)
            if nxt is cur or isinstance(nxt, NoPayload):
                break
            cur = nxt

        hex_lines: list[str] = []
        for offset in range(0, min(len(raw_bytes), 512), 16):
            chunk = raw_bytes[offset : offset + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            hex_lines.append(f"{offset:04x}  {hex_part:<47}  {ascii_part}")

        return {
            "alert_id": str(alert_id),
            "packet_count": len(packets),
            "summary": pkt.summary(),
            "length": len(raw_bytes),
            "layers": layers,
            "hexdump": "\n".join(hex_lines),
        }

    @staticmethod
    def build_synthetic_evidence_packet(alert: dict[str, Any]) -> Any:
        """Build a representative Scapy frame for simulated/mock alerts."""
        src_mac = str(alert.get("source_mac") or "02:42:0a:0a:00:20")
        affected_ip = str(alert.get("affected_ip") or "10.10.0.30")
        alert_type = str(alert.get("type") or "ARP_IP_MAC_MISMATCH")

        if alert_type.startswith("ARP_"):
            return Ether(src=src_mac, dst="02:42:0a:0a:00:10") / ARP(
                op=2,
                hwsrc=src_mac,
                psrc=affected_ip,
                hwdst="02:42:0a:0a:00:10",
                pdst="10.10.0.10",
            )
        if alert_type == "DNS_SPOOF":
            return (
                Ether(src=src_mac, dst="02:42:0a:0a:00:10")
                / IP(src="10.10.0.20", dst=affected_ip)
                / UDP(sport=53, dport=53535)
                / DNS(
                    id=0x1337,
                    qr=1,
                    qd=DNSQR(qname="lab.internal"),
                    an=DNSRR(rrname="lab.internal", type="A", rdata="10.10.0.20"),
                )
            )
        if alert_type == "DHCP_ROGUE_SERVER":
            return (
                Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
                / IP(src=affected_ip, dst="255.255.255.255")
                / UDP(sport=67, dport=68)
                / BOOTP(op=2, yiaddr="10.10.0.99", siaddr=affected_ip)
                / DHCP(options=[("message-type", "offer"), ("router", affected_ip), "end"])
            )
        if alert_type == "ICMP_REDIRECT":
            return (
                Ether(src=src_mac, dst="02:42:0a:0a:00:10")
                / IP(src=affected_ip, dst="10.10.0.10")
                / ICMP(type=5, code=1, gw=affected_ip)
            )
        if alert_type == "HTTP_DOWNGRADE":
            return (
                Ether(src=src_mac, dst="02:42:0a:0a:00:10")
                / IP(src=affected_ip, dst="10.10.0.10")
                / TCP(sport=80, dport=51234, flags="PA")
                / Raw(load=b"GET /login HTTP/1.1\r\nHost: lab.internal\r\n\r\n")
            )
        return (
            Ether(src=src_mac, dst="02:42:0a:0a:00:10")
            / IP(src="10.10.0.30", dst=affected_ip)
            / TCP(sport=443, dport=54321, flags="PA")
            / Raw(load=b"SIMULATED_TLS_CERT_EVIDENCE:" + str(alert.get("detail", "")).encode("utf-8"))
        )
