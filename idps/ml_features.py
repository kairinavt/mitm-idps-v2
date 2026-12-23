"""Shared 10-dimensional network flow feature extractor for Supervised & Unsupervised ML."""

from __future__ import annotations

from collections import Counter, defaultdict
import ipaddress
import math
from pathlib import Path
import tempfile
from typing import Any, Iterable

from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

ML_FEATURE_NAMES: tuple[str, ...] = (
    "pkt_rate",
    "arp_ratio",
    "arp_reply_ratio",
    "dns_ratio",
    "unique_dst_ips",
    "unique_dst_ports",
    "avg_pkt_size",
    "iat_mean_ms",
    "dst_ip_entropy",
    "max_dns_entropy",
)

ML_CLASSES: tuple[str, ...] = (
    "BENIGN",
    "ARP_SPOOF_MITM",
    "ARP_FLOOD_SCAN",
    "DNS_ANOMALY",
    "RECON_PORT_SCAN",
)


def shannon_entropy(values: Iterable[Any]) -> float:
    """Compute exact Shannon entropy H(X) = -sum(p_i * log2(p_i)) in bits."""
    items = list(values)
    total = len(items)
    if total <= 1:
        return 0.0
    counts = Counter(items)
    if len(counts) <= 1:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        p = count / total
        if p > 0.0:
            entropy -= p * math.log2(p)
    return max(0.0, entropy)


def is_valid_target_ip(ip_str: str) -> bool:
    """Return True if ip_str is a non-unspecified, non-loopback IP address."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_loopback)


def extract_source_mac(packet: Any) -> str:
    """Extract normalized lowercase MAC address from Ethernet or ARP sender header."""
    raw = ""
    if Ether in packet and getattr(packet[Ether], "src", None):
        raw = str(packet[Ether].src).strip().lower()
    elif ARP in packet and getattr(packet[ARP], "hwsrc", None):
        raw = str(packet[ARP].hwsrc).strip().lower()
    if len(raw) == 17 and raw.count(":") == 5:
        return raw
    return ""


def extract_target_ip(packet: Any) -> str:
    """Extract destination/target IP from ARP or IPv4 header."""
    if ARP in packet and getattr(packet[ARP], "pdst", None):
        cand = str(packet[ARP].pdst).strip()
        if is_valid_target_ip(cand):
            return cand
    if IP in packet and getattr(packet[IP], "dst", None):
        cand = str(packet[IP].dst).strip()
        if is_valid_target_ip(cand):
            return cand
    return ""


def extract_dns_qname(dns_layer: Any) -> str:
    """Extract normalized DNS query domain name."""
    qd = (
        dns_layer.getfieldval("qd")
        if hasattr(dns_layer, "getfieldval")
        else getattr(dns_layer, "qd", None)
    )
    if qd is None:
        return ""
    first_q = qd[0] if isinstance(qd, list) and qd else (None if isinstance(qd, list) else qd)
    if first_q is None:
        return ""
    raw_qname = getattr(first_q, "qname", b"")
    text = (
        raw_qname.decode("utf-8", errors="ignore")
        if isinstance(raw_qname, bytes)
        else str(raw_qname or "")
    )
    return text.strip().rstrip(".").lower()


def extract_dst_port(packet: Any) -> int | None:
    """Extract TCP or UDP destination port, ignoring server responses to ephemeral client ports."""
    if TCP in packet:
        sport = int(getattr(packet[TCP], "sport", 0) or 0)
        dport = int(getattr(packet[TCP], "dport", 0) or 0)
        flags = int(getattr(packet[TCP], "flags", 0) or 0)
        # Skip server replies from well-known ports or TCP RST replies to ephemeral ports
        if (sport in (53, 80, 443) and dport >= 1024) or ((flags & 0x04) and dport >= 32768):
            return None
        return dport
    if UDP in packet:
        sport = int(getattr(packet[UDP], "sport", 0) or 0)
        dport = int(getattr(packet[UDP], "dport", 0) or 0)
        if sport in (53, 67, 123) and dport >= 1024:
            return None
        return dport
    return None


def is_dashboard_packet(packet: Any) -> bool:
    """Exclude local Dashboard HTTP/WebSocket port 8000 from behavioral ML windows."""
    if TCP in packet:
        tcp = packet[TCP]
        sport = int(getattr(tcp, "sport", 0) or 0)
        dport = int(getattr(tcp, "dport", 0) or 0)
        if 8000 in (sport, dport):
            return True
    return False


def extract_window_features(
    packets_meta: dict[str, Any],
    duration_seconds: float,
) -> tuple[float, ...]:
    """Compute a 10D flow feature tuple aligned with ML_FEATURE_NAMES."""
    pkt_count = max(1, int(packets_meta.get("pkt_count", 0) or 0))
    elapsed = max(0.5, float(duration_seconds or 1.0))

    pkt_rate = float(pkt_count) / elapsed
    arp_count = float(packets_meta.get("arp_count", 0) or 0)
    arp_reply_count = float(packets_meta.get("arp_reply_count", 0) or 0)
    dns_count = float(packets_meta.get("dns_count", 0) or 0)

    arp_ratio = arp_count / pkt_count
    arp_reply_ratio = (arp_reply_count / arp_count) if arp_count > 0 else 0.0
    dns_ratio = dns_count / pkt_count

    dst_ips = list(packets_meta.get("dst_ips") or [])
    dst_ports = set(packets_meta.get("dst_ports") or ())
    unique_dst_ips = float(len(set(dst_ips)))
    unique_dst_ports = float(len(dst_ports))

    byte_sum = float(packets_meta.get("byte_sum", 0) or 0)
    avg_pkt_size = byte_sum / pkt_count if byte_sum > 0 else 64.0

    timestamps = sorted(float(t) for t in (packets_meta.get("timestamps") or []))
    if len(timestamps) >= 2:
        diffs = [max(0.0, timestamps[i + 1] - timestamps[i]) * 1000.0 for i in range(len(timestamps) - 1)]
        iat_mean_ms = sum(diffs) / len(diffs)
    else:
        iat_mean_ms = elapsed * 1000.0

    dst_ip_entropy = shannon_entropy(dst_ips)
    max_dns_entropy = float(packets_meta.get("max_dns_entropy", 0.0) or 0.0)

    return (
        round(pkt_rate, 4),
        round(arp_ratio, 4),
        round(arp_reply_ratio, 4),
        round(dns_ratio, 4),
        unique_dst_ips,
        unique_dst_ports,
        round(avg_pkt_size, 2),
        round(iat_mean_ms, 2),
        round(dst_ip_entropy, 4),
        round(max_dns_entropy, 4),
    )


def extract_pcap_windows(
    pcap_path: str | Path,
    window_seconds: float = 2.0,
    min_packets: int = 4,
    max_packets: int = 200_000,
) -> list[tuple[float, ...]]:
    """Stream a .pcap/.pcapng capture in O(1) RAM and extract 10D per-MAC behavioral windows."""
    from scapy.utils import PcapReader

    path = Path(pcap_path)
    if not path.is_file():
        raise ValueError(f"PCAP file not found: {path}")

    win_sec = max(0.5, float(window_seconds))
    pkt_limit = max(1, int(max_packets))
    buckets: dict[tuple[str, int], dict[str, Any]] = defaultdict(
        lambda: {
            "pkt_count": 0,
            "arp_count": 0,
            "arp_reply_count": 0,
            "dns_count": 0,
            "dst_ips": [],
            "dst_ports": set(),
            "byte_sum": 0,
            "timestamps": [],
            "max_dns_entropy": 0.0,
        }
    )

    first_ts: float | None = None
    pkt_idx = 0
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            if pkt_idx >= pkt_limit:
                break
            pkt_idx += 1
            if pkt is None or is_dashboard_packet(pkt):
                continue
            mac = extract_source_mac(pkt)
            if not mac or mac == "00:00:00:00:00:00":
                continue

            raw_ts = getattr(pkt, "time", None)
            if first_ts is None:
                first_ts = float(raw_ts if raw_ts is not None else 0.0)
            pkt_ts = float(raw_ts if raw_ts is not None else (first_ts + pkt_idx * 0.01))
            rel_ts = max(0.0, pkt_ts - first_ts)
            bucket_idx = int(rel_ts // win_sec)
            meta = buckets[(mac, bucket_idx)]
            meta["pkt_count"] += 1
            meta["timestamps"].append(rel_ts)

            if ARP in pkt:
                meta["arp_count"] += 1
                if int(getattr(pkt[ARP], "op", 0) or 0) == 2:
                    meta["arp_reply_count"] += 1
            if DNS in pkt:
                meta["dns_count"] += 1
                qname = extract_dns_qname(pkt[DNS])
                label = qname.split(".")[0] if qname else ""
                if label:
                    meta["max_dns_entropy"] = max(meta["max_dns_entropy"], shannon_entropy(label))

            target_ip = extract_target_ip(pkt)
            if target_ip:
                meta["dst_ips"].append(target_ip)
            dport = extract_dst_port(pkt)
            if dport is not None:
                meta["dst_ports"].add(dport)
            try:
                meta["byte_sum"] += len(pkt)
            except Exception:
                meta["byte_sum"] += 64

    vectors: list[tuple[float, ...]] = []
    for meta in buckets.values():
        if meta["pkt_count"] < max(1, int(min_packets)):
            continue
        ts_list = meta["timestamps"]
        span = max(0.5, (max(ts_list) - min(ts_list)) if len(ts_list) >= 2 else win_sec)
        vectors.append(extract_window_features(meta, span))
    return vectors


def extract_pcap_bytes_windows(
    pcap_bytes: bytes,
    window_seconds: float = 2.0,
    min_packets: int = 4,
    max_packets: int = 200_000,
) -> list[tuple[float, ...]]:
    """Extract 10D behavioral windows from in-memory PCAP/PCAPNG bytes via streaming reader."""
    if not isinstance(pcap_bytes, (bytes, bytearray)) or len(pcap_bytes) == 0:
        raise ValueError("PCAP payload is empty")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix="idps_ml_",
            suffix=".pcap",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(bytes(pcap_bytes))
        return extract_pcap_windows(
            tmp_path,
            window_seconds=window_seconds,
            min_packets=min_packets,
            max_packets=max_packets,
        )
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
