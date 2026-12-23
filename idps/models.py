"""Shared constants, validation helpers, and Alert schema factory."""

from __future__ import annotations

from datetime import datetime, timezone
import re
import uuid

MAC_REGEX = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
SHA256_HEX_REGEX = re.compile(r"^[0-9a-f]{64}$")

VALID_ALERT_TYPES = {
    "ARP_IP_MAC_MISMATCH",
    "ARP_HEADER_INCONSISTENCY",
    "ARP_RATE_ANOMALY",
    "DNS_SPOOF",
    "CERT_MISMATCH",
    "DHCP_ROGUE_SERVER",
    "ICMP_REDIRECT",
    "HTTP_DOWNGRADE",
    "ML_ISOLATION_ANOMALY",
    "ML_RF_CLASSIFICATION",
}

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

VALID_ACTIONS = {"ALERT_ONLY", "BLOCKED_BY_IPTABLES", "ALREADY_BLOCKED"}

VALID_MODES = {"IDS", "IPS"}


def normalize_mac(mac: str) -> str:
    """Normalize and validate a MAC address against strict lowercase colon format."""
    if not isinstance(mac, str):
        raise ValueError(f"Invalid MAC address type: {type(mac).__name__}")
    cleaned = mac.strip().lower()
    if not MAC_REGEX.match(cleaned):
        raise ValueError(f"Invalid MAC address format: {mac!r}")
    return cleaned


def is_valid_mac(mac: str) -> bool:
    """Return True if mac conforms to the strict MAC address format."""
    try:
        normalize_mac(mac)
        return True
    except ValueError:
        return False


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def make_alert(
    alert_type: str,
    severity: str,
    risk_score: int,
    source_mac: str,
    affected_ip: str,
    detail: str,
    action_taken: str = "ALERT_ONLY",
    alert_id: str | None = None,
    timestamp: str | None = None,
) -> dict:
    """Build a validated Alert dictionary matching the README 4.2 JSON contract."""
    if alert_type not in VALID_ALERT_TYPES:
        raise ValueError(f"Unsupported alert type: {alert_type!r}")
    sev = severity.upper()
    if sev not in VALID_SEVERITIES:
        raise ValueError(f"Unsupported severity: {severity!r}")
    if action_taken not in VALID_ACTIONS:
        raise ValueError(f"Unsupported action_taken: {action_taken!r}")

    try:
        normalized_mac = normalize_mac(source_mac)
    except ValueError:
        normalized_mac = "00:00:00:00:00:00"

    score = max(0, min(100, int(risk_score)))

    return {
        "id": alert_id or str(uuid.uuid4()),
        "timestamp": timestamp or utc_now_iso(),
        "type": alert_type,
        "severity": sev,
        "risk_score": score,
        "source_mac": normalized_mac,
        "affected_ip": str(affected_ip or ""),
        "detail": str(detail),
        "action_taken": action_taken,
    }
