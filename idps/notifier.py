"""Asynchronous external webhook notifications (Discord / Slack / Generic JSON)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import ipaddress
import json
import os
import socket
import threading
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from models import utc_now_iso

_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_BLOCKED_WEBHOOK_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "mitm_postgres",
    "mitm-postgres",
}


def _allow_private_webhooks() -> bool:
    return os.environ.get("IDPS_ALLOW_PRIVATE_WEBHOOKS", "").strip().lower() in ("1", "true", "yes")


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_private: bool) -> bool:
    if (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return True
    if not allow_private and ip_obj.is_private:
        return True
    return False


def validate_webhook_url(
    url: str,
    *,
    resolve_dns: bool = False,
    allow_private: bool | None = None,
) -> None:
    """Validate webhook URL scheme and block SSRF targets (loopback, link-local, metadata, private IPs)."""
    parsed = urllib_parse.urlparse(str(url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError("webhook_url must start with http:// or https:// and include a host")

    allow_priv = _allow_private_webhooks() if allow_private is None else bool(allow_private)
    host = parsed.hostname.strip().lower().rstrip(".")
    if host in _BLOCKED_WEBHOOK_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"Blocked internal/metadata webhook host {host!r} (SSRF protection)")

    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal, allow_private=allow_priv):
            raise ValueError(f"Blocked non-public webhook IP {host!r} (SSRF protection)")
        return

    if resolve_dns:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Could not resolve webhook host {host!r}: {exc}") from exc
        for _, _, _, _, sockaddr in infos:
            try:
                resolved_ip = ipaddress.ip_address(sockaddr[0])
            except ValueError:
                continue
            if _is_forbidden_ip(resolved_ip, allow_private=allow_priv):
                raise ValueError(
                    f"Webhook host {host!r} resolved to blocked address {sockaddr[0]} (SSRF protection)"
                )

DEFAULT_NOTIFICATION_CONFIG: dict[str, Any] = {
    "enabled": False,
    "webhook_url": "",
    "min_severity": "HIGH",
    "notify_correlated_only": False,
}


class WebhookNotifier:
    """Dispatches non-blocking alert notifications to Slack, Discord, or HTTP JSON webhooks."""

    CONFIG_KEY = "notifications"

    def __init__(
        self,
        storage: Any = None,
        timeout_seconds: float = 3.0,
        max_workers: int = 4,
        max_pending: int = 32,
    ) -> None:
        self._lock = threading.RLock()
        self.storage = storage
        self.timeout_seconds = float(timeout_seconds)
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="idps-webhook",
        )
        self._pending_sem = threading.BoundedSemaphore(max(1, int(max_pending)))
        saved = self.storage.get_config(self.CONFIG_KEY) if self.storage else None
        self._config = self._validate_config(saved if isinstance(saved, dict) else DEFAULT_NOTIFICATION_CONFIG)

    @staticmethod
    def _validate_config(raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise ValueError("Notification config must be a JSON object")
        enabled = bool(raw.get("enabled", False))
        webhook_url = str(raw.get("webhook_url", "") or "").strip()
        if webhook_url:
            validate_webhook_url(webhook_url, resolve_dns=False)
        if enabled and not webhook_url:
            raise ValueError("webhook_url is required when notifications are enabled")

        min_sev = str(raw.get("min_severity", "HIGH") or "HIGH").strip().upper()
        if min_sev not in _SEVERITY_RANK:
            raise ValueError(f"min_severity must be one of {sorted(_SEVERITY_RANK)}")

        correlated_only = bool(raw.get("notify_correlated_only", False))
        return {
            "enabled": enabled,
            "webhook_url": webhook_url,
            "min_severity": min_sev,
            "notify_correlated_only": correlated_only,
        }

    def get_config(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._config)

    def update_config(self, raw: dict[str, Any]) -> dict[str, Any]:
        validated = self._validate_config(raw)
        with self._lock:
            self._config = validated
            if self.storage is not None:
                self.storage.set_config(self.CONFIG_KEY, validated)
            return copy.deepcopy(self._config)

    @staticmethod
    def format_payload(alert: dict[str, Any], webhook_url: str) -> dict[str, Any]:
        """Format an alert into Discord, Slack, or standard JSON webhook schema."""
        sev = str(alert.get("severity", "HIGH")).upper()
        atype = str(alert.get("type", "ALERT"))
        mac = str(alert.get("source_mac", "-"))
        ip = str(alert.get("affected_ip", "-"))
        action = str(alert.get("action_taken", "ALERT_ONLY"))
        detail = str(alert.get("detail", ""))
        ts = str(alert.get("timestamp", utc_now_iso()))
        host = urllib_parse.urlparse(webhook_url).netloc.lower()

        if "discord.com" in host or "discordapp.com" in host:
            color = 0xE11D48 if sev == "CRITICAL" else 0xF59E0B if sev == "HIGH" else 0x38BDF8
            return {
                "username": "MitM IDPS",
                "embeds": [
                    {
                        "title": f"[{sev}] {atype}",
                        "description": detail,
                        "color": color,
                        "fields": [
                            {"name": "Source MAC", "value": f"`{mac}`", "inline": True},
                            {"name": "Affected IP", "value": f"`{ip}`", "inline": True},
                            {"name": "Action", "value": action, "inline": True},
                        ],
                        "timestamp": ts,
                    }
                ],
            }

        if "hooks.slack.com" in host:
            return {
                "text": (
                    f"*[{sev}] {atype}*\n"
                    f"MAC: `{mac}` | IP: `{ip}` | Action: `{action}`\n"
                    f"{detail}"
                )
            }

        return {
            "source": "mitm-idps",
            "alert": dict(alert),
        }

    def _post_json(self, url: str, payload: dict[str, Any]) -> tuple[bool, int | None, str]:
        try:
            validate_webhook_url(url, resolve_dns=True)
        except ValueError as exc:
            return False, None, str(exc)
        data = json.dumps(payload).encode("utf-8")
        req = urllib_request.Request(
            url,
            data=data,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "MitM-IDPS/2.0"},
        )
        try:
            with urllib_request.urlopen(req, timeout=self.timeout_seconds) as resp:
                return 200 <= resp.status < 300, int(resp.status), f"HTTP {resp.status}"
        except urllib_error.HTTPError as exc:
            return False, int(exc.code), f"HTTP {exc.code}: {exc.reason}"
        except Exception as exc:
            return False, None, str(exc)

    def _dispatch_worker(self, url: str, payload: dict[str, Any]) -> None:
        try:
            self._post_json(url, payload)
        finally:
            self._pending_sem.release()

    def notify_alert(self, alert: dict[str, Any], is_correlated: bool = False) -> bool:
        """Asynchronously send a webhook notification via bounded worker pool if policy matches."""
        cfg = self.get_config()
        if not cfg["enabled"] or not cfg["webhook_url"]:
            return False
        if cfg["notify_correlated_only"] and not is_correlated:
            return False
        sev = str(alert.get("severity", "LOW")).upper()
        if _SEVERITY_RANK.get(sev, 1) < _SEVERITY_RANK.get(cfg["min_severity"], 3):
            return False

        if not self._pending_sem.acquire(blocking=False):
            return False
        payload = self.format_payload(alert, cfg["webhook_url"])
        try:
            self._executor.submit(self._dispatch_worker, cfg["webhook_url"], payload)
        except Exception:
            self._pending_sem.release()
            return False
        return True

    def send_test(self) -> dict[str, Any]:
        """Synchronously send a test notification to the configured webhook URL."""
        cfg = self.get_config()
        if not cfg["webhook_url"]:
            raise ValueError("Configure a webhook_url before sending a test notification")
        sample = {
            "id": "test-webhook",
            "timestamp": utc_now_iso(),
            "type": "WEBHOOK_TEST",
            "severity": "HIGH",
            "risk_score": 80,
            "source_mac": "02:42:0a:0a:00:20",
            "affected_ip": "10.10.0.30",
            "action_taken": "ALERT_ONLY",
            "detail": "MitM IDPS webhook connectivity test succeeded.",
        }
        payload = self.format_payload(sample, cfg["webhook_url"])
        ok, status_code, detail = self._post_json(cfg["webhook_url"], payload)
        return {"ok": ok, "status_code": status_code, "detail": detail}
