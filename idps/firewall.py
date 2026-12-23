"""FirewallManager for isolating attacking MAC addresses via iptables."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
import subprocess
import threading
import time
from typing import Any, Iterable

from models import normalize_mac, utc_now_iso

_IPTABLES_MAC_DROP_RE = re.compile(
    r"-m\s+mac\s+--mac-source\s+([0-9a-fA-F:]{17}).*?-j\s+DROP\b"
)
_ARPTABLES_MAC_DROP_RE = re.compile(
    r"(?:--(?:src|source)-mac\s+([0-9a-fA-F:]{17}).*?-j\s+DROP\b|-j\s+DROP\s+--(?:src|source)-mac\s+([0-9a-fA-F:]{17}))"
)


class ProtectedMacError(ValueError):
    """Raised when an operation attempts to block a protected/trusted MAC address."""


class FirewallManager:
    """Manages iptables (Layer 3) + arptables (Layer 2) MAC DROP rules with self-lockout guard."""

    _CHAINS = ("FORWARD", "INPUT")
    _ARP_CHAINS = ("INPUT",)

    def __init__(
        self,
        protected_macs: Iterable[str] | None = None,
        dry_run: bool = False,
        storage: Any = None,
    ) -> None:
        self._lock = threading.RLock()
        self.dry_run = bool(dry_run)
        self.storage = storage
        self._protected_macs: set[str] = set()
        self._blocked_macs: dict[str, dict[str, Any]] = {}
        if protected_macs:
            self.update_protected_macs(protected_macs)
        self._load_persisted_blocks()
        if not self.dry_run:
            self.sync_from_iptables()

    def _load_persisted_blocks(self) -> None:
        if self.storage is None:
            return
        now_utc = datetime.now(timezone.utc)
        now_mono = time.monotonic()
        with self._lock:
            for row in self.storage.list_blocked_macs():
                try:
                    mac = normalize_mac(row["mac"])
                except ValueError:
                    continue
                if mac in self._protected_macs:
                    self.storage.delete_blocked_mac(mac)
                    continue
                expires_at = row.get("expires_at")
                expiry_mono = None
                if expires_at:
                    try:
                        exp_dt = datetime.fromisoformat(expires_at)
                        remaining = (exp_dt - now_utc).total_seconds()
                        if remaining <= 0:
                            self.storage.delete_blocked_mac(mac)
                            continue
                        expiry_mono = now_mono + remaining
                    except ValueError:
                        expiry_mono = None
                self._blocked_macs[mac] = {
                    "mac": mac,
                    "blocked_at": row["blocked_at"],
                    "expires_at": expires_at,
                    "_expiry_mono": expiry_mono,
                    "reason": str(row.get("reason", "")),
                }
                if not self.dry_run:
                    for chain in self._CHAINS:
                        if not self._rule_exists(chain, mac):
                            self._run_iptables(
                                ["-I", chain, "1", "-m", "mac", "--mac-source", mac, "-j", "DROP"],
                                check=False,
                            )
                    self._block_arptables(mac)

    @staticmethod
    def parse_iptables_blocked_macs(rules_output: str) -> set[str]:
        """Extract normalized MAC addresses from `iptables -S` DROP rule lines."""
        found: set[str] = set()
        for line in (rules_output or "").splitlines():
            match = _IPTABLES_MAC_DROP_RE.search(line)
            if not match:
                continue
            try:
                found.add(normalize_mac(match.group(1)))
            except ValueError:
                continue
        return found

    @staticmethod
    def parse_arptables_blocked_macs(rules_output: str) -> set[str]:
        """Extract normalized MAC addresses from `arptables -S` DROP rule lines."""
        found: set[str] = set()
        for line in (rules_output or "").splitlines():
            match = _ARPTABLES_MAC_DROP_RE.search(line)
            if not match:
                continue
            raw_mac = match.group(1) or match.group(2)
            if not raw_mac:
                continue
            try:
                found.add(normalize_mac(raw_mac))
            except ValueError:
                continue
        return found

    def sync_from_iptables(self) -> int:
        """Reconcile in-memory blocklist with existing iptables and arptables DROP rules."""
        if self.dry_run:
            return 0
        added = 0
        with self._lock:
            for chain in self._CHAINS:
                try:
                    res = self._run_iptables(["-S", chain], check=False)
                except OSError:
                    continue
                if res.returncode != 0:
                    continue
                for mac in self.parse_iptables_blocked_macs(res.stdout):
                    if mac in self._protected_macs or mac in self._blocked_macs:
                        continue
                    self._blocked_macs[mac] = {
                        "mac": mac,
                        "blocked_at": utc_now_iso(),
                        "expires_at": None,
                        "_expiry_mono": None,
                        "reason": "Synced from existing iptables rule",
                    }
                    added += 1
            for chain in self._ARP_CHAINS:
                res_arp = self._run_arptables(["-S", chain], check=False)
                if res_arp is None or res_arp.returncode != 0:
                    continue
                for mac in self.parse_arptables_blocked_macs(res_arp.stdout):
                    if mac in self._protected_macs or mac in self._blocked_macs:
                        continue
                    self._blocked_macs[mac] = {
                        "mac": mac,
                        "blocked_at": utc_now_iso(),
                        "expires_at": None,
                        "_expiry_mono": None,
                        "reason": "Synced from existing arptables rule",
                    }
                    added += 1
        return added

    def update_protected_macs(self, macs: Iterable[str]) -> None:
        """Replace the protected MAC set using normalized, validated MAC addresses."""
        normalized: set[str] = set()
        for mac in macs:
            normalized.add(normalize_mac(mac))
        with self._lock:
            self._protected_macs = normalized

    def is_protected(self, mac: str) -> bool:
        """Return True if the MAC belongs to the protected/trusted set."""
        normalized = normalize_mac(mac)
        with self._lock:
            return normalized in self._protected_macs

    def is_blocked(self, mac: str) -> bool:
        """Return True if the MAC is currently blocked."""
        normalized = normalize_mac(mac)
        with self._lock:
            return normalized in self._blocked_macs

    def get_blocked_macs(self, now: float | None = None) -> list[dict[str, Any]]:
        """Return a snapshot list of blocked MAC records including quarantine remaining time."""
        ts = float(now if now is not None else time.monotonic())
        with self._lock:
            out: list[dict[str, Any]] = []
            for entry in self._blocked_macs.values():
                expiry_mono = entry.get("_expiry_mono")
                remaining = (
                    max(0, int(round(expiry_mono - ts)))
                    if expiry_mono is not None
                    else None
                )
                out.append(
                    {
                        "mac": entry["mac"],
                        "blocked_at": entry["blocked_at"],
                        "expires_at": entry.get("expires_at"),
                        "remaining_seconds": remaining,
                        "reason": entry["reason"],
                    }
                )
            return out

    def prune_expired(self, now: float | None = None) -> list[str]:
        """Unblock all MACs whose temporary quarantine TTL has expired."""
        ts = float(now if now is not None else time.monotonic())
        expired: list[str] = []
        with self._lock:
            for mac, entry in list(self._blocked_macs.items()):
                expiry_mono = entry.get("_expiry_mono")
                if expiry_mono is not None and ts >= expiry_mono:
                    expired.append(mac)
            unblocked: list[str] = []
            for mac in expired:
                if self.unblock_mac(mac):
                    unblocked.append(mac)
            return unblocked

    def _run_iptables(self, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        """Execute iptables without a shell (shell=False strictly enforced)."""
        return subprocess.run(
            ["iptables", *args],
            shell=False,
            check=check,
            capture_output=True,
            text=True,
        )

    def _rule_exists(self, chain: str, mac: str) -> bool:
        result = self._run_iptables(
            ["-C", chain, "-m", "mac", "--mac-source", mac, "-j", "DROP"],
            check=False,
        )
        return result.returncode == 0

    def _run_arptables(
        self, args: list[str], check: bool = False
    ) -> subprocess.CompletedProcess[str] | None:
        """Execute arptables without a shell; returns None gracefully if unavailable."""
        try:
            return subprocess.run(
                ["arptables", *args],
                shell=False,
                check=check,
                capture_output=True,
                text=True,
            )
        except OSError:
            return None

    def _arp_rule_indices(self, chain: str, mac: str) -> list[int]:
        """Return 1-based arptables rule indices matching mac in chain (avoids arptables-nft -C/-D bug)."""
        res = self._run_arptables(["-S", chain], check=False)
        if res is None or res.returncode != 0:
            return []
        prefix = f"-A {chain} "
        indices: list[int] = []
        rule_num = 0
        for line in (res.stdout or "").splitlines():
            stripped = line.strip()
            if not stripped.startswith(prefix):
                continue
            rule_num += 1
            if mac in self.parse_arptables_blocked_macs(stripped):
                indices.append(rule_num)
        return indices

    def _arp_rule_exists(self, chain: str, mac: str) -> bool:
        return bool(self._arp_rule_indices(chain, mac))

    def _block_arptables(self, mac: str) -> bool:
        """Insert Layer-2 arptables DROP rule on INPUT so spoofed ARP frames are dropped too."""
        applied = False
        for chain in self._ARP_CHAINS:
            if not self._arp_rule_exists(chain, mac):
                res = self._run_arptables(
                    ["-I", chain, "1", "--source-mac", mac, "-j", "DROP"],
                    check=False,
                )
                if res is not None and res.returncode == 0:
                    applied = True
        return applied

    def _unblock_arptables(self, mac: str) -> None:
        """Remove exact matching Layer-2 arptables DROP rules by rule index (reverse order)."""
        for chain in self._ARP_CHAINS:
            for rule_idx in reversed(self._arp_rule_indices(chain, mac)):
                self._run_arptables(["-D", chain, str(rule_idx)], check=False)

    def block_mac(
        self,
        mac: str,
        reason: str = "",
        ttl_seconds: float | None = None,
        now: float | None = None,
    ) -> str:
        """Block a source MAC via iptables DROP on FORWARD and INPUT chains.

        When ttl_seconds > 0, sets an automatic quarantine expiration.
        Returns 'BLOCKED_BY_IPTABLES' or 'ALREADY_BLOCKED'.
        Raises ValueError on invalid MAC format and ProtectedMacError on trusted MACs.
        """
        normalized = normalize_mac(mac)
        ttl = float(ttl_seconds) if ttl_seconds is not None and float(ttl_seconds) > 0 else None
        ts = float(now if now is not None else time.monotonic())
        expires_at = (
            (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()
            if ttl is not None
            else None
        )
        expiry_mono = (ts + ttl) if ttl is not None else None

        with self._lock:
            if normalized in self._protected_macs:
                raise ProtectedMacError(
                    f"Refusing to block protected MAC address {normalized}"
                )
            if normalized in self._blocked_macs:
                existing = self._blocked_macs[normalized]
                existing_exp = existing.get("_expiry_mono")
                if existing_exp is not None and (
                    expiry_mono is None or expiry_mono > existing_exp
                ):
                    existing["expires_at"] = expires_at
                    existing["_expiry_mono"] = expiry_mono
                    if reason:
                        existing["reason"] = str(reason)
                    if self.storage is not None:
                        self.storage.save_blocked_mac(
                            normalized,
                            existing["blocked_at"],
                            expires_at,
                            existing["reason"],
                        )
                return "ALREADY_BLOCKED"

            if not self.dry_run:
                for chain in self._CHAINS:
                    if not self._rule_exists(chain, normalized):
                        self._run_iptables(
                            ["-I", chain, "1", "-m", "mac", "--mac-source", normalized, "-j", "DROP"],
                            check=True,
                        )
                self._block_arptables(normalized)

            record = {
                "mac": normalized,
                "blocked_at": utc_now_iso(),
                "expires_at": expires_at,
                "_expiry_mono": expiry_mono,
                "reason": str(reason or ""),
            }
            self._blocked_macs[normalized] = record
            if self.storage is not None:
                self.storage.save_blocked_mac(
                    normalized,
                    record["blocked_at"],
                    expires_at,
                    record["reason"],
                )
            return "BLOCKED_BY_IPTABLES"

    def unblock_mac(self, mac: str) -> bool:
        """Remove a MAC from the blocklist and delete any matching iptables rules."""
        normalized = normalize_mac(mac)
        with self._lock:
            if normalized not in self._blocked_macs:
                return False

            if not self.dry_run:
                for chain in self._CHAINS:
                    while self._rule_exists(chain, normalized):
                        self._run_iptables(
                            ["-D", chain, "-m", "mac", "--mac-source", normalized, "-j", "DROP"],
                            check=True,
                        )
                self._unblock_arptables(normalized)

            del self._blocked_macs[normalized]
            if self.storage is not None:
                self.storage.delete_blocked_mac(normalized)
            return True
