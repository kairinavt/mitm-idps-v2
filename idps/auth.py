"""HMAC-SHA256 token authentication & granular persisted RBAC guard for IDPS API."""

from __future__ import annotations

import base64
from collections import deque
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from typing import Any

VALID_ROLES = {"VIEWER", "ANALYST", "ADMIN"}

PERMISSION_KEYS = (
    "can_send_messages",
    "can_create_tickets",
    "can_change_ticket_status",
    "can_resolve_alerts",
    "can_firewall_commands",
    "can_manage_baseline",
    "can_manage_groups",
    "is_muted",
)

ROLE_DEFAULT_PERMISSIONS: dict[str, dict[str, bool]] = {
    "ADMIN": {
        "can_send_messages": True,
        "can_create_tickets": True,
        "can_change_ticket_status": True,
        "can_resolve_alerts": True,
        "can_firewall_commands": True,
        "can_manage_baseline": True,
        "can_manage_groups": True,
        "is_muted": False,
    },
    "ANALYST": {
        "can_send_messages": True,
        "can_create_tickets": True,
        "can_change_ticket_status": True,
        "can_resolve_alerts": True,
        "can_firewall_commands": False,
        "can_manage_baseline": False,
        "can_manage_groups": False,
        "is_muted": False,
    },
    "VIEWER": {
        "can_send_messages": False,
        "can_create_tickets": False,
        "can_change_ticket_status": False,
        "can_resolve_alerts": False,
        "can_firewall_commands": False,
        "can_manage_baseline": False,
        "can_manage_groups": False,
        "is_muted": False,
    },
}


def default_permissions_for_role(role: str) -> dict[str, bool]:
    base = ROLE_DEFAULT_PERMISSIONS.get(str(role or "VIEWER").strip().upper(), ROLE_DEFAULT_PERMISSIONS["VIEWER"])
    return dict(base)


def merge_permissions(role: str, raw: dict[str, Any] | str | None) -> dict[str, bool]:
    """Merge explicit permission overrides onto role defaults cleanly."""
    merged = default_permissions_for_role(role)
    if raw is None:
        return merged
    parsed: Any = raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except Exception:
            return merged
    if isinstance(parsed, dict):
        for key in PERMISSION_KEYS:
            if key in parsed and parsed[key] is not None:
                merged[key] = bool(parsed[key])
    return merged


PROFILE_AVATAR_COLORS = ("cyan", "indigo", "emerald", "amber", "rose")
PROFILE_AVATAR_PRESETS = ("shield", "radar", "terminal", "bot", "lock", "eye")
MAX_AVATAR_DATA_LEN = 280_000
_AVATAR_DATA_URI_RE = re.compile(
    r"^data:image/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$"
)
VALID_CHAT_ROLES = {"ADMIN", "ANALYST", "VIEWER"}


def validate_avatar_url(raw_value: Any) -> str:
    """Validate uploaded data-URI image or built-in preset avatar identifier."""
    val = str(raw_value or "").strip()
    if not val:
        return ""
    if val.lower().startswith("preset:"):
        preset_id = val.split(":", 1)[1].strip().lower()
        if preset_id in PROFILE_AVATAR_PRESETS:
            return f"preset:{preset_id}"
        raise ValueError(f"Unsupported avatar preset {preset_id!r}")
    if val.lower().startswith("data:image/"):
        if "," not in val:
            raise ValueError("Invalid data URI image payload")
        header, b64_part = val.split(",", 1)
        clean_b64 = re.sub(r"\s+", "", b64_part)
        clean = f"{header.strip().lower()},{clean_b64}"
        if len(clean) > MAX_AVATAR_DATA_LEN:
            raise ValueError("Avatar image exceeds maximum size limit")
        if not _AVATAR_DATA_URI_RE.match(clean):
            raise ValueError("Unsupported image format; upload PNG, JPEG, WebP, or GIF")
        return clean
    raise ValueError("Unsupported avatar format; upload a PNG/JPEG/WebP/GIF image or choose a preset")


def default_profile_for_user(username: str, role: str) -> dict[str, str]:
    """Return sensible default profile metadata for a user."""
    uname = str(username or "operator").strip().lower() or "operator"
    norm_role = str(role or "VIEWER").strip().upper()
    default_chat_role = norm_role if norm_role in VALID_CHAT_ROLES else "VIEWER"
    return {
        "display_name": uname.title(),
        "chat_role": default_chat_role,
        "title": "",
        "email": "",
        "bio": "",
        "avatar_color": "cyan",
        "avatar_url": "",
    }


def merge_profile(
    username: str,
    role: str,
    raw: dict[str, Any] | str | None,
    existing: dict[str, Any] | None = None,
    strict: bool = False,
) -> dict[str, str]:
    """Sanitize and merge profile fields onto defaults/existing values."""
    merged = default_profile_for_user(username, role)
    if isinstance(existing, dict):
        for key in merged:
            if key in existing and isinstance(existing[key], str):
                merged[key] = existing[key]

    parsed: Any = raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = None

    if not isinstance(parsed, dict):
        return merged

    if "display_name" in parsed and parsed["display_name"] is not None:
        merged["display_name"] = str(parsed["display_name"]).strip()[:60] or default_profile_for_user(username, role)["display_name"]
    if "chat_role" in parsed and parsed["chat_role"] is not None:
        cr = str(parsed["chat_role"]).strip().upper()
        if cr in VALID_CHAT_ROLES:
            merged["chat_role"] = cr
    if "title" in parsed and parsed["title"] is not None:
        merged["title"] = str(parsed["title"]).strip()[:80]
    if "email" in parsed and parsed["email"] is not None:
        merged["email"] = str(parsed["email"]).strip()[:120]
    if "bio" in parsed and parsed["bio"] is not None:
        merged["bio"] = str(parsed["bio"]).strip()[:240]
    if "avatar_color" in parsed and parsed["avatar_color"] is not None:
        color = str(parsed["avatar_color"]).strip().lower()
        if color in PROFILE_AVATAR_COLORS:
            merged["avatar_color"] = color
    if "avatar_url" in parsed and parsed["avatar_url"] is not None:
        try:
            merged["avatar_url"] = validate_avatar_url(parsed["avatar_url"])
        except ValueError:
            if strict:
                raise
    return merged


class AuthRequiredError(PermissionError):
    """Raised when a protected endpoint is called without valid credentials."""


class ForbiddenRoleError(PermissionError):
    """Raised when an authenticated user lacks the required role or permission."""


def _hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt_bytes = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 100_000)
    return salt_bytes.hex(), digest.hex()


def _verify_password(password: str, salt_hex: str, digest_hex: str) -> bool:
    _, candidate = _hash_password(password, salt=bytes.fromhex(salt_hex))
    return hmac.compare_digest(candidate, digest_hex)


def _password_version(digest_hex: str) -> str:
    """Short non-reversible fingerprint of a user's password hash for instant token revocation."""
    return hashlib.sha256(str(digest_hex or "").encode("ascii", errors="ignore")).hexdigest()[:12]


class RBACManager:
    """Issues and validates signed Bearer tokens with roles, per-member permissions, and login lockout."""

    def __init__(
        self,
        enforce: bool = False,
        secret: bytes | None = None,
        token_ttl_seconds: int = 86400,
        users: dict[str, tuple[str, str]] | None = None,
        storage: Any = None,
        strict_reads: bool = False,
        max_failed_logins: int = 5,
        failed_window_seconds: float = 300.0,
        lockout_seconds: float = 60.0,
    ) -> None:
        self.enforce = bool(enforce)
        self.strict_reads = bool(strict_reads)
        self.storage = storage
        self.token_ttl_seconds = max(60, int(token_ttl_seconds))
        self.max_failed_logins = max(1, int(max_failed_logins))
        self.failed_window_seconds = max(10.0, float(failed_window_seconds))
        self.lockout_seconds = max(5.0, float(lockout_seconds))
        self._rate_lock = threading.RLock()
        self._failed_logins: dict[tuple[str, str], deque[float]] = {}
        self._lockouts: dict[tuple[str, str], float] = {}
        self._secret = self._resolve_secret(secret)
        self._accounts: dict[str, dict[str, Any]] = {}
        self._init_users(users)

    def _prune_login_trackers(self, now: float) -> None:
        if len(self._lockouts) > 4096:
            expired = [k for k, until in self._lockouts.items() if until <= now]
            for k in expired:
                self._lockouts.pop(k, None)
        if len(self._failed_logins) > 4096:
            cutoff = now - self.failed_window_seconds
            stale = [k for k, dq in self._failed_logins.items() if not dq or dq[-1] < cutoff]
            for k in stale:
                self._failed_logins.pop(k, None)

    def check_login_lockout(
        self,
        username: str,
        client_id: str = "default",
        now: float | None = None,
    ) -> int:
        """Return remaining lockout seconds for (client_id, username), or 0 if allowed."""
        key = (str(client_id or "default").strip().lower(), str(username or "").strip().lower())
        ts = float(now if now is not None else time.monotonic())
        with self._rate_lock:
            until = self._lockouts.get(key)
            if until is None:
                return 0
            if ts >= until:
                self._lockouts.pop(key, None)
                return 0
            return max(1, int(round(until - ts)))

    def record_login_failure(
        self,
        username: str,
        client_id: str = "default",
        now: float | None = None,
    ) -> int:
        """Record a failed login attempt and return lockout seconds if threshold was reached."""
        key = (str(client_id or "default").strip().lower(), str(username or "").strip().lower())
        ts = float(now if now is not None else time.monotonic())
        cutoff = ts - self.failed_window_seconds
        with self._rate_lock:
            self._prune_login_trackers(ts)
            dq = self._failed_logins.setdefault(key, deque())
            dq.append(ts)
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_failed_logins:
                self._lockouts[key] = ts + self.lockout_seconds
                dq.clear()
                return int(round(self.lockout_seconds))
            return 0

    def clear_login_failures(self, username: str, client_id: str = "default") -> None:
        """Clear failed-login history upon successful authentication."""
        key = (str(client_id or "default").strip().lower(), str(username or "").strip().lower())
        with self._rate_lock:
            self._failed_logins.pop(key, None)
            self._lockouts.pop(key, None)

    def _resolve_secret(self, explicit_secret: bytes | None) -> bytes:
        if explicit_secret is not None:
            return explicit_secret
        env_secret = os.environ.get("IDPS_AUTH_SECRET", "").strip()
        if env_secret:
            return env_secret.encode("utf-8")
        if self.storage is not None:
            saved_hex = self.storage.get_config("auth_secret")
            if isinstance(saved_hex, str) and len(saved_hex) >= 32:
                try:
                    return bytes.fromhex(saved_hex)
                except ValueError:
                    pass
            generated = secrets.token_bytes(32)
            self.storage.set_config("auth_secret", generated.hex())
            return generated
        return secrets.token_bytes(32)

    def _init_users(self, users: dict[str, tuple[str, str]] | None) -> None:
        env_users_raw = os.environ.get("IDPS_USERS_JSON", "").strip()
        parsed_env_users: dict[str, tuple[str, str]] | None = None
        if env_users_raw:
            try:
                loaded = json.loads(env_users_raw)
                if isinstance(loaded, dict):
                    parsed_env_users = {
                        str(k): (str(v.get("password", "")), str(v.get("role", "VIEWER")))
                        for k, v in loaded.items()
                        if isinstance(v, dict) and v.get("password")
                    }
            except Exception:
                parsed_env_users = None

        seed_users = users or parsed_env_users or {
            "admin": ("admin123", "ADMIN"),
            "analyst": ("analyst123", "ANALYST"),
            "viewer": ("viewer123", "VIEWER"),
        }

        if self.storage is not None and users is None and not parsed_env_users:
            existing = self.storage.list_users()
            if existing:
                for row in existing:
                    full = self.storage.get_user(row["username"])
                    if full:
                        self._accounts[full["username"].lower()] = {
                            "username": full["username"],
                            "role": full["role"],
                            "salt": full["salt"],
                            "digest": full["digest"],
                            "permissions": merge_permissions(
                                full["role"], full.get("permissions_json")
                            ),
                            "profile": merge_profile(
                                full["username"], full["role"], full.get("profile_json")
                            ),
                        }
                return

        for username, (pw, role) in seed_users.items():
            self.create_or_update_user(username, pw, role)

    def create_or_update_user(
        self,
        username: str,
        password: str,
        role: str,
        permissions: dict[str, Any] | None = None,
        profile: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create or update an RBAC user account and persist to storage if configured."""
        uname = str(username or "").strip().lower()
        if not uname:
            raise ValueError("Username cannot be empty")
        pw = str(password or "")
        if len(pw) < 4:
            raise ValueError("Password must be at least 4 characters")
        norm_role = str(role or "VIEWER").strip().upper()
        if norm_role not in VALID_ROLES:
            raise ValueError(f"Role must be one of {sorted(VALID_ROLES)}")

        perms = merge_permissions(norm_role, permissions)
        existing_acc = self._accounts.get(uname)
        merged_profile = merge_profile(
            uname,
            norm_role,
            profile,
            existing=existing_acc.get("profile") if existing_acc else None,
        )
        salt_hex, digest_hex = _hash_password(pw)
        record = {
            "username": uname,
            "role": norm_role,
            "salt": salt_hex,
            "digest": digest_hex,
            "permissions": perms,
            "profile": merged_profile,
        }
        self._accounts[uname] = record
        if self.storage is not None:
            self.storage.upsert_user(
                uname,
                norm_role,
                salt_hex,
                digest_hex,
                permissions_json=json.dumps(perms),
                profile_json=json.dumps(merged_profile) if profile is not None else None,
            )
        return {"username": uname, "role": norm_role, "permissions": perms, "profile": merged_profile}

    def _get_account(self, username: str) -> dict[str, Any] | None:
        uname = str(username or "").strip().lower()
        acc = self._accounts.get(uname)
        if acc is None and self.storage is not None:
            db_acc = self.storage.get_user(uname)
            if db_acc is not None:
                acc = {
                    "username": db_acc["username"],
                    "role": db_acc["role"],
                    "salt": db_acc["salt"],
                    "digest": db_acc["digest"],
                    "permissions": merge_permissions(
                        db_acc["role"], db_acc.get("permissions_json")
                    ),
                    "profile": merge_profile(
                        db_acc["username"], db_acc["role"], db_acc.get("profile_json")
                    ),
                }
                self._accounts[uname] = acc
        return acc

    def get_user_profile(self, username: str, role: str | None = None) -> dict[str, str]:
        """Return live persisted profile metadata for username."""
        acc = self._get_account(username)
        if acc is not None:
            return dict(acc.get("profile") or default_profile_for_user(acc["username"], acc["role"]))
        return default_profile_for_user(username, role or "VIEWER")

    def update_user_profile(self, username: str, updates: dict[str, Any]) -> dict[str, str]:
        """Update profile metadata for an existing user and persist to storage."""
        uname = str(username or "").strip().lower()
        acc = self._get_account(uname)
        if acc is None:
            raise ValueError(f"User {username!r} not found")
        next_profile = merge_profile(
            uname,
            acc["role"],
            updates,
            existing=acc.get("profile"),
            strict=True,
        )
        acc["profile"] = next_profile
        if self.storage is not None:
            self.storage.update_user_profile(uname, json.dumps(next_profile))
        return dict(next_profile)

    def get_user_permissions(self, username: str, role: str | None = None) -> dict[str, bool]:
        """Return live effective permissions for username."""
        acc = self._get_account(username)
        if acc is not None:
            return dict(acc.get("permissions") or default_permissions_for_role(acc["role"]))
        return default_permissions_for_role(role or "VIEWER")

    def _count_effective_admins(self) -> set[str]:
        admins: set[str] = set()
        for uname, acc in self._accounts.items():
            perms = acc.get("permissions") or default_permissions_for_role(acc["role"])
            if acc["role"] == "ADMIN" and perms.get("can_manage_groups", False) and not perms.get("is_muted", False):
                admins.add(uname)
        return admins

    def update_user_access(
        self,
        username: str,
        role: str | None = None,
        permissions: dict[str, Any] | None = None,
        actor_username: str | None = None,
    ) -> dict[str, Any]:
        """Update role and/or granular permissions for an existing member."""
        uname = str(username or "").strip().lower()
        acc = self._get_account(uname)
        if acc is None:
            raise ValueError(f"User {username!r} not found")

        next_role = str(role).strip().upper() if role is not None else acc["role"]
        if next_role not in VALID_ROLES:
            raise ValueError(f"Role must be one of {sorted(VALID_ROLES)}")

        # When role changes without explicit permissions dict, reset to new role defaults
        base_source = (
            permissions
            if permissions is not None
            else (None if role is not None and next_role != acc["role"] else acc.get("permissions"))
        )
        next_perms = merge_permissions(next_role, base_source)

        # Protect the last active admin / group manager
        active_admins = self._count_effective_admins()
        if uname in active_admins and len(active_admins) <= 1:
            if next_role != "ADMIN" or not next_perms.get("can_manage_groups", False):
                raise ValueError("Cannot remove admin/group management access from the last ADMIN")
        if actor_username and uname == actor_username.strip().lower() and next_perms.get("is_muted"):
            raise ValueError("You cannot mute your own active admin session")

        acc["role"] = next_role
        acc["permissions"] = next_perms
        if self.storage is not None:
            self.storage.update_user_access(
                uname,
                role=next_role,
                permissions_json=json.dumps(next_perms),
            )
        return {"username": uname, "role": next_role, "permissions": next_perms}

    def delete_user(self, username: str, actor_username: str | None = None) -> bool:
        """Delete an RBAC user while preventing self-delete or removing last ADMIN."""
        uname = str(username or "").strip().lower()
        acc = self._get_account(uname)
        if acc is None:
            return False
        if actor_username and uname == actor_username.strip().lower():
            raise ValueError("You cannot delete your own account")
        active_admins = self._count_effective_admins()
        if uname in active_admins and len(active_admins) <= 1:
            raise ValueError("Cannot delete the last active ADMIN account")

        self._accounts.pop(uname, None)
        if self.storage is not None:
            self.storage.delete_user(uname)
        return True

    def change_password(self, username: str, new_password: str) -> dict[str, Any]:
        """Update password for an existing user while keeping role and permissions."""
        uname = str(username or "").strip().lower()
        existing = self._get_account(uname)
        if existing is None:
            raise ValueError(f"User {username!r} not found")
        return self.create_or_update_user(
            uname,
            new_password,
            existing["role"],
            permissions=existing.get("permissions"),
            profile=existing.get("profile"),
        )

    def list_users(self) -> list[dict[str, Any]]:
        """List non-secret account summaries including permissions and profiles."""
        if self.storage is not None:
            rows = self.storage.list_users()
            if rows:
                out = []
                for r in rows:
                    out.append(
                        {
                            "username": r["username"],
                            "role": r["role"],
                            "permissions": merge_permissions(r["role"], r.get("permissions_json")),
                            "profile": merge_profile(r["username"], r["role"], r.get("profile_json")),
                        }
                    )
                return out
        return sorted(
            (
                {
                    "username": acc["username"],
                    "role": acc["role"],
                    "permissions": dict(acc.get("permissions") or default_permissions_for_role(acc["role"])),
                    "profile": dict(acc.get("profile") or default_profile_for_user(acc["username"], acc["role"])),
                }
                for acc in self._accounts.values()
            ),
            key=lambda item: item["username"],
        )

    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        """Validate username/password and return signed token payload or None."""
        uname = str(username or "").strip().lower()
        account = self._get_account(uname)
        if account is None:
            return None
        if not _verify_password(str(password or ""), account["salt"], account["digest"]):
            return None

        exp_ts = int(time.time()) + self.token_ttl_seconds
        payload = {
            "sub": account["username"],
            "role": account["role"],
            "exp": exp_ts,
            "pv": _password_version(account["digest"]),
        }
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        token = f"{payload_b64}.{sig}"
        expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat()
        return {
            "token": token,
            "username": account["username"],
            "role": account["role"],
            "permissions": self.get_user_permissions(account["username"], account["role"]),
            "profile": self.get_user_profile(account["username"], account["role"]),
            "expires_at": expires_at,
        }

    def verify_token(self, token: str) -> dict[str, Any] | None:
        """Verify HMAC signature, expiry, account existence, and password version of a token."""
        if not token or "." not in token:
            return None
        try:
            payload_b64, sig = token.strip().split(".", 1)
            expected_sig = hmac.new(
                self._secret,
                payload_b64.encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(sig, expected_sig):
                return None
            padded = payload_b64 + "=" * (-len(payload_b64) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            if int(data.get("exp", 0)) < int(time.time()):
                return None
            sub = str(data["sub"]).lower()
            acc = self._get_account(sub)
            if acc is None:
                # Account was deleted -> immediately revoke token
                return None
            token_pv = data.get("pv")
            if token_pv is not None and not hmac.compare_digest(
                str(token_pv), _password_version(acc["digest"])
            ):
                # Password was changed -> immediately revoke old/stolen tokens
                return None
            role = str(acc["role"]).upper()
            if role not in VALID_ROLES:
                return None
            return {
                "username": sub,
                "role": role,
                "permissions": self.get_user_permissions(sub, role),
                "profile": self.get_user_profile(sub, role),
            }
        except Exception:
            return None

    def extract_user(
        self,
        authorization_header: str | None,
        query_token: str | None = None,
    ) -> dict[str, Any] | None:
        """Extract verified user from `Authorization: Bearer <token>` or `?token=`."""
        if authorization_header:
            parts = authorization_header.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                user = self.verify_token(parts[1])
                if user is not None:
                    return user
        if query_token:
            return self.verify_token(query_token)
        return None

    def require_role(
        self,
        authorization_header: str | None,
        allowed_roles: set[str],
        query_token: str | None = None,
    ) -> dict[str, Any]:
        """Enforce RBAC role membership when self.enforce is True."""
        user = self.extract_user(authorization_header, query_token=query_token)
        if not self.enforce:
            return user or {
                "username": "operator",
                "role": "ADMIN",
                "permissions": default_permissions_for_role("ADMIN"),
            }
        if user is None:
            raise AuthRequiredError("Authentication required: sign in to perform this action")
        if user["role"] not in allowed_roles:
            raise ForbiddenRoleError(
                f"Role {user['role']} is not permitted (requires {', '.join(sorted(allowed_roles))})"
            )
        return user

    def require_permission(
        self,
        authorization_header: str | None,
        permission_key: str,
        query_token: str | None = None,
        deny_muted: bool = False,
    ) -> dict[str, Any]:
        """Enforce a granular permission flag when self.enforce is True."""
        user = self.extract_user(authorization_header, query_token=query_token)
        if not self.enforce:
            return user or {
                "username": "operator",
                "role": "ADMIN",
                "permissions": default_permissions_for_role("ADMIN"),
            }
        if user is None:
            raise AuthRequiredError("Authentication required: sign in to perform this action")
        perms = self.get_user_permissions(user["username"], user["role"])
        user["permissions"] = perms
        if deny_muted and perms.get("is_muted"):
            raise ForbiddenRoleError("Your account is currently muted by an administrator")
        if not perms.get(permission_key, False):
            raise ForbiddenRoleError(
                f"Permission '{permission_key}' is required for this action"
            )
        return user
