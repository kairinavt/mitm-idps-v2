"""Idempotent SQLite -> PostgreSQL migration helper & CLI for MitM IDPS."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sqlite3
import sys

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from storage import AlertStorage  # noqa: E402


def _sqlite_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
        (table,),
    ).fetchone()
    return row is not None


def migrate_database(sqlite_path: str | Path, dst_storage: AlertStorage) -> dict[str, tuple[int, int]]:
    """Copy all IDPS tables idempotently from SQLite into dst_storage (PostgreSQL or SQLite)."""
    src = sqlite3.connect(str(sqlite_path))
    src.row_factory = sqlite3.Row
    summary: dict[str, tuple[int, int]] = {}

    try:
        with dst_storage._lock, dst_storage._tx():
            # 1. config
            if _table_exists(src, "config"):
                rows = src.execute("SELECT key, value FROM config").fetchall()
                for r in rows:
                    dst_storage._exec(
                        """
                        INSERT INTO config (key, value) VALUES (?, ?)
                        ON CONFLICT(key) DO UPDATE SET value = excluded.value
                        """,
                        (r["key"], r["value"]),
                    )
                summary["config"] = (len(rows), int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM config").fetchone()["cnt"]))

            # 2. users
            if _table_exists(src, "users"):
                cols = _sqlite_columns(src, "users")
                rows = src.execute("SELECT * FROM users").fetchall()
                for r in rows:
                    d = dict(r)
                    dst_storage._exec(
                        """
                        INSERT INTO users (username, role, salt, digest, created_at, permissions_json, profile_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(username) DO UPDATE SET
                            role = excluded.role,
                            salt = excluded.salt,
                            digest = excluded.digest,
                            permissions_json = COALESCE(excluded.permissions_json, users.permissions_json),
                            profile_json = COALESCE(excluded.profile_json, users.profile_json)
                        """,
                        (
                            d["username"],
                            d["role"],
                            d["salt"],
                            d["digest"],
                            d["created_at"],
                            d.get("permissions_json") if "permissions_json" in cols else None,
                            d.get("profile_json") if "profile_json" in cols else None,
                        ),
                    )
                summary["users"] = (len(rows), int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]))

            # 3. alerts
            if _table_exists(src, "alerts"):
                rows = src.execute("SELECT * FROM alerts").fetchall()
                for r in rows:
                    dst_storage._exec(
                        """
                        INSERT INTO alerts (id, timestamp, type, severity, risk_score, source_mac, affected_ip, detail, action_taken)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            timestamp = excluded.timestamp,
                            type = excluded.type,
                            severity = excluded.severity,
                            risk_score = excluded.risk_score,
                            source_mac = excluded.source_mac,
                            affected_ip = excluded.affected_ip,
                            detail = excluded.detail,
                            action_taken = excluded.action_taken
                        """,
                        (
                            r["id"],
                            r["timestamp"],
                            r["type"],
                            r["severity"],
                            int(r["risk_score"]),
                            r["source_mac"],
                            r["affected_ip"],
                            r["detail"],
                            r["action_taken"],
                        ),
                    )
                summary["alerts"] = (len(rows), int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM alerts").fetchone()["cnt"]))

            # 4. resolved_alerts
            if _table_exists(src, "resolved_alerts"):
                rows = src.execute("SELECT alert_id, resolved_at FROM resolved_alerts").fetchall()
                for r in rows:
                    dst_storage._exec(
                        """
                        INSERT INTO resolved_alerts (alert_id, resolved_at) VALUES (?, ?)
                        ON CONFLICT(alert_id) DO UPDATE SET resolved_at = excluded.resolved_at
                        """,
                        (r["alert_id"], r["resolved_at"]),
                    )
                summary["resolved_alerts"] = (
                    len(rows),
                    int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM resolved_alerts").fetchone()["cnt"]),
                )

            # 5. tickets
            if _table_exists(src, "tickets"):
                cols = _sqlite_columns(src, "tickets")
                rows = src.execute("SELECT * FROM tickets").fetchall()
                for r in rows:
                    d = dict(r)
                    dst_storage._exec(
                        """
                        INSERT INTO tickets (
                            id, attacker_mac, title, status, severity, alert_count,
                            created_at, updated_at, assignee, priority, notes, tags_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            attacker_mac = excluded.attacker_mac,
                            title = excluded.title,
                            status = excluded.status,
                            severity = excluded.severity,
                            alert_count = excluded.alert_count,
                            updated_at = excluded.updated_at,
                            assignee = excluded.assignee,
                            priority = excluded.priority,
                            notes = excluded.notes,
                            tags_json = excluded.tags_json
                        """,
                        (
                            d["id"],
                            d["attacker_mac"],
                            d["title"],
                            d["status"],
                            d["severity"],
                            int(d.get("alert_count", 0)),
                            d["created_at"],
                            d["updated_at"],
                            d.get("assignee", "") if "assignee" in cols else "",
                            d.get("priority", "P2") if "priority" in cols else "P2",
                            d.get("notes", "") if "notes" in cols else "",
                            d.get("tags_json", "[]") if "tags_json" in cols else "[]",
                        ),
                    )
                summary["tickets"] = (len(rows), int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM tickets").fetchone()["cnt"]))

            # 6. ticket_messages
            if _table_exists(src, "ticket_messages"):
                rows = src.execute(
                    "SELECT id, ticket_id, sender_name, sender_role, message, timestamp FROM ticket_messages ORDER BY timestamp ASC, rowid ASC"
                ).fetchall()
                for r in rows:
                    dst_storage._exec(
                        """
                        INSERT INTO ticket_messages (id, ticket_id, sender_name, sender_role, message, timestamp)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO NOTHING
                        """,
                        (r["id"], r["ticket_id"], r["sender_name"], r["sender_role"], r["message"], r["timestamp"]),
                    )
                summary["ticket_messages"] = (
                    len(rows),
                    int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM ticket_messages").fetchone()["cnt"]),
                )

            # 7. audit_logs
            if _table_exists(src, "audit_logs"):
                rows = src.execute(
                    "SELECT id, timestamp, actor, role, action, target, detail FROM audit_logs ORDER BY timestamp ASC, rowid ASC"
                ).fetchall()
                for r in rows:
                    dst_storage._exec(
                        """
                        INSERT INTO audit_logs (id, timestamp, actor, role, action, target, detail)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO NOTHING
                        """,
                        (r["id"], r["timestamp"], r["actor"], r["role"], r["action"], r["target"], r["detail"]),
                    )
                summary["audit_logs"] = (
                    len(rows),
                    int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM audit_logs").fetchone()["cnt"]),
                )

            # 8. blocked_macs
            if _table_exists(src, "blocked_macs"):
                rows = src.execute("SELECT mac, blocked_at, expires_at, reason FROM blocked_macs").fetchall()
                for r in rows:
                    dst_storage._exec(
                        """
                        INSERT INTO blocked_macs (mac, blocked_at, expires_at, reason)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(mac) DO UPDATE SET
                            blocked_at = excluded.blocked_at,
                            expires_at = excluded.expires_at,
                            reason = excluded.reason
                        """,
                        (r["mac"], r["blocked_at"], r["expires_at"], r["reason"]),
                    )
                summary["blocked_macs"] = (
                    len(rows),
                    int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM blocked_macs").fetchone()["cnt"]),
                )

            # 9. message_groups
            if _table_exists(src, "message_groups"):
                rows = src.execute("SELECT * FROM message_groups").fetchall()
                for r in rows:
                    dst_storage._exec(
                        """
                        INSERT INTO message_groups (id, name, description, is_locked, allowed_roles, created_by, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            name = excluded.name,
                            description = excluded.description,
                            is_locked = excluded.is_locked,
                            allowed_roles = excluded.allowed_roles
                        """,
                        (
                            r["id"],
                            r["name"],
                            r["description"],
                            int(r["is_locked"]),
                            r["allowed_roles"],
                            r["created_by"],
                            r["created_at"],
                        ),
                    )
                summary["message_groups"] = (
                    len(rows),
                    int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM message_groups").fetchone()["cnt"]),
                )

            # 10. group_members
            if _table_exists(src, "group_members"):
                rows = src.execute("SELECT * FROM group_members").fetchall()
                for r in rows:
                    dst_storage._exec(
                        """
                        INSERT INTO group_members (group_id, username, can_post, is_moderator, added_at)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(group_id, username) DO UPDATE SET
                            can_post = excluded.can_post,
                            is_moderator = excluded.is_moderator
                        """,
                        (r["group_id"], r["username"], int(r["can_post"]), int(r["is_moderator"]), r["added_at"]),
                    )
                summary["group_members"] = (
                    len(rows),
                    int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM group_members").fetchone()["cnt"]),
                )

            # 11. group_messages
            if _table_exists(src, "group_messages"):
                rows = src.execute(
                    "SELECT id, group_id, sender_name, sender_role, message, timestamp FROM group_messages ORDER BY timestamp ASC, rowid ASC"
                ).fetchall()
                for r in rows:
                    dst_storage._exec(
                        """
                        INSERT INTO group_messages (id, group_id, sender_name, sender_role, message, timestamp)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO NOTHING
                        """,
                        (r["id"], r["group_id"], r["sender_name"], r["sender_role"], r["message"], r["timestamp"]),
                    )
                summary["group_messages"] = (
                    len(rows),
                    int(dst_storage._exec("SELECT COUNT(*) AS cnt FROM group_messages").fetchone()["cnt"]),
                )
    finally:
        src.close()

    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Migrate MitM IDPS SQLite database to PostgreSQL")
    parser.add_argument(
        "--sqlite",
        default=str(_HERE / "idps.db"),
        help="Path to source SQLite database file (default: idps/idps.db)",
    )
    parser.add_argument(
        "--pg",
        default=os.environ.get("DATABASE_URL"),
        help="Target PostgreSQL connection URI (default: $DATABASE_URL)",
    )
    args = parser.parse_args(argv)

    if not args.pg:
        print("ERROR: PostgreSQL DSN must be provided via --pg or $DATABASE_URL", file=sys.stderr)
        return 2
    src_path = Path(args.sqlite)
    if not src_path.exists():
        print(f"ERROR: Source SQLite database not found: {src_path}", file=sys.stderr)
        return 2

    dst = AlertStorage(db_path=args.pg)
    try:
        summary = migrate_database(src_path, dst)
        for tbl, (src_cnt, dst_cnt) in summary.items():
            print(f"{tbl}: {src_cnt} source rows -> {dst_cnt} target rows")
    finally:
        dst.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
