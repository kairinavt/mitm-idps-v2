"""SQLite & PostgreSQL persistence for alerts, tickets, RBAC users, and IDPS configuration."""

from __future__ import annotations

from contextlib import contextmanager
import csv
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Iterator
import uuid


_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_postgres_dsn(target: str | Path) -> bool:
    raw = str(target or "").strip().lower()
    return raw.startswith(("postgresql://", "postgres://"))


class AlertStorage:
    """Thread-safe PostgreSQL & SQLite repository for IDPS state."""

    _COLUMNS = (
        "id",
        "timestamp",
        "type",
        "severity",
        "risk_score",
        "source_mac",
        "affected_ip",
        "detail",
        "action_taken",
    )

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._tx_depth = 0
        if db_path is None:
            env_db = os.environ.get("DATABASE_URL") or os.environ.get("IDPS_DB")
            db_path = env_db if env_db else (Path(__file__).resolve().parent / "idps.db")

        self.db_path = str(db_path).strip()
        self._is_pg = _is_postgres_dsn(self.db_path)
        self.backend = "postgresql" if self._is_pg else "sqlite"
        self._order_tiebreaker = "seq" if self._is_pg else "rowid"

        if self._is_pg:
            self._conn = self._connect_postgres(self.db_path)
        else:
            self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @staticmethod
    def _connect_postgres(dsn: str, retries: int = 15, delay: float = 1.0) -> Any:
        import psycopg
        from psycopg.rows import dict_row

        last_err: Exception | None = None
        for attempt in range(max(1, retries)):
            try:
                return psycopg.connect(dsn, row_factory=dict_row, autocommit=True)
            except Exception as exc:
                last_err = exc
                if attempt + 1 < retries:
                    time.sleep(delay)
        raise RuntimeError(f"Unable to connect to PostgreSQL after {retries} attempts: {last_err}")

    def _ensure_conn(self) -> None:
        if self._is_pg and getattr(self._conn, "closed", False):
            self._conn = self._connect_postgres(self.db_path)

    def _sql(self, query: str) -> str:
        return query.replace("?", "%s") if self._is_pg else query

    def _commit(self) -> None:
        if not self._is_pg and self._tx_depth == 0:
            self._conn.commit()

    @contextmanager
    def _tx(self) -> Iterator[None]:
        if self._is_pg:
            self._ensure_conn()
            with self._conn.transaction():
                yield
            return
        self._tx_depth += 1
        try:
            yield
            if self._tx_depth == 1:
                self._conn.commit()
        except Exception:
            if self._tx_depth == 1:
                self._conn.rollback()
            raise
        finally:
            self._tx_depth -= 1

    def _exec(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> Any:
        self._ensure_conn()
        sql_text = self._sql(query)
        try:
            return self._conn.execute(sql_text, params)
        except Exception:
            if self._is_pg and not getattr(self._conn, "autocommit", False):
                try:
                    self._conn.rollback()
                except Exception:
                    pass
            raise

    def _execmany(self, query: str, seq_params: list[tuple[Any, ...]]) -> Any:
        self._ensure_conn()
        sql_text = self._sql(query)
        try:
            cur = self._conn.cursor()
            cur.executemany(sql_text, seq_params)
            return cur
        except Exception:
            if self._is_pg and not getattr(self._conn, "autocommit", False):
                try:
                    self._conn.rollback()
                except Exception:
                    pass
            raise

    def _init_schema(self) -> None:
        seq_col = ",\n                    seq BIGSERIAL" if self._is_pg else ""
        with self._lock, self._tx():
            self._exec(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    source_mac TEXT NOT NULL,
                    affected_ip TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    action_taken TEXT NOT NULL
                )
                """
            )
            self._exec("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC)")
            self._exec("CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(type)")
            self._exec("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)")
            self._exec("CREATE INDEX IF NOT EXISTS idx_alerts_mac ON alerts(source_mac)")
            self._exec(
                """
                CREATE TABLE IF NOT EXISTS config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            self._exec(
                """
                CREATE TABLE IF NOT EXISTS resolved_alerts (
                    alert_id TEXT PRIMARY KEY,
                    resolved_at TEXT NOT NULL
                )
                """
            )
            self._exec(
                """
                CREATE TABLE IF NOT EXISTS tickets (
                    id TEXT PRIMARY KEY,
                    attacker_mac TEXT NOT NULL,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    alert_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    assignee TEXT NOT NULL DEFAULT '',
                    priority TEXT NOT NULL DEFAULT 'P2',
                    notes TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]'
                )
                """
            )
            if self._is_pg:
                self._exec("ALTER TABLE tickets ADD COLUMN IF NOT EXISTS assignee TEXT NOT NULL DEFAULT ''")
                self._exec("ALTER TABLE tickets ADD COLUMN IF NOT EXISTS priority TEXT NOT NULL DEFAULT 'P2'")
                self._exec("ALTER TABLE tickets ADD COLUMN IF NOT EXISTS notes TEXT NOT NULL DEFAULT ''")
                self._exec("ALTER TABLE tickets ADD COLUMN IF NOT EXISTS tags_json TEXT NOT NULL DEFAULT '[]'")
            else:
                ticket_cols = {
                    str(row[1]) for row in self._exec("PRAGMA table_info(tickets)").fetchall()
                }
                if "assignee" not in ticket_cols:
                    self._exec("ALTER TABLE tickets ADD COLUMN assignee TEXT NOT NULL DEFAULT ''")
                if "priority" not in ticket_cols:
                    self._exec("ALTER TABLE tickets ADD COLUMN priority TEXT NOT NULL DEFAULT 'P2'")
                if "notes" not in ticket_cols:
                    self._exec("ALTER TABLE tickets ADD COLUMN notes TEXT NOT NULL DEFAULT ''")
                if "tags_json" not in ticket_cols:
                    self._exec("ALTER TABLE tickets ADD COLUMN tags_json TEXT NOT NULL DEFAULT '[]'")

            self._exec(
                f"""
                CREATE TABLE IF NOT EXISTS ticket_messages (
                    id TEXT PRIMARY KEY,
                    ticket_id TEXT NOT NULL,
                    sender_name TEXT NOT NULL,
                    sender_role TEXT NOT NULL,
                    message TEXT NOT NULL,
                    timestamp TEXT NOT NULL{seq_col}
                )
                """
            )
            self._exec("CREATE INDEX IF NOT EXISTS idx_tickets_mac ON tickets(attacker_mac)")
            self._exec(
                "CREATE INDEX IF NOT EXISTS idx_ticket_msgs_ticket ON ticket_messages(ticket_id, timestamp ASC)"
            )
            self._exec(
                f"""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    detail TEXT NOT NULL{seq_col}
                )
                """
            )
            self._exec("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC)")
            self._exec(
                """
                CREATE TABLE IF NOT EXISTS blocked_macs (
                    mac TEXT PRIMARY KEY,
                    blocked_at TEXT NOT NULL,
                    expires_at TEXT,
                    reason TEXT NOT NULL
                )
                """
            )
            self._exec(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    role TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    permissions_json TEXT,
                    profile_json TEXT
                )
                """
            )
            if self._is_pg:
                self._exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS permissions_json TEXT")
                self._exec("ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_json TEXT")
            else:
                user_cols = {
                    str(row[1]) for row in self._exec("PRAGMA table_info(users)").fetchall()
                }
                if "permissions_json" not in user_cols:
                    self._exec("ALTER TABLE users ADD COLUMN permissions_json TEXT")
                if "profile_json" not in user_cols:
                    self._exec("ALTER TABLE users ADD COLUMN profile_json TEXT")

            self._exec(
                """
                CREATE TABLE IF NOT EXISTS message_groups (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL,
                    is_locked INTEGER NOT NULL DEFAULT 0,
                    allowed_roles TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._exec(
                """
                CREATE TABLE IF NOT EXISTS group_members (
                    group_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    can_post INTEGER NOT NULL DEFAULT 1,
                    is_moderator INTEGER NOT NULL DEFAULT 0,
                    added_at TEXT NOT NULL,
                    PRIMARY KEY (group_id, username)
                )
                """
            )
            self._exec(
                f"""
                CREATE TABLE IF NOT EXISTS group_messages (
                    id TEXT PRIMARY KEY,
                    group_id TEXT NOT NULL,
                    sender_name TEXT NOT NULL,
                    sender_role TEXT NOT NULL,
                    message TEXT NOT NULL,
                    timestamp TEXT NOT NULL{seq_col}
                )
                """
            )
            self._exec(
                "CREATE INDEX IF NOT EXISTS idx_group_msgs_group ON group_messages(group_id, timestamp ASC)"
            )

    def save_alert(self, alert: dict[str, Any]) -> None:
        """Persist a single Alert dictionary into storage."""
        with self._lock:
            self._exec(
                """
                INSERT INTO alerts (
                    id, timestamp, type, severity, risk_score,
                    source_mac, affected_ip, detail, action_taken
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    alert["id"],
                    alert["timestamp"],
                    alert["type"],
                    alert["severity"],
                    int(alert["risk_score"]),
                    alert["source_mac"],
                    alert["affected_ip"],
                    alert["detail"],
                    alert["action_taken"],
                ),
            )
            self._commit()

    def get_alerts(
        self,
        alert_type: str | None = None,
        severity: str | None = None,
        source_mac: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Query stored alerts in reverse chronological order with optional filters."""
        clauses: list[str] = []
        params: list[Any] = []

        if alert_type:
            clauses.append("type = ?")
            params.append(alert_type.strip().upper())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().upper())
        if source_mac:
            clauses.append("source_mac = ?")
            params.append(source_mac.strip().lower())
        if search:
            clauses.append(
                "(LOWER(detail) LIKE ? OR LOWER(affected_ip) LIKE ? OR LOWER(source_mac) LIKE ? OR LOWER(type) LIKE ?)"
            )
            like_term = f"%{search.strip().lower()}%"
            params.extend([like_term, like_term, like_term, like_term])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(5000, int(limit)))
        safe_offset = max(0, int(offset))

        query = (
            f"SELECT {', '.join(self._COLUMNS)} FROM alerts "
            f"{where_sql} ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        )
        params.extend([safe_limit, safe_offset])

        with self._lock:
            rows = self._exec(query, params).fetchall()
        return [dict(row) for row in rows]

    def count_alerts(self) -> int:
        """Return total number of stored alerts."""
        with self._lock:
            row = self._exec("SELECT COUNT(*) AS cnt FROM alerts").fetchone()
        return int(row["cnt"]) if row else 0

    def export_json(
        self,
        alert_type: str | None = None,
        severity: str | None = None,
        source_mac: str | None = None,
        search: str | None = None,
        limit: int = 5000,
    ) -> str:
        """Export filtered alerts as formatted JSON."""
        records = self.get_alerts(
            alert_type=alert_type,
            severity=severity,
            source_mac=source_mac,
            search=search,
            limit=limit,
        )
        return json.dumps(records, indent=2)

    def export_csv(
        self,
        alert_type: str | None = None,
        severity: str | None = None,
        source_mac: str | None = None,
        search: str | None = None,
        limit: int = 5000,
    ) -> str:
        """Export filtered alerts as RFC-4180 CSV."""
        records = self.get_alerts(
            alert_type=alert_type,
            severity=severity,
            source_mac=source_mac,
            search=search,
            limit=limit,
        )
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(self._COLUMNS))
        writer.writeheader()
        for rec in records:
            writer.writerow(rec)
        return buf.getvalue()

    def set_config(self, key: str, value: Any) -> None:
        """Store a JSON-serialized configuration value."""
        serialized = json.dumps(value)
        with self._lock:
            self._exec(
                """
                INSERT INTO config (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (str(key), serialized),
            )
            self._commit()

    def get_config(self, key: str, default: Any = None) -> Any:
        """Retrieve a JSON-deserialized configuration value."""
        with self._lock:
            row = self._exec(
                "SELECT value FROM config WHERE key = ?",
                (str(key),),
            ).fetchone()
        if row is None:
            return default
        return json.loads(row["value"])

    def mark_alert_resolved(self, alert_id: str, resolved_at: str) -> bool:
        """Mark an existing alert ID as resolved/acknowledged."""
        aid = str(alert_id).strip()
        if not aid:
            return False
        with self._lock:
            exists = self._exec(
                "SELECT 1 FROM alerts WHERE id = ?",
                (aid,),
            ).fetchone()
            if exists is None:
                return False
            self._exec(
                """
                INSERT INTO resolved_alerts (alert_id, resolved_at) VALUES (?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET resolved_at = excluded.resolved_at
                """,
                (aid, str(resolved_at)),
            )
            self._commit()
        return True

    def mark_all_resolved(self, alert_ids: list[str], resolved_at: str) -> int:
        """Mark a batch of alert IDs as resolved and return the count stored."""
        cleaned = [str(aid).strip() for aid in alert_ids if str(aid).strip()]
        if not cleaned:
            return 0
        with self._lock, self._tx():
            self._execmany(
                """
                INSERT INTO resolved_alerts (alert_id, resolved_at) VALUES (?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET resolved_at = excluded.resolved_at
                """,
                [(aid, str(resolved_at)) for aid in cleaned],
            )
        return len(cleaned)

    def get_resolved_ids(self) -> set[str]:
        """Return all resolved alert IDs."""
        with self._lock:
            rows = self._exec("SELECT alert_id FROM resolved_alerts").fetchall()
        return {str(row["alert_id"]) for row in rows}

    @staticmethod
    def _default_priority_for_severity(severity: str) -> str:
        return {
            "CRITICAL": "P1",
            "HIGH": "P2",
            "MEDIUM": "P3",
            "LOW": "P4",
        }.get(str(severity or "HIGH").strip().upper(), "P2")

    @staticmethod
    def _normalize_tags(raw: list[str] | str | None) -> list[str]:
        if raw is None:
            return []
        parsed: Any = raw
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = [x.strip() for x in raw.split(",")]
        if not isinstance(parsed, list):
            return []
        seen: list[str] = []
        for item in parsed:
            clean = str(item or "").strip()[:32]
            if clean and clean not in seen:
                seen.append(clean)
            if len(seen) >= 12:
                break
        return seen

    def _hydrate_ticket_row(self, row: Any) -> dict[str, Any]:
        d = dict(row)
        d["assignee"] = str(d.get("assignee") or "").strip().lower()
        d["priority"] = str(
            d.get("priority") or self._default_priority_for_severity(d.get("severity", "HIGH"))
        ).strip().upper()
        d["notes"] = str(d.get("notes") or "")
        d["tags"] = self._normalize_tags(d.pop("tags_json", "[]"))
        return d

    def create_ticket(
        self,
        attacker_mac: str,
        title: str,
        severity: str = "HIGH",
        status: str = "OPEN",
        alert_count: int = 0,
        assignee: str = "",
        priority: str | None = None,
        notes: str = "",
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create and persist a new attacker incident ticket."""
        now = _utc_iso()
        ticket_id = f"TKT-{uuid.uuid4().hex[:8].upper()}"
        norm_sev = severity.strip().upper()
        norm_priority = str(priority or self._default_priority_for_severity(norm_sev)).strip().upper()
        norm_assignee = str(assignee or "").strip().lower()
        norm_notes = str(notes or "").strip()
        norm_tags = self._normalize_tags(tags)
        with self._lock:
            self._exec(
                """
                INSERT INTO tickets (
                    id, attacker_mac, title, status, severity,
                    alert_count, created_at, updated_at,
                    assignee, priority, notes, tags_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ticket_id,
                    attacker_mac.strip().lower(),
                    str(title).strip(),
                    status.strip().upper(),
                    norm_sev,
                    int(alert_count),
                    now,
                    now,
                    norm_assignee,
                    norm_priority,
                    norm_notes,
                    json.dumps(norm_tags),
                ),
            )
            self._commit()
        created = self.get_ticket(ticket_id)
        assert created is not None
        return created

    def get_or_create_attacker_ticket(
        self,
        attacker_mac: str,
        alert_type: str,
        severity: str,
        action_taken: str,
    ) -> tuple[dict[str, Any], bool]:
        """Attach an alert to an active attacker ticket or open a new one."""
        mac = attacker_mac.strip().lower()
        sev = severity.strip().upper()
        is_blocked = action_taken in ("BLOCKED_BY_IPTABLES", "ALREADY_BLOCKED")
        now = _utc_iso()

        with self._lock:
            row = self._exec(
                """
                SELECT id, status, severity, alert_count
                FROM tickets
                WHERE attacker_mac = ? AND status != 'CLOSED'
                ORDER BY updated_at DESC
                LIMIT 1
                """,
                (mac,),
            ).fetchone()

            if row is None:
                ticket = self.create_ticket(
                    attacker_mac=mac,
                    title=f"Attacker {mac} — {alert_type}",
                    severity=sev,
                    status="CONTAINED" if is_blocked else "OPEN",
                    alert_count=1,
                )
                return ticket, True

            new_count = int(row["alert_count"]) + 1
            cur_sev = str(row["severity"]).upper()
            new_sev = sev if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(cur_sev, 0) else cur_sev
            cur_status = str(row["status"]).upper()
            new_status = "CONTAINED" if (is_blocked and cur_status == "OPEN") else cur_status

            self._exec(
                """
                UPDATE tickets
                SET alert_count = ?, severity = ?, status = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_count, new_sev, new_status, now, row["id"]),
            )
            self._commit()
            updated = self.get_ticket(str(row["id"]))
            assert updated is not None
            return updated, False

    def list_tickets(
        self,
        status: str | None = None,
        attacker_mac: str | None = None,
        severity: str | None = None,
        priority: str | None = None,
        assignee: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        """List tickets ordered by most recently updated, including metadata & message_count."""
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("t.status = ?")
            params.append(status.strip().upper())
        if attacker_mac:
            clauses.append("t.attacker_mac = ?")
            params.append(attacker_mac.strip().lower())
        if severity:
            clauses.append("t.severity = ?")
            params.append(severity.strip().upper())
        if priority:
            clauses.append("t.priority = ?")
            params.append(priority.strip().upper())
        if assignee is not None and str(assignee).strip() != "":
            clean_assignee = str(assignee).strip()
            if clean_assignee.upper() == "UNASSIGNED":
                clauses.append("t.assignee = ''")
            else:
                clauses.append("t.assignee = ?")
                params.append(clean_assignee.lower())
        if search and str(search).strip():
            like = f"%{str(search).strip().lower()}%"
            clauses.append(
                "(LOWER(t.id) LIKE ? OR LOWER(t.attacker_mac) LIKE ? OR LOWER(t.title) LIKE ? OR LOWER(t.assignee) LIKE ? OR LOWER(t.tags_json) LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT t.id, t.attacker_mac, t.title, t.status, t.severity,
                   t.alert_count, t.created_at, t.updated_at,
                   t.assignee, t.priority, t.notes, t.tags_json,
                   COUNT(m.id) AS message_count
            FROM tickets t
            LEFT JOIN ticket_messages m ON m.ticket_id = t.id
            {where_sql}
            GROUP BY t.id, t.attacker_mac, t.title, t.status, t.severity,
                     t.alert_count, t.created_at, t.updated_at,
                     t.assignee, t.priority, t.notes, t.tags_json
            ORDER BY t.updated_at DESC
        """
        with self._lock:
            rows = self._exec(query, params).fetchall()
        return [self._hydrate_ticket_row(row) for row in rows]

    def get_ticket(self, ticket_id: str) -> dict[str, Any] | None:
        """Fetch a single ticket with metadata & message_count, or None if not found."""
        tid = str(ticket_id).strip()
        with self._lock:
            row = self._exec(
                """
                SELECT t.id, t.attacker_mac, t.title, t.status, t.severity,
                       t.alert_count, t.created_at, t.updated_at,
                       t.assignee, t.priority, t.notes, t.tags_json,
                       COUNT(m.id) AS message_count
                FROM tickets t
                LEFT JOIN ticket_messages m ON m.ticket_id = t.id
                WHERE t.id = ?
                GROUP BY t.id, t.attacker_mac, t.title, t.status, t.severity,
                         t.alert_count, t.created_at, t.updated_at,
                         t.assignee, t.priority, t.notes, t.tags_json
                """,
                (tid,),
            ).fetchone()
        return self._hydrate_ticket_row(row) if row is not None else None

    def update_ticket_status(self, ticket_id: str, status: str) -> dict[str, Any] | None:
        """Update ticket status and return the updated ticket, or None if missing."""
        return self.update_ticket(ticket_id, status=status)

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
    ) -> dict[str, Any] | None:
        """Update arbitrary ticket lifecycle/triage fields and return the updated ticket."""
        tid = str(ticket_id).strip()
        assignments: list[str] = []
        params: list[Any] = []
        if status is not None:
            assignments.append("status = ?")
            params.append(str(status).strip().upper())
        if severity is not None:
            assignments.append("severity = ?")
            params.append(str(severity).strip().upper())
        if priority is not None:
            assignments.append("priority = ?")
            params.append(str(priority).strip().upper())
        if assignee is not None:
            assignments.append("assignee = ?")
            params.append(str(assignee).strip().lower())
        if title is not None:
            assignments.append("title = ?")
            params.append(str(title).strip())
        if notes is not None:
            assignments.append("notes = ?")
            params.append(str(notes).strip())
        if tags is not None:
            assignments.append("tags_json = ?")
            params.append(json.dumps(self._normalize_tags(tags)))

        now = _utc_iso()
        assignments.append("updated_at = ?")
        params.append(now)
        params.append(tid)

        with self._lock:
            cur = self._exec(
                f"UPDATE tickets SET {', '.join(assignments)} WHERE id = ?",
                params,
            )
            self._commit()
            if cur.rowcount == 0:
                return None
        return self.get_ticket(tid)

    def add_ticket_message(
        self,
        ticket_id: str,
        sender_name: str,
        sender_role: str,
        message: str,
    ) -> dict[str, Any]:
        """Append a chat message to a ticket and bump ticket.updated_at."""
        tid = str(ticket_id).strip()
        msg_id = str(uuid.uuid4())
        now = _utc_iso()
        with self._lock, self._tx():
            self._exec(
                """
                INSERT INTO ticket_messages (
                    id, ticket_id, sender_name, sender_role, message, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    msg_id,
                    tid,
                    str(sender_name).strip(),
                    str(sender_role).strip().upper(),
                    str(message).strip(),
                    now,
                ),
            )
            self._exec(
                "UPDATE tickets SET updated_at = ? WHERE id = ?",
                (now, tid),
            )
        return {
            "id": msg_id,
            "ticket_id": tid,
            "sender_name": str(sender_name).strip(),
            "sender_role": str(sender_role).strip().upper(),
            "message": str(message).strip(),
            "timestamp": now,
        }

    def get_ticket_messages(self, ticket_id: str, limit: int = 200) -> list[dict[str, Any]]:
        """Return chat messages for a ticket ordered chronologically."""
        tid = str(ticket_id).strip()
        safe_limit = max(1, min(2000, int(limit)))
        with self._lock:
            rows = self._exec(
                f"""
                SELECT id, ticket_id, sender_name, sender_role, message, timestamp
                FROM ticket_messages
                WHERE ticket_id = ?
                ORDER BY timestamp ASC, {self._order_tiebreaker} ASC
                LIMIT ?
                """,
                (tid, safe_limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_audit(
        self,
        actor: str,
        role: str,
        action: str,
        target: str,
        detail: str = "",
    ) -> dict[str, Any]:
        """Persist an operator or automated system audit event."""
        entry = {
            "id": str(uuid.uuid4()),
            "timestamp": _utc_iso(),
            "actor": str(actor or "operator").strip(),
            "role": str(role or "ADMIN").strip().upper(),
            "action": str(action).strip().upper(),
            "target": str(target or "").strip(),
            "detail": str(detail or "").strip(),
        }
        with self._lock:
            self._exec(
                """
                INSERT INTO audit_logs (id, timestamp, actor, role, action, target, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["id"],
                    entry["timestamp"],
                    entry["actor"],
                    entry["role"],
                    entry["action"],
                    entry["target"],
                    entry["detail"],
                ),
            )
            self._commit()
        return entry

    def get_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        """Fetch recent audit log entries in reverse chronological order."""
        safe_limit = max(1, min(1000, int(limit)))
        with self._lock:
            rows = self._exec(
                f"""
                SELECT id, timestamp, actor, role, action, target, detail
                FROM audit_logs
                ORDER BY timestamp DESC, {self._order_tiebreaker} DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def save_blocked_mac(
        self,
        mac: str,
        blocked_at: str,
        expires_at: str | None,
        reason: str,
    ) -> None:
        """Persist a blocked/quarantined MAC record."""
        with self._lock:
            self._exec(
                """
                INSERT INTO blocked_macs (mac, blocked_at, expires_at, reason)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    blocked_at = excluded.blocked_at,
                    expires_at = excluded.expires_at,
                    reason = excluded.reason
                """,
                (str(mac).strip().lower(), str(blocked_at), expires_at, str(reason or "")),
            )
            self._commit()

    def delete_blocked_mac(self, mac: str) -> bool:
        """Delete a persisted MAC block record."""
        with self._lock:
            cur = self._exec(
                "DELETE FROM blocked_macs WHERE mac = ?",
                (str(mac).strip().lower(),),
            )
            self._commit()
            return cur.rowcount > 0

    def list_blocked_macs(self) -> list[dict[str, Any]]:
        """Return all persisted MAC block records."""
        with self._lock:
            rows = self._exec(
                "SELECT mac, blocked_at, expires_at, reason FROM blocked_macs"
            ).fetchall()
        return [dict(row) for row in rows]

    def upsert_user(
        self,
        username: str,
        role: str,
        salt: str,
        digest: str,
        permissions_json: str | None = None,
        profile_json: str | None = None,
    ) -> None:
        """Create or update a persisted RBAC user account."""
        clean = str(username).strip().lower()
        with self._lock:
            self._exec(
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
                (clean, str(role).strip().upper(), salt, digest, _utc_iso(), permissions_json, profile_json),
            )
            self._commit()

    def update_user_profile(self, username: str, profile_json: str) -> bool:
        """Update persisted profile JSON for an existing user."""
        clean = str(username or "").strip().lower()
        with self._lock:
            cur = self._exec(
                "UPDATE users SET profile_json = ? WHERE username = ?",
                (profile_json, clean),
            )
            self._commit()
            return cur.rowcount > 0

    def update_user_access(
        self,
        username: str,
        role: str | None = None,
        permissions_json: str | None = None,
    ) -> bool:
        """Update role and/or permission overrides for an existing user."""
        clean = str(username or "").strip().lower()
        with self._lock:
            existing = self.get_user(clean)
            if existing is None:
                return False
            next_role = str(role).strip().upper() if role is not None else existing["role"]
            next_perms = permissions_json if permissions_json is not None else existing.get("permissions_json")
            self._exec(
                "UPDATE users SET role = ?, permissions_json = ? WHERE username = ?",
                (next_role, next_perms, clean),
            )
            self._commit()
            return True

    def delete_user(self, username: str) -> bool:
        """Delete an RBAC user account and remove their group overrides."""
        clean = str(username or "").strip().lower()
        with self._lock, self._tx():
            self._exec("DELETE FROM group_members WHERE username = ?", (clean,))
            cur = self._exec("DELETE FROM users WHERE username = ?", (clean,))
            return cur.rowcount > 0

    def get_user(self, username: str) -> dict[str, Any] | None:
        """Fetch a persisted user record by username."""
        clean = str(username or "").strip().lower()
        with self._lock:
            row = self._exec(
                "SELECT username, role, salt, digest, created_at, permissions_json, profile_json FROM users WHERE username = ?",
                (clean,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_users(self) -> list[dict[str, Any]]:
        """List persisted RBAC users without exposing password hashes."""
        with self._lock:
            rows = self._exec(
                "SELECT username, role, created_at, permissions_json, profile_json FROM users ORDER BY username ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    # --- Message Groups & Chat Moderation ---

    def seed_default_groups(self) -> None:
        """Seed initial SOC message groups if none exist yet."""
        with self._lock, self._tx():
            cnt_row = self._exec("SELECT COUNT(*) AS cnt FROM message_groups").fetchone()
            if cnt_row and int(cnt_row["cnt"]) > 0:
                return
            now = _utc_iso()
            defaults = [
                (
                    "GRP-GENERAL",
                    "SOC General",
                    "All-hands SOC coordination channel",
                    0,
                    json.dumps(["ADMIN", "ANALYST", "VIEWER"]),
                    "system",
                    now,
                ),
                (
                    "GRP-WARROOM",
                    "Incident War Room",
                    "Restricted escalation room for analysts and admins",
                    0,
                    json.dumps(["ADMIN", "ANALYST"]),
                    "system",
                    now,
                ),
            ]
            self._execmany(
                """
                INSERT INTO message_groups
                (id, name, description, is_locked, allowed_roles, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO NOTHING
                """,
                defaults,
            )

    def _hydrate_group_row(self, row: Any) -> dict[str, Any]:
        d = dict(row)
        gid = d["id"]
        try:
            d["allowed_roles"] = json.loads(d.get("allowed_roles") or "[]")
        except Exception:
            d["allowed_roles"] = []
        d["is_locked"] = bool(d.get("is_locked", 0))
        members_rows = self._exec(
            """
            SELECT group_id, username, can_post, is_moderator, added_at
            FROM group_members WHERE group_id = ? ORDER BY username ASC
            """,
            (gid,),
        ).fetchall()
        d["members"] = [
            {
                "group_id": m["group_id"],
                "username": m["username"],
                "can_post": bool(m["can_post"]),
                "is_moderator": bool(m["is_moderator"]),
                "added_at": m["added_at"],
            }
            for m in members_rows
        ]
        msg_cnt = self._exec(
            "SELECT COUNT(*) AS cnt FROM group_messages WHERE group_id = ?",
            (gid,),
        ).fetchone()
        d["member_count"] = len(d["members"])
        d["message_count"] = int(msg_cnt["cnt"]) if msg_cnt else 0
        return d

    def list_groups(self) -> list[dict[str, Any]]:
        """List all configured message groups with member overrides and counts."""
        with self._lock:
            rows = self._exec(
                "SELECT * FROM message_groups ORDER BY created_at ASC"
            ).fetchall()
            return [self._hydrate_group_row(r) for r in rows]

    def get_group(self, group_id: str) -> dict[str, Any] | None:
        """Fetch a single message group by ID including members."""
        gid = str(group_id or "").strip().upper()
        with self._lock:
            row = self._exec(
                "SELECT * FROM message_groups WHERE id = ?",
                (gid,),
            ).fetchone()
            return self._hydrate_group_row(row) if row is not None else None

    def create_group(
        self,
        name: str,
        description: str = "",
        allowed_roles: list[str] | None = None,
        is_locked: bool = False,
        created_by: str = "admin",
    ) -> dict[str, Any]:
        """Create a new persistent message group."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Group name cannot be empty")
        roles = [
            str(r).strip().upper()
            for r in (allowed_roles if allowed_roles is not None else ["ADMIN", "ANALYST"])
            if str(r).strip()
        ]
        gid = f"GRP-{uuid.uuid4().hex[:8].upper()}"
        now = _utc_iso()
        with self._lock:
            self._exec(
                """
                INSERT INTO message_groups (id, name, description, is_locked, allowed_roles, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    gid,
                    clean_name,
                    str(description or "").strip(),
                    1 if is_locked else 0,
                    json.dumps(roles),
                    str(created_by or "admin").strip(),
                    now,
                ),
            )
            self._commit()
        created = self.get_group(gid)
        assert created is not None
        return created

    def update_group(
        self,
        group_id: str,
        name: str | None = None,
        description: str | None = None,
        allowed_roles: list[str] | None = None,
        is_locked: bool | None = None,
    ) -> dict[str, Any] | None:
        """Update message group metadata, allowed roles, or lock state."""
        gid = str(group_id or "").strip().upper()
        with self._lock:
            existing = self.get_group(gid)
            if existing is None:
                return None
            next_name = str(name).strip() if name is not None and str(name).strip() else existing["name"]
            next_desc = str(description).strip() if description is not None else existing["description"]
            next_roles = (
                [str(r).strip().upper() for r in allowed_roles if str(r).strip()]
                if allowed_roles is not None
                else existing["allowed_roles"]
            )
            next_locked = (1 if is_locked else 0) if is_locked is not None else (1 if existing["is_locked"] else 0)
            self._exec(
                """
                UPDATE message_groups
                SET name = ?, description = ?, allowed_roles = ?, is_locked = ?
                WHERE id = ?
                """,
                (next_name, next_desc, json.dumps(next_roles), next_locked, gid),
            )
            self._commit()
        return self.get_group(gid)

    def delete_group(self, group_id: str) -> bool:
        """Delete a message group along with its members and messages."""
        gid = str(group_id or "").strip().upper()
        with self._lock, self._tx():
            self._exec("DELETE FROM group_members WHERE group_id = ?", (gid,))
            self._exec("DELETE FROM group_messages WHERE group_id = ?", (gid,))
            cur = self._exec("DELETE FROM message_groups WHERE id = ?", (gid,))
            return cur.rowcount > 0

    def set_group_member(
        self,
        group_id: str,
        username: str,
        can_post: bool = True,
        is_moderator: bool = False,
    ) -> dict[str, Any] | None:
        """Assign or update a user's explicit membership/permission in a group."""
        gid = str(group_id or "").strip().upper()
        uname = str(username or "").strip().lower()
        if not uname:
            raise ValueError("Username cannot be empty")
        with self._lock:
            if self.get_group(gid) is None:
                return None
            self._exec(
                """
                INSERT INTO group_members (group_id, username, can_post, is_moderator, added_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(group_id, username) DO UPDATE SET
                    can_post = excluded.can_post,
                    is_moderator = excluded.is_moderator
                """,
                (gid, uname, 1 if can_post else 0, 1 if is_moderator else 0, _utc_iso()),
            )
            self._commit()
        return self.get_group(gid)

    def remove_group_member(self, group_id: str, username: str) -> dict[str, Any] | None:
        """Remove a user's explicit override from a message group."""
        gid = str(group_id or "").strip().upper()
        uname = str(username or "").strip().lower()
        with self._lock:
            if self.get_group(gid) is None:
                return None
            self._exec(
                "DELETE FROM group_members WHERE group_id = ? AND username = ?",
                (gid, uname),
            )
            self._commit()
        return self.get_group(gid)

    def add_group_message(
        self,
        group_id: str,
        sender_name: str,
        sender_role: str,
        message: str,
    ) -> dict[str, Any]:
        """Store a message posted in a message group."""
        gid = str(group_id or "").strip().upper()
        msg_id = str(uuid.uuid4())
        now = _utc_iso()
        entry = {
            "id": msg_id,
            "group_id": gid,
            "sender_name": str(sender_name).strip(),
            "sender_role": str(sender_role or "MEMBER").strip().upper(),
            "message": str(message).strip(),
            "timestamp": now,
        }
        with self._lock:
            self._exec(
                """
                INSERT INTO group_messages (id, group_id, sender_name, sender_role, message, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["id"],
                    entry["group_id"],
                    entry["sender_name"],
                    entry["sender_role"],
                    entry["message"],
                    entry["timestamp"],
                ),
            )
            self._commit()
        return entry

    def get_group_messages(self, group_id: str, limit: int = 200) -> list[dict[str, Any]]:
        """Return ordered messages for a message group."""
        gid = str(group_id or "").strip().upper()
        safe_limit = max(1, min(2000, int(limit)))
        with self._lock:
            rows = self._exec(
                f"""
                SELECT id, group_id, sender_name, sender_role, message, timestamp
                FROM group_messages
                WHERE group_id = ?
                ORDER BY timestamp ASC, {self._order_tiebreaker} ASC
                LIMIT ?
                """,
                (gid, safe_limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def clear_group_messages(self, group_id: str) -> int:
        """Delete all chat messages inside a message group."""
        gid = str(group_id or "").strip().upper()
        with self._lock:
            cur = self._exec("DELETE FROM group_messages WHERE group_id = ?", (gid,))
            self._commit()
            return int(cur.rowcount)

    def clear_ticket_messages(self, ticket_id: str) -> int:
        """Delete all chat messages inside an attacker ticket room."""
        tid = str(ticket_id or "").strip().upper()
        with self._lock, self._tx():
            cur = self._exec("DELETE FROM ticket_messages WHERE ticket_id = ?", (tid,))
            self._exec("UPDATE tickets SET updated_at = ? WHERE id = ?", (_utc_iso(), tid))
            return int(cur.rowcount)

    def delete_ticket(self, ticket_id: str) -> bool:
        """Delete an attacker ticket room and all its messages."""
        tid = str(ticket_id or "").strip().upper()
        with self._lock, self._tx():
            self._exec("DELETE FROM ticket_messages WHERE ticket_id = ?", (tid,))
            cur = self._exec("DELETE FROM tickets WHERE id = ?", (tid,))
            return cur.rowcount > 0

    def close(self) -> None:
        """Close the underlying database connection."""
        with self._lock:
            self._conn.close()
