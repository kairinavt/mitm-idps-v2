"""FastAPI REST API, WebSocket broadcaster, and static modular dashboard host."""

from __future__ import annotations

import asyncio
import base64
import binascii
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, suppress
import json
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Any
import uuid

from fastapi import FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from auth import AuthRequiredError, ForbiddenRoleError, RBACManager
import engine as engine_mod
from engine import (
    IDPSEngine,
    MAX_PCAP_PACE_MS,
    MAX_PCAP_REPLAY_BYTES,
    MAX_PCAP_STREAM_PACKETS,
    is_valid_pcap_magic,
)
from firewall import ProtectedMacError
from models import utc_now_iso


class LoginRequest(BaseModel):
    username: str
    password: str


class ModeRequest(BaseModel):
    mode: str


class MacBlockRequest(BaseModel):
    mac: str
    reason: str = "Manual block via API"
    ttl_seconds: int | None = None


class TrustHostRequest(BaseModel):
    ip: str
    mac: str


class MockAlertRequest(BaseModel):
    type: str | None = None
    severity: str | None = None
    source_mac: str | None = None
    affected_ip: str | None = None
    detail: str | None = None


class MLRetrainRequest(BaseModel):
    n_estimators: int = 100
    max_depth: int | None = 10
    min_samples_leaf: int = 1
    max_features: str | float = "sqrt"
    iforest_contamination: float = 0.08
    samples_per_class: int = 350
    include_synthetic: bool = True
    reset_custom_data: bool = False
    tune_hyperparameters: bool = False


class MLPolicyRequest(BaseModel):
    enabled: bool = True
    auto_prevent: bool = True
    alert_confidence: float = 0.70
    quarantine_confidence: float = 0.80
    block_confidence: float = 0.92
    quarantine_ttl_seconds: int = 300


class MLPcapDatasetRequest(BaseModel):
    label: str
    filename: str = "labeled.pcap"
    pcap_base64: str
    retrain: bool = True


class MLCsvDatasetRequest(BaseModel):
    filename: str = "dataset.csv"
    csv_text: str
    retrain: bool = True


class PcapReplayRequest(BaseModel):
    filename: str = "capture.pcap"
    pcap_base64: str
    pace_ms: int = 0
    max_packets: int = 5000
    preserve_timestamps: bool = False


class CreateTicketRequest(BaseModel):
    attacker_mac: str
    title: str
    severity: str = "HIGH"
    assignee: str = ""
    priority: str | None = None
    notes: str = ""
    tags: list[str] | None = None


class UpdateTicketStatusRequest(BaseModel):
    status: str | None = None
    actor_name: str = "SOC Member"
    severity: str | None = None
    priority: str | None = None
    assignee: str | None = None
    title: str | None = None
    notes: str | None = None
    tags: list[str] | None = None


class BulkTicketRequest(BaseModel):
    ticket_ids: list[str]
    status: str | None = None
    assignee: str | None = None
    priority: str | None = None
    delete: bool = False
    actor_name: str | None = None


class TicketMessageRequest(BaseModel):
    sender_name: str
    sender_role: str = "MEMBER"
    message: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class UpdateProfileRequest(BaseModel):
    display_name: str | None = None
    chat_role: str | None = None
    title: str | None = None
    email: str | None = None
    bio: str | None = None
    avatar_color: str | None = None
    avatar_url: str | None = None


class UpsertUserRequest(BaseModel):
    username: str
    password: str
    role: str = "ANALYST"
    permissions: dict[str, bool] | None = None


class UpdateUserAccessRequest(BaseModel):
    role: str | None = None
    permissions: dict[str, bool] | None = None


class CreateGroupRequest(BaseModel):
    name: str
    description: str = ""
    allowed_roles: list[str] = ["ADMIN", "ANALYST"]
    is_locked: bool = False


class UpdateGroupRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    allowed_roles: list[str] | None = None
    is_locked: bool | None = None


class GroupMemberRequest(BaseModel):
    can_post: bool = True
    is_moderator: bool = False


class GroupMessageRequest(BaseModel):
    sender_name: str
    sender_role: str = "MEMBER"
    message: str


class ConnectionManager:
    """Thread-safe WebSocket connection registry, presence tracker, and broadcaster."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._members: dict[WebSocket, dict[str, str]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.add(websocket)
        self._members[websocket] = {"name": "Observer", "role": "MEMBER"}

    def disconnect(self, websocket: WebSocket) -> None:
        self._connections.discard(websocket)
        self._members.pop(websocket, None)

    def set_member(self, websocket: WebSocket, name: str, role: str) -> None:
        clean_name = str(name or "Observer").strip()[:48] or "Observer"
        clean_role = str(role or "MEMBER").strip().upper()[:16] or "MEMBER"
        self._members[websocket] = {"name": clean_name, "role": clean_role}

    def get_presence(self) -> dict[str, Any]:
        unique: dict[tuple[str, str], dict[str, str]] = {}
        for info in self._members.values():
            unique[(info["name"], info["role"])] = dict(info)
        return {
            "online_count": len(self._connections),
            "members": list(unique.values()),
        }

    async def broadcast(self, payload: dict[str, Any]) -> None:
        stale: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(payload)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self._connections.discard(ws)

    def broadcast_from_thread(self, payload: dict[str, Any]) -> None:
        """Schedule a WebSocket broadcast safely from a synchronous sniffer thread."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        if not self._connections:
            return
        asyncio.run_coroutine_threadsafe(self.broadcast(payload), loop)


class PcapReplayJobManager:
    """Thread-safe bounded background queue for disk-backed streaming PCAP replay jobs."""

    def __init__(
        self,
        engine: IDPSEngine,
        ws_manager: ConnectionManager,
        max_jobs: int = 50,
    ) -> None:
        self._engine = engine
        self._ws_manager = ws_manager
        self._max_jobs = max(1, int(max_jobs))
        self._lock = threading.Lock()
        self._jobs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._cancel_events: dict[str, threading.Event] = {}
        self._temp_paths: dict[str, Path] = {}
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pcap-replay")

    @staticmethod
    def _copy_job(job: dict[str, Any]) -> dict[str, Any]:
        snap = dict(job)
        snap["alert_types"] = list(job.get("alert_types") or [])
        snap["alerts"] = list(job.get("alerts") or [])
        return snap

    def _broadcast_job(self, snap: dict[str, Any]) -> None:
        self._ws_manager.broadcast_from_thread({"event": "pcap_job", "data": snap})

    def _evict_if_needed(self) -> None:
        while len(self._jobs) > self._max_jobs:
            evict_id = next(
                (
                    jid
                    for jid, j in self._jobs.items()
                    if j.get("status") in {"completed", "failed", "cancelled"}
                ),
                None,
            )
            if evict_id is None:
                evict_id = next(iter(self._jobs))
            self._jobs.pop(evict_id, None)
            self._cancel_events.pop(evict_id, None)
            self._temp_paths.pop(evict_id, None)

    def submit(
        self,
        temp_path: Path,
        *,
        filename: str,
        file_size: int,
        max_packets: int,
        pace_ms: int,
        preserve_timestamps: bool,
        actor: str,
        role: str,
    ) -> dict[str, Any]:
        job_id = str(uuid.uuid4())[:12]
        cancel_ev = threading.Event()
        job: dict[str, Any] = {
            "job_id": job_id,
            "status": "queued",
            "filename": filename,
            "file_size": int(file_size),
            "max_packets": int(max_packets),
            "pace_ms": int(pace_ms),
            "preserve_timestamps": bool(preserve_timestamps),
            "actor": actor,
            "created_at": utc_now_iso(),
            "started_at": None,
            "finished_at": None,
            "packets_processed": 0,
            "packets_total": None,
            "truncated": False,
            "cancelled": False,
            "alerts_triggered": 0,
            "alert_types": [],
            "alerts": [],
            "error": None,
            "status_snapshot": None,
        }
        with self._lock:
            self._jobs[job_id] = job
            self._cancel_events[job_id] = cancel_ev
            self._temp_paths[job_id] = temp_path
            self._evict_if_needed()
            snap = self._copy_job(job)

        self._broadcast_job(snap)
        self._executor.submit(
            self._run_job,
            job_id,
            temp_path,
            filename,
            max_packets,
            pace_ms,
            preserve_timestamps,
            actor,
            role,
            cancel_ev,
        )
        return snap

    def _run_job(
        self,
        job_id: str,
        temp_path: Path,
        filename: str,
        max_packets: int,
        pace_ms: int,
        preserve_timestamps: bool,
        actor: str,
        role: str,
        cancel_ev: threading.Event,
    ) -> None:
        try:
            if cancel_ev.is_set():
                with self._lock:
                    job = self._jobs.get(job_id)
                    if job is not None:
                        job["status"] = "cancelled"
                        job["cancelled"] = True
                        job["finished_at"] = utc_now_iso()
                        snap = self._copy_job(job)
                    else:
                        snap = None
                if snap is not None:
                    self._broadcast_job(snap)
                return

            with self._lock:
                job = self._jobs.get(job_id)
                if job is None:
                    return
                job["status"] = "running"
                job["started_at"] = utc_now_iso()
                start_snap = self._copy_job(job)
            self._broadcast_job(start_snap)

            def _on_progress(prog: dict[str, Any]) -> None:
                with self._lock:
                    cur = self._jobs.get(job_id)
                    if cur is None:
                        return
                    cur["packets_processed"] = int(prog.get("packets_processed", 0))
                    cur["alerts_triggered"] = int(prog.get("alerts_triggered", 0))
                    cur["alert_types"] = list(prog.get("alert_types") or [])
                    cur["alerts"] = list(prog.get("alerts") or [])
                    prog_snap = self._copy_job(cur)
                self._broadcast_job(prog_snap)

            res = self._engine.replay_pcap_file(
                temp_path,
                filename=filename,
                max_packets=max_packets,
                pace_ms=pace_ms,
                preserve_timestamps=preserve_timestamps,
                actor=actor,
                role=role,
                max_bytes=int(engine_mod.MAX_PCAP_UPLOAD_BYTES),
                progress_cb=_on_progress,
                cancel_event=cancel_ev,
            )

            with self._lock:
                cur = self._jobs.get(job_id)
                if cur is not None:
                    cur["status"] = "cancelled" if res.get("cancelled") else "completed"
                    cur["finished_at"] = utc_now_iso()
                    cur["packets_processed"] = res["packets_processed"]
                    cur["packets_total"] = res["packets_total"]
                    cur["truncated"] = bool(res["truncated"])
                    cur["cancelled"] = bool(res["cancelled"])
                    cur["alerts_triggered"] = res["alerts_triggered"]
                    cur["alert_types"] = list(res.get("alert_types") or [])
                    cur["alerts"] = list(res.get("alerts") or [])
                    cur["status_snapshot"] = res.get("status")
                    done_snap = self._copy_job(cur)
                else:
                    done_snap = None
            if done_snap is not None:
                self._broadcast_job(done_snap)
            if res.get("status") is not None:
                self._ws_manager.broadcast_from_thread({"event": "status", "data": res["status"]})
        except Exception as exc:
            with self._lock:
                cur = self._jobs.get(job_id)
                if cur is not None:
                    cur["status"] = "failed"
                    cur["finished_at"] = utc_now_iso()
                    cur["error"] = str(exc)
                    err_snap = self._copy_job(cur)
                else:
                    err_snap = None
            if err_snap is not None:
                self._broadcast_job(err_snap)
        finally:
            temp_path.unlink(missing_ok=True)
            with self._lock:
                self._temp_paths.pop(job_id, None)

    def list_jobs(self, limit: int = 20) -> list[dict[str, Any]]:
        capped = max(1, min(int(limit), self._max_jobs))
        with self._lock:
            items = list(reversed(list(self._jobs.values())))[:capped]
            return [self._copy_job(item) for item in items]

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(str(job_id))
            return self._copy_job(job) if job is not None else None

    def cancel_job(self, job_id: str) -> dict[str, Any] | None:
        key = str(job_id)
        with self._lock:
            job = self._jobs.get(key)
            if job is None:
                return None
            ev = self._cancel_events.get(key)
            if ev is not None:
                ev.set()
            if job.get("status") == "queued":
                job["status"] = "cancelled"
                job["cancelled"] = True
                job["finished_at"] = utc_now_iso()
            snap = self._copy_job(job)
        self._broadcast_job(snap)
        return snap

    def shutdown(self) -> None:
        with self._lock:
            for ev in self._cancel_events.values():
                ev.set()
            paths = list(self._temp_paths.values())
            self._temp_paths.clear()
        for path in paths:
            path.unlink(missing_ok=True)
        self._executor.shutdown(wait=False)


def _resolve_frontend_dir(explicit: Path | None) -> Path | None:
    candidates = []
    if explicit is not None:
        candidates.append(Path(explicit))
    candidates.extend(
        [
            Path("/frontend"),
            Path(__file__).resolve().parent.parent / "frontend",
            Path(__file__).resolve().parent / "frontend",
        ]
    )
    for path in candidates:
        if path.is_dir() and (
            (path / "dist" / "index.html").is_file() or (path / "index.html").is_file()
        ):
            return path
    return None


def create_app(
    engine: IDPSEngine | None = None,
    frontend_dir: Path | None = None,
    enforce_rbac: bool | None = None,
    strict_reads: bool | None = None,
) -> FastAPI:
    """Create and configure the FastAPI IDPS application."""
    idps_engine = engine or IDPSEngine()
    ws_manager = ConnectionManager()
    pcap_jobs = PcapReplayJobManager(idps_engine, ws_manager)
    resolved_frontend = _resolve_frontend_dir(frontend_dir)
    rbac_enabled = (
        bool(enforce_rbac)
        if enforce_rbac is not None
        else os.environ.get("IDPS_RBAC_ENFORCE", "0") == "1"
    )
    rbac_strict_reads = (
        bool(strict_reads)
        if strict_reads is not None
        else os.environ.get("IDPS_RBAC_STRICT_READS", "0") == "1"
    )
    rbac = RBACManager(
        enforce=rbac_enabled,
        storage=idps_engine.storage,
        strict_reads=rbac_strict_reads,
    )

    def _require(
        authorization: str | None,
        roles: set[str],
        query_token: str | None = None,
    ) -> dict[str, Any]:
        try:
            return rbac.require_role(authorization, roles, query_token=query_token)
        except AuthRequiredError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ForbiddenRoleError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    def _require_perm(
        authorization: str | None,
        permission_key: str,
        query_token: str | None = None,
        deny_muted: bool = False,
    ) -> dict[str, Any]:
        try:
            return rbac.require_permission(
                authorization,
                permission_key,
                query_token=query_token,
                deny_muted=deny_muted,
            )
        except AuthRequiredError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ForbiddenRoleError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    def _require_read(
        authorization: str | None,
        query_token: str | None = None,
    ) -> dict[str, Any] | None:
        if not (rbac.enforce and rbac.strict_reads):
            return None
        return _require(authorization, {"VIEWER", "ANALYST", "ADMIN"}, query_token=query_token)

    def _on_alert(alert: dict[str, Any]) -> None:
        ws_manager.broadcast_from_thread({"event": "alert", "data": alert})
        ws_manager.broadcast_from_thread({"event": "status", "data": idps_engine.get_status()})

    def _on_ticket_event(event_name: str, payload: dict[str, Any]) -> None:
        ws_manager.broadcast_from_thread({"event": event_name, "data": payload})

    idps_engine.register_alert_listener(_on_alert)
    idps_engine.register_ticket_listener(_on_ticket_event)

    async def _metrics_loop() -> None:
        while True:
            await asyncio.sleep(1.0)
            expired = idps_engine.prune_expired_quarantines()
            status_payload = idps_engine.get_status()
            if expired:
                await ws_manager.broadcast({"event": "status", "data": status_payload})
            await ws_manager.broadcast({"event": "metrics", "data": status_payload})

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        ws_manager.set_loop(asyncio.get_running_loop())
        metrics_task = asyncio.create_task(_metrics_loop())
        try:
            yield
        finally:
            pcap_jobs.shutdown()
            metrics_task.cancel()
            with suppress(asyncio.CancelledError):
                await metrics_task

    app = FastAPI(title="MitM IDPS Dashboard API", version="1.0.0", lifespan=lifespan)
    app.state.engine = idps_engine
    app.state.ws_manager = ws_manager
    app.state.rbac = rbac
    app.state.pcap_jobs = pcap_jobs

    def _safe_filename_token(raw: str) -> str:
        clean = re.sub(r"[^A-Za-z0-9_.\-]+", "_", str(raw or "").strip()).strip("._")
        return clean[:80] or "export"

    @app.middleware("http")
    async def _security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @app.post("/api/auth/login")
    async def api_auth_login(body: LoginRequest, request: Request) -> dict[str, Any]:
        client_ip = request.client.host if request.client else "unknown"
        retry_after = rbac.check_login_lockout(body.username, client_id=client_ip)
        if retry_after > 0:
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed login attempts. Retry after {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )
        session = rbac.authenticate(body.username, body.password)
        if session is None:
            locked_sec = rbac.record_login_failure(body.username, client_id=client_ip)
            if locked_sec > 0:
                idps_engine.storage.record_audit(
                    str(body.username or "unknown").strip().lower(),
                    "ANONYMOUS",
                    "LOGIN_LOCKOUT",
                    client_ip,
                    f"Locked login for {locked_sec}s after {rbac.max_failed_logins} failed attempts",
                )
                raise HTTPException(
                    status_code=429,
                    detail=f"Too many failed login attempts. Retry after {locked_sec}s.",
                    headers={"Retry-After": str(locked_sec)},
                )
            raise HTTPException(status_code=401, detail="Invalid username or password")
        rbac.clear_login_failures(body.username, client_id=client_ip)
        return session

    @app.get("/api/auth/me")
    async def api_auth_me(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = rbac.extract_user(authorization)
        return {
            "enforce_rbac": rbac.enforce,
            "strict_reads": rbac.strict_reads,
            "authenticated": user is not None,
            "user": user,
        }

    @app.get("/api/auth/assignees")
    async def api_list_assignees(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        assignees = [
            {
                "username": u["username"],
                "role": u["role"],
                "display_name": (u.get("profile") or {}).get("display_name") or u["username"],
                "avatar_url": (u.get("profile") or {}).get("avatar_url", ""),
                "avatar_color": (u.get("profile") or {}).get("avatar_color", "cyan"),
            }
            for u in rbac.list_users()
        ]
        return {"count": len(assignees), "assignees": assignees}

    @app.get("/api/auth/users")
    async def api_list_users(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_perm(authorization, "can_manage_groups")
        users = rbac.list_users()
        return {"count": len(users), "users": users}

    @app.post("/api/auth/users")
    async def api_upsert_user(
        body: UpsertUserRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        try:
            created = rbac.create_or_update_user(
                body.username,
                body.password,
                body.role,
                permissions=body.permissions,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        idps_engine.storage.record_audit(
            actor["username"],
            actor["role"],
            "UPSERT_USER",
            created["username"],
            f"role={created['role']}",
        )
        return created

    @app.patch("/api/auth/users/{username}")
    async def api_update_user_access(
        username: str,
        body: UpdateUserAccessRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        try:
            updated = rbac.update_user_access(
                username=username,
                role=body.role,
                permissions=body.permissions,
                actor_username=actor["username"],
            )
        except ValueError as exc:
            detail = str(exc)
            code = 404 if "not found" in detail.lower() else 400
            raise HTTPException(status_code=code, detail=detail) from exc
        idps_engine.storage.record_audit(
            actor["username"],
            actor["role"],
            "UPDATE_USER_ACCESS",
            updated["username"],
            f"role={updated['role']} muted={updated['permissions'].get('is_muted', False)}",
        )
        return updated

    @app.delete("/api/auth/users/{username}")
    async def api_delete_user(
        username: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        try:
            removed = rbac.delete_user(username, actor_username=actor["username"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not removed:
            raise HTTPException(status_code=404, detail=f"User {username!r} not found")
        idps_engine.storage.record_audit(
            actor["username"],
            actor["role"],
            "DELETE_USER",
            username.strip().lower(),
            "Deleted member account",
        )
        return {"deleted": True, "username": username.strip().lower()}

    @app.post("/api/auth/change-password")
    async def api_change_password(
        body: ChangePasswordRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = rbac.extract_user(authorization)
        if user is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        if rbac.authenticate(user["username"], body.current_password) is None:
            raise HTTPException(status_code=400, detail="Current password is incorrect")
        try:
            updated = rbac.change_password(user["username"], body.new_password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        refreshed = rbac.authenticate(user["username"], body.new_password)
        idps_engine.storage.record_audit(
            user["username"],
            user["role"],
            "CHANGE_PASSWORD",
            user["username"],
            "Updated account password (prior session tokens revoked)",
        )
        return {
            "updated": True,
            "username": updated["username"],
            "token": refreshed["token"] if refreshed else "",
        }

    @app.patch("/api/auth/profile")
    async def api_update_profile(
        body: UpdateProfileRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = rbac.extract_user(authorization)
        if user is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        try:
            updated_profile = rbac.update_user_profile(
                user["username"],
                body.model_dump(exclude_none=True),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        avatar_tag = (
            "custom"
            if str(updated_profile.get("avatar_url") or "").startswith("data:")
            else (updated_profile.get("avatar_url") or "initials")
        )
        idps_engine.storage.record_audit(
            user["username"],
            user["role"],
            "UPDATE_PROFILE",
            user["username"],
            f"display={updated_profile['display_name']} chat_role={updated_profile['chat_role']} avatar={avatar_tag}",
        )
        return {
            "username": user["username"],
            "role": user["role"],
            "permissions": rbac.get_user_permissions(user["username"], user["role"]),
            "profile": updated_profile,
        }

    @app.get("/api/status")
    async def api_status() -> dict[str, Any]:
        return idps_engine.get_status()

    @app.post("/api/mode")
    async def api_set_mode(
        body: ModeRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_manage_baseline")
        try:
            mode = idps_engine.set_mode(body.mode, actor=user["username"], role=user["role"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        status_payload = idps_engine.get_status()
        await ws_manager.broadcast({"event": "status", "data": status_payload})
        return {"mode": mode, "status": status_payload}

    @app.get("/api/alerts")
    async def api_get_alerts(
        type: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        source_mac: str | None = Query(default=None),
        search: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=5000),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        alerts = idps_engine.storage.get_alerts(
            alert_type=type,
            severity=severity,
            source_mac=source_mac,
            search=search,
            limit=limit,
        )
        return {"count": len(alerts), "alerts": alerts}

    @app.post("/api/alerts/{alert_id}/resolve")
    async def api_resolve_alert(
        alert_id: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_resolve_alerts")
        resolved = idps_engine.resolve_alert(alert_id, actor=user["username"], role=user["role"])
        if not resolved:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
        status_payload = idps_engine.get_status()
        await ws_manager.broadcast({"event": "status", "data": status_payload})
        return {"alert_id": alert_id, "resolved": True, "status": status_payload}

    @app.post("/api/status/resolve-all")
    async def api_resolve_all(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_resolve_alerts")
        count = idps_engine.resolve_all_active(actor=user["username"], role=user["role"])
        status_payload = idps_engine.get_status()
        await ws_manager.broadcast({"event": "status", "data": status_payload})
        return {"resolved_count": count, "status": status_payload}

    @app.get("/api/firewall/blocked")
    async def api_firewall_blocked(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        idps_engine.prune_expired_quarantines()
        blocked = idps_engine.firewall.get_blocked_macs()
        return {"count": len(blocked), "blocked": blocked}

    @app.post("/api/firewall/block")
    async def api_firewall_block(
        body: MacBlockRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_firewall_commands")
        try:
            action = idps_engine.block_mac_manual(
                body.mac,
                reason=body.reason,
                ttl_seconds=body.ttl_seconds,
                actor=user["username"],
                role=user["role"],
            )
        except ProtectedMacError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ws_manager.broadcast({"event": "status", "data": idps_engine.get_status()})
        return {
            "mac": body.mac.strip().lower(),
            "action": action,
            "blocked": idps_engine.firewall.get_blocked_macs(),
        }

    @app.delete("/api/firewall/block/{mac}")
    async def api_firewall_unblock(
        mac: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_firewall_commands")
        try:
            removed = idps_engine.unblock_mac_manual(mac, actor=user["username"], role=user["role"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not removed:
            raise HTTPException(status_code=404, detail=f"MAC {mac} is not blocked")
        await ws_manager.broadcast({"event": "status", "data": idps_engine.get_status()})
        return {
            "mac": mac.strip().lower(),
            "unblocked": True,
            "blocked": idps_engine.firewall.get_blocked_macs(),
        }

    @app.get("/api/baseline")
    async def api_get_baseline(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        return idps_engine.get_baseline()

    @app.put("/api/baseline")
    async def api_update_baseline(
        payload: dict[str, Any],
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_manage_baseline")
        try:
            updated = idps_engine.update_baseline(payload, actor=user["username"], role=user["role"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ws_manager.broadcast({"event": "status", "data": idps_engine.get_status()})
        return updated

    @app.get("/api/hosts")
    async def api_list_hosts(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        hosts = idps_engine.get_discovered_hosts()
        return {"count": len(hosts), "hosts": hosts}

    @app.post("/api/hosts/trust")
    async def api_trust_host(
        body: TrustHostRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_manage_baseline")
        try:
            updated = idps_engine.trust_discovered_host(
                body.ip,
                body.mac,
                actor=user["username"],
                role=user["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"baseline": updated, "hosts": idps_engine.get_discovered_hosts()}

    @app.get("/api/audit")
    async def api_audit_logs(
        limit: int = Query(default=100, ge=1, le=1000),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        logs = idps_engine.get_audit_logs(limit=limit)
        return {"count": len(logs), "logs": logs}

    @app.get("/api/notifications")
    async def api_get_notifications(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        return idps_engine.get_notification_config()

    @app.put("/api/notifications")
    async def api_update_notifications(
        payload: dict[str, Any],
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_manage_baseline")
        try:
            return idps_engine.update_notification_config(
                payload,
                actor=user["username"],
                role=user["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/notifications/test")
    async def api_test_notification(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_perm(authorization, "can_manage_baseline")
        try:
            return idps_engine.test_notification()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/export")
    async def api_export(
        format: str = Query(default="json"),
        type: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        source_mac: str | None = Query(default=None),
        search: str | None = Query(default=None),
        limit: int = Query(default=5000, ge=1, le=5000),
        token: str | None = Query(default=None),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> Response:
        _require_read(authorization, query_token=token)
        fmt = format.strip().lower()
        if fmt == "json":
            content = idps_engine.storage.export_json(
                alert_type=type,
                severity=severity,
                source_mac=source_mac,
                search=search,
                limit=limit,
            )
            return Response(
                content=content,
                media_type="application/json",
                headers={"Content-Disposition": 'attachment; filename="idps_alerts.json"'},
            )
        if fmt == "csv":
            content = idps_engine.storage.export_csv(
                alert_type=type,
                severity=severity,
                source_mac=source_mac,
                search=search,
                limit=limit,
            )
            return Response(
                content=content,
                media_type="text/csv",
                headers={"Content-Disposition": 'attachment; filename="idps_alerts.csv"'},
            )
        raise HTTPException(status_code=400, detail="format must be 'json' or 'csv'")

    @app.post("/api/debug/mock-alert", status_code=201)
    async def api_debug_mock_alert(
        body: MockAlertRequest | None = None,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require(authorization, {"ANALYST", "ADMIN"})
        req = body or MockAlertRequest()
        try:
            alert = idps_engine.create_mock_alert(
                alert_type=req.type,
                severity=req.severity,
                source_mac=req.source_mac,
                affected_ip=req.affected_ip,
                detail=req.detail,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return alert

    @app.post("/api/pcap/replay")
    async def api_pcap_replay(
        body: PcapReplayRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require(authorization, {"ANALYST", "ADMIN"})
        raw_b64 = str(body.pcap_base64 or "").strip()
        if "," in raw_b64 and raw_b64.lower().startswith("data:"):
            raw_b64 = raw_b64.split(",", 1)[1].strip()
        if not raw_b64:
            raise HTTPException(status_code=400, detail="PCAP payload is empty")
        try:
            raw_bytes = base64.b64decode(raw_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail="Invalid base64 PCAP payload") from exc

        if len(raw_bytes) > MAX_PCAP_REPLAY_BYTES:
            raise HTTPException(status_code=413, detail="PCAP file exceeds 10 MB limit")

        try:
            result = await asyncio.to_thread(
                idps_engine.replay_pcap_bytes,
                raw_bytes,
                filename=body.filename,
                max_packets=body.max_packets,
                pace_ms=body.pace_ms,
                preserve_timestamps=body.preserve_timestamps,
                actor=user["username"],
                role=user["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        await ws_manager.broadcast({"event": "status", "data": result["status"]})
        return result

    @app.get("/api/analytics")
    async def api_get_analytics(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        return idps_engine.get_analytics()

    @app.post("/api/ml/retrain")
    async def api_retrain_ml(
        body: MLRetrainRequest | None = None,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_manage_baseline")
        req = body or MLRetrainRequest()
        try:
            analytics = await asyncio.to_thread(
                idps_engine.retrain_ml_model,
                n_estimators=req.n_estimators,
                max_depth=req.max_depth,
                min_samples_leaf=req.min_samples_leaf,
                max_features=req.max_features,
                iforest_contamination=req.iforest_contamination,
                samples_per_class=req.samples_per_class,
                include_synthetic=req.include_synthetic,
                reset_custom_data=req.reset_custom_data,
                tune_hyperparameters=req.tune_hyperparameters,
                actor=user["username"],
                role=user["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ws_manager.broadcast({"event": "status", "data": idps_engine.get_status()})
        return analytics

    @app.get("/api/ml/policy")
    async def api_get_ml_policy(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        return idps_engine.get_ml_policy()

    @app.put("/api/ml/policy")
    async def api_update_ml_policy(
        body: MLPolicyRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_manage_baseline")
        try:
            updated = idps_engine.update_ml_policy(
                body.model_dump(),
                actor=user["username"],
                role=user["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ws_manager.broadcast({"event": "status", "data": idps_engine.get_status()})
        return updated

    @app.post("/api/ml/dataset/pcap")
    async def api_upload_ml_pcap_dataset(
        body: MLPcapDatasetRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_manage_baseline")
        raw_b64 = str(body.pcap_base64 or "").strip()
        if "," in raw_b64 and raw_b64.lower().startswith("data:"):
            raw_b64 = raw_b64.split(",", 1)[1].strip()
        if not raw_b64:
            raise HTTPException(status_code=400, detail="PCAP payload is empty")
        try:
            raw_bytes = base64.b64decode(raw_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail="Invalid base64 PCAP payload") from exc
        if len(raw_bytes) > MAX_PCAP_REPLAY_BYTES:
            raise HTTPException(status_code=413, detail="PCAP file exceeds 10 MB limit")

        try:
            res = await asyncio.to_thread(
                idps_engine.add_ml_pcap_dataset,
                body.label,
                raw_bytes,
                body.filename,
                retrain=body.retrain,
                actor=user["username"],
                role=user["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ws_manager.broadcast({"event": "status", "data": idps_engine.get_status()})
        return res

    @app.post("/api/ml/dataset/csv")
    async def api_upload_ml_csv_dataset(
        body: MLCsvDatasetRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_manage_baseline")
        try:
            res = await asyncio.to_thread(
                idps_engine.add_ml_csv_dataset,
                body.csv_text,
                body.filename,
                retrain=body.retrain,
                actor=user["username"],
                role=user["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ws_manager.broadcast({"event": "status", "data": idps_engine.get_status()})
        return res

    @app.delete("/api/ml/dataset")
    async def api_clear_ml_dataset(
        retrain: bool = Query(default=True),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_manage_baseline")
        res = await asyncio.to_thread(
            idps_engine.clear_ml_dataset,
            retrain=retrain,
            actor=user["username"],
            role=user["role"],
        )
        await ws_manager.broadcast({"event": "status", "data": idps_engine.get_status()})
        return res

    @app.post("/api/pcap/replay/upload", status_code=202)
    async def api_pcap_replay_upload(
        request: Request,
        filename: str = Query(default="capture.pcap"),
        pace_ms: int = Query(default=0),
        max_packets: int = Query(default=0),
        preserve_timestamps: bool = Query(default=False),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require(authorization, {"ANALYST", "ADMIN"})

        def _validate_params(pace_val: int, max_pkts_val: int) -> tuple[int, int]:
            if pace_val < 0 or pace_val > MAX_PCAP_PACE_MS:
                raise HTTPException(
                    status_code=400,
                    detail=f"pace_ms must be between 0 and {MAX_PCAP_PACE_MS}",
                )
            if max_pkts_val < 0 or max_pkts_val > MAX_PCAP_STREAM_PACKETS:
                raise HTTPException(
                    status_code=400,
                    detail=f"max_packets must be 0 or between 1 and {MAX_PCAP_STREAM_PACKETS}",
                )
            return pace_val, max_pkts_val

        pace_val, max_pkts_val = _validate_params(pace_ms, max_packets)
        max_bytes = max(1, int(engine_mod.MAX_PCAP_UPLOAD_BYTES))
        limit_mb = max(1, max_bytes // (1024 * 1024))

        content_len_hdr = request.headers.get("content-length")
        if content_len_hdr:
            try:
                if int(content_len_hdr) > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"PCAP file exceeds {limit_mb} MB limit",
                    )
            except ValueError:
                pass

        tmp_fd, tmp_name = tempfile.mkstemp(prefix="idps_upload_", suffix=".pcap")
        tmp_path = Path(tmp_name)
        submitted = False
        safe_name = Path(str(filename or "capture.pcap")).name or "capture.pcap"
        preserve_val = bool(preserve_timestamps)
        written = 0

        try:
            content_type = (request.headers.get("content-type") or "").lower()
            if content_type.startswith("multipart/form-data"):
                os.close(tmp_fd)
                try:
                    form = await request.form()
                except RuntimeError as exc:
                    raise HTTPException(
                        status_code=415,
                        detail=(
                            "Multipart upload requires python-multipart; "
                            "use application/octet-stream or rebuild container"
                        ),
                    ) from exc

                upload = form.get("file")
                if upload is None or not hasattr(upload, "read"):
                    raise HTTPException(status_code=400, detail="Missing 'file' field in multipart upload")

                form_filename = getattr(upload, "filename", None) or form.get("filename")
                if form_filename:
                    safe_name = Path(str(form_filename)).name or safe_name
                if form.get("pace_ms") is not None:
                    try:
                        pace_val = int(str(form.get("pace_ms")))
                    except ValueError as exc:
                        raise HTTPException(status_code=400, detail="Invalid pace_ms value") from exc
                if form.get("max_packets") is not None:
                    try:
                        max_pkts_val = int(str(form.get("max_packets")))
                    except ValueError as exc:
                        raise HTTPException(status_code=400, detail="Invalid max_packets value") from exc
                if form.get("preserve_timestamps") is not None:
                    preserve_val = str(form.get("preserve_timestamps")).strip().lower() in {
                        "1",
                        "true",
                        "yes",
                        "on",
                    }
                pace_val, max_pkts_val = _validate_params(pace_val, max_pkts_val)

                with tmp_path.open("wb") as fh:
                    while True:
                        chunk = await upload.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_bytes:
                            raise HTTPException(
                                status_code=413,
                                detail=f"PCAP file exceeds {limit_mb} MB limit",
                            )
                        fh.write(chunk)
            else:
                with os.fdopen(tmp_fd, "wb") as fh:
                    async for chunk in request.stream():
                        if not chunk:
                            continue
                        written += len(chunk)
                        if written > max_bytes:
                            raise HTTPException(
                                status_code=413,
                                detail=f"PCAP file exceeds {limit_mb} MB limit",
                            )
                        fh.write(chunk)

            if written == 0:
                raise HTTPException(status_code=400, detail="PCAP payload is empty")

            with tmp_path.open("rb") as fh:
                head = fh.read(4)
            if not is_valid_pcap_magic(head):
                raise HTTPException(status_code=400, detail="Invalid PCAP/PCAPNG file")

            job = pcap_jobs.submit(
                tmp_path,
                filename=safe_name,
                file_size=written,
                max_packets=max_pkts_val,
                pace_ms=pace_val,
                preserve_timestamps=preserve_val,
                actor=user["username"],
                role=user["role"],
            )
            submitted = True
            return job
        finally:
            if not submitted:
                tmp_path.unlink(missing_ok=True)

    @app.get("/api/pcap/replay/jobs")
    async def api_list_pcap_replay_jobs(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        max_bytes = max(1, int(engine_mod.MAX_PCAP_UPLOAD_BYTES))
        return {
            "jobs": pcap_jobs.list_jobs(),
            "max_upload_mb": max(1, max_bytes // (1024 * 1024)),
            "max_stream_packets": MAX_PCAP_STREAM_PACKETS,
        }

    @app.get("/api/pcap/replay/jobs/{job_id}")
    async def api_get_pcap_replay_job(
        job_id: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        job = pcap_jobs.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail=f"PCAP replay job {job_id} not found")
        return job

    @app.post("/api/pcap/replay/jobs/{job_id}/cancel")
    async def api_cancel_pcap_replay_job(
        job_id: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require(authorization, {"ANALYST", "ADMIN"})
        job = pcap_jobs.cancel_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail=f"PCAP replay job {job_id} not found")
        return job

    @app.get("/api/tickets")
    async def api_list_tickets(
        status: str | None = Query(default=None),
        attacker_mac: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        priority: str | None = Query(default=None),
        assignee: str | None = Query(default=None),
        search: str | None = Query(default=None),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        try:
            tickets = idps_engine.list_tickets(
                status=status,
                attacker_mac=attacker_mac,
                severity=severity,
                priority=priority,
                assignee=assignee,
                search=search,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"count": len(tickets), "tickets": tickets}

    @app.post("/api/tickets", status_code=201)
    async def api_create_ticket(
        body: CreateTicketRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_perm(authorization, "can_create_tickets")
        try:
            return idps_engine.create_ticket(
                attacker_mac=body.attacker_mac,
                title=body.title,
                severity=body.severity,
                assignee=body.assignee,
                priority=body.priority,
                notes=body.notes,
                tags=body.tags,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/tickets/bulk")
    async def api_bulk_update_tickets(
        body: BulkTicketRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        if body.delete:
            actor = _require_perm(authorization, "can_manage_groups")
        else:
            actor = _require_perm(authorization, "can_change_ticket_status")
        actor_name = (body.actor_name or "").strip() or actor["username"]
        try:
            return idps_engine.bulk_update_tickets(
                ticket_ids=body.ticket_ids,
                status=body.status,
                assignee=body.assignee,
                priority=body.priority,
                delete=body.delete,
                actor_name=actor_name,
                actor_role=actor["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.patch("/api/tickets/{ticket_id}")
    async def api_update_ticket_status(
        ticket_id: str,
        body: UpdateTicketStatusRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_change_ticket_status")
        resolved_actor = (
            body.actor_name.strip()
            if body.actor_name and body.actor_name.strip() != "SOC Member"
            else actor["username"]
        )
        try:
            updated = idps_engine.update_ticket(
                ticket_id=ticket_id,
                status=body.status,
                severity=body.severity,
                priority=body.priority,
                assignee=body.assignee,
                title=body.title,
                notes=body.notes,
                tags=body.tags,
                actor_name=resolved_actor,
                actor_role=actor["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Ticket {ticket_id} not found")
        return updated

    @app.get("/api/tickets/{ticket_id}/messages")
    async def api_get_ticket_messages(
        ticket_id: str,
        limit: int = Query(default=200, ge=1, le=2000),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        ticket, messages = idps_engine.get_ticket_messages(ticket_id, limit=limit)
        if ticket is None:
            raise HTTPException(status_code=404, detail=f"Ticket {ticket_id} not found")
        linked_alerts = idps_engine.storage.get_alerts(
            source_mac=ticket["attacker_mac"],
            limit=50,
        )
        return {"ticket": ticket, "messages": messages, "alerts": linked_alerts}

    @app.post("/api/tickets/{ticket_id}/messages", status_code=201)
    async def api_post_ticket_message(
        ticket_id: str,
        body: TicketMessageRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_send_messages", deny_muted=True)
        is_fw_cmd = IDPSEngine.is_firewall_slash_command(body.message)
        is_status_cmd = IDPSEngine.is_status_slash_command(body.message)
        if is_fw_cmd and rbac.enforce and not user.get("permissions", {}).get("can_firewall_commands", False):
            raise HTTPException(status_code=403, detail="Firewall chat commands (/block, /unblock) require firewall permission")
        if is_status_cmd and rbac.enforce and not user.get("permissions", {}).get("can_change_ticket_status", False):
            raise HTTPException(status_code=403, detail="Ticket status chat commands (/status, /close) require ticket status permission")
        effective_role = user["role"] if rbac.enforce else body.sender_role
        try:
            saved = idps_engine.post_ticket_message(
                ticket_id=ticket_id,
                sender_name=body.sender_name,
                sender_role=effective_role,
                message=body.message,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if is_fw_cmd:
            await ws_manager.broadcast({"event": "status", "data": idps_engine.get_status()})
        return saved

    @app.delete("/api/tickets/{ticket_id}/messages")
    async def api_clear_ticket_messages(
        ticket_id: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        cleared = idps_engine.clear_ticket_messages(
            ticket_id,
            actor=actor["username"],
            role=actor["role"],
        )
        if cleared is None:
            raise HTTPException(status_code=404, detail=f"Ticket {ticket_id} not found")
        return {"ticket_id": ticket_id, "cleared": cleared}

    @app.delete("/api/tickets/{ticket_id}")
    async def api_delete_ticket(
        ticket_id: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        removed = idps_engine.delete_ticket(
            ticket_id,
            actor=actor["username"],
            role=actor["role"],
        )
        if not removed:
            raise HTTPException(status_code=404, detail=f"Ticket {ticket_id} not found")
        return {"deleted": True, "ticket_id": ticket_id}

    # --- Message Groups & Group Chat ---

    @app.get("/api/groups")
    async def api_list_groups(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        groups = idps_engine.list_groups()
        return {"count": len(groups), "groups": groups}

    @app.post("/api/groups", status_code=201)
    async def api_create_group(
        body: CreateGroupRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        try:
            return idps_engine.create_group(
                name=body.name,
                description=body.description,
                allowed_roles=body.allowed_roles,
                is_locked=body.is_locked,
                actor=actor["username"],
                role=actor["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.patch("/api/groups/{group_id}")
    async def api_update_group(
        group_id: str,
        body: UpdateGroupRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        updated = idps_engine.update_group(
            group_id=group_id,
            name=body.name,
            description=body.description,
            allowed_roles=body.allowed_roles,
            is_locked=body.is_locked,
            actor=actor["username"],
            role=actor["role"],
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Group {group_id} not found")
        return updated

    @app.delete("/api/groups/{group_id}")
    async def api_delete_group(
        group_id: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        removed = idps_engine.delete_group(group_id, actor=actor["username"], role=actor["role"])
        if not removed:
            raise HTTPException(status_code=404, detail=f"Group {group_id} not found")
        return {"deleted": True, "group_id": group_id}

    @app.put("/api/groups/{group_id}/members/{username}")
    async def api_set_group_member(
        group_id: str,
        username: str,
        body: GroupMemberRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        try:
            updated = idps_engine.set_group_member(
                group_id=group_id,
                username=username,
                can_post=body.can_post,
                is_moderator=body.is_moderator,
                actor=actor["username"],
                role=actor["role"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Group {group_id} not found")
        return updated

    @app.delete("/api/groups/{group_id}/members/{username}")
    async def api_remove_group_member(
        group_id: str,
        username: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        updated = idps_engine.remove_group_member(
            group_id=group_id,
            username=username,
            actor=actor["username"],
            role=actor["role"],
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Group {group_id} not found")
        return updated

    @app.get("/api/groups/{group_id}/messages")
    async def api_get_group_messages(
        group_id: str,
        limit: int = Query(default=200, ge=1, le=2000),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        grp, messages = idps_engine.get_group_messages(group_id, limit=limit)
        if grp is None:
            raise HTTPException(status_code=404, detail=f"Group {group_id} not found")
        return {"group": grp, "messages": messages}

    @app.post("/api/groups/{group_id}/messages", status_code=201)
    async def api_post_group_message(
        group_id: str,
        body: GroupMessageRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        user = _require_perm(authorization, "can_send_messages", deny_muted=True)
        grp = idps_engine.get_group(group_id)
        if grp is None:
            raise HTTPException(status_code=404, detail=f"Group {group_id} not found")

        if rbac.enforce and user["role"] != "ADMIN":
            member_map = {m["username"]: m for m in grp.get("members", [])}
            override = member_map.get(user["username"].lower())
            is_mod = bool(override and override.get("is_moderator"))
            if grp.get("is_locked") and not is_mod:
                raise HTTPException(status_code=403, detail="Message group is locked by an administrator")
            if override is not None:
                if not override.get("can_post"):
                    raise HTTPException(status_code=403, detail="You do not have permission to post in this group")
            elif user["role"] not in grp.get("allowed_roles", []):
                raise HTTPException(status_code=403, detail="Your role is not permitted in this message group")

        effective_role = user["role"] if rbac.enforce else body.sender_role
        try:
            return idps_engine.post_group_message(
                group_id=group_id,
                sender_name=body.sender_name,
                sender_role=effective_role,
                message=body.message,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/groups/{group_id}/messages")
    async def api_clear_group_messages(
        group_id: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        actor = _require_perm(authorization, "can_manage_groups")
        cleared = idps_engine.clear_group_messages(
            group_id,
            actor=actor["username"],
            role=actor["role"],
        )
        if cleared is None:
            raise HTTPException(status_code=404, detail=f"Group {group_id} not found")
        return {"group_id": group_id, "cleared": cleared}

    @app.get("/api/tickets/{ticket_id}/report")
    async def api_ticket_report(
        ticket_id: str,
        format: str = Query(default="md"),
        token: str | None = Query(default=None),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> Response:
        _require_read(authorization, query_token=token)
        try:
            result = idps_engine.build_ticket_report(ticket_id, fmt=format)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if result is None:
            raise HTTPException(status_code=404, detail=f"Ticket {ticket_id} not found")
        content, media_type = result
        ext = "json" if format.strip().lower() == "json" else "md"
        safe_tid = _safe_filename_token(ticket_id)
        return Response(
            content=content,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="incident_{safe_tid}.{ext}"'},
        )

    @app.get("/api/alerts/{alert_id}/packet")
    async def api_alert_packet(
        alert_id: str,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        _require_read(authorization)
        decoded = idps_engine.inspect_alert_packet(alert_id)
        if decoded is None:
            raise HTTPException(status_code=404, detail=f"No captured packet evidence for alert {alert_id}")
        return decoded

    @app.get("/api/alerts/{alert_id}/pcap")
    async def api_alert_pcap(
        alert_id: str,
        token: str | None = Query(default=None),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> Response:
        _require_read(authorization, query_token=token)
        pcap_bytes = idps_engine.get_alert_pcap(alert_id)
        if not pcap_bytes:
            raise HTTPException(status_code=404, detail=f"No PCAP evidence for alert {alert_id}")
        safe_aid = _safe_filename_token(alert_id)
        return Response(
            content=pcap_bytes,
            media_type="application/vnd.tcpdump.pcap",
            headers={"Content-Disposition": f'attachment; filename="alert_{safe_aid}.pcap"'},
        )

    @app.get("/api/tickets/{ticket_id}/pcap")
    async def api_ticket_pcap(
        ticket_id: str,
        token: str | None = Query(default=None),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> Response:
        _require_read(authorization, query_token=token)
        ticket, pcap_bytes = idps_engine.get_ticket_pcap(ticket_id)
        if ticket is None:
            raise HTTPException(status_code=404, detail=f"Ticket {ticket_id} not found")
        if not pcap_bytes:
            raise HTTPException(status_code=404, detail=f"No PCAP evidence for ticket {ticket_id}")
        safe_tid = _safe_filename_token(ticket_id)
        return Response(
            content=pcap_bytes,
            media_type="application/vnd.tcpdump.pcap",
            headers={"Content-Disposition": f'attachment; filename="ticket_{safe_tid}.pcap"'},
        )

    @app.websocket("/ws/alerts")
    async def ws_alerts(websocket: WebSocket) -> None:
        ws_token = websocket.query_params.get("token")
        auth_hdr = websocket.headers.get("authorization")
        verified_ws_user = rbac.extract_user(auth_hdr, query_token=ws_token)
        if rbac.enforce and rbac.strict_reads and verified_ws_user is None:
            await websocket.close(code=4401)
            return
        await ws_manager.connect(websocket)
        try:
            await websocket.send_json({"event": "status", "data": idps_engine.get_status()})
            await websocket.send_json({"event": "presence", "data": ws_manager.get_presence()})
            while True:
                raw_text = await websocket.receive_text()
                try:
                    payload = json.loads(raw_text)
                except ValueError:
                    continue
                if isinstance(payload, dict) and payload.get("action") == "identify":
                    req_role = str(payload.get("role", "MEMBER")).strip().upper()
                    if verified_ws_user is not None:
                        safe_role = verified_ws_user["role"]
                    elif rbac.enforce and req_role in ("ADMIN", "SYSTEM"):
                        safe_role = "VIEWER"
                    else:
                        safe_role = req_role
                    ws_manager.set_member(
                        websocket,
                        str(payload.get("name", "Observer")),
                        safe_role,
                    )
                    await ws_manager.broadcast(
                        {"event": "presence", "data": ws_manager.get_presence()}
                    )
        except WebSocketDisconnect:
            ws_manager.disconnect(websocket)
            await ws_manager.broadcast({"event": "presence", "data": ws_manager.get_presence()})
        except Exception:
            ws_manager.disconnect(websocket)

    if resolved_frontend is not None:
        dist_dir = resolved_frontend / "dist"
        dist_index = dist_dir / "index.html"
        dist_assets = dist_dir / "assets"

        if dist_assets.is_dir():
            app.mount("/assets", StaticFiles(directory=str(dist_assets)), name="assets")

        css_dir = resolved_frontend / "css"
        js_dir = resolved_frontend / "js"
        if css_dir.is_dir():
            app.mount("/css", StaticFiles(directory=str(css_dir)), name="css")
        if js_dir.is_dir():
            app.mount("/js", StaticFiles(directory=str(js_dir)), name="js")

        index_file = dist_index if dist_index.is_file() else (resolved_frontend / "index.html")

        @app.get("/", include_in_schema=False)
        async def serve_dashboard() -> FileResponse:
            return FileResponse(str(index_file))

    return app
