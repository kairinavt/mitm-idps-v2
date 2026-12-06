"""Defensive Offline PCAP Replay CLI for MitM IDPS (live API upload or in-process inspection)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Iterator

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from engine import (  # noqa: E402
    IDPSEngine,
    MAX_PCAP_PACE_MS,
    MAX_PCAP_STREAM_PACKETS,
    MAX_PCAP_UPLOAD_BYTES,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Replay .pcap/.pcapng packet captures through the real MitM IDPS detection pipeline."
    )
    parser.add_argument(
        "files",
        nargs="+",
        help="Path(s) to .pcap / .pcapng capture file(s)",
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("IDPS_URL", "http://127.0.0.1:8000"),
        help="Running IDPS Dashboard/API base URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("IDPS_USER", "admin"),
        help="RBAC username for API login (ANALYST or ADMIN)",
    )
    parser.add_argument(
        "--password",
        default=os.environ.get("IDPS_PASSWORD", "admin123"),
        help="RBAC password for API login",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("IDPS_TOKEN", ""),
        help="Optional existing Bearer token (skips /api/auth/login)",
    )
    parser.add_argument(
        "--pace-ms",
        type=int,
        default=0,
        help=f"Delay in ms between replayed packets for live streaming demo (0-{MAX_PCAP_PACE_MS})",
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=0,
        help=f"Max packets to process per file (0=all up to {MAX_PCAP_STREAM_PACKETS})",
    )
    parser.add_argument(
        "--preserve-timestamps",
        action="store_true",
        help="Use relative packet capture timestamps for detector time windows",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run locally in-process (dry-run firewall, :memory: DB) without calling the live API",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Optional baseline.json path when using --offline",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON output instead of formatted summary",
    )
    return parser.parse_args(argv)


def _format_human_summary(result: dict[str, Any]) -> str:
    status = result.get("status_snapshot") or result.get("status") or {}
    total_str = (
        str(result.get("packets_total"))
        if result.get("packets_total") is not None
        else f"{result.get('packets_processed')}+"
    )
    lines = [
        f"=== PCAP Replay: {result.get('filename')} ===",
        (
            f"Packets: {result.get('packets_processed')}/{total_str} processed"
            + (" (truncated)" if result.get("truncated") else "")
            + (" (cancelled)" if result.get("cancelled") else "")
            + f" | Alerts: {result.get('alerts_triggered')}"
            + f" | Status: {status.get('network_status', 'N/A')} (mode={status.get('mode', 'N/A')})"
        ),
    ]
    alerts = result.get("alerts") or []
    if not alerts:
        lines.append("  No alerts triggered.")
    else:
        for alert in alerts:
            lines.append(
                "  - [{sev}] {typ} score={score} mac={mac} ip={ip} action={act} :: {detail}".format(
                    sev=alert.get("severity", "?"),
                    typ=alert.get("type", "?"),
                    score=alert.get("risk_score", "?"),
                    mac=alert.get("source_mac", "?"),
                    ip=alert.get("affected_ip", "-") or "-",
                    act=alert.get("action_taken", "?"),
                    detail=alert.get("detail", ""),
                )
            )
    return "\n".join(lines)


def _stream_file(path: Path, chunk_size: int = 65536) -> Iterator[bytes]:
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            yield chunk


def _replay_offline(args: argparse.Namespace, paths: list[Path]) -> list[dict[str, Any]]:
    engine = IDPSEngine(
        baseline_path=args.baseline,
        db_path=":memory:",
        dry_run=True,
        persist_baseline=False,
    )
    try:
        results: list[dict[str, Any]] = []
        for path in paths:
            file_size = path.stat().st_size
            if file_size > MAX_PCAP_UPLOAD_BYTES:
                raise ValueError(
                    f"{path}: exceeds {MAX_PCAP_UPLOAD_BYTES // (1024 * 1024)} MB limit"
                )
            results.append(
                engine.replay_pcap_file(
                    path,
                    filename=path.name,
                    max_packets=args.max_packets,
                    pace_ms=args.pace_ms,
                    preserve_timestamps=args.preserve_timestamps,
                    actor=args.username or "cli-offline",
                    role="SYSTEM",
                )
            )
        return results
    finally:
        engine.storage.close()


def _replay_live(args: argparse.Namespace, paths: list[Path]) -> list[dict[str, Any]]:
    import httpx

    base_url = str(args.url).rstrip("/")
    pace = max(0, int(args.pace_ms))
    effective_max = args.max_packets if args.max_packets > 0 else MAX_PCAP_STREAM_PACKETS
    timeout = httpx.Timeout(connect=10.0, read=60.0, write=120.0, pool=10.0)

    with httpx.Client(base_url=base_url, timeout=timeout) as client:
        token = str(args.token or "").strip()
        if not token:
            login_resp = client.post(
                "/api/auth/login",
                json={"username": args.username, "password": args.password},
            )
            if login_resp.status_code != 200:
                detail = login_resp.text
                try:
                    detail = login_resp.json().get("detail", detail)
                except Exception:
                    pass
                raise RuntimeError(f"Login failed ({login_resp.status_code}): {detail}")
            token = str(login_resp.json()["token"])

        headers = {"Authorization": f"Bearer {token}"}
        results: list[dict[str, Any]] = []
        for path in paths:
            file_size = path.stat().st_size
            if file_size > MAX_PCAP_UPLOAD_BYTES:
                raise ValueError(
                    f"{path}: exceeds {MAX_PCAP_UPLOAD_BYTES // (1024 * 1024)} MB limit"
                )
            upload_headers = {
                **headers,
                "Content-Type": "application/octet-stream",
            }
            resp = client.post(
                "/api/pcap/replay/upload",
                headers=upload_headers,
                params={
                    "filename": path.name,
                    "pace_ms": pace,
                    "max_packets": args.max_packets,
                    "preserve_timestamps": str(bool(args.preserve_timestamps)).lower(),
                },
                content=_stream_file(path),
            )
            if resp.status_code not in (200, 202):
                detail = resp.text
                try:
                    detail = resp.json().get("detail", detail)
                except Exception:
                    pass
                raise RuntimeError(f"Replay failed for {path.name} ({resp.status_code}): {detail}")

            job = resp.json()
            job_id = job.get("job_id")
            if job_id and job.get("status") in {"queued", "running"}:
                deadline = time.monotonic() + max(120.0, (min(effective_max, 5000) * pace) / 1000.0 + 120.0)
                while job.get("status") in {"queued", "running"}:
                    if time.monotonic() > deadline:
                        raise RuntimeError(f"Timed out waiting for PCAP replay job {job_id}")
                    time.sleep(0.3)
                    poll_resp = client.get(f"/api/pcap/replay/jobs/{job_id}", headers=headers)
                    if poll_resp.status_code != 200:
                        raise RuntimeError(
                            f"Job poll failed for {job_id} ({poll_resp.status_code}): {poll_resp.text}"
                        )
                    job = poll_resp.json()

            if job.get("status") == "failed":
                raise RuntimeError(
                    f"Replay failed for {path.name}: {job.get('error') or 'Unknown background job error'}"
                )
            results.append(job)
        return results


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    paths = [Path(p) for p in args.files]
    for path in paths:
        if not path.is_file():
            print(f"Error: file not found: {path}", file=sys.stderr)
            return 2

    try:
        results = _replay_offline(args, paths) if args.offline else _replay_live(args, paths)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        payload: Any = results[0] if len(results) == 1 else results
        print(json.dumps(payload, indent=2, default=str))
    else:
        for res in results:
            print(_format_human_summary(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
