"""Entrypoint launching the background Scapy sniffer thread and FastAPI/Uvicorn server."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import uvicorn  # noqa: E402

from api import create_app  # noqa: E402
from engine import IDPSEngine  # noqa: E402


def _sniffer_worker(
    engine: IDPSEngine,
    interface: str,
    stop_event: threading.Event,
) -> None:
    """Decouple Scapy packet capture from detection/firewall I/O via a bounded FIFO queue."""
    from scapy.all import sniff

    pkt_queue: queue.Queue = queue.Queue(maxsize=4096)

    def _processor_loop() -> None:
        while not stop_event.is_set() or not pkt_queue.empty():
            try:
                pkt = pkt_queue.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                engine.process_packet(pkt)
            except Exception:
                pass
            finally:
                pkt_queue.task_done()

    proc_thread = threading.Thread(
        target=_processor_loop,
        daemon=True,
        name="idps-packet-processor",
    )
    proc_thread.start()

    def _enqueue_packet(pkt) -> None:
        try:
            pkt_queue.put_nowait(pkt)
        except queue.Full:
            pass

    sniff(
        iface=interface,
        prn=_enqueue_packet,
        store=False,
        stop_filter=lambda _: stop_event.is_set(),
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="MitM IDPS Monitor & Dashboard")
    parser.add_argument(
        "--interface",
        default=os.environ.get("IDPS_INTERFACE"),
        help="Network interface to sniff (defaults to baseline.json interface)",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("IDPS_HOST", "0.0.0.0"),
        help="FastAPI bind host (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("IDPS_PORT", "8000")),
        help="FastAPI bind port (default: 8000)",
    )
    parser.add_argument(
        "--baseline",
        default=os.environ.get("IDPS_BASELINE"),
        help="Path to baseline.json",
    )
    parser.add_argument(
        "--db",
        default=os.environ.get("DATABASE_URL") or os.environ.get("IDPS_DB"),
        help="SQLite file path or PostgreSQL connection URI (postgresql://...)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run FirewallManager in dry-run mode without invoking iptables",
    )
    parser.add_argument(
        "--no-sniff",
        action="store_true",
        help="Start dashboard API without starting live packet sniffing",
    )
    return parser.parse_args(argv)


def _sync_gateway_mac(baseline_path: Path, iface: str) -> None:
    """Keep trusted_hosts['10.10.0.1'] aligned with the live Docker bridge gateway MAC."""
    try:
        if not baseline_path.is_file():
            return
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
        hosts = data.get("trusted_hosts")
        if not isinstance(hosts, dict) or "10.10.0.1" not in hosts:
            return
        subprocess.run(
            ["ping", "-c", "1", "-W", "1", "10.10.0.1"],
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )
        neigh = subprocess.run(
            ["ip", "neigh", "show", "10.10.0.1", "dev", iface],
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )
        match = re.search(r"\blladdr\s+([0-9a-fA-F:]{17})\b", neigh.stdout or "")
        if not match:
            return
        live_mac = match.group(1).lower()
        if str(hosts.get("10.10.0.1", "")).strip().lower() != live_mac:
            hosts["10.10.0.1"] = live_mac
            baseline_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except Exception:
        return


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    resolved_baseline = (
        Path(args.baseline) if args.baseline else (_HERE / "baseline.json")
    )
    if not args.no_sniff and not args.dry_run:
        target_iface = args.interface or os.environ.get("IDPS_INTERFACE") or "eth0"
        _sync_gateway_mac(resolved_baseline, target_iface)

    engine = IDPSEngine(
        baseline_path=args.baseline,
        db_path=args.db,
        dry_run=args.dry_run,
    )
    app = create_app(engine=engine)
    stop_event = threading.Event()

    if not args.no_sniff:
        iface = args.interface or engine.get_baseline()["interface"]
        sniffer_thread = threading.Thread(
            target=_sniffer_worker,
            args=(engine, iface, stop_event),
            daemon=True,
            name="scapy-sniffer",
        )
        sniffer_thread.start()

    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        stop_event.set()
        engine.storage.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
