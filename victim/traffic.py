"""Periodic benign DNS & TLS/HTTPS traffic generator for mitm_victim lab testing."""

from __future__ import annotations

import argparse
import logging
import socket
import ssl
import struct
import time

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [victim-traffic] %(levelname)s: %(message)s",
)
logger = logging.getLogger(__name__)


def build_dns_query(domain: str, txid: int = 0x1234) -> bytes:
    """Build a minimal standard UDP DNS A-record query packet."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in domain.strip(".").split(".")
        if part
    )
    question = labels + b"\x00" + struct.pack("!HH", 1, 1)
    return header + question


def send_dns_probe(domain: str, dns_server: str, port: int = 53, timeout: float = 2.0) -> None:
    """Send a UDP DNS query (or fall back to OS resolver if raw probe is unreachable)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        query = build_dns_query(domain, txid=int(time.time()) & 0xFFFF)
        sock.sendto(query, (dns_server, port))
        try:
            data, addr = sock.recvfrom(512)
            logger.info("DNS reply from %s:%d (%d bytes) for %s", addr[0], addr[1], len(data), domain)
        except socket.timeout:
            logger.info("DNS query sent to %s:%d for %s (no reply within %.1fs)", dns_server, port, domain, timeout)
    except OSError as exc:
        logger.warning("DNS probe failed for %s -> %s:%d: %s", domain, dns_server, port, exc)
    finally:
        sock.close()


def send_tls_probe(host: str, ip: str, port: int = 443, timeout: float = 3.0) -> None:
    """Initiate a clean TLS handshake with SNI for baseline/monitoring verification."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert_der = tls_sock.getpeercert(binary_form=True)
                logger.info(
                    "TLS handshake succeeded with %s:%d (SNI=%s, cert_bytes=%d)",
                    ip,
                    port,
                    host,
                    len(cert_der or b""),
                )
    except OSError as exc:
        logger.info("TLS probe to %s:%d (SNI=%s) completed/closed: %s", ip, port, host, exc)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Clean periodic DNS/TLS traffic generator")
    parser.add_argument("--domain", default="lab.internal", help="Target domain / SNI")
    parser.add_argument("--dns-server", default="10.10.0.30", help="DNS server IP")
    parser.add_argument("--https-host", default="10.10.0.30", help="HTTPS server IP")
    parser.add_argument("--https-port", type=int, default=443, help="HTTPS port")
    parser.add_argument("--interval", type=float, default=5.0, help="Seconds between cycles")
    parser.add_argument("--count", type=int, default=0, help="Cycles to run (0 = infinite)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cycle = 0
    logger.info(
        "Starting clean traffic loop: domain=%s dns=%s https=%s:%d interval=%.1fs",
        args.domain,
        args.dns_server,
        args.https_host,
        args.https_port,
        args.interval,
    )
    try:
        while args.count <= 0 or cycle < args.count:
            cycle += 1
            send_dns_probe(args.domain, args.dns_server)
            send_tls_probe(args.domain, args.https_host, args.https_port)
            if args.count <= 0 or cycle < args.count:
                time.sleep(max(0.1, args.interval))
    except KeyboardInterrupt:
        logger.info("Traffic generator stopped by user")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
