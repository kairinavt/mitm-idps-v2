"""Lightweight local DNS (:53) and TLS 1.2 HTTPS (:443) lab services for mitm_idps."""

from __future__ import annotations

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from scapy.layers.dns import DNS, DNSRR  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [lab-services] %(levelname)s: %(message)s",
)
logger = logging.getLogger(__name__)


def ensure_lab_cert(cert_dir: Path, domain: str = "lab.internal") -> tuple[Path, Path, str]:
    """Ensure a self-signed RSA 2048 X.509 cert exists for domain and return (crt, key, sha256)."""
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / f"{domain}.crt"
    key_path = cert_dir / f"{domain}.key"

    if not cert_path.is_file() or not key_path.is_file():
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "365",
                "-subj",
                f"/CN={domain}",
                "-addext",
                f"subjectAltName=DNS:{domain}",
            ],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
        )

    pem_text = cert_path.read_text(encoding="utf-8")
    der_bytes = ssl.PEM_cert_to_DER_cert(pem_text)
    sha256_hex = hashlib.sha256(der_bytes).hexdigest().lower()
    return cert_path, key_path, sha256_hex


def sync_baseline_cert_sha(baseline_path: Path, domain: str, sha256_hex: str) -> None:
    """Update trusted_tls_certs[domain] inside baseline.json with the active cert SHA-256."""
    baseline_path = Path(baseline_path)
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    certs = data.setdefault("trusted_tls_certs", {})
    certs[domain] = sha256_hex.lower()
    baseline_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def build_dns_response(query_bytes: bytes, trusted_dns: dict[str, list[str]]) -> bytes | None:
    """Build a Scapy DNS reply bytes payload from trusted_dns (or NXDOMAIN)."""
    try:
        req = DNS(query_bytes)
    except Exception:
        return None

    qd = req.getfieldval("qd") if hasattr(req, "getfieldval") else getattr(req, "qd", None)
    if isinstance(qd, list):
        first_q = qd[0] if qd else None
    else:
        first_q = qd
    if first_q is None:
        return None

    raw_qname = getattr(first_q, "qname", b"")
    qname_str = (
        raw_qname.decode("utf-8", errors="ignore")
        if isinstance(raw_qname, bytes)
        else str(raw_qname)
    )
    normalized = qname_str.strip().rstrip(".").lower()
    ips = trusted_dns.get(normalized, [])

    if ips:
        reply = DNS(
            id=req.id,
            qr=1,
            aa=1,
            rd=req.rd,
            qd=first_q,
            an=DNSRR(rrname=first_q.qname, type="A", ttl=60, rdata=ips[0]),
        )
    else:
        reply = DNS(
            id=req.id,
            qr=1,
            aa=1,
            rd=req.rd,
            rcode=3,
            qd=first_q,
        )
    return bytes(reply)


class LabDNSServer:
    """Lightweight UDP DNS responder running in a background daemon thread."""

    def __init__(
        self,
        host: str,
        port: int,
        trusted_dns: dict[str, list[str]],
    ) -> None:
        self.host = host
        self.port = int(port)
        self.trusted_dns = {
            k.strip().rstrip(".").lower(): list(v) for k, v in trusted_dns.items()
        }
        self._stop_event = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._serve, daemon=True, name="lab-dns")

    def start(self) -> None:
        self._thread.start()
        logger.info("Lab DNS responder listening on UDP %s:%d", self.host, self.port)

    def _serve(self) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            resp = build_dns_response(data, self.trusted_dns)
            if resp:
                try:
                    self._sock.sendto(resp, addr)
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self._sock.close()
        except OSError:
            pass


class _LabHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps({"service": "lab.internal", "status": "ok"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class LabHTTPSServer:
    """TLS 1.2 HTTPS endpoint exposing plaintext X.509 Certificate handshake for IDPS."""

    def __init__(self, host: str, port: int, cert_path: Path, key_path: Path) -> None:
        self.host = host
        self.port = int(port)
        self._httpd = ThreadingHTTPServer((self.host, self.port), _LabHTTPHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # Pin TLS 1.2 so the Server Certificate handshake record is unencrypted for TLSDetector
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._httpd.socket = ctx.wrap_socket(self._httpd.socket, server_side=True)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            daemon=True,
            name="lab-https",
        )

    def start(self) -> None:
        self._thread.start()
        logger.info("Lab TLS 1.2 HTTPS server listening on TCP %s:%d", self.host, self.port)

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Local lab DNS (:53) and TLS 1.2 HTTPS (:443)")
    parser.add_argument("--host", default="0.0.0.0", help="Bind IP (default: 0.0.0.0)")
    parser.add_argument("--dns-port", type=int, default=53, help="UDP DNS port (default: 53)")
    parser.add_argument("--https-port", type=int, default=443, help="TCP HTTPS port (default: 443)")
    parser.add_argument(
        "--baseline",
        default=str(_HERE / "baseline.json"),
        help="Path to baseline.json",
    )
    parser.add_argument(
        "--cert-dir",
        default=str(_HERE / "certs"),
        help="Directory for lab TLS certificates",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    baseline_path = Path(args.baseline)
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    trusted_dns = baseline.get("trusted_dns", {"lab.internal": ["10.10.0.30"]})

    cert_path, key_path, sha256_hex = ensure_lab_cert(Path(args.cert_dir), domain="lab.internal")
    sync_baseline_cert_sha(baseline_path, "lab.internal", sha256_hex)
    logger.info("Synced lab.internal TLS SHA-256 into %s: %s", baseline_path, sha256_hex)

    dns_srv = LabDNSServer(args.host, args.dns_port, trusted_dns)
    https_srv = LabHTTPSServer(args.host, args.https_port, cert_path, key_path)
    dns_srv.start()
    https_srv.start()

    stop_event = threading.Event()
    try:
        while not stop_event.is_set():
            stop_event.wait(1.0)
    except KeyboardInterrupt:
        logger.info("Stopping lab services")
    finally:
        dns_srv.stop()
        https_srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
