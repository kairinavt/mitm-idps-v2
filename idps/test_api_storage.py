"""Unit & integration tests for AlertStorage, IDPSEngine, REST API, and WebSocket."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fastapi.testclient import TestClient
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether

from api import create_app
from engine import IDPSEngine
from lab_services import build_dns_response
from models import make_alert
from storage import AlertStorage


class TestAlertStorage(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_idps.db"
        self.storage = AlertStorage(db_path=self.db_path)

    def tearDown(self) -> None:
        self.storage.close()
        self.tmp.cleanup()

    def test_crud_filters_and_exports(self) -> None:
        a1 = make_alert(
            alert_type="ARP_IP_MAC_MISMATCH",
            severity="CRITICAL",
            risk_score=95,
            source_mac="02:42:0a:0a:00:20",
            affected_ip="10.10.0.30",
            detail="ARP mismatch on gateway",
            action_taken="BLOCKED_BY_IPTABLES",
            timestamp="2026-12-04T01:00:00+00:00",
        )
        a2 = make_alert(
            alert_type="DNS_SPOOF",
            severity="HIGH",
            risk_score=85,
            source_mac="02:42:0a:0a:00:21",
            affected_ip="10.10.0.10",
            detail="DNS mismatch for lab.internal",
            action_taken="ALERT_ONLY",
            timestamp="2026-12-04T02:00:00+00:00",
        )
        self.storage.save_alert(a1)
        self.storage.save_alert(a2)

        self.assertEqual(self.storage.count_alerts(), 2)
        all_rows = self.storage.get_alerts()
        self.assertEqual(all_rows[0]["id"], a2["id"])

        filtered = self.storage.get_alerts(alert_type="DNS_SPOOF", severity="HIGH")
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["id"], a2["id"])

        exported_json = json.loads(self.storage.export_json(source_mac="02:42:0a:0a:00:20"))
        self.assertEqual(len(exported_json), 1)
        self.assertEqual(exported_json[0]["id"], a1["id"])

        exported_csv = self.storage.export_csv()
        rows = list(csv.DictReader(io.StringIO(exported_csv)))
        self.assertEqual(len(rows), 2)

        self.storage.set_config("mode", "IDS")
        self.assertEqual(self.storage.get_config("mode"), "IDS")


class TestIDPSApiAndEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "api_test.db"
        self.baseline_path = Path(__file__).resolve().parent / "baseline.json"
        self.engine = IDPSEngine(
            baseline_path=self.baseline_path,
            db_path=self.db_path,
            dry_run=True,
            persist_baseline=False,
            ml_artifacts_dir=Path(self.tmp.name) / "ml_artifacts",
        )
        self.app = create_app(engine=self.engine)
        self.client = TestClient(self.app)
        self.client.__enter__()

    def tearDown(self) -> None:
        self.client.__exit__(None, None, None)
        self.engine.storage.close()
        self.tmp.cleanup()

    def test_status_mode_and_dashboard_html(self) -> None:
        resp_html = self.client.get("/")
        self.assertEqual(resp_html.status_code, 200)
        self.assertIn("MitM Intrusion Detection", resp_html.text)

        status = self.client.get("/api/status").json()
        self.assertEqual(status["network_status"], "SAFE")
        self.assertEqual(status["mode"], "IPS")

        res_ids = self.client.post("/api/mode", json={"mode": "IDS"})
        self.assertEqual(res_ids.status_code, 200)
        self.assertEqual(res_ids.json()["mode"], "IDS")

        res_bad = self.client.post("/api/mode", json={"mode": "INVALID"})
        self.assertEqual(res_bad.status_code, 400)

    def test_mock_alert_ips_blocking_and_self_lockout_guard(self) -> None:
        # In IPS mode, mock alert for attacker MAC auto-blocks via dry-run FirewallManager
        r1 = self.client.post(
            "/api/debug/mock-alert",
            json={
                "type": "ARP_IP_MAC_MISMATCH",
                "severity": "CRITICAL",
                "source_mac": "02:42:0a:0a:00:20",
                "affected_ip": "10.10.0.30",
            },
        )
        self.assertEqual(r1.status_code, 201)
        alert = r1.json()
        self.assertEqual(alert["action_taken"], "BLOCKED_BY_IPTABLES")

        # Status should now be CRITICAL with 1 blocked MAC
        status = self.client.get("/api/status").json()
        self.assertEqual(status["network_status"], "CRITICAL")
        self.assertEqual(status["blocked_mac_count"], 1)

        # Protected gateway MAC must never be blocked (HTTP 403)
        r_prot = self.client.post(
            "/api/firewall/block",
            json={"mac": "02:42:0a:0a:00:30"},
        )
        self.assertEqual(r_prot.status_code, 403)

        # Invalid MAC format rejected (HTTP 400)
        r_bad = self.client.post(
            "/api/firewall/block",
            json={"mac": "bad-mac"},
        )
        self.assertEqual(r_bad.status_code, 400)

        # Unblock attacker MAC, then deleting again returns 404
        r_del = self.client.delete("/api/firewall/block/02:42:0a:0a:00:20")
        self.assertEqual(r_del.status_code, 200)
        r_del2 = self.client.delete("/api/firewall/block/02:42:0a:0a:00:20")
        self.assertEqual(r_del2.status_code, 404)

    def test_baseline_update_and_export_endpoints(self) -> None:
        baseline = self.client.get("/api/baseline").json()
        baseline["arp_rate_limit_per_sec"] = 25
        r_put = self.client.put("/api/baseline", json=baseline)
        self.assertEqual(r_put.status_code, 200)
        self.assertEqual(r_put.json()["arp_rate_limit_per_sec"], 25)

        self.client.post("/api/debug/mock-alert", json={"type": "DNS_SPOOF"})
        r_alerts = self.client.get("/api/alerts?type=DNS_SPOOF")
        self.assertEqual(r_alerts.status_code, 200)
        self.assertEqual(r_alerts.json()["count"], 1)

        r_json = self.client.get("/api/export?format=json")
        self.assertEqual(r_json.status_code, 200)
        self.assertEqual(len(json.loads(r_json.text)), 1)

        r_csv = self.client.get("/api/export?format=csv")
        self.assertEqual(r_csv.status_code, 200)
        self.assertIn("DNS_SPOOF", r_csv.text)

    def test_websocket_receives_initial_status_and_live_alert(self) -> None:
        with self.client.websocket_connect("/ws/alerts") as ws:
            initial = ws.receive_json()
            self.assertEqual(initial["event"], "status")
            self.assertEqual(initial["data"]["network_status"], "SAFE")
            initial_presence = ws.receive_json()
            self.assertEqual(initial_presence["event"], "presence")

            # Trigger alert via engine handle_alert (simulating sniffer thread broadcast)
            self.engine.create_mock_alert(alert_type="CERT_MISMATCH")

            events = [ws.receive_json(), ws.receive_json(), ws.receive_json()]
            event_names = {e["event"] for e in events}
            self.assertIn("alert", event_names)
            self.assertIn("status", event_names)

    def test_metrics_exclude_dashboard_port_and_track_tls(self) -> None:
        pkt_dash = (
            Ether(src="02:42:0a:0a:00:10", dst="02:42:0a:0a:00:30")
            / IP(src="10.10.0.1", dst="10.10.0.30")
            / TCP(sport=54321, dport=8000, flags="PA")
        )
        self.engine.process_packet(pkt_dash, now=100.0)
        status1 = self.engine.get_status(now=100.1)
        self.assertEqual(status1["total_packets"], 0)
        self.assertEqual(status1["packets_per_sec"]["tls"], 0)

        pkt_tls = (
            Ether(src="02:42:0a:0a:00:10", dst="02:42:0a:0a:00:30")
            / IP(src="10.10.0.10", dst="10.10.0.30")
            / TCP(sport=54322, dport=443, flags="PA")
        )
        self.engine.process_packet(pkt_tls, now=100.2)
        status2 = self.engine.get_status(now=100.3)
        self.assertEqual(status2["total_packets"], 1)
        self.assertEqual(status2["packets_per_sec"]["tls"], 1)

    def test_dedup_suppresses_duplicate_packet_alerts(self) -> None:
        spoof_arp = Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:10") / ARP(
            op=2,
            hwsrc="02:42:0a:0a:00:20",
            psrc="10.10.0.30",
            hwdst="02:42:0a:0a:00:10",
            pdst="10.10.0.10",
        )
        first = self.engine.process_packet(spoof_arp, now=200.0)
        second = self.engine.process_packet(spoof_arp, now=201.0)
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 0)
        self.assertEqual(self.engine.get_status(now=201.0)["suppressed_duplicates"], 1)

    def test_multistage_mitm_correlation(self) -> None:
        a1 = self.engine.create_mock_alert(
            alert_type="ARP_IP_MAC_MISMATCH",
            severity="HIGH",
            source_mac="02:42:0a:0a:00:20",
        )
        self.assertNotIn("CORRELATED MULTI-STAGE MitM", a1["detail"])

        a2 = self.engine.create_mock_alert(
            alert_type="DNS_SPOOF",
            severity="HIGH",
            source_mac="02:42:0a:0a:00:20",
        )
        self.assertEqual(a2["risk_score"], 100)
        self.assertEqual(a2["severity"], "CRITICAL")
        self.assertIn("CORRELATED MULTI-STAGE MitM", a2["detail"])

        status = self.engine.get_status()
        self.assertEqual(
            status["correlated_threats"],
            [{"mac": "02:42:0a:0a:00:20", "stages": ["L2_ARP", "L7_DNS"]}],
        )

    def test_resolve_alert_and_resolve_all_endpoints(self) -> None:
        r1 = self.client.post("/api/debug/mock-alert", json={"type": "ARP_IP_MAC_MISMATCH"})
        alert_id = r1.json()["id"]
        self.assertEqual(self.client.get("/api/status").json()["network_status"], "CRITICAL")

        r_res = self.client.post(f"/api/alerts/{alert_id}/resolve")
        self.assertEqual(r_res.status_code, 200)
        self.assertTrue(r_res.json()["resolved"])
        self.assertEqual(r_res.json()["status"]["network_status"], "SAFE")

        # Multiple active alerts cleared together by resolve-all
        self.client.post("/api/debug/mock-alert", json={"type": "DNS_SPOOF"})
        self.client.post("/api/debug/mock-alert", json={"type": "CERT_MISMATCH"})
        self.assertEqual(self.client.get("/api/status").json()["network_status"], "CRITICAL")

        r_all = self.client.post("/api/status/resolve-all")
        self.assertEqual(r_all.status_code, 200)
        self.assertEqual(r_all.json()["resolved_count"], 2)
        self.assertEqual(r_all.json()["status"]["network_status"], "SAFE")

    def test_lab_services_dns_response(self) -> None:
        query = bytes(DNS(id=0x4242, rd=1, qd=DNSQR(qname="lab.internal")))
        reply_bytes = build_dns_response(query, {"lab.internal": ["10.10.0.30"]})
        self.assertIsNotNone(reply_bytes)
        reply = DNS(reply_bytes)
        self.assertEqual(reply.qr, 1)
        self.assertEqual(reply.id, 0x4242)
        self.assertEqual(reply.an[0].rdata, "10.10.0.30")

    def test_attacker_tickets_and_group_chat_flow(self) -> None:
        # 1. Mock alert auto-opens a ticket for attacker MAC with initial SYSTEM message
        r_mock = self.client.post(
            "/api/debug/mock-alert",
            json={"type": "ARP_IP_MAC_MISMATCH", "source_mac": "02:42:0a:0a:00:20"},
        )
        self.assertEqual(r_mock.status_code, 201)

        tickets = self.client.get("/api/tickets").json()["tickets"]
        self.assertEqual(len(tickets), 1)
        auto_ticket = tickets[0]
        self.assertEqual(auto_ticket["attacker_mac"], "02:42:0a:0a:00:20")
        self.assertEqual(auto_ticket["status"], "CONTAINED")
        self.assertEqual(auto_ticket["alert_count"], 1)

        # 2. Manual ticket creation & validation
        r_bad = self.client.post(
            "/api/tickets",
            json={"attacker_mac": "invalid-mac", "title": "Bad"},
        )
        self.assertEqual(r_bad.status_code, 400)

        r_manual = self.client.post(
            "/api/tickets",
            json={
                "attacker_mac": "02:42:0a:0a:00:99",
                "title": "Suspect scanner MAC",
                "severity": "MEDIUM",
            },
        )
        self.assertEqual(r_manual.status_code, 201)
        manual_id = r_manual.json()["id"]

        # 3. Multiple members chat in the same ticket + live WebSocket broadcast
        with self.client.websocket_connect("/ws/alerts") as ws:
            initial = ws.receive_json()
            self.assertEqual(initial["event"], "status")

            r_m1 = self.client.post(
                f"/api/tickets/{auto_ticket['id']}/messages",
                json={
                    "sender_name": "Alice",
                    "sender_role": "ANALYST",
                    "message": "Confirmed rogue ARP reply targeting 10.10.0.30",
                },
            )
            self.assertEqual(r_m1.status_code, 201)

            seen_events = []
            for _ in range(3):
                ev = ws.receive_json()
                seen_events.append(ev)
                if ev["event"] == "ticket_message":
                    break
            msg_events = [e for e in seen_events if e["event"] == "ticket_message"]
            self.assertEqual(len(msg_events), 1)
            self.assertEqual(msg_events[0]["data"]["sender_name"], "Alice")

        r_m2 = self.client.post(
            f"/api/tickets/{auto_ticket['id']}/messages",
            json={
                "sender_name": "Bob",
                "sender_role": "NETOPS",
                "message": "Confirmed switch port quarantine in progress",
            },
        )
        self.assertEqual(r_m2.status_code, 201)

        # 4. Update ticket status & check SYSTEM audit entry + ordered message thread
        r_patch = self.client.patch(
            f"/api/tickets/{auto_ticket['id']}",
            json={"status": "INVESTIGATING", "actor_name": "Bob"},
        )
        self.assertEqual(r_patch.status_code, 200)
        self.assertEqual(r_patch.json()["status"], "INVESTIGATING")

        thread = self.client.get(f"/api/tickets/{auto_ticket['id']}/messages").json()
        self.assertEqual(thread["ticket"]["id"], auto_ticket["id"])
        senders = [(m["sender_name"], m["sender_role"]) for m in thread["messages"]]
        self.assertEqual(
            senders,
            [
                ("IDPS Engine", "SYSTEM"),
                ("Alice", "ANALYST"),
                ("Bob", "NETOPS"),
                ("IDPS Engine", "SYSTEM"),
            ],
        )
        self.assertIsNotNone(manual_id)

    def test_ticket_slash_commands_reports_presence_and_pcap(self) -> None:
        # 1. Mock alert generates PCAP evidence and opens ticket
        alert = self.client.post(
            "/api/debug/mock-alert",
            json={"type": "ARP_IP_MAC_MISMATCH", "source_mac": "02:42:0a:0a:00:20"},
        ).json()
        alert_id = alert["id"]
        ticket = self.client.get("/api/tickets").json()["tickets"][0]
        tid = ticket["id"]

        # PCAP downloads for both alert and ticket start with libpcap magic d4c3b2a1 (or a1b2c3d4)
        r_apcap = self.client.get(f"/api/alerts/{alert_id}/pcap")
        self.assertEqual(r_apcap.status_code, 200)
        self.assertIn(r_apcap.content[:4].hex(), ("d4c3b2a1", "a1b2c3d4"))

        r_tpcap = self.client.get(f"/api/tickets/{tid}/pcap")
        self.assertEqual(r_tpcap.status_code, 200)
        self.assertIn(r_tpcap.content[:4].hex(), ("d4c3b2a1", "a1b2c3d4"))

        # Linked alerts included on ticket messages endpoint
        thread0 = self.client.get(f"/api/tickets/{tid}/messages").json()
        self.assertEqual(len(thread0["alerts"]), 1)
        self.assertEqual(thread0["alerts"][0]["id"], alert_id)

        # 2. Chat slash commands: '/ unblock' (leading space), /block, /unlblock (typo), /status, /help
        self.client.post(
            f"/api/tickets/{tid}/messages",
            json={"sender_name": "Alice", "sender_role": "ANALYST", "message": "/ unblock"},
        )
        self.assertFalse(self.engine.firewall.is_blocked("02:42:0a:0a:00:20"))

        self.client.post(
            f"/api/tickets/{tid}/messages",
            json={"sender_name": "Alice", "sender_role": "ANALYST", "message": "/block rogue host"},
        )
        self.assertTrue(self.engine.firewall.is_blocked("02:42:0a:0a:00:20"))

        self.client.post(
            f"/api/tickets/{tid}/messages",
            json={"sender_name": "Alice", "sender_role": "ANALYST", "message": "/unlblock"},
        )
        msgs_after_typo = self.client.get(f"/api/tickets/{tid}/messages").json()["messages"]
        self.assertTrue(any("Did you mean '/unblock'?" in m["message"] for m in msgs_after_typo))

        # /unlock works as an alias for /unblock
        self.client.post(
            f"/api/tickets/{tid}/messages",
            json={"sender_name": "Alice", "sender_role": "ANALYST", "message": "/unlock"},
        )
        self.assertFalse(self.engine.firewall.is_blocked("02:42:0a:0a:00:20"))
        self.client.post(
            f"/api/tickets/{tid}/messages",
            json={"sender_name": "Alice", "sender_role": "ANALYST", "message": "/block re-lock"},
        )
        self.assertTrue(self.engine.firewall.is_blocked("02:42:0a:0a:00:20"))

        self.client.post(
            f"/api/tickets/{tid}/messages",
            json={"sender_name": "Bob", "sender_role": "NETOPS", "message": "/status investigating"},
        )
        self.client.post(
            f"/api/tickets/{tid}/messages",
            json={"sender_name": "Bob", "sender_role": "NETOPS", "message": "/help"},
        )

        # Protected MAC cannot be blocked via /block slash command
        prot_ticket = self.client.post(
            "/api/tickets",
            json={"attacker_mac": "02:42:0a:0a:00:30", "title": "Gateway check"},
        ).json()
        self.client.post(
            f"/api/tickets/{prot_ticket['id']}/messages",
            json={"sender_name": "Bob", "sender_role": "NETOPS", "message": "/block"},
        )
        self.assertFalse(self.engine.firewall.is_blocked("02:42:0a:0a:00:30"))
        prot_msgs = self.client.get(f"/api/tickets/{prot_ticket['id']}/messages").json()["messages"]
        self.assertTrue(any("DENIED by self-lockout" in m["message"] for m in prot_msgs))

        # 3. Markdown & JSON incident reports
        r_md = self.client.get(f"/api/tickets/{tid}/report?format=md")
        self.assertEqual(r_md.status_code, 200)
        self.assertIn(tid, r_md.text)
        self.assertIn("Linked Alerts", r_md.text)
        self.assertIn("SOC Group Chat Transcript", r_md.text)

        r_json = self.client.get(f"/api/tickets/{tid}/report?format=json")
        self.assertEqual(r_json.status_code, 200)
        report_data = r_json.json()
        self.assertEqual(report_data["ticket"]["status"], "INVESTIGATING")
        self.assertEqual(len(report_data["linked_alerts"]), 1)

        # 4. WebSocket presence identify flow
        with self.client.websocket_connect("/ws/alerts") as ws:
            ev1 = ws.receive_json()
            ev2 = ws.receive_json()
            self.assertEqual(ev1["event"], "status")
            self.assertEqual(ev2["event"], "presence")

            ws.send_json({"action": "identify", "name": "Alice", "role": "ANALYST"})
            ev3 = ws.receive_json()
            self.assertEqual(ev3["event"], "presence")
            names = [m["name"] for m in ev3["data"]["members"]]
            self.assertIn("Alice", names)

    def test_rbac_roles_audit_log_and_host_trust(self) -> None:
        rbac_app = create_app(engine=self.engine, enforce_rbac=True)
        with TestClient(rbac_app) as client:
            # 1. Unauthenticated mutating calls return 401
            self.assertEqual(client.post("/api/mode", json={"mode": "IDS"}).status_code, 401)
            self.assertEqual(
                client.post(
                    "/api/tickets",
                    json={"attacker_mac": "02:42:0a:0a:00:20", "title": "Test"},
                ).status_code,
                401,
            )

            # 2. Login as VIEWER -> read-only; 403 on tickets/chat/mode
            viewer_tok = client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "viewer123"},
            ).json()["token"]
            v_hdr = {"Authorization": f"Bearer {viewer_tok}"}
            self.assertEqual(client.get("/api/status", headers=v_hdr).status_code, 200)
            self.assertEqual(
                client.post(
                    "/api/tickets",
                    headers=v_hdr,
                    json={"attacker_mac": "02:42:0a:0a:00:20", "title": "Test"},
                ).status_code,
                403,
            )

            # 3. Login as ANALYST -> can open tickets & chat, 403 on ADMIN endpoints
            analyst_tok = client.post(
                "/api/auth/login",
                json={"username": "analyst", "password": "analyst123"},
            ).json()["token"]
            a_hdr = {"Authorization": f"Bearer {analyst_tok}"}
            r_tkt = client.post(
                "/api/tickets",
                headers=a_hdr,
                json={"attacker_mac": "02:42:0a:0a:00:20", "title": "Analyst ticket"},
            )
            self.assertEqual(r_tkt.status_code, 201)
            tid = r_tkt.json()["id"]
            self.assertEqual(
                client.post(
                    f"/api/tickets/{tid}/messages",
                    headers=a_hdr,
                    json={"sender_name": "analyst", "sender_role": "ANALYST", "message": "Investigating"},
                ).status_code,
                201,
            )
            # Firewall chat command & admin REST endpoints return 403 for ANALYST
            self.assertEqual(
                client.post(
                    f"/api/tickets/{tid}/messages",
                    headers=a_hdr,
                    json={"sender_name": "analyst", "sender_role": "ANALYST", "message": "/block"},
                ).status_code,
                403,
            )
            self.assertEqual(client.post("/api/mode", headers=a_hdr, json={"mode": "IDS"}).status_code, 403)

            # 4. Login as ADMIN -> can quarantine with TTL, trust host, and inspect audit log
            admin_tok = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "admin123"},
            ).json()["token"]
            ad_hdr = {"Authorization": f"Bearer {admin_tok}"}
            r_blk = client.post(
                "/api/firewall/block",
                headers=ad_hdr,
                json={"mac": "02:42:0a:0a:00:20", "reason": "Timed ban", "ttl_seconds": 60},
            )
            self.assertEqual(r_blk.status_code, 200)
            self.assertIsNotNone(r_blk.json()["blocked"][0]["expires_at"])

            # Observe a host packet then trust it via /api/hosts/trust
            pkt_host = (
                Ether(src="02:42:0a:0a:00:77", dst="02:42:0a:0a:00:30")
                / IP(src="10.10.0.77", dst="10.10.0.30")
                / TCP(sport=5555, dport=443, flags="S")
            )
            self.engine.process_packet(pkt_host, now=300.0)
            hosts = client.get("/api/hosts").json()["hosts"]
            self.assertTrue(any(h["ip"] == "10.10.0.77" and not h["trusted"] for h in hosts))

            r_trust = client.post(
                "/api/hosts/trust",
                headers=ad_hdr,
                json={"ip": "10.10.0.77", "mac": "02:42:0a:0a:00:77"},
            )
            self.assertEqual(r_trust.status_code, 200)
            self.assertTrue(
                any(h["ip"] == "10.10.0.77" and h["trusted"] for h in r_trust.json()["hosts"])
            )

            audit_actions = {row["action"] for row in client.get("/api/audit").json()["logs"]}
            self.assertIn("BLOCK_MAC", audit_actions)
            self.assertIn("TRUST_HOST", audit_actions)

            # Fuzzy firewall typo command (/unlblock) is blocked for ANALYST under RBAC
            r_fuzzy = client.post(
                f"/api/tickets/{tid}/messages",
                headers=a_hdr,
                json={"sender_name": "analyst", "sender_role": "ANALYST", "message": "/unlblock"},
            )
            self.assertEqual(r_fuzzy.status_code, 403)

    def test_persistent_auth_quarantine_disk_pcap_packet_inspector_and_webhooks(self) -> None:
        from auth import RBACManager
        from firewall import FirewallManager
        from notifier import WebhookNotifier
        from pcap_store import PcapEvidenceStore

        # 1. Persistent RBAC secret & user management across RBACManager reload
        rbac1 = RBACManager(enforce=True, storage=self.engine.storage, strict_reads=True)
        tok = rbac1.authenticate("admin", "admin123")["token"]
        rbac2 = RBACManager(enforce=True, storage=self.engine.storage, strict_reads=True)
        self.assertIsNotNone(rbac2.verify_token(tok))
        rbac2.change_password("viewer", "newpass99")
        self.assertIsNotNone(rbac2.authenticate("viewer", "newpass99"))

        # 2. Persistent quarantine TTL across FirewallManager reload
        fw1 = FirewallManager(dry_run=True, storage=self.engine.storage)
        fw1.block_mac("02:42:0a:0a:00:55", reason="Persisted test", ttl_seconds=300)
        fw2 = FirewallManager(dry_run=True, storage=self.engine.storage)
        self.assertTrue(fw2.is_blocked("02:42:0a:0a:00:55"))
        self.assertEqual(fw2.get_blocked_macs()[0]["reason"], "Persisted test")

        # 3. Disk-backed PCAP store + Packet Inspector JSON + strict_reads gating
        pcap_dir = Path(self.tmp.name) / "pcaps"
        self.engine.pcap_store = PcapEvidenceStore(storage_dir=pcap_dir)
        strict_app = create_app(engine=self.engine, enforce_rbac=True, strict_reads=True)
        with TestClient(strict_app) as client:
            self.assertEqual(client.get("/api/audit").status_code, 401)
            admin_tok = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "admin123"},
            ).json()["token"]
            hdr = {"Authorization": f"Bearer {admin_tok}"}

            # Mock DHCP Rogue triggers alert + persisted PCAP on disk
            alert = client.post(
                "/api/debug/mock-alert",
                headers=hdr,
                json={"type": "DHCP_ROGUE_SERVER"},
            ).json()
            aid = alert["id"]
            self.assertTrue((pcap_dir / f"alert_{aid}.pcap").is_file())

            # Clear memory cache and verify PCAP + packet inspection reload from disk
            self.engine.pcap_store._by_alert.clear()
            r_pkt = client.get(f"/api/alerts/{aid}/packet", headers=hdr)
            self.assertEqual(r_pkt.status_code, 200)
            pkt_json = r_pkt.json()
            self.assertGreaterEqual(len(pkt_json["layers"]), 3)
            self.assertTrue(pkt_json["hexdump"])
            self.assertEqual(client.get(f"/api/alerts/{aid}/pcap?token={admin_tok}").status_code, 200)

            # 4. Notifications REST & payload formatting
            r_cfg = client.put(
                "/api/notifications",
                headers=hdr,
                json={
                    "enabled": True,
                    "webhook_url": "https://discord.com/api/webhooks/123/abc",
                    "min_severity": "HIGH",
                    "notify_correlated_only": False,
                },
            )
            self.assertEqual(r_cfg.status_code, 200)
            self.assertTrue(client.get("/api/notifications", headers=hdr).json()["enabled"])
            discord_payload = WebhookNotifier.format_payload(
                alert, "https://discord.com/api/webhooks/123/abc"
            )
            self.assertIn("embeds", discord_payload)

    def test_admin_message_groups_and_member_permissions(self) -> None:
        rbac_app = create_app(engine=self.engine, enforce_rbac=True)
        with TestClient(rbac_app) as client:
            admin_tok = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "admin123"},
            ).json()["token"]
            ad_hdr = {"Authorization": f"Bearer {admin_tok}"}

            # 1. Seeded groups exist
            groups = client.get("/api/groups").json()["groups"]
            self.assertGreaterEqual(len(groups), 2)

            # 2. Create a new team member and verify permission controls
            r_user = client.post(
                "/api/auth/users",
                headers=ad_hdr,
                json={"username": "soc_bob", "password": "bobpassword", "role": "ANALYST"},
            )
            self.assertEqual(r_user.status_code, 200)
            self.assertFalse(r_user.json()["permissions"]["can_firewall_commands"])

            bob_tok = client.post(
                "/api/auth/login",
                json={"username": "soc_bob", "password": "bobpassword"},
            ).json()["token"]
            bob_hdr = {"Authorization": f"Bearer {bob_tok}"}

            tkt = client.post(
                "/api/tickets",
                headers=bob_hdr,
                json={"attacker_mac": "02:42:0a:0a:00:20", "title": "Group Perm Test"},
            ).json()

            # Without firewall permission, /block fails 403; after granting live permission, succeeds!
            self.assertEqual(
                client.post(
                    f"/api/tickets/{tkt['id']}/messages",
                    headers=bob_hdr,
                    json={"sender_name": "soc_bob", "sender_role": "ANALYST", "message": "/block"},
                ).status_code,
                403,
            )
            r_grant = client.patch(
                "/api/auth/users/soc_bob",
                headers=ad_hdr,
                json={"permissions": {"can_firewall_commands": True}},
            )
            self.assertEqual(r_grant.status_code, 200)
            self.assertTrue(r_grant.json()["permissions"]["can_firewall_commands"])
            self.assertEqual(
                client.post(
                    f"/api/tickets/{tkt['id']}/messages",
                    headers=bob_hdr,
                    json={"sender_name": "soc_bob", "sender_role": "ANALYST", "message": "/block"},
                ).status_code,
                201,
            )

            # Muting soc_bob immediately blocks ticket and group chat posting
            client.patch(
                "/api/auth/users/soc_bob",
                headers=ad_hdr,
                json={"permissions": {"is_muted": True}},
            )
            self.assertEqual(
                client.post(
                    f"/api/tickets/{tkt['id']}/messages",
                    headers=bob_hdr,
                    json={"sender_name": "soc_bob", "sender_role": "ANALYST", "message": "hello?"},
                ).status_code,
                403,
            )
            # Unmute soc_bob
            client.patch(
                "/api/auth/users/soc_bob",
                headers=ad_hdr,
                json={"permissions": {"is_muted": False}},
            )

            # 3. Create custom message group, lock it, test moderator override & clear messages
            grp = client.post(
                "/api/groups",
                headers=ad_hdr,
                json={
                    "name": "Red Escalation",
                    "description": "High priority triage",
                    "allowed_roles": ["ADMIN", "ANALYST"],
                    "is_locked": True,
                },
            ).json()
            gid = grp["id"]

            # Locked group rejects normal ANALYST until granted is_moderator=True
            self.assertEqual(
                client.post(
                    f"/api/groups/{gid}/messages",
                    headers=bob_hdr,
                    json={"sender_name": "soc_bob", "sender_role": "ANALYST", "message": "Locked check"},
                ).status_code,
                403,
            )
            client.put(
                f"/api/groups/{gid}/members/soc_bob",
                headers=ad_hdr,
                json={"can_post": True, "is_moderator": True},
            )
            self.assertEqual(
                client.post(
                    f"/api/groups/{gid}/messages",
                    headers=bob_hdr,
                    json={"sender_name": "soc_bob", "sender_role": "ANALYST", "message": "Moderator check"},
                ).status_code,
                201,
            )
            self.assertEqual(len(client.get(f"/api/groups/{gid}/messages").json()["messages"]), 1)

            # Clear group messages + moderate ticket messages
            self.assertEqual(client.delete(f"/api/groups/{gid}/messages", headers=ad_hdr).status_code, 200)
            self.assertEqual(len(client.get(f"/api/groups/{gid}/messages").json()["messages"]), 0)
            self.assertEqual(client.delete(f"/api/tickets/{tkt['id']}/messages", headers=ad_hdr).status_code, 200)
            self.assertEqual(client.delete(f"/api/tickets/{tkt['id']}", headers=ad_hdr).status_code, 200)

            # Guard against self-delete and removing last ADMIN
            self.assertEqual(client.delete("/api/auth/users/admin", headers=ad_hdr).status_code, 400)
            self.assertEqual(
                client.patch("/api/auth/users/admin", headers=ad_hdr, json={"role": "VIEWER"}).status_code,
                400,
            )
            self.assertEqual(client.delete("/api/auth/users/soc_bob", headers=ad_hdr).status_code, 200)

    def test_profile_settings_for_every_role(self) -> None:
        from auth import RBACManager

        app = create_app(engine=self.engine, enforce_rbac=True, strict_reads=False)
        with TestClient(app) as client:
            # Unauthenticated profile update is rejected
            r_unauth = client.patch(
                "/api/auth/profile",
                json={"display_name": "Anon"},
            )
            self.assertEqual(r_unauth.status_code, 401)

            # Every role (ADMIN, ANALYST, VIEWER) can update and fetch their own profile
            for uname, pw, desired in (
                ("admin", "admin123", {"display_name": "Chief Admin", "title": "SOC Lead", "avatar_color": "indigo"}),
                ("analyst", "analyst123", {"display_name": "On-Call L2", "title": "Tier 2 Analyst", "avatar_color": "emerald"}),
                ("viewer", "viewer123", {"display_name": "Audit Observer", "chat_role": "VIEWER", "title": "Security Auditor", "email": "viewer@soc.local", "bio": "Read-only observer", "avatar_color": "rose"}),
            ):
                tok = client.post(
                    "/api/auth/login",
                    json={"username": uname, "password": pw},
                ).json()["token"]
                hdr = {"Authorization": f"Bearer {tok}"}

                r_patch = client.patch("/api/auth/profile", headers=hdr, json=desired)
                self.assertEqual(r_patch.status_code, 200)
                body = r_patch.json()
                self.assertEqual(body["username"], uname)
                self.assertEqual(body["profile"]["display_name"], desired["display_name"])
                self.assertEqual(body["profile"]["avatar_color"], desired["avatar_color"])

                r_me = client.get("/api/auth/me", headers=hdr)
                self.assertEqual(r_me.status_code, 200)
                self.assertEqual(r_me.json()["user"]["profile"]["display_name"], desired["display_name"])
                self.assertEqual(r_me.json()["user"]["profile"]["title"], desired["title"])

            # Verify password change preserves profile and persists across RBACManager reload
            viewer_tok = client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "viewer123"},
            ).json()["token"]
            r_pw = client.post(
                "/api/auth/change-password",
                headers={"Authorization": f"Bearer {viewer_tok}"},
                json={"current_password": "viewer123", "new_password": "viewer456"},
            )
            self.assertEqual(r_pw.status_code, 200)

        reloaded_rbac = RBACManager(enforce=True, storage=self.engine.storage)
        reloaded_viewer = reloaded_rbac.authenticate("viewer", "viewer456")
        self.assertIsNotNone(reloaded_viewer)
        self.assertEqual(reloaded_viewer["profile"]["display_name"], "Audit Observer")
        self.assertEqual(reloaded_viewer["profile"]["email"], "viewer@soc.local")
        self.assertEqual(reloaded_viewer["profile"]["avatar_color"], "rose")

    def test_ticket_management_metadata_bulk_and_assignees(self) -> None:
        app = create_app(engine=self.engine, enforce_rbac=True, strict_reads=True)
        with TestClient(app) as client:
            ad_tok = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "admin123"},
            ).json()["token"]
            an_tok = client.post(
                "/api/auth/login",
                json={"username": "analyst", "password": "analyst123"},
            ).json()["token"]
            vw_tok = client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "viewer123"},
            ).json()["token"]

            ad_hdr = {"Authorization": f"Bearer {ad_tok}"}
            an_hdr = {"Authorization": f"Bearer {an_tok}"}
            vw_hdr = {"Authorization": f"Bearer {vw_tok}"}

            # Assignees list accessible to VIEWER & ANALYST while /api/auth/users remains ADMIN-only
            self.assertEqual(client.get("/api/auth/assignees", headers=vw_hdr).status_code, 200)
            r_assignees = client.get("/api/auth/assignees", headers=an_hdr)
            self.assertEqual(r_assignees.status_code, 200)
            usernames = {a["username"] for a in r_assignees.json()["assignees"]}
            self.assertTrue({"admin", "analyst", "viewer"}.issubset(usernames))
            self.assertEqual(client.get("/api/auth/users", headers=an_hdr).status_code, 403)

            # Create ticket with rich metadata
            r_create = client.post(
                "/api/tickets",
                headers=an_hdr,
                json={
                    "attacker_mac": "02:42:0a:0a:00:88",
                    "title": "Suspect ARP MitM",
                    "severity": "HIGH",
                    "priority": "P1",
                    "assignee": "analyst",
                    "notes": "Initial triage note",
                    "tags": ["arp-spoof", "urgent"],
                },
            )
            self.assertEqual(r_create.status_code, 201)
            tkt = r_create.json()
            tid = tkt["id"]
            self.assertEqual(tkt["priority"], "P1")
            self.assertEqual(tkt["assignee"], "analyst")
            self.assertEqual(tkt["notes"], "Initial triage note")
            self.assertEqual(tkt["tags"], ["arp-spoof", "urgent"])

            # Filter by priority & assignee
            filtered = client.get("/api/tickets?priority=P1&assignee=analyst", headers=vw_hdr).json()["tickets"]
            self.assertEqual(len(filtered), 1)
            self.assertEqual(filtered[0]["id"], tid)

            # Update metadata via PATCH
            r_patch = client.patch(
                f"/api/tickets/{tid}",
                headers=an_hdr,
                json={
                    "title": "Confirmed ARP Spoof",
                    "status": "INVESTIGATING",
                    "severity": "CRITICAL",
                    "priority": "P1",
                    "assignee": "admin",
                    "notes": "Escalated to lead",
                    "tags": ["arp-spoof", "escalated"],
                },
            )
            self.assertEqual(r_patch.status_code, 200)
            patched = r_patch.json()
            self.assertEqual(patched["title"], "Confirmed ARP Spoof")
            self.assertEqual(patched["status"], "INVESTIGATING")
            self.assertEqual(patched["assignee"], "admin")
            self.assertEqual(patched["tags"], ["arp-spoof", "escalated"])

            # Verify SYSTEM chat audit trail & Markdown report metadata
            msgs = client.get(f"/api/tickets/{tid}/messages", headers=vw_hdr).json()["messages"]
            self.assertTrue(any("updated ticket:" in m["message"] for m in msgs))
            md_report = client.get(f"/api/tickets/{tid}/report?format=md", headers=vw_hdr).text
            self.assertIn("**Priority:** `P1`", md_report)
            self.assertIn("**Assignee:** `admin`", md_report)
            self.assertIn("**Triage Notes:** Escalated to lead", md_report)

            # VIEWER blocked on PATCH and bulk
            self.assertEqual(
                client.patch(f"/api/tickets/{tid}", headers=vw_hdr, json={"status": "CLOSED"}).status_code,
                403,
            )
            self.assertEqual(
                client.post("/api/tickets/bulk", headers=vw_hdr, json={"ticket_ids": [tid], "status": "CLOSED"}).status_code,
                403,
            )

            # Bulk update by ANALYST; bulk delete forbidden for ANALYST, allowed for ADMIN
            r_bulk = client.post(
                "/api/tickets/bulk",
                headers=an_hdr,
                json={"ticket_ids": [tid], "status": "CONTAINED", "priority": "P2"},
            )
            self.assertEqual(r_bulk.status_code, 200)
            self.assertEqual(r_bulk.json()["updated"][0]["status"], "CONTAINED")
            self.assertEqual(r_bulk.json()["updated"][0]["priority"], "P2")

            self.assertEqual(
                client.post("/api/tickets/bulk", headers=an_hdr, json={"ticket_ids": [tid], "delete": True}).status_code,
                403,
            )
            r_bulk_del = client.post(
                "/api/tickets/bulk",
                headers=ad_hdr,
                json={"ticket_ids": [tid], "delete": True},
            )
            self.assertEqual(r_bulk_del.status_code, 200)
            self.assertEqual(r_bulk_del.json()["deleted_ids"], [tid])

    def test_profile_avatar_upload_presets_and_validation(self) -> None:
        from auth import MAX_AVATAR_DATA_LEN, RBACManager

        app = create_app(engine=self.engine, enforce_rbac=True, strict_reads=True)
        tiny_png = (
            "data:image/png;base64,"
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        )
        with TestClient(app) as client:
            an_tok = client.post(
                "/api/auth/login",
                json={"username": "analyst", "password": "analyst123"},
            ).json()["token"]
            an_hdr = {"Authorization": f"Bearer {an_tok}"}

            # Preset avatar works and appears in /api/auth/me & /api/auth/assignees
            r_preset = client.patch(
                "/api/auth/profile",
                headers=an_hdr,
                json={"avatar_url": "preset:shield", "avatar_color": "indigo"},
            )
            self.assertEqual(r_preset.status_code, 200)
            self.assertEqual(r_preset.json()["profile"]["avatar_url"], "preset:shield")

            # Uploaded PNG data URI works
            r_png = client.patch(
                "/api/auth/profile",
                headers=an_hdr,
                json={"avatar_url": tiny_png},
            )
            self.assertEqual(r_png.status_code, 200)
            self.assertEqual(r_png.json()["profile"]["avatar_url"], tiny_png)

            r_me = client.get("/api/auth/me", headers=an_hdr)
            self.assertEqual(r_me.status_code, 200)
            self.assertEqual(r_me.json()["user"]["profile"]["avatar_url"], tiny_png)

            assignees = client.get("/api/auth/assignees", headers=an_hdr).json()["assignees"]
            analyst_entry = next(a for a in assignees if a["username"] == "analyst")
            self.assertEqual(analyst_entry["avatar_url"], tiny_png)
            self.assertEqual(analyst_entry["avatar_color"], "indigo")

            # Unsafe or invalid avatar formats rejected with 400
            for bad_avatar in (
                "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
                "javascript:alert(1)",
                "https://evil.example/avatar.png",
                "preset:unknown",
                "data:image/png;base64," + ("A" * (MAX_AVATAR_DATA_LEN + 50)),
            ):
                r_bad = client.patch(
                    "/api/auth/profile",
                    headers=an_hdr,
                    json={"avatar_url": bad_avatar},
                )
                self.assertEqual(r_bad.status_code, 400)

            # Password change preserves custom avatar across reload, and clear resets to ""
            r_pw = client.post(
                "/api/auth/change-password",
                headers=an_hdr,
                json={"current_password": "analyst123", "new_password": "analyst999"},
            )
            self.assertEqual(r_pw.status_code, 200)

        reloaded = RBACManager(enforce=True, storage=self.engine.storage)
        reloaded_analyst = reloaded.authenticate("analyst", "analyst999")
        self.assertIsNotNone(reloaded_analyst)
        self.assertEqual(reloaded_analyst["profile"]["avatar_url"], tiny_png)

        with TestClient(create_app(engine=self.engine, enforce_rbac=True)) as client2:
            tok2 = client2.post(
                "/api/auth/login",
                json={"username": "analyst", "password": "analyst999"},
            ).json()["token"]
            r_clear = client2.patch(
                "/api/auth/profile",
                headers={"Authorization": f"Bearer {tok2}"},
                json={"avatar_url": ""},
            )
            self.assertEqual(r_clear.status_code, 200)
            self.assertEqual(r_clear.json()["profile"]["avatar_url"], "")

    def test_storage_sql_compat_and_migration_helper(self) -> None:
        from auth import RBACManager
        from migrate_sqlite_to_pg import migrate_database
        from storage import AlertStorage

        self.assertEqual(self.engine.storage.backend, "sqlite")
        self.assertEqual(self.engine.get_status()["database_backend"], "sqlite")
        self.engine.storage._is_pg = True
        try:
            self.assertEqual(
                self.engine.storage._sql("SELECT * FROM alerts WHERE id = ? AND type = ?"),
                "SELECT * FROM alerts WHERE id = %s AND type = %s",
            )
        finally:
            self.engine.storage._is_pg = False

        # Populate source database with alerts, users, profiles, tickets, groups, audit, config
        rbac = RBACManager(enforce=True, storage=self.engine.storage)
        rbac.update_user_profile("analyst", {"display_name": "PG Ready Analyst", "avatar_url": "preset:shield"})
        alert = self.engine.create_mock_alert(
            alert_type="ARP_IP_MAC_MISMATCH",
            severity="HIGH",
            source_mac="02:42:0a:0a:00:20",
        )
        # Case-insensitive search works consistently
        self.assertEqual(len(self.engine.storage.get_alerts(search="spoof")), 1)
        self.assertEqual(len(self.engine.storage.get_alerts(search="SPOOF")), 1)

        tkt = self.engine.create_ticket(
            attacker_mac="02:42:0a:0a:00:44",
            title="Migration Ticket",
            severity="CRITICAL",
            assignee="analyst",
            priority="P1",
            notes="Carry to PostgreSQL",
            tags=["arp", "db"],
        )
        self.engine.post_ticket_message(tkt["id"], "analyst", "ANALYST", "Ready to migrate")
        grp = self.engine.create_group("Migration Room", allowed_roles=["ADMIN", "ANALYST"])
        self.engine.post_group_message(grp["id"], "analyst", "ANALYST", "Group hello")

        # Run migrate_database twice into a fresh AlertStorage target to confirm idempotency
        dst_path = Path(self.tmp.name) / "migrated_target.db"
        dst = AlertStorage(db_path=dst_path)
        try:
            first_summary = migrate_database(self.engine.storage.db_path, dst)
            second_summary = migrate_database(self.engine.storage.db_path, dst)
            self.assertEqual(first_summary["users"], second_summary["users"])
            self.assertEqual(first_summary["tickets"], second_summary["tickets"])
            self.assertEqual(first_summary["ticket_messages"], second_summary["ticket_messages"])

            migrated_user = dst.get_user("analyst")
            self.assertIsNotNone(migrated_user)
            self.assertIn("PG Ready Analyst", migrated_user["profile_json"])
            migrated_tkt = dst.get_ticket(tkt["id"])
            self.assertIsNotNone(migrated_tkt)
            self.assertEqual(migrated_tkt["priority"], "P1")
            self.assertEqual(migrated_tkt["tags"], ["arp", "db"])
            self.assertEqual(len(dst.get_ticket_messages(tkt["id"])), len(self.engine.storage.get_ticket_messages(tkt["id"])))
            self.assertEqual(dst.get_alerts(source_mac=alert["source_mac"])[0]["id"], alert["id"])
        finally:
            dst.close()

    def test_backend_recheck_chat_roles_strict_reads_and_export_limit(self) -> None:
        # 1. Seed 4 alerts to test export ?limit=
        for idx in range(4):
            self.engine.create_mock_alert(
                alert_type="DNS_SPOOF",
                severity="HIGH",
                source_mac=f"02:42:0a:0a:00:{10 + idx:02x}",
                detail=f"Export limit test {idx}",
            )

        app = create_app(engine=self.engine, enforce_rbac=True, strict_reads=True)
        with TestClient(app) as client:
            ad_tok = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "admin123"},
            ).json()["token"]
            vw_tok = client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "viewer123"},
            ).json()["token"]

            ad_hdr = {"Authorization": f"Bearer {ad_tok}"}
            vw_hdr = {"Authorization": f"Bearer {vw_tok}"}

            tkt = client.post(
                "/api/tickets",
                headers=ad_hdr,
                json={"attacker_mac": "02:42:0a:0a:00:55", "title": "Role Chat Check"},
            ).json()
            tid = tkt["id"]

            # Chat accepts ADMIN & VIEWER sender roles alongside ANALYST/LEAD/MEMBER
            r_adm_msg = client.post(
                f"/api/tickets/{tid}/messages",
                headers=ad_hdr,
                json={"sender_name": "admin", "sender_role": "ADMIN", "message": "Admin message"},
            )
            self.assertEqual(r_adm_msg.status_code, 201)

            # Temporarily allow VIEWER to post and verify VIEWER role works cleanly too
            client.patch(
                "/api/auth/users/viewer",
                headers=ad_hdr,
                json={"permissions": {"can_send_messages": True}},
            )
            r_vw_msg = client.post(
                f"/api/tickets/{tid}/messages",
                headers=vw_hdr,
                json={"sender_name": "viewer", "sender_role": "VIEWER", "message": "Viewer message"},
            )
            self.assertEqual(r_vw_msg.status_code, 201)

            # Export respects limit query parameter
            r_exp_json = client.get("/api/export?format=json&limit=2", headers=vw_hdr)
            self.assertEqual(r_exp_json.status_code, 200)
            self.assertEqual(len(r_exp_json.json()), 2)

            r_exp_csv = client.get("/api/export?format=csv&limit=2", headers=vw_hdr)
            self.assertEqual(r_exp_csv.status_code, 200)
            csv_lines = [ln for ln in r_exp_csv.text.strip().splitlines() if ln.strip()]
            self.assertEqual(len(csv_lines), 3)

            # Strict reads reject unauthenticated reads (401) and allow authenticated VIEWER (200)
            for path in (
                "/api/alerts",
                "/api/tickets",
                f"/api/tickets/{tid}/messages",
                "/api/hosts",
                "/api/firewall/blocked",
            ):
                self.assertEqual(client.get(path).status_code, 401, msg=f"Expected 401 on {path}")
                self.assertEqual(
                    client.get(path, headers=vw_hdr).status_code,
                    200,
                    msg=f"Expected 200 with token on {path}",
                )

    def test_pcap_replay_endpoint_and_cli(self) -> None:
        import base64
        from scapy.layers.dns import DNSRR
        from scapy.layers.inet import UDP
        from scapy.utils import PcapWriter
        import replay_pcap
        from engine import MAX_PCAP_REPLAY_BYTES

        trusted_arp = (
            Ether(src="02:42:0a:0a:00:10", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc="02:42:0a:0a:00:10", psrc="10.10.0.10", pdst="10.10.0.30")
        )
        mismatched_arp = (
            Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:10")
            / ARP(op=2, hwsrc="02:42:0a:0a:00:20", psrc="10.10.0.30", hwdst="02:42:0a:0a:00:10", pdst="10.10.0.10")
        )
        mismatched_dns = (
            Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:10")
            / IP(src="10.10.0.30", dst="10.10.0.10")
            / UDP(sport=53, dport=53535)
            / DNS(
                id=0x4242,
                qr=1,
                qd=DNSQR(qname="lab.internal"),
                an=DNSRR(rrname="lab.internal", type="A", rdata="10.10.0.20"),
            )
        )

        buf = io.BytesIO()
        writer = PcapWriter(buf, sync=True)
        try:
            for pkt in (trusted_arp, mismatched_arp, mismatched_dns):
                writer.write(pkt)
            writer.flush()
            pcap_bytes = buf.getvalue()
        finally:
            writer.close()

        pcap_b64 = base64.b64encode(pcap_bytes).decode("ascii")
        app = create_app(engine=self.engine, enforce_rbac=True, strict_reads=True)

        with TestClient(app) as client:
            ad_tok = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "admin123"},
            ).json()["token"]
            an_tok = client.post(
                "/api/auth/login",
                json={"username": "analyst", "password": "analyst123"},
            ).json()["token"]
            vw_tok = client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "viewer123"},
            ).json()["token"]

            ad_hdr = {"Authorization": f"Bearer {ad_tok}"}
            an_hdr = {"Authorization": f"Bearer {an_tok}"}
            vw_hdr = {"Authorization": f"Bearer {vw_tok}"}

            # RBAC checks
            self.assertEqual(
                client.post(
                    "/api/pcap/replay",
                    json={"filename": "demo.pcap", "pcap_base64": pcap_b64},
                ).status_code,
                401,
            )
            self.assertEqual(
                client.post(
                    "/api/pcap/replay",
                    headers=vw_hdr,
                    json={"filename": "demo.pcap", "pcap_base64": pcap_b64},
                ).status_code,
                403,
            )

            # Error handling checks
            self.assertEqual(
                client.post(
                    "/api/pcap/replay",
                    headers=an_hdr,
                    json={"filename": "bad.pcap", "pcap_base64": "not-valid-base64!!!"},
                ).status_code,
                400,
            )
            self.assertEqual(
                client.post(
                    "/api/pcap/replay",
                    headers=an_hdr,
                    json={
                        "filename": "corrupt.pcap",
                        "pcap_base64": base64.b64encode(b"NOT_A_PCAP_FILE").decode("ascii"),
                    },
                ).status_code,
                400,
            )
            oversize_b64 = base64.b64encode(b"A" * (MAX_PCAP_REPLAY_BYTES + 1)).decode("ascii")
            self.assertEqual(
                client.post(
                    "/api/pcap/replay",
                    headers=an_hdr,
                    json={"filename": "huge.pcap", "pcap_base64": oversize_b64},
                ).status_code,
                413,
            )

            # Successful replay by ANALYST triggers real detectors, PCAP evidence & audit log
            resp = client.post(
                "/api/pcap/replay",
                headers=ad_hdr,
                json={"filename": "demo_capture.pcap", "pcap_base64": pcap_b64},
            )
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertEqual(body["filename"], "demo_capture.pcap")
            self.assertEqual(body["packets_total"], 3)
            self.assertEqual(body["packets_processed"], 3)
            self.assertFalse(body["truncated"])
            self.assertGreaterEqual(body["alerts_triggered"], 2)
            self.assertIn("ARP_IP_MAC_MISMATCH", body["alert_types"])
            self.assertIn("DNS_SPOOF", body["alert_types"])

            first_alert_id = body["alerts"][0]["id"]
            r_pcap = client.get(f"/api/alerts/{first_alert_id}/pcap", headers=vw_hdr)
            self.assertEqual(r_pcap.status_code, 200)
            self.assertGreater(len(r_pcap.content), 0)

            r_audit = client.get("/api/audit", headers=vw_hdr)
            self.assertEqual(r_audit.status_code, 200)
            self.assertTrue(
                any(
                    row.get("action") == "PCAP_REPLAY" and row.get("target") == "demo_capture.pcap"
                    for row in r_audit.json()["logs"]
                )
            )

        # CLI --offline verification
        tmp_pcap = Path(self.tmp.name) / "cli_demo.pcap"
        tmp_pcap.write_bytes(pcap_bytes)
        rc = replay_pcap.main(["--offline", "--json", str(tmp_pcap)])
        self.assertEqual(rc, 0)

    def test_pcap_streaming_upload_and_background_job(self) -> None:
        import tempfile
        import time
        from scapy.layers.dns import DNSRR
        from scapy.layers.inet import UDP
        from scapy.utils import PcapWriter
        import engine as engine_mod

        trusted_arp = (
            Ether(src="02:42:0a:0a:00:10", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc="02:42:0a:0a:00:10", psrc="10.10.0.10", pdst="10.10.0.30")
        )
        mismatched_arp = (
            Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:10")
            / ARP(op=2, hwsrc="02:42:0a:0a:00:20", psrc="10.10.0.30", hwdst="02:42:0a:0a:00:10", pdst="10.10.0.10")
        )
        mismatched_dns = (
            Ether(src="02:42:0a:0a:00:20", dst="02:42:0a:0a:00:10")
            / IP(src="10.10.0.30", dst="10.10.0.10")
            / UDP(sport=53, dport=53535)
            / DNS(
                id=0x4242,
                qr=1,
                qd=DNSQR(qname="lab.internal"),
                an=DNSRR(rrname="lab.internal", type="A", rdata="10.10.0.20"),
            )
        )

        buf = io.BytesIO()
        writer = PcapWriter(buf, sync=True)
        try:
            for pkt in (trusted_arp, mismatched_arp, mismatched_dns):
                writer.write(pkt)
            writer.flush()
            pcap_bytes = buf.getvalue()
        finally:
            writer.close()

        slow_buf = io.BytesIO()
        slow_writer = PcapWriter(slow_buf, sync=True)
        try:
            for _ in range(10):
                slow_writer.write(trusted_arp)
            slow_writer.flush()
            slow_pcap_bytes = slow_buf.getvalue()
        finally:
            slow_writer.close()

        before_tmp_count = len(list(Path(tempfile.gettempdir()).glob("idps_upload_*.pcap")))
        app = create_app(engine=self.engine, enforce_rbac=True, strict_reads=True)

        with TestClient(app) as client:
            an_tok = client.post(
                "/api/auth/login",
                json={"username": "analyst", "password": "analyst123"},
            ).json()["token"]
            vw_tok = client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "viewer123"},
            ).json()["token"]

            an_hdr = {"Authorization": f"Bearer {an_tok}"}
            vw_hdr = {"Authorization": f"Bearer {vw_tok}"}
            bin_hdr = {**an_hdr, "Content-Type": "application/octet-stream"}

            # RBAC checks
            self.assertEqual(
                client.post("/api/pcap/replay/upload?filename=demo.pcap", content=pcap_bytes).status_code,
                401,
            )
            self.assertEqual(
                client.post(
                    "/api/pcap/replay/upload?filename=demo.pcap",
                    headers={**vw_hdr, "Content-Type": "application/octet-stream"},
                    content=pcap_bytes,
                ).status_code,
                403,
            )

            # Empty and invalid magic byte checks
            self.assertEqual(
                client.post(
                    "/api/pcap/replay/upload?filename=empty.pcap",
                    headers=bin_hdr,
                    content=b"",
                ).status_code,
                400,
            )
            self.assertEqual(
                client.post(
                    "/api/pcap/replay/upload?filename=bad.pcap",
                    headers=bin_hdr,
                    content=b"NOT_A_VALID_PCAP",
                ).status_code,
                400,
            )

            # Size limit enforcement (413)
            orig_max_bytes = engine_mod.MAX_PCAP_UPLOAD_BYTES
            try:
                engine_mod.MAX_PCAP_UPLOAD_BYTES = 100
                self.assertEqual(
                    client.post(
                        "/api/pcap/replay/upload?filename=huge.pcap",
                        headers=bin_hdr,
                        content=pcap_bytes,
                    ).status_code,
                    413,
                )
            finally:
                engine_mod.MAX_PCAP_UPLOAD_BYTES = orig_max_bytes

            # Streaming binary upload -> 202 + background job polling
            resp = client.post(
                "/api/pcap/replay/upload?filename=stream_demo.pcap",
                headers=bin_hdr,
                content=pcap_bytes,
            )
            self.assertEqual(resp.status_code, 202)
            job = resp.json()
            job_id = job["job_id"]
            self.assertIn(job["status"], {"queued", "running", "completed"})

            deadline = time.monotonic() + 10.0
            while job.get("status") in {"queued", "running"} and time.monotonic() < deadline:
                time.sleep(0.05)
                r_job = client.get(f"/api/pcap/replay/jobs/{job_id}", headers=vw_hdr)
                self.assertEqual(r_job.status_code, 200)
                job = r_job.json()

            self.assertEqual(job["status"], "completed")
            self.assertEqual(job["packets_processed"], 3)
            self.assertEqual(job["packets_total"], 3)
            self.assertGreaterEqual(job["alerts_triggered"], 2)
            self.assertIn("ARP_IP_MAC_MISMATCH", job["alert_types"])
            self.assertIn("DNS_SPOOF", job["alert_types"])

            r_jobs = client.get("/api/pcap/replay/jobs", headers=vw_hdr)
            self.assertEqual(r_jobs.status_code, 200)
            self.assertTrue(any(j["job_id"] == job_id for j in r_jobs.json()["jobs"]))

            r_audit = client.get("/api/audit", headers=vw_hdr)
            self.assertEqual(r_audit.status_code, 200)
            self.assertTrue(
                any(
                    row.get("action") == "PCAP_REPLAY" and row.get("target") == "stream_demo.pcap"
                    for row in r_audit.json()["logs"]
                )
            )

            # Cancel paced background replay job cleanly
            r_slow = client.post(
                "/api/pcap/replay/upload?filename=slow_cancel.pcap&pace_ms=500",
                headers=bin_hdr,
                content=slow_pcap_bytes,
            )
            self.assertEqual(r_slow.status_code, 202)
            slow_id = r_slow.json()["job_id"]
            time.sleep(0.1)
            r_cancel = client.post(f"/api/pcap/replay/jobs/{slow_id}/cancel", headers=an_hdr)
            self.assertEqual(r_cancel.status_code, 200)

            slow_job = r_cancel.json()
            c_deadline = time.monotonic() + 10.0
            while slow_job.get("status") in {"queued", "running"} and time.monotonic() < c_deadline:
                time.sleep(0.05)
                slow_job = client.get(f"/api/pcap/replay/jobs/{slow_id}", headers=vw_hdr).json()

            self.assertEqual(slow_job["status"], "cancelled")
            self.assertTrue(slow_job["cancelled"])
            self.assertLess(slow_job["packets_processed"], 10)

        after_tmp_count = len(list(Path(tempfile.gettempdir()).glob("idps_upload_*.pcap")))
        self.assertEqual(after_tmp_count, before_tmp_count)

    def test_analytics_and_ml_retrain_endpoints(self) -> None:
        app = create_app(engine=self.engine, enforce_rbac=True, strict_reads=True)
        with TestClient(app) as client:
            ad_tok = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "admin123"},
            ).json()["token"]
            an_tok = client.post(
                "/api/auth/login",
                json={"username": "analyst", "password": "analyst123"},
            ).json()["token"]
            vw_tok = client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "viewer123"},
            ).json()["token"]

            ad_hdr = {"Authorization": f"Bearer {ad_tok}"}
            an_hdr = {"Authorization": f"Bearer {an_tok}"}
            vw_hdr = {"Authorization": f"Bearer {vw_tok}"}

            # Strict read enforcement
            self.assertEqual(client.get("/api/analytics").status_code, 401)
            r_get = client.get("/api/analytics", headers=vw_hdr)
            self.assertEqual(r_get.status_code, 200)
            body = r_get.json()
            for key in ("summary", "model", "dataset", "ml_policy", "mac_profiles"):
                self.assertIn(key, body)
            self.assertGreaterEqual(body["model"]["metrics"]["accuracy"], 0.85)
            self.assertGreaterEqual(body["model"]["metrics"]["cv_f1_mean"], 0.80)
            self.assertGreaterEqual(body["model"]["metrics"]["roc_auc_macro"], 0.90)
            self.assertTrue(len(body["model"]["feature_importance"]) > 0)
            self.assertEqual(len(body["model"]["confusion_matrix"]["matrix"]), 5)

            # ML prevention policy GET/PUT + RBAC + validation
            self.assertEqual(client.get("/api/ml/policy").status_code, 401)
            self.assertEqual(client.get("/api/ml/policy", headers=vw_hdr).status_code, 200)
            self.assertEqual(
                client.put("/api/ml/policy", headers=an_hdr, json={"enabled": True}).status_code,
                403,
            )
            self.assertEqual(
                client.put(
                    "/api/ml/policy",
                    headers=ad_hdr,
                    json={"alert_confidence": 0.9, "quarantine_confidence": 0.7},
                ).status_code,
                400,
            )
            r_pol = client.put(
                "/api/ml/policy",
                headers=ad_hdr,
                json={
                    "enabled": True,
                    "auto_prevent": True,
                    "alert_confidence": 0.55,
                    "quarantine_confidence": 0.78,
                    "block_confidence": 0.92,
                    "quarantine_ttl_seconds": 180,
                },
            )
            self.assertEqual(r_pol.status_code, 200)
            self.assertEqual(r_pol.json()["quarantine_ttl_seconds"], 180)

            # Custom dataset upload (PCAP + CSV) gated by ADMIN
            import base64
            from scapy.all import ARP as ScapyARP, Ether as ScapyEther, wrpcap as scapy_wrpcap

            sample_pcap = Path(self.tmp.name) / "ml_upload.pcap"
            pkts = []
            for idx in range(12):
                p = ScapyEther(src="00:07:0d:af:f4:54", dst="ff:ff:ff:ff:ff:ff") / ScapyARP(
                    op=2,
                    hwsrc="00:07:0d:af:f4:54",
                    psrc=f"10.10.0.{(idx % 3) + 10}",
                    hwdst="ff:ff:ff:ff:ff:ff",
                    pdst=f"10.10.1.{(idx % 8) + 1}",
                )
                p.time = 1000.0 + idx * 0.02
                pkts.append(p)
            scapy_wrpcap(str(sample_pcap), pkts)
            pcap_b64 = base64.b64encode(sample_pcap.read_bytes()).decode("ascii")

            self.assertEqual(
                client.post(
                    "/api/ml/dataset/pcap",
                    headers=an_hdr,
                    json={"label": "ARP_SPOOF_MITM", "filename": "ml_upload.pcap", "pcap_base64": pcap_b64},
                ).status_code,
                403,
            )
            r_pcap = client.post(
                "/api/ml/dataset/pcap",
                headers=ad_hdr,
                json={
                    "label": "ARP_SPOOF_MITM",
                    "filename": "ml_upload.pcap",
                    "pcap_base64": pcap_b64,
                    "retrain": False,
                },
            )
            self.assertEqual(r_pcap.status_code, 200)
            self.assertGreaterEqual(r_pcap.json()["added_samples"], 1)

            from ml_features import ML_FEATURE_NAMES
            csv_payload = (
                "label," + ",".join(ML_FEATURE_NAMES) + "\n"
                "RECON_PORT_SCAN,40.0,0.0,0.0,0.0,6.0,22.0,60.0,25.0,2.4,0.0\n"
            )
            r_csv = client.post(
                "/api/ml/dataset/csv",
                headers=ad_hdr,
                json={"filename": "scan.csv", "csv_text": csv_payload, "retrain": True},
            )
            self.assertEqual(r_csv.status_code, 200)
            self.assertEqual(r_csv.json()["added_samples"], 1)
            self.assertGreaterEqual(r_csv.json()["dataset"]["total_samples"], 2)

            # Retrain gated by can_manage_baseline (ADMIN only by default)
            self.assertEqual(client.post("/api/ml/retrain", headers=vw_hdr).status_code, 403)
            self.assertEqual(client.post("/api/ml/retrain", headers=an_hdr).status_code, 403)

            r_retrain = client.post(
                "/api/ml/retrain",
                headers=ad_hdr,
                json={"n_estimators": 50, "max_depth": 10, "include_synthetic": True},
            )
            self.assertEqual(r_retrain.status_code, 200)
            self.assertEqual(r_retrain.json()["model"]["n_estimators"], 50)

            # Delete custom dataset gated by ADMIN
            self.assertEqual(client.delete("/api/ml/dataset", headers=an_hdr).status_code, 403)
            r_del = client.delete("/api/ml/dataset", headers=ad_hdr)
            self.assertEqual(r_del.status_code, 200)
            self.assertEqual(r_del.json()["dataset"]["total_samples"], 0)

            r_audit = client.get("/api/audit", headers=vw_hdr)
            self.assertEqual(r_audit.status_code, 200)
            actions = {row.get("action") for row in r_audit.json()["logs"]}
            self.assertIn("ML_RETRAIN", actions)
            self.assertIn("ML_POLICY_UPDATE", actions)
            self.assertIn("ML_DATASET_ADD", actions)
            self.assertIn("ML_DATASET_CLEAR", actions)

    def test_security_hardening_revocation_lockout_chat_rbac_and_headers(self) -> None:
        app = create_app(engine=self.engine, enforce_rbac=True, strict_reads=True)
        with TestClient(app) as client:
            # 1) HTTP security headers
            r_status = client.get("/api/status")
            self.assertEqual(r_status.status_code, 200)
            self.assertEqual(r_status.headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(r_status.headers.get("x-frame-options"), "DENY")
            self.assertEqual(r_status.headers.get("referrer-policy"), "no-referrer")

            ad_tok = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "admin123"},
            ).json()["token"]
            ad_hdr = {"Authorization": f"Bearer {ad_tok}"}

            # 2) Create temporary user, issue token, then delete user -> token must be immediately revoked
            r_new = client.post(
                "/api/auth/users",
                headers=ad_hdr,
                json={
                    "username": "temp_op",
                    "password": "temp_password1",
                    "role": "ANALYST",
                    "permissions": {
                        "can_send_messages": True,
                        "can_change_ticket_status": False,
                        "can_firewall_commands": False,
                    },
                },
            )
            self.assertEqual(r_new.status_code, 200)
            op_tok = client.post(
                "/api/auth/login",
                json={"username": "temp_op", "password": "temp_password1"},
            ).json()["token"]
            op_hdr = {"Authorization": f"Bearer {op_tok}"}

            # 3) Chat role spoofing blocked + /close & /status require can_change_ticket_status
            tid = client.post(
                "/api/tickets",
                headers=ad_hdr,
                json={"attacker_mac": "de:ad:be:ef:00:55", "title": "RBAC Chat Hardening"},
            ).json()["id"]

            r_spoof = client.post(
                f"/api/tickets/{tid}/messages",
                headers=op_hdr,
                json={"sender_name": "temp_op", "sender_role": "ADMIN", "message": "Trying to spoof ADMIN"},
            )
            self.assertEqual(r_spoof.status_code, 201)
            self.assertEqual(r_spoof.json()["sender_role"], "ANALYST")

            self.assertEqual(
                client.post(
                    f"/api/tickets/{tid}/messages",
                    headers=op_hdr,
                    json={"sender_name": "temp_op", "sender_role": "ANALYST", "message": "/close"},
                ).status_code,
                403,
            )
            self.assertEqual(
                client.post(
                    f"/api/tickets/{tid}/messages",
                    headers=op_hdr,
                    json={"sender_name": "temp_op", "sender_role": "ANALYST", "message": "/status CLOSED"},
                ).status_code,
                403,
            )

            # 4) Password change revokes old token immediately and returns a working fresh token
            r_pw = client.post(
                "/api/auth/change-password",
                headers=op_hdr,
                json={"current_password": "temp_password1", "new_password": "temp_password2"},
            )
            self.assertEqual(r_pw.status_code, 200)
            new_tok = r_pw.json().get("token")
            self.assertTrue(new_tok)
            self.assertEqual(client.get("/api/alerts", headers=op_hdr).status_code, 401)
            self.assertEqual(
                client.get("/api/alerts", headers={"Authorization": f"Bearer {new_tok}"}).status_code,
                200,
            )

            # 5) Deleting user immediately revokes even the fresh token
            self.assertEqual(
                client.delete("/api/auth/users/temp_op", headers=ad_hdr).status_code,
                200,
            )
            self.assertEqual(
                client.get("/api/alerts", headers={"Authorization": f"Bearer {new_tok}"}).status_code,
                401,
            )

            # 6) Brute-force login lockout triggers HTTP 429 on 5th consecutive failed attempt
            for attempt in range(4):
                r_bad = client.post(
                    "/api/auth/login",
                    json={"username": "viewer", "password": f"wrong_{attempt}"},
                )
                self.assertEqual(r_bad.status_code, 401)
            r_lock = client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "wrong_final"},
            )
            self.assertEqual(r_lock.status_code, 429)
            self.assertIn("retry-after", r_lock.headers)

            # 7) Webhook SSRF protection rejects loopback, cloud metadata, and private internal hosts
            for ssrf_url in (
                "http://127.0.0.1:8000/api/status",
                "http://localhost:5432/",
                "http://169.254.169.254/latest/meta-data/",
                "http://10.10.0.30:8000/api/status",
                "http://mitm_postgres:5432/",
            ):
                r_ssrf = client.put(
                    "/api/notifications",
                    headers=ad_hdr,
                    json={"enabled": True, "webhook_url": ssrf_url, "min_severity": "HIGH"},
                )
                self.assertEqual(r_ssrf.status_code, 400, f"Expected SSRF rejection for {ssrf_url}")

            # 8) Disk-backed PCAP retention prunes old alert_*.pcap files across restarts
            import os
            import tempfile
            import time
            from pathlib import Path
            from pcap_store import PcapEvidenceStore

            with tempfile.TemporaryDirectory() as tmp_pcap_root:
                pcap_dir = Path(tmp_pcap_root) / "retention_pcaps"
                pcap_dir.mkdir(parents=True, exist_ok=True)
                base_mtime = time.time() - 100
                for idx in range(12):
                    fp = pcap_dir / f"alert_old_{idx:02d}.pcap"
                    fp.write_bytes(b"dummy")
                    os.utime(fp, (base_mtime + idx, base_mtime + idx))
                store = PcapEvidenceStore(max_alert_entries=5, storage_dir=pcap_dir)
                remaining = sorted(p.name for p in pcap_dir.glob("alert_*.pcap"))
                self.assertEqual(len(remaining), 5)
                self.assertEqual(remaining[0], "alert_old_07.pcap")
                self.assertEqual(remaining[-1], "alert_old_11.pcap")
                self.assertEqual(store.prune_disk_alert_pcaps(), 0)


if __name__ == "__main__":
    unittest.main()
