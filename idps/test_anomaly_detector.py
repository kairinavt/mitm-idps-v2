import os
import tempfile
import unittest
from unittest.mock import patch

from scapy.all import ARP, IP, TCP, UDP, DNS, DNSQR, Ether

from anomaly_detector import (
    BehavioralAnomalyDetector,
    DEFAULT_ML_POLICY,
    ThreatRiskScorer,
    validate_ml_policy,
)
from engine import IDPSEngine


class TestThreatRiskScorer(unittest.TestCase):
    def test_exponential_decay_and_event_deduplication(self):
        scorer = ThreatRiskScorer(half_life_seconds=60.0, scale=80.0)
        mac = "aa:bb:cc:dd:ee:01"

        s1 = scorer.record_event(mac, 80.0, "CRITICAL", now=100.0, event_id="evt-1")
        self.assertGreater(s1, 0.0)

        # Same event_id should not double count
        s_dup = scorer.record_event(mac, 80.0, "CRITICAL", now=101.0, event_id="evt-1")
        self.assertLessEqual(s_dup, s1)

        # After one half-life (60s), raw risk halves
        decayed = scorer.compute_score(mac, now=160.0)
        self.assertLess(decayed, s1)


class TestMLPolicyValidation(unittest.TestCase):
    def test_validates_and_orders_thresholds(self):
        with self.assertRaises(ValueError):
            validate_ml_policy({"alert_confidence": 0.9, "quarantine_confidence": 0.7})
        with self.assertRaises(ValueError):
            validate_ml_policy({"quarantine_ttl_seconds": 5})

        valid = validate_ml_policy(
            {
                "enabled": True,
                "auto_prevent": True,
                "alert_confidence": 0.55,
                "quarantine_confidence": 0.75,
                "block_confidence": 0.90,
                "quarantine_ttl_seconds": 180,
            }
        )
        self.assertEqual(valid["quarantine_ttl_seconds"], 180)
        self.assertEqual(valid["block_confidence"], 0.90)


class TestBehavioralAnomalyDetector(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.detector = BehavioralAnomalyDetector(
            window_seconds=2.0,
            min_alert_packets=10,
            max_window_packets=20,
            cooldown_seconds=5.0,
            ml_artifacts_dir=self.tmp_dir.name,
            ml_policy=dict(DEFAULT_ML_POLICY),
        )

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_ignores_dashboard_port_8000(self):
        pkt = Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff") / IP(
            src="10.10.0.50", dst="10.10.0.1"
        ) / TCP(sport=51234, dport=8000)
        alerts = self.detector.process_packet(pkt, now=100.0)
        self.assertEqual(alerts, [])
        self.assertNotIn("00:11:22:33:44:55", self.detector._feature_windows)

    def test_window_resets_and_emits_rf_classification_on_arp_flood(self):
        src_mac = "00:07:0d:af:f4:54"
        all_alerts = []
        for i in range(25):
            pkt = Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
                op=1,
                hwsrc=src_mac,
                psrc="10.10.0.10",
                hwdst="00:00:00:00:00:00",
                pdst=f"10.10.1.{(i % 20) + 1}",
            )
            alerts = self.detector.process_packet(pkt, now=100.0 + i * 0.02)
            all_alerts.extend(alerts)

        # Window resets after packet 20 so packets 21..25 sit cleanly in the next window
        self.assertEqual(self.detector._feature_windows[src_mac]["pkt_count"], 5)
        rf_alerts = [a for a in all_alerts if a["type"] == "ML_RF_CLASSIFICATION"]
        self.assertGreaterEqual(len(rf_alerts), 1)
        self.assertGreaterEqual(rf_alerts[0]["risk_score"], 55)
        self.assertIn("confidence", rf_alerts[0]["detail"])

    def test_zero_day_isolation_forest_fallback_when_rf_returns_benign(self):
        src_mac = "de:ad:be:ef:00:99"
        mocked_prediction = {
            "predicted_class": "BENIGN",
            "confidence": 0.62,
            "iforest_score": 0.71,
            "is_outlier": True,
            "probabilities": {"BENIGN": 0.62, "ARP_SPOOF_MITM": 0.18},
            "top_features": [{"feature": "pkt_rate", "value": 45.0, "importance": 0.25}],
        }
        all_alerts = []
        with patch.object(self.detector.ml_classifier, "predict", return_value=mocked_prediction):
            for i in range(20):
                pkt = Ether(src=src_mac, dst="00:11:22:33:44:99") / IP(
                    src="10.10.0.77", dst=f"192.168.1.{i + 1}"
                ) / UDP(sport=40000 + i, dport=53) / DNS(rd=1, qd=DNSQR(qname=f"host{i}.example.com"))
                all_alerts.extend(self.detector.process_packet(pkt, now=200.0 + i * 0.01))

        iso_alerts = [a for a in all_alerts if a["type"] == "ML_ISOLATION_ANOMALY"]
        rf_alerts = [a for a in all_alerts if a["type"] == "ML_RF_CLASSIFICATION"]
        self.assertEqual(len(rf_alerts), 0)
        self.assertEqual(len(iso_alerts), 1)
        self.assertIn("0.710", iso_alerts[0]["detail"])

    def test_analytics_payload_structure(self):
        analytics = self.detector.get_analytics()
        for key in ("summary", "model", "dataset", "ml_policy", "mac_profiles"):
            self.assertIn(key, analytics)
        self.assertEqual(analytics["summary"]["ml_backend"], "scikit-learn")

    def test_small_window_does_not_label_gateway_as_attack_profile(self):
        gw_mac = "02:42:0a:0a:00:30"
        # Send 4 ARP replies (< min_alert_packets=10) then roll over window
        for i in range(4):
            pkt = Ether(src=gw_mac, dst="02:42:0a:0a:00:10") / ARP(
                op=2, hwsrc=gw_mac, psrc="10.10.0.30", hwdst="02:42:0a:0a:00:10", pdst="10.10.0.10"
            )
            self.assertEqual(self.detector.process_packet(pkt, now=300.0 + i * 0.2), [])
        # Trigger window rollover at t=303.0
        pkt_next = Ether(src=gw_mac, dst="02:42:0a:0a:00:10") / ARP(
            op=2, hwsrc=gw_mac, psrc="10.10.0.30", hwdst="02:42:0a:0a:00:10", pdst="10.10.0.10"
        )
        self.assertEqual(self.detector.process_packet(pkt_next, now=303.0), [])
        profiles = {p["mac"]: p for p in self.detector.get_analytics(now=303.1)["mac_profiles"]}
        self.assertIn(gw_mac, profiles)
        self.assertEqual(profiles[gw_mac]["rf_predicted_class"], "BENIGN")


class TestThreeTierMLPrevention(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.baseline_path = os.path.join(self.tmp_dir.name, "baseline.json")
        self.db_path = os.path.join(self.tmp_dir.name, "idps.db")
        self.ml_dir = os.path.join(self.tmp_dir.name, "ml")

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _build_engine(self, policy_overrides):
        policy = dict(DEFAULT_ML_POLICY)
        policy.update(policy_overrides)
        return IDPSEngine(
            baseline_path=self.baseline_path,
            db_path=self.db_path,
            dry_run=True,
            persist_baseline=False,
            ml_artifacts_dir=self.ml_dir,
            ml_policy=policy,
        )

    def _make_ml_alert(self, *, mac: str, ip: str, risk_score: int, severity: str):
        return {
            "id": f"ML-{risk_score}-{mac}",
            "type": "ML_RF_CLASSIFICATION",
            "severity": severity,
            "risk_score": risk_score,
            "source_mac": mac,
            "affected_ip": ip,
            "detail": f"Test ML alert confidence={risk_score}%",
            "timestamp": "2026-12-08T00:00:00Z",
        }

    def test_tier1_alert_only(self):
        engine = self._build_engine(
            {
                "auto_prevent": True,
                "alert_confidence": 0.55,
                "quarantine_confidence": 0.75,
                "block_confidence": 0.90,
            }
        )
        engine.set_mode("IPS")
        alert = self._make_ml_alert(mac="aa:00:00:00:00:01", ip="10.10.0.51", risk_score=65, severity="HIGH")
        decision = engine._decide_ips_action(alert, is_correlated=False)
        self.assertEqual(decision, (False, None, "ml_rf_alert_only"))
        res = engine.handle_alert(alert)
        self.assertEqual(res["action_taken"], "ALERT_ONLY")
        self.assertEqual(engine.firewall.get_blocked_macs(), [])

    def test_tier2_temporary_quarantine(self):
        engine = self._build_engine(
            {
                "auto_prevent": True,
                "alert_confidence": 0.55,
                "quarantine_confidence": 0.75,
                "block_confidence": 0.90,
                "quarantine_ttl_seconds": 120,
            }
        )
        engine.set_mode("IPS")
        alert = self._make_ml_alert(mac="aa:00:00:00:00:02", ip="10.10.0.52", risk_score=82, severity="CRITICAL")
        decision = engine._decide_ips_action(alert, is_correlated=False)
        self.assertEqual(decision, (True, 120, "ml_rf_quarantine_ttl"))
        engine.handle_alert(alert)
        blocked = engine.firewall.get_blocked_macs()
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["mac"], "aa:00:00:00:00:02")
        self.assertIsNotNone(blocked[0]["expires_at"])

    def test_tier3_permanent_block_and_auto_prevent_toggle(self):
        engine = self._build_engine(
            {
                "auto_prevent": True,
                "alert_confidence": 0.55,
                "quarantine_confidence": 0.75,
                "block_confidence": 0.90,
            }
        )
        engine.set_mode("IPS")
        alert = self._make_ml_alert(mac="aa:00:00:00:00:03", ip="10.10.0.53", risk_score=94, severity="CRITICAL")
        decision = engine._decide_ips_action(alert, is_correlated=False)
        self.assertEqual(decision, (True, None, "ml_rf_permanent_block"))
        engine.handle_alert(alert)
        blocked = engine.firewall.get_blocked_macs()
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["mac"], "aa:00:00:00:00:03")
        self.assertIsNone(blocked[0]["expires_at"])

        # Disabling auto_prevent downgrades ML alerts to alert-only
        engine.update_ml_policy({"auto_prevent": False})
        alert2 = self._make_ml_alert(mac="aa:00:00:00:00:04", ip="10.10.0.54", risk_score=96, severity="CRITICAL")
        self.assertEqual(
            engine._decide_ips_action(alert2, is_correlated=False),
            (False, None, "ml_auto_prevent_disabled"),
        )


if __name__ == "__main__":
    unittest.main()
