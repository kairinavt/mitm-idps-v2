import os
import tempfile
import unittest

from scapy.all import ARP, IP, TCP, UDP, DNS, DNSQR, Ether, wrpcap

from engine import IDPSEngine
from ml_classifier import HybridMLClassifier
from ml_features import (
    ML_CLASSES,
    ML_FEATURE_NAMES,
    extract_pcap_bytes_windows,
    extract_pcap_windows,
    extract_window_features,
)
from train_ml import train_hybrid_models


def _make_arp_storm_packets(count=15, mac="00:07:0d:af:f4:54", t0=100.0):
    pkts = []
    for i in range(count):
        pkt = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2,
            hwsrc=mac,
            psrc=f"10.10.0.{(i % 3) + 10}",
            hwdst="ff:ff:ff:ff:ff:ff",
            pdst=f"10.10.1.{(i % 10) + 1}",
        )
        pkt.time = t0 + i * 0.02
        pkts.append(pkt)
    return pkts


class TestMLFeaturesAndTraining(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_extract_window_features_and_streaming_pcap(self):
        pkts = _make_arp_storm_packets(count=16)
        packets_meta = {
            "pkt_count": len(pkts),
            "arp_count": len(pkts),
            "arp_reply_count": len(pkts),
            "dns_count": 0,
            "dst_ips": [f"10.10.1.{(i % 10) + 1}" for i in range(len(pkts))],
            "dst_ports": set(),
            "byte_sum": sum(len(p) for p in pkts),
            "timestamps": [float(p.time) for p in pkts],
            "max_dns_entropy": 0.0,
        }
        vec = extract_window_features(packets_meta, duration_seconds=2.0)
        self.assertEqual(len(vec), len(ML_FEATURE_NAMES))
        self.assertEqual(len(vec), 10)
        self.assertGreater(vec[ML_FEATURE_NAMES.index("arp_ratio")], 0.9)

        pcap_path = os.path.join(self.tmp_dir.name, "sample.pcap")
        wrpcap(pcap_path, pkts)
        samples = extract_pcap_windows(pcap_path, window_seconds=2.0, min_packets=4)
        self.assertGreaterEqual(len(samples), 1)
        self.assertEqual(len(samples[0]), len(ML_FEATURE_NAMES))

        with open(pcap_path, "rb") as fh:
            raw = fh.read()
        byte_samples = extract_pcap_bytes_windows(raw, window_seconds=2.0, min_packets=4)
        self.assertEqual(len(byte_samples), len(samples))

    def test_train_hybrid_models_produces_realistic_cv_and_auc_metrics(self):
        ml_dir = os.path.join(self.tmp_dir.name, "ml_out")
        result = train_hybrid_models(
            out_dir=ml_dir,
            include_synthetic=True,
            samples_per_class=200,
            n_estimators=60,
            max_depth=10,
            seed=42,
        )
        self.assertTrue(os.path.exists(os.path.join(ml_dir, "rf_iforest_bundle.joblib")))
        self.assertTrue(os.path.exists(os.path.join(ml_dir, "ml_metrics.json")))

        metrics = result["metrics"]
        self.assertEqual(result["backend"], "scikit-learn")
        self.assertGreaterEqual(metrics["accuracy"], 0.88)
        self.assertGreaterEqual(metrics["cv_f1_mean"], 0.85)
        self.assertLess(metrics["cv_f1_mean"], 1.0)
        self.assertGreaterEqual(metrics["roc_auc_macro"], 0.90)
        self.assertEqual(len(result["feature_importance"]), 10)
        self.assertEqual(len(result["confusion_matrix"]["matrix"]), len(ML_CLASSES))

    def test_classifier_custom_pcap_csv_retrain_and_clear(self):
        ml_dir = os.path.join(self.tmp_dir.name, "ml_cls")
        clf = HybridMLClassifier(artifacts_dir=ml_dir)
        self.assertEqual(clf.get_metadata()["backend"], "scikit-learn")

        pcap_path = os.path.join(self.tmp_dir.name, "attack.pcap")
        wrpcap(pcap_path, _make_arp_storm_packets(count=20))
        with open(pcap_path, "rb") as fh:
            pcap_res = clf.add_pcap_samples(
                label="ARP_SPOOF_MITM",
                pcap_bytes=fh.read(),
                filename="attack.pcap",
                retrain_after=False,
            )
        self.assertGreaterEqual(pcap_res["added_samples"], 1)

        csv_text = (
            "label," + ",".join(ML_FEATURE_NAMES) + "\n"
            "RECON_PORT_SCAN,40.0,0.0,0.0,0.0,6.0,22.0,60.0,25.0,2.4,0.0\n"
        )
        csv_res = clf.add_csv_samples(csv_text, filename="scan.csv", retrain_after=True)
        self.assertEqual(csv_res["added_samples"], 1)
        self.assertGreaterEqual(clf.get_dataset_summary()["total_samples"], 2)

        pred_arp = clf.predict([18.0, 0.98, 0.95, 0.0, 2.0, 0.0, 42.0, 55.0, 0.8, 0.0])
        self.assertEqual(pred_arp["predicted_class"], "ARP_SPOOF_MITM")

        pred_scan = clf.predict([40.0, 0.0, 0.0, 0.0, 6.0, 22.0, 60.0, 25.0, 2.4, 0.0])
        self.assertEqual(pred_scan["predicted_class"], "RECON_PORT_SCAN")

        cleared = clf.clear_custom_dataset(retrain_after=True)
        self.assertEqual(cleared["dataset"]["total_samples"], 0)

    def test_engine_integrates_ml_training_and_packet_detection(self):
        engine = IDPSEngine(
            baseline_path=os.path.join(self.tmp_dir.name, "baseline.json"),
            db_path=os.path.join(self.tmp_dir.name, "idps.db"),
            dry_run=True,
            persist_baseline=False,
            ml_artifacts_dir=os.path.join(self.tmp_dir.name, "ml_eng"),
        )
        # Send DNS tunnel packets through engine
        for i in range(20):
            q = f"{'a' * 28}{i:02d}.exfil-c2.example.com"
            pkt = Ether(src="de:ad:be:ef:00:44", dst="00:11:22:33:44:55") / IP(
                src="10.10.0.88", dst="8.8.8.8"
            ) / UDP(sport=53000 + i, dport=53) / DNS(rd=1, qd=DNSQR(qname=q))
            engine.process_packet(pkt)

        analytics = engine.get_analytics()
        self.assertGreaterEqual(
            analytics["summary"]["rf_alerts"] + analytics["summary"]["iforest_alerts"],
            1,
        )
        self.assertIn("ml_policy", analytics)
        self.assertIn("dataset", analytics)

    def test_hyperparameter_tuning_and_threshold_sweep(self):
        ml_dir = os.path.join(self.tmp_dir.name, "ml_tuned")
        result = train_hybrid_models(
            out_dir=ml_dir,
            include_synthetic=True,
            samples_per_class=30,
            tune_hyperparameters=True,
            seed=42,
        )
        tuning = result.get("tuning") or {}
        self.assertTrue(tuning.get("enabled"))
        self.assertGreaterEqual(tuning.get("candidates_evaluated", 0), 10)
        self.assertGreater(tuning.get("best_train_cv_f1", 0.0), 0.80)
        self.assertIn("best_params", tuning)
        self.assertIn("iforest_eval", tuning)
        self.assertTrue(tuning["iforest_eval"].get("tuned"))
        sweep = tuning.get("threshold_sweep") or []
        self.assertGreaterEqual(len(sweep), 5)
        self.assertIn("benign_fpr", sweep[0])
        self.assertIn("attack_precision", sweep[0])


if __name__ == "__main__":
    unittest.main()
