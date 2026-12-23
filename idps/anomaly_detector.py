"""Focused Hybrid ML detection orchestrator and exponential-decay MAC threat scorer.

Pipeline:
1. Per-MAC 10D flow windowing (excluding Dashboard port 8000)
2. Supervised scikit-learn RandomForestClassifier (5 traffic classes)
3. Unsupervised scikit-learn IsolationForest (zero-day fallback only when RF says BENIGN/low-conf)
4. Exponential time-decayed ThreatRiskScorer & configurable 3-tier ML prevention policy
"""

from __future__ import annotations

from collections import defaultdict, deque
import copy
import math
from pathlib import Path
import threading
import time
from typing import Any

from scapy.layers.dns import DNS
from scapy.layers.l2 import ARP

from ml_classifier import HybridMLClassifier
from ml_features import (
    extract_dns_qname,
    extract_dst_port,
    extract_source_mac,
    extract_target_ip,
    extract_window_features,
    is_dashboard_packet,
    shannon_entropy,
)
from models import is_valid_mac, make_alert, normalize_mac

DEFAULT_ML_POLICY: dict[str, Any] = {
    "enabled": True,
    "auto_prevent": True,
    "alert_confidence": 0.70,
    "quarantine_confidence": 0.80,
    "block_confidence": 0.92,
    "quarantine_ttl_seconds": 300,
}


def validate_ml_policy(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize ML detection & 3-tier prevention thresholds."""
    if not isinstance(raw, dict):
        raise ValueError("ML policy payload must be a JSON object")

    enabled = bool(raw.get("enabled", DEFAULT_ML_POLICY["enabled"]))
    auto_prevent = bool(raw.get("auto_prevent", DEFAULT_ML_POLICY["auto_prevent"]))

    try:
        alert_conf = float(raw.get("alert_confidence", DEFAULT_ML_POLICY["alert_confidence"]))
        quarantine_conf = float(
            raw.get("quarantine_confidence", DEFAULT_ML_POLICY["quarantine_confidence"])
        )
        block_conf = float(raw.get("block_confidence", DEFAULT_ML_POLICY["block_confidence"]))
        ttl_sec = int(
            raw.get("quarantine_ttl_seconds", DEFAULT_ML_POLICY["quarantine_ttl_seconds"])
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("ML confidence thresholds must be numbers and TTL an integer") from exc

    if not (0.50 <= alert_conf <= quarantine_conf <= block_conf <= 1.0):
        raise ValueError(
            "Thresholds must satisfy 0.50 <= alert_confidence <= quarantine_confidence <= block_confidence <= 1.0"
        )
    if not (10 <= ttl_sec <= 86400):
        raise ValueError("quarantine_ttl_seconds must be between 10 and 86400")

    return {
        "enabled": enabled,
        "auto_prevent": auto_prevent,
        "alert_confidence": round(alert_conf, 3),
        "quarantine_confidence": round(quarantine_conf, 3),
        "block_confidence": round(block_conf, 3),
        "quarantine_ttl_seconds": ttl_sec,
    }


def _risk_level(score: float) -> str:
    if score >= 85.0:
        return "CRITICAL"
    if score >= 60.0:
        return "HIGH"
    if score >= 30.0:
        return "ELEVATED"
    return "NORMAL"


class ThreatRiskScorer:
    """Exponential time-decayed per-MAC threat aggregator (half-life = 120s)."""

    def __init__(
        self,
        half_life_seconds: float = 120.0,
        scale: float = 80.0,
        retention_seconds: float = 900.0,
    ) -> None:
        self._lock = threading.RLock()
        self.half_life_seconds = max(1.0, float(half_life_seconds))
        self.decay_lambda = math.log(2.0) / self.half_life_seconds
        self.scale = max(1.0, float(scale))
        self.retention_seconds = float(retention_seconds)
        self._events: dict[str, deque[tuple[float, float, str]]] = defaultdict(
            lambda: deque(maxlen=256)
        )
        self._seen_event_ids: deque[str] = deque(maxlen=2000)
        self._seen_event_id_set: set[str] = set()

    def record_event(
        self,
        mac: str,
        weight: float,
        source: str,
        now: float | None = None,
        event_id: str | None = None,
    ) -> float:
        try:
            norm = normalize_mac(mac)
        except ValueError:
            return 0.0
        ts = float(now if now is not None else time.monotonic())
        w = max(0.0, float(weight))

        with self._lock:
            if event_id:
                if event_id in self._seen_event_id_set:
                    return self.compute_score(norm, now=ts)
                if len(self._seen_event_ids) == self._seen_event_ids.maxlen:
                    evicted = self._seen_event_ids.popleft()
                    self._seen_event_id_set.discard(evicted)
                self._seen_event_ids.append(event_id)
                self._seen_event_id_set.add(event_id)

            dq = self._events[norm]
            dq.append((ts, w, str(source or "")))
            cutoff = ts - self.retention_seconds
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            return self.compute_score(norm, now=ts)

    def compute_score(self, mac: str, now: float | None = None) -> float:
        try:
            norm = normalize_mac(mac)
        except ValueError:
            return 0.0
        ts = float(now if now is not None else time.monotonic())
        with self._lock:
            dq = self._events.get(norm)
            if not dq:
                return 0.0
            cutoff = ts - self.retention_seconds
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                return 0.0
            decayed_sum = 0.0
            for ev_ts, w, _ in dq:
                dt = max(0.0, ts - ev_ts)
                decayed_sum += w * math.exp(-self.decay_lambda * dt)
            score = 100.0 * (1.0 - math.exp(-decayed_sum / self.scale))
            return round(max(0.0, min(100.0, score)), 2)

    def get_all_scores(self, now: float | None = None) -> dict[str, dict[str, Any]]:
        ts = float(now if now is not None else time.monotonic())
        with self._lock:
            out: dict[str, dict[str, Any]] = {}
            for mac, dq in self._events.items():
                score = self.compute_score(mac, now=ts)
                sources = sorted({src for _, _, src in dq if src})
                out[mac] = {
                    "threat_score": score,
                    "risk_level": _risk_level(score),
                    "event_count": len(dq),
                    "sources": sources,
                }
            return out


class BehavioralAnomalyDetector:
    """Runs 10D flow windowing -> Hybrid scikit-learn RF + IsolationForest -> ThreatRiskScorer."""

    def __init__(
        self,
        window_seconds: float = 2.0,
        min_alert_packets: int = 10,
        max_window_packets: int = 20,
        cooldown_seconds: float = 5.0,
        ml_artifacts_dir: str | Path | None = None,
        ml_policy: dict[str, Any] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.window_seconds = float(window_seconds)
        self.min_alert_packets = int(min_alert_packets)
        self.max_window_packets = int(max_window_packets)
        self.cooldown_seconds = float(cooldown_seconds)

        self.ml_classifier = HybridMLClassifier(artifacts_dir=ml_artifacts_dir)
        self.risk_scorer = ThreatRiskScorer()
        self._policy = (
            validate_ml_policy(ml_policy)
            if ml_policy is not None
            else copy.deepcopy(DEFAULT_ML_POLICY)
        )

        self._feature_windows: dict[str, dict[str, Any]] = {}
        self._mac_stats: dict[str, dict[str, Any]] = {}
        self._mac_packet_totals: dict[str, int] = defaultdict(int)
        self._last_alert_ts: dict[str, float] = {}

    @staticmethod
    def _new_feature_window(ts: float) -> dict[str, Any]:
        return {
            "start_ts": ts,
            "pkt_count": 0,
            "arp_count": 0,
            "arp_reply_count": 0,
            "dns_count": 0,
            "dst_ips": [],
            "dst_ports": set(),
            "byte_sum": 0,
            "timestamps": [],
            "max_dns_entropy": 0.0,
            "last_target_ip": "",
        }

    def get_policy(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._policy)

    def update_policy(self, raw: dict[str, Any]) -> dict[str, Any]:
        validated = validate_ml_policy({**self.get_policy(), **(raw or {})})
        with self._lock:
            self._policy = validated
            return dict(self._policy)

    def _evaluate_window(
        self,
        mac: str,
        win: dict[str, Any],
        ts: float,
    ) -> list[dict[str, Any]]:
        pkt_count = int(win["pkt_count"])
        if pkt_count <= 0:
            return []

        policy = self._policy
        elapsed = max(0.5, ts - float(win["start_ts"]))
        vec10 = extract_window_features(win, elapsed)
        prev = self._mac_stats.get(mac) or {}

        # Avoid noisy ML classification on tiny windows (< min_alert_packets)
        if pkt_count < self.min_alert_packets:
            self._mac_stats[mac] = {
                "rf_predicted_class": str(prev.get("rf_predicted_class") or "BENIGN"),
                "rf_confidence": float(prev.get("rf_confidence", 1.0)),
                "probabilities": prev.get("probabilities") or {"BENIGN": 1.0},
                "iforest_last_score": float(prev.get("iforest_last_score", 0.0)),
                "iforest_max_score": float(prev.get("iforest_max_score", 0.0)),
                "pkt_rate": vec10[0],
                "arp_ratio": vec10[1],
                "dst_ip_entropy": vec10[8],
                "max_dns_entropy": max(vec10[9], float(prev.get("max_dns_entropy", 0.0))),
            }
            return []

        pred = self.ml_classifier.predict(vec10)
        pred_cls = str(pred["predicted_class"])
        conf = float(pred["confidence"])
        iforest_score = float(pred["iforest_score"])
        is_outlier = bool(pred["is_outlier"])

        # Only surface an attack class in live MAC profiles when confidence reaches alert_confidence
        if pred_cls != "BENIGN" and conf < float(policy["alert_confidence"]):
            display_cls = "BENIGN"
            display_conf = round(max(float(pred["probabilities"].get("BENIGN", 0.0)), 1.0 - conf), 4)
        else:
            display_cls = pred_cls
            display_conf = conf

        self._mac_stats[mac] = {
            "rf_predicted_class": display_cls,
            "rf_confidence": display_conf,
            "probabilities": pred["probabilities"],
            "iforest_last_score": iforest_score,
            "iforest_max_score": max(iforest_score, float(prev.get("iforest_max_score", 0.0))),
            "pkt_rate": vec10[0],
            "arp_ratio": vec10[1],
            "dst_ip_entropy": vec10[8],
            "max_dns_entropy": max(vec10[9], float(prev.get("max_dns_entropy", 0.0))),
        }

        if not policy["enabled"]:
            return []

        last_ts = self._last_alert_ts.get(mac, float("-inf"))
        if (ts - last_ts) < self.cooldown_seconds:
            return []

        affected = win["last_target_ip"] or ""
        alerts: list[dict[str, Any]] = []

        # Primary: Supervised Random Forest multi-class classification
        if pred_cls != "BENIGN" and conf >= policy["alert_confidence"]:
            self._last_alert_ts[mac] = ts
            self.ml_classifier.record_rf_alert()
            sev = "CRITICAL" if conf >= policy["quarantine_confidence"] else "HIGH"
            alerts.append(
                make_alert(
                    alert_type="ML_RF_CLASSIFICATION",
                    severity=sev,
                    risk_score=min(100, int(round(conf * 100))),
                    source_mac=mac,
                    affected_ip=affected,
                    detail=(
                        f"Random Forest classified flow as {pred_cls} "
                        f"({conf * 100:.1f}% confidence; rate={vec10[0]:.1f} pkt/s, "
                        f"arp_ratio={vec10[1]:.2f}, uniq_ips={int(vec10[4])}, "
                        f"uniq_ports={int(vec10[5])}, H_ip={vec10[8]:.2f})"
                    ),
                )
            )
        # Fallback: Unsupervised Isolation Forest only for unknown/zero-day outliers
        elif is_outlier and iforest_score >= 0.58:
            self._last_alert_ts[mac] = ts
            self.ml_classifier.record_iforest_alert()
            sev = "CRITICAL" if iforest_score >= 0.72 else "HIGH"
            risk = max(62, min(95, int(round(iforest_score * 120))))
            alerts.append(
                make_alert(
                    alert_type="ML_ISOLATION_ANOMALY",
                    severity=sev,
                    risk_score=risk,
                    source_mac=mac,
                    affected_ip=affected,
                    detail=(
                        f"Isolation Forest zero-day outlier score={iforest_score:.3f} "
                        f"(RF={pred_cls}@{conf * 100:.0f}%, rate={vec10[0]:.1f} pkt/s, "
                        f"uniq_ips={int(vec10[4])}, uniq_ports={int(vec10[5])})"
                    ),
                )
            )

        return alerts

    def process_packet(self, packet: Any, now: float | None = None) -> list[dict[str, Any]]:
        """Accumulate 10D per-MAC flow windows and evaluate Hybrid ML on rollover/burst."""
        if packet is None or is_dashboard_packet(packet):
            return []

        mac = extract_source_mac(packet)
        if not mac or not is_valid_mac(mac) or mac == "00:00:00:00:00:00":
            return []

        ts = float(now if now is not None else time.monotonic())
        target_ip = extract_target_ip(packet)
        alerts: list[dict[str, Any]] = []

        with self._lock:
            self._mac_packet_totals[mac] += 1
            win = self._feature_windows.get(mac)
            if win is None:
                win = self._new_feature_window(ts)
                self._feature_windows[mac] = win
            elif (ts - win["start_ts"]) >= self.window_seconds:
                alerts.extend(self._evaluate_window(mac, win, ts))
                win = self._new_feature_window(ts)
                self._feature_windows[mac] = win

            win["pkt_count"] += 1
            win["timestamps"].append(ts)
            if ARP in packet:
                win["arp_count"] += 1
                if int(getattr(packet[ARP], "op", 0) or 0) == 2:
                    win["arp_reply_count"] += 1
            if DNS in packet:
                win["dns_count"] += 1
                qname = extract_dns_qname(packet[DNS])
                label = qname.split(".")[0] if qname else ""
                if label:
                    win["max_dns_entropy"] = max(win["max_dns_entropy"], shannon_entropy(label))
            if target_ip:
                win["dst_ips"].append(target_ip)
                win["last_target_ip"] = target_ip
            dport = extract_dst_port(packet)
            if dport is not None:
                win["dst_ports"].add(dport)
            try:
                win["byte_sum"] += len(packet)
            except Exception:
                win["byte_sum"] += 64

            # Evaluate once and immediately reset window so flood bursts produce crisp windows
            if win["pkt_count"] >= self.max_window_packets:
                alerts.extend(self._evaluate_window(mac, win, ts))
                self._feature_windows[mac] = self._new_feature_window(ts)

        for alert in alerts:
            self.record_threat_event(
                str(alert.get("source_mac", "")),
                float(alert.get("risk_score", 50)),
                str(alert.get("type", "")),
                now=ts,
                event_id=str(alert.get("id", "")),
            )

        return alerts

    def record_threat_event(
        self,
        mac: str,
        weight: float,
        source: str,
        now: float | None = None,
        event_id: str | None = None,
    ) -> float:
        """Feed any alert (signature or ML) into the exponential decay risk scorer."""
        return self.risk_scorer.record_event(mac, weight, source, now=now, event_id=event_id)

    def retrain(
        self,
        *,
        n_estimators: int = 100,
        max_depth: int | None = 10,
        min_samples_leaf: int = 1,
        max_features: str | float = "sqrt",
        iforest_contamination: float = 0.08,
        samples_per_class: int = 350,
        include_synthetic: bool = True,
        reset_custom_data: bool = False,
        tune_hyperparameters: bool = False,
    ) -> dict[str, Any]:
        return self.ml_classifier.retrain(
            n_estimators=n_estimators,
            max_depth=max_depth,
            min_samples_leaf=min_samples_leaf,
            max_features=max_features,
            iforest_contamination=iforest_contamination,
            samples_per_class=samples_per_class,
            include_synthetic=include_synthetic,
            reset_custom_data=reset_custom_data,
            tune_hyperparameters=tune_hyperparameters,
        )

    def get_summary(self, now: float | None = None) -> dict[str, Any]:
        ts = float(now if now is not None else time.monotonic())
        risk_map = self.risk_scorer.get_all_scores(now=ts)
        max_threat = max((v["threat_score"] for v in risk_map.values()), default=0.0)
        high_risk_macs = sum(1 for v in risk_map.values() if v["threat_score"] >= 60.0)
        meta = self.ml_classifier.get_metadata()
        metrics = meta.get("metrics") or {}
        dataset = self.ml_classifier.get_dataset_summary()
        return {
            "ml_backend": "scikit-learn",
            "rf_alerts": meta.get("rf_alerts_emitted", 0),
            "iforest_alerts": meta.get("iforest_alerts_emitted", 0),
            "rf_accuracy": metrics.get("accuracy", 0.0),
            "rf_macro_f1": metrics.get("macro_f1", 0.0),
            "cv_f1_mean": metrics.get("cv_f1_mean", 0.0),
            "roc_auc_macro": metrics.get("roc_auc_macro", 0.0),
            "custom_samples": dataset.get("total_samples", 0),
            "max_threat_score": round(max_threat, 2),
            "high_risk_macs": high_risk_macs,
            "auto_prevent": bool(self._policy.get("auto_prevent", True)),
        }

    def get_analytics(self, now: float | None = None) -> dict[str, Any]:
        """Return model evaluation metrics, dataset stats, ML prevention policy, and live MAC profiles."""
        ts = float(now if now is not None else time.monotonic())
        with self._lock:
            risk_map = self.risk_scorer.get_all_scores(now=ts)
            all_macs = (
                set(self._mac_packet_totals.keys())
                | set(risk_map.keys())
                | set(self._mac_stats.keys())
            )
            mac_profiles: list[dict[str, Any]] = []
            for mac in all_macs:
                if not is_valid_mac(mac) or mac == "00:00:00:00:00:00":
                    continue
                st = self._mac_stats.get(mac) or {}
                risk_st = risk_map.get(
                    mac, {"threat_score": 0.0, "risk_level": "NORMAL", "event_count": 0, "sources": []}
                )
                mac_profiles.append(
                    {
                        "mac": mac,
                        "packets": int(self._mac_packet_totals.get(mac, 0)),
                        "threat_score": risk_st["threat_score"],
                        "risk_level": risk_st["risk_level"],
                        "threat_events": risk_st["event_count"],
                        "threat_sources": risk_st["sources"],
                        "rf_predicted_class": st.get("rf_predicted_class", "BENIGN"),
                        "rf_confidence": st.get("rf_confidence", 0.0),
                        "iforest_last_score": st.get("iforest_last_score", 0.0),
                        "iforest_max_score": st.get("iforest_max_score", 0.0),
                        "pkt_rate": st.get("pkt_rate", 0.0),
                    }
                )

            mac_profiles.sort(
                key=lambda item: (item["threat_score"], item["iforest_max_score"], item["packets"]),
                reverse=True,
            )

            return {
                "summary": self.get_summary(now=ts),
                "model": self.ml_classifier.get_metadata(),
                "dataset": self.ml_classifier.get_dataset_summary(),
                "ml_policy": self.get_policy(),
                "mac_profiles": mac_profiles,
            }
