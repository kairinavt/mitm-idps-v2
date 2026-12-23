"""Live thread-safe scikit-learn Hybrid Random Forest + Isolation Forest inference manager."""

from __future__ import annotations

import json
from pathlib import Path
import threading
from typing import Any, Sequence

from ml_features import ML_CLASSES, ML_FEATURE_NAMES
from train_ml import (
    BUNDLE_FILENAME,
    DEFAULT_ML_DIR,
    METRICS_FILENAME,
    append_custom_csv_samples,
    append_custom_pcap_samples,
    clear_custom_samples,
    get_custom_dataset_summary,
    train_hybrid_models,
)


class HybridMLClassifier:
    """Loads persisted scikit-learn RandomForest + IsolationForest bundle and serves predictions."""

    def __init__(self, artifacts_dir: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._train_lock = threading.Lock()
        self.artifacts_dir = Path(artifacts_dir) if artifacts_dir is not None else DEFAULT_ML_DIR

        self._rf_model: Any = None
        self._iforest_model: Any = None
        self._classes: list[str] = list(ML_CLASSES)
        self._report: dict[str, Any] = {}
        self._predictions_total = 0
        self._rf_alerts_emitted = 0
        self._iforest_alerts_emitted = 0

        self._load_or_train()

    def _load_bundle_files(self) -> bool:
        bundle_path = self.artifacts_dir / BUNDLE_FILENAME
        metrics_path = self.artifacts_dir / METRICS_FILENAME
        if not (bundle_path.is_file() and metrics_path.is_file()):
            return False
        try:
            import joblib

            bundle = joblib.load(bundle_path)
            report = json.loads(metrics_path.read_text(encoding="utf-8"))
            self._rf_model = bundle["rf_model"]
            self._iforest_model = bundle["iforest_model"]
            self._classes = list(bundle.get("classes", ML_CLASSES))
            self._report = report
            return True
        except Exception:
            return False

    def _load_or_train(self) -> None:
        with self._lock:
            if not self._load_bundle_files():
                self.retrain()

    def predict(self, feature_vec: Sequence[float]) -> dict[str, Any]:
        """Classify a 10D flow vector using Random Forest and score zero-day outliers with Isolation Forest."""
        vec = [float(v) for v in feature_vec[: len(ML_FEATURE_NAMES)]]
        if len(vec) < len(ML_FEATURE_NAMES):
            vec.extend([0.0] * (len(ML_FEATURE_NAMES) - len(vec)))

        with self._lock:
            import numpy as np

            self._predictions_total += 1
            arr = np.asarray([vec], dtype=float)
            proba_arr = self._rf_model.predict_proba(arr)[0]
            probabilities = {
                str(cls): round(float(prob), 4)
                for cls, prob in zip(self._classes, proba_arr)
            }
            predicted_class = max(probabilities.items(), key=lambda kv: kv[1])[0]
            confidence = probabilities[predicted_class]

            # Real scikit-learn IsolationForest scoring: -score_samples in [~0.3, ~0.85], predict == -1 for outlier
            iforest_score = round(max(0.0, min(1.0, float(-self._iforest_model.score_samples(arr)[0]))), 4)
            is_outlier = bool(int(self._iforest_model.predict(arr)[0]) == -1)

            return {
                "predicted_class": predicted_class,
                "confidence": round(confidence, 4),
                "probabilities": probabilities,
                "iforest_score": iforest_score,
                "is_outlier": is_outlier,
                "backend": "scikit-learn",
            }

    def record_rf_alert(self) -> None:
        with self._lock:
            self._rf_alerts_emitted += 1

    def record_iforest_alert(self) -> None:
        with self._lock:
            self._iforest_alerts_emitted += 1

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
        """Retrain offline under _train_lock and hot-swap models under _lock with zero packet interruption."""
        with self._train_lock:
            if reset_custom_data:
                clear_custom_samples(self.artifacts_dir)
            report = train_hybrid_models(
                out_dir=self.artifacts_dir,
                include_synthetic=include_synthetic,
                samples_per_class=samples_per_class,
                n_estimators=n_estimators,
                max_depth=max_depth,
                min_samples_leaf=min_samples_leaf,
                max_features=max_features,
                iforest_contamination=iforest_contamination,
                tune_hyperparameters=tune_hyperparameters,
            )
            import joblib

            bundle = joblib.load(self.artifacts_dir / BUNDLE_FILENAME)
            with self._lock:
                self._rf_model = bundle["rf_model"]
                self._iforest_model = bundle["iforest_model"]
                self._classes = list(bundle.get("classes", ML_CLASSES))
                self._report = report
                return self.get_metadata()

    def _current_retrain_kwargs(self) -> dict[str, Any]:
        with self._lock:
            raw_depth = self._report.get("max_depth", 10) if "max_depth" in self._report else 10
            return {
                "n_estimators": int(self._report.get("n_estimators", 100) or 100),
                "max_depth": None if raw_depth is None else int(raw_depth),
                "min_samples_leaf": int(self._report.get("min_samples_leaf", 1) or 1),
                "max_features": self._report.get("max_features", "sqrt"),
                "iforest_contamination": float(self._report.get("iforest_contamination", 0.08) or 0.08),
            }

    def add_pcap_samples(
        self,
        label: str,
        pcap_bytes: bytes,
        filename: str = "labeled.pcap",
        *,
        retrain_after: bool = False,
    ) -> dict[str, Any]:
        res = append_custom_pcap_samples(
            label=label,
            pcap_bytes=pcap_bytes,
            filename=filename,
            out_dir=self.artifacts_dir,
        )
        if retrain_after:
            res["model"] = self.retrain(**self._current_retrain_kwargs())
        return res

    def add_csv_samples(
        self,
        csv_text: str,
        filename: str = "dataset.csv",
        *,
        retrain_after: bool = False,
    ) -> dict[str, Any]:
        res = append_custom_csv_samples(
            csv_text=csv_text,
            filename=filename,
            out_dir=self.artifacts_dir,
        )
        if retrain_after:
            res["model"] = self.retrain(**self._current_retrain_kwargs())
        return res

    def clear_custom_dataset(self, *, retrain_after: bool = False) -> dict[str, Any]:
        removed = clear_custom_samples(self.artifacts_dir)
        out: dict[str, Any] = {
            "removed_samples": removed,
            "dataset": get_custom_dataset_summary(self.artifacts_dir),
        }
        if retrain_after:
            out["model"] = self.retrain()
        return out

    def get_dataset_summary(self) -> dict[str, Any]:
        with self._lock:
            return get_custom_dataset_summary(self.artifacts_dir)

    def get_metadata(self) -> dict[str, Any]:
        with self._lock:
            return {
                "backend": "scikit-learn",
                "model_type": self._report.get("model_type", "Hybrid RandomForestClassifier + IsolationForest"),
                "n_estimators": self._report.get("n_estimators", 150),
                "max_depth": self._report.get("max_depth", 16),
                "min_samples_leaf": self._report.get("min_samples_leaf", 2),
                "max_features": self._report.get("max_features", "sqrt"),
                "iforest_contamination": self._report.get("iforest_contamination", 0.05),
                "classes": list(self._classes),
                "features": list(ML_FEATURE_NAMES),
                "train_samples": self._report.get("train_samples", 0),
                "test_samples": self._report.get("test_samples", 0),
                "custom_samples": self._report.get("custom_samples", 0),
                "synthetic_included": self._report.get("synthetic_included", True),
                "predictions_total": self._predictions_total,
                "rf_alerts_emitted": self._rf_alerts_emitted,
                "iforest_alerts_emitted": self._iforest_alerts_emitted,
                "trained_at": self._report.get("trained_at", ""),
                "metrics": self._report.get("metrics", {}),
                "confusion_matrix": self._report.get(
                    "confusion_matrix",
                    {"labels": list(ML_CLASSES), "matrix": []},
                ),
                "feature_importance": self._report.get("feature_importance", []),
                "tuning": self._report.get("tuning", {}),
            }
