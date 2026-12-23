"""Offline & programmatic trainer + custom dataset manager for Hybrid scikit-learn ML."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import random
import sys
from typing import Any, Sequence

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from ml_features import (  # noqa: E402
    ML_CLASSES,
    ML_FEATURE_NAMES,
    extract_pcap_bytes_windows,
    extract_pcap_windows,
)

DEFAULT_ML_DIR = _HERE / "ml_artifacts"
BUNDLE_FILENAME = "rf_iforest_bundle.joblib"
METRICS_FILENAME = "ml_metrics.json"
CUSTOM_DATASET_FILENAME = "custom_samples.jsonl"


def _clamp(val: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, float(val)))


def generate_synthetic_dataset(
    samples_per_class: int = 300,
    seed: int = 42,
) -> tuple[list[tuple[float, ...]], list[str]]:
    """Generate stratified 10D network flow vectors with realistic boundary variance."""
    n = max(20, int(samples_per_class))
    rng = random.Random(seed)
    features: list[tuple[float, ...]] = []
    labels: list[str] = []

    for cls in ML_CLASSES:
        for idx in range(n):
            # ~5% borderline samples inject realistic class overlap so CV metrics aren't 100% trivial
            borderline = (idx % 20 == 0)
            if cls == "BENIGN":
                pkt_rate = _clamp(rng.gauss(10.5 if borderline else 3.2, 2.2), 0.3, 16.0)
                arp_ratio = _clamp(rng.gauss(0.45 if borderline else 0.16, 0.12), 0.0, 0.68)
                arp_reply_ratio = (
                    _clamp(rng.gauss(0.42 if borderline else 0.14, 0.14), 0.0, 0.68)
                    if arp_ratio > 0.02
                    else 0.0
                )
                dns_ratio = _clamp(rng.gauss(0.48 if borderline else 0.22, 0.14), 0.0, 0.72)
                uniq_ips = float(rng.randint(3, 8) if borderline else rng.randint(1, 3))
                uniq_ports = float(rng.randint(4, 10) if borderline else rng.randint(1, 5))
                avg_size = _clamp(rng.gauss(380.0, 230.0), 54.0, 1320.0)
                iat_ms = _clamp(1000.0 / max(0.3, pkt_rate) + rng.gauss(0.0, 45.0), 45.0, 2000.0)
                ip_ent = _clamp(rng.gauss(2.1 if borderline else 0.72, 0.55), 0.0, 3.05)
                dns_ent = (
                    _clamp(rng.gauss(3.45 if borderline else 2.05, 0.75), 0.0, 3.85)
                    if dns_ratio > 0.05
                    else 0.0
                )
            elif cls == "ARP_SPOOF_MITM":
                pkt_rate = _clamp(rng.gauss(9.0, 4.0), 2.5, 26.0)
                arp_ratio = _clamp(rng.gauss(0.62 if borderline else 0.85, 0.12), 0.36, 1.0)
                arp_reply_ratio = _clamp(rng.gauss(0.46 if borderline else 0.83, 0.13), 0.25, 1.0)
                dns_ratio = _clamp(rng.gauss(0.04, 0.05), 0.0, 0.22)
                uniq_ips = float(rng.randint(1, 4))
                uniq_ports = float(rng.choice((0, 0, 0, 1, 2)))
                avg_size = _clamp(rng.gauss(58.0, 10.0), 42.0, 110.0)
                iat_ms = _clamp(1000.0 / max(1.0, pkt_rate) + rng.gauss(0.0, 20.0), 30.0, 360.0)
                ip_ent = _clamp(rng.gauss(0.75, 0.50), 0.0, 1.85)
                dns_ent = _clamp(rng.gauss(0.25, 0.35), 0.0, 1.5)
            elif cls == "ARP_FLOOD_SCAN":
                pkt_rate = _clamp(rng.gauss(14.5 if borderline else 40.0, 16.0), 8.5, 120.0)
                arp_ratio = _clamp(rng.gauss(0.65 if borderline else 0.91, 0.09), 0.45, 1.0)
                arp_reply_ratio = _clamp(rng.gauss(0.32 if borderline else 0.14, 0.12), 0.0, 0.58)
                dns_ratio = _clamp(rng.gauss(0.02, 0.03), 0.0, 0.12)
                uniq_ips = float(rng.randint(4, 11) if borderline else rng.randint(9, 64))
                uniq_ports = float(rng.choice((0, 0, 1)))
                avg_size = _clamp(rng.gauss(52.0, 8.0), 42.0, 88.0)
                iat_ms = _clamp(1000.0 / max(4.0, pkt_rate) + rng.gauss(0.0, 7.0), 5.0, 115.0)
                ip_ent = _clamp(rng.gauss(2.25 if borderline else 3.85, 0.72), 1.4, 5.8)
                dns_ent = 0.0
            elif cls == "DNS_ANOMALY":
                pkt_rate = _clamp(rng.gauss(13.5, 7.2), 2.5, 42.0)
                arp_ratio = _clamp(rng.gauss(0.06, 0.06), 0.0, 0.25)
                arp_reply_ratio = _clamp(rng.gauss(0.08, 0.08), 0.0, 0.35)
                dns_ratio = _clamp(rng.gauss(0.55 if borderline else 0.83, 0.14), 0.35, 1.0)
                uniq_ips = float(rng.randint(1, 4))
                uniq_ports = float(rng.randint(1, 3))
                avg_size = _clamp(rng.gauss(145.0, 45.0), 68.0, 360.0)
                iat_ms = _clamp(1000.0 / max(2.0, pkt_rate) + rng.gauss(0.0, 22.0), 15.0, 380.0)
                ip_ent = _clamp(rng.gauss(0.75, 0.55), 0.0, 2.0)
                dns_ent = _clamp(rng.gauss(3.25 if borderline else 4.22, 0.42), 2.6, 5.4)
            else:  # RECON_PORT_SCAN
                pkt_rate = _clamp(rng.gauss(12.0 if borderline else 33.0, 15.0), 6.0, 95.0)
                arp_ratio = _clamp(rng.gauss(0.05, 0.05), 0.0, 0.20)
                arp_reply_ratio = _clamp(rng.gauss(0.05, 0.06), 0.0, 0.28)
                dns_ratio = _clamp(rng.gauss(0.05, 0.05), 0.0, 0.22)
                uniq_ips = float(rng.randint(1, 18))
                uniq_ports = float(rng.randint(4, 10) if borderline else rng.randint(9, 140))
                avg_size = _clamp(rng.gauss(68.0, 16.0), 50.0, 180.0)
                iat_ms = _clamp(1000.0 / max(4.0, pkt_rate) + rng.gauss(0.0, 12.0), 8.0, 160.0)
                ip_ent = _clamp(rng.gauss(1.5, 1.05), 0.0, 4.1)
                dns_ent = _clamp(rng.gauss(0.45, 0.65), 0.0, 2.5)

            features.append(
                (
                    round(pkt_rate, 4),
                    round(arp_ratio, 4),
                    round(arp_reply_ratio, 4),
                    round(dns_ratio, 4),
                    uniq_ips,
                    uniq_ports,
                    round(avg_size, 2),
                    round(iat_ms, 2),
                    round(ip_ent, 4),
                    round(dns_ent, 4),
                )
            )
            labels.append(cls)

    return features, labels


def _parse_csv_rows(reader: csv.DictReader[str]) -> tuple[list[tuple[float, ...]], list[str]]:
    if not reader.fieldnames:
        raise ValueError("CSV file has no header row")
    missing = [col for col in (*ML_FEATURE_NAMES, "label") if col not in reader.fieldnames]
    if missing:
        raise ValueError(f"CSV missing required columns: {missing}")

    features: list[tuple[float, ...]] = []
    labels: list[str] = []
    for row in reader:
        lbl = str(row.get("label") or "").strip().upper()
        if lbl not in ML_CLASSES:
            raise ValueError(f"Unsupported label {lbl!r}; expected one of {ML_CLASSES}")
        vec = tuple(float(row[col]) for col in ML_FEATURE_NAMES)
        features.append(vec)
        labels.append(lbl)
    if not features:
        raise ValueError("CSV dataset contains 0 rows")
    return features, labels


def _load_csv_dataset(csv_path: str | Path) -> tuple[list[tuple[float, ...]], list[str]]:
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"CSV dataset not found: {path}")
    with path.open("r", encoding="utf-8", newline="") as fh:
        return _parse_csv_rows(csv.DictReader(fh))


def _custom_dataset_path(out_dir: str | Path) -> Path:
    return Path(out_dir) / CUSTOM_DATASET_FILENAME


def load_custom_samples_with_sources(
    out_dir: str | Path = DEFAULT_ML_DIR,
) -> tuple[list[tuple[float, ...]], list[str], list[str]]:
    """Load all persisted labeled custom 10D flow samples with their source filenames."""
    path = _custom_dataset_path(out_dir)
    if not path.is_file():
        return [], [], []

    features: list[tuple[float, ...]] = []
    labels: list[str] = []
    sources: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
            lbl = str(rec.get("label", "")).strip().upper()
            vec_raw = rec.get("features") or []
            src = str(rec.get("source") or "unknown").strip() or "unknown"
            if lbl in ML_CLASSES and len(vec_raw) == len(ML_FEATURE_NAMES):
                features.append(tuple(float(v) for v in vec_raw))
                labels.append(lbl)
                sources.append(src)
        except Exception:
            continue
    return features, labels, sources


def load_custom_samples(out_dir: str | Path = DEFAULT_ML_DIR) -> tuple[list[tuple[float, ...]], list[str]]:
    """Load all persisted labeled custom 10D flow samples from custom_samples.jsonl."""
    features, labels, _ = load_custom_samples_with_sources(out_dir)
    return features, labels


def get_custom_dataset_summary(out_dir: str | Path = DEFAULT_ML_DIR) -> dict[str, Any]:
    """Summarize stored real PCAP/CSV custom samples by class and source file."""
    path = _custom_dataset_path(out_dir)
    by_class = {cls: 0 for cls in ML_CLASSES}
    sources: Counter[str] = Counter()
    total = 0

    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            raw = line.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
                lbl = str(rec.get("label", "")).strip().upper()
                vec_raw = rec.get("features") or []
                if lbl in by_class and len(vec_raw) == len(ML_FEATURE_NAMES):
                    by_class[lbl] += 1
                    total += 1
                    src = str(rec.get("source") or "unknown").strip()
                    if src:
                        sources[src] += 1
            except Exception:
                continue

    return {
        "total_samples": total,
        "by_class": by_class,
        "sources": [{"source": name, "count": cnt} for name, cnt in sources.most_common(12)],
    }


def _append_custom_records(
    vectors: Sequence[tuple[float, ...]],
    labels: Sequence[str],
    source_name: str,
    out_dir: str | Path,
) -> int:
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    path = _custom_dataset_path(target_dir)
    now_iso = datetime.now(timezone.utc).isoformat()
    safe_source = Path(str(source_name or "upload")).name or "upload"

    lines = [
        json.dumps(
            {
                "label": lbl,
                "source": safe_source,
                "added_at": now_iso,
                "features": [float(v) for v in vec],
            }
        )
        for vec, lbl in zip(vectors, labels)
    ]
    with path.open("a", encoding="utf-8") as fh:
        for ln in lines:
            fh.write(ln + "\n")
    return len(lines)


def append_custom_pcap_samples(
    label: str,
    pcap_bytes: bytes,
    filename: str = "labeled.pcap",
    out_dir: str | Path = DEFAULT_ML_DIR,
) -> dict[str, Any]:
    """Extract 10D flow windows from uploaded labeled PCAP bytes and persist to custom_samples.jsonl."""
    norm_label = str(label or "").strip().upper()
    if norm_label not in ML_CLASSES:
        raise ValueError(f"Unsupported label {label!r}; expected one of {ML_CLASSES}")

    vectors = extract_pcap_bytes_windows(pcap_bytes, window_seconds=2.0, min_packets=2)
    if not vectors:
        raise ValueError("No valid multi-packet MAC flow windows extracted from PCAP")

    added = _append_custom_records(vectors, [norm_label] * len(vectors), filename, out_dir)
    return {
        "added_samples": added,
        "label": norm_label,
        "dataset": get_custom_dataset_summary(out_dir),
    }


def append_custom_csv_samples(
    csv_text: str,
    filename: str = "dataset.csv",
    out_dir: str | Path = DEFAULT_ML_DIR,
) -> dict[str, Any]:
    """Parse labeled 10D flow CSV text and append validated rows to custom_samples.jsonl."""
    text = str(csv_text or "").strip()
    if not text:
        raise ValueError("CSV payload is empty")
    vectors, labels = _parse_csv_rows(csv.DictReader(io.StringIO(text)))
    added = _append_custom_records(vectors, labels, filename, out_dir)
    return {
        "added_samples": added,
        "dataset": get_custom_dataset_summary(out_dir),
    }


def clear_custom_samples(out_dir: str | Path = DEFAULT_ML_DIR) -> int:
    """Delete persisted custom_samples.jsonl and return count of removed samples."""
    summary = get_custom_dataset_summary(out_dir)
    removed = int(summary["total_samples"])
    path = _custom_dataset_path(out_dir)
    if path.exists():
        path.unlink(missing_ok=True)
    return removed


def _compute_metrics_from_predictions(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    labels: Sequence[str],
) -> dict[str, Any]:
    idx_map = {lbl: idx for idx, lbl in enumerate(labels)}
    k = len(labels)
    matrix = [[0 for _ in range(k)] for _ in range(k)]
    for yt, yp in zip(y_true, y_pred):
        if yt in idx_map and yp in idx_map:
            matrix[idx_map[yt]][idx_map[yp]] += 1

    total = len(y_true)
    correct = sum(matrix[i][i] for i in range(k))
    accuracy = (correct / total) if total > 0 else 0.0

    per_class: dict[str, dict[str, Any]] = {}
    precisions: list[float] = []
    recalls: list[float] = []
    f1s: list[float] = []
    weighted_f1_num = 0.0

    for i, lbl in enumerate(labels):
        tp = matrix[i][i]
        fp = sum(matrix[r][i] for r in range(k) if r != i)
        fn = sum(matrix[i][c] for c in range(k) if c != i)
        support = sum(matrix[i])
        prec = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        rec = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        per_class[lbl] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": support,
        }
        if support > 0:
            precisions.append(prec)
            recalls.append(rec)
            f1s.append(f1)
            weighted_f1_num += f1 * support

    macro_p = (sum(precisions) / len(precisions)) if precisions else 0.0
    macro_r = (sum(recalls) / len(recalls)) if recalls else 0.0
    macro_f1 = (sum(f1s) / len(f1s)) if f1s else 0.0
    weighted_f1 = (weighted_f1_num / total) if total > 0 else 0.0

    return {
        "accuracy": round(accuracy, 4),
        "macro_precision": round(macro_p, 4),
        "macro_recall": round(macro_r, 4),
        "macro_f1": round(macro_f1, 4),
        "weighted_f1": round(weighted_f1, 4),
        "per_class": per_class,
        "confusion_matrix": {
            "labels": list(labels),
            "matrix": matrix,
        },
    }


def _stratified_split(
    X: Sequence[tuple[float, ...]],
    y: Sequence[str],
    test_ratio: float = 0.2,
    seed: int = 42,
) -> tuple[list[tuple[float, ...]], list[tuple[float, ...]], list[str], list[str]]:
    by_class: dict[str, list[tuple[float, ...]]] = {c: [] for c in ML_CLASSES}
    for vec, lbl in zip(X, y):
        by_class.setdefault(lbl, []).append(vec)
    rng = random.Random(seed)
    x_tr: list[tuple[float, ...]] = []
    x_te: list[tuple[float, ...]] = []
    y_tr: list[str] = []
    y_te: list[str] = []
    for lbl, rows in by_class.items():
        if not rows:
            continue
        shuffled = list(rows)
        rng.shuffle(shuffled)
        n_test = max(1, int(round(len(shuffled) * test_ratio))) if len(shuffled) >= 5 else 0
        for row in shuffled[:n_test]:
            x_te.append(row)
            y_te.append(lbl)
        for row in shuffled[n_test:]:
            x_tr.append(row)
            y_tr.append(lbl)
    return x_tr, x_te, y_tr, y_te


def _evaluate_real_only_cv(
    X_real: Sequence[tuple[float, ...]],
    y_real: Sequence[str],
    sources_real: Sequence[str],
    *,
    n_estimators: int,
    max_depth: int | None,
    min_samples_leaf: int,
    max_features: str | float,
    seed: int,
) -> dict[str, Any]:
    """Evaluate generalization strictly on real PCAP windows (both StratifiedKFold and source-grouped CV)."""
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold, cross_val_score

    counts = dict(Counter(y_real))
    unique_sources = sorted(set(sources_real))
    summary: dict[str, Any] = {
        "real_samples": len(X_real),
        "unique_sources": len(unique_sources),
        "by_class": counts,
        "stratified_folds": 0,
        "stratified_cv_f1_mean": 0.0,
        "stratified_cv_f1_std": 0.0,
        "grouped_folds": 0,
        "grouped_cv_f1_mean": 0.0,
        "grouped_cv_f1_std": 0.0,
    }
    if len(X_real) < 10 or len(counts) < 2:
        return summary

    X_arr = np.asarray(X_real, dtype=float)
    y_arr = np.asarray(y_real)
    g_arr = np.asarray(sources_real)

    def _make_rf() -> RandomForestClassifier:
        return RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            min_samples_leaf=min_samples_leaf,
            max_features=max_features,
            class_weight="balanced",
            random_state=seed,
            n_jobs=1,
        )

    min_cls = min(counts.values())
    if min_cls >= 2:
        s_splits = min(5, min_cls)
        skf = StratifiedKFold(n_splits=s_splits, shuffle=True, random_state=seed)
        s_scores = cross_val_score(_make_rf(), X_arr, y_arr, cv=skf, scoring="f1_macro", n_jobs=-1)
        summary["stratified_folds"] = s_splits
        summary["stratified_cv_f1_mean"] = round(float(np.mean(s_scores)), 4)
        summary["stratified_cv_f1_std"] = round(float(np.std(s_scores)), 4)

    # Leakage-resistant evaluation: keep all windows from a given PCAP file in the same fold
    per_class_sources: dict[str, set[str]] = defaultdict(set)
    for lbl, src in zip(y_real, sources_real):
        per_class_sources[lbl].add(src)
    min_cls_sources = min((len(s) for s in per_class_sources.values()), default=0)
    if len(unique_sources) >= 3 and min_cls_sources >= 2:
        g_splits = min(5, len(unique_sources), max(2, min_cls_sources))
        try:
            sgkf = StratifiedGroupKFold(n_splits=g_splits, shuffle=True, random_state=seed)
            g_scores = cross_val_score(
                _make_rf(), X_arr, y_arr, groups=g_arr, cv=sgkf, scoring="f1_macro", n_jobs=-1
            )
            summary["grouped_folds"] = g_splits
            summary["grouped_cv_f1_mean"] = round(float(np.mean(g_scores)), 4)
            summary["grouped_cv_f1_std"] = round(float(np.std(g_scores)), 4)
        except Exception:
            pass

    return summary


def _compute_threshold_sweep(
    y_test: Sequence[str],
    y_proba: Any,
    classes: Sequence[str],
    thresholds: Sequence[float] = (0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.92, 0.95),
) -> list[dict[str, Any]]:
    """Measure Precision, Recall, F1 and BENIGN False Positive Rate across confidence thresholds."""
    cls_list = [str(c) for c in classes]
    total_attacks = sum(1 for yt in y_test if yt != "BENIGN")
    total_benign = sum(1 for yt in y_test if yt == "BENIGN")

    preds_top: list[tuple[str, float]] = []
    for row in y_proba:
        best_idx = max(range(len(cls_list)), key=lambda i: float(row[i]))
        preds_top.append((cls_list[best_idx], float(row[best_idx])))

    results: list[dict[str, Any]] = []
    for tau in thresholds:
        tp = 0
        fp = 0
        correct_class_tp = 0
        for yt, (yp, conf) in zip(y_test, preds_top):
            flagged = yp != "BENIGN" and conf >= tau
            if yt != "BENIGN":
                if flagged:
                    tp += 1
                    if yp == yt:
                        correct_class_tp += 1
            else:
                if flagged:
                    fp += 1
        prec = (tp / (tp + fp)) if (tp + fp) > 0 else 1.0
        rec = (tp / total_attacks) if total_attacks > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        fpr = (fp / total_benign) if total_benign > 0 else 0.0
        results.append(
            {
                "threshold": round(float(tau), 2),
                "attack_precision": round(prec, 4),
                "attack_recall": round(rec, 4),
                "attack_f1": round(f1, 4),
                "benign_fpr": round(fpr, 4),
                "flagged_attacks": tp,
                "exact_class_attacks": correct_class_tp,
                "false_positives": fp,
                "total_attacks": total_attacks,
                "total_benign": total_benign,
            }
        )
    return results


def _tune_and_fit_isolation_forest(
    X_train: Sequence[tuple[float, ...]],
    y_train: Sequence[str],
    X_test: Sequence[tuple[float, ...]],
    y_test: Sequence[str],
    *,
    seed: int,
    contamination: float = 0.05,
    n_estimators: int = 100,
    tune: bool = False,
) -> tuple[Any, dict[str, Any]]:
    """Optionally tune IsolationForest on an internal train/val split (zero test leakage) and evaluate on test."""
    import numpy as np
    from sklearn.ensemble import IsolationForest as SkIsolationForest
    from sklearn.metrics import roc_auc_score
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    def _fit_pipe(benign_rows: Sequence[tuple[float, ...]], n_est: int, cont: float) -> Pipeline:
        pipe = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "iforest",
                    SkIsolationForest(
                        n_estimators=int(n_est),
                        contamination=float(cont),
                        random_state=seed,
                    ),
                ),
            ]
        )
        pipe.fit(np.asarray(benign_rows, dtype=float))
        return pipe

    def _eval_binary(pipe: Pipeline, X_eval: Sequence[tuple[float, ...]], y_eval: Sequence[str]) -> dict[str, Any]:
        if not X_eval:
            return {
                "benign_fpr": 0.0,
                "attack_recall": 0.0,
                "binary_f1": 0.0,
                "roc_auc": 0.0,
                "benign_p95_score": 0.58,
            }
        arr = np.asarray(X_eval, dtype=float)
        scores = np.clip(-pipe.score_samples(arr), 0.0, 1.0)
        preds = pipe.predict(arr)
        y_bin = np.asarray([0 if lbl == "BENIGN" else 1 for lbl in y_eval], dtype=int)
        pred_bin = np.asarray([1 if int(p) == -1 else 0 for p in preds], dtype=int)

        benign_mask = y_bin == 0
        attack_mask = y_bin == 1
        fp = int(np.sum((pred_bin == 1) & benign_mask))
        tp = int(np.sum((pred_bin == 1) & attack_mask))
        n_ben = int(np.sum(benign_mask))
        n_att = int(np.sum(attack_mask))
        fpr = (fp / n_ben) if n_ben > 0 else 0.0
        rec = (tp / n_att) if n_att > 0 else 0.0
        prec = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        auc = 0.0
        if n_ben > 0 and n_att > 0:
            try:
                auc = float(roc_auc_score(y_bin, scores))
            except Exception:
                auc = 0.0
        ben_scores = scores[benign_mask]
        p95 = float(np.percentile(ben_scores, 95)) if len(ben_scores) > 0 else 0.58
        return {
            "benign_fpr": round(fpr, 4),
            "attack_recall": round(rec, 4),
            "binary_f1": round(f1, 4),
            "roc_auc": round(auc, 4),
            "benign_p95_score": round(p95, 4),
        }

    chosen_cont = float(contamination)
    chosen_trees = int(n_estimators)
    val_trials: list[dict[str, Any]] = []

    if tune and len(X_train) >= 40:
        X_sub_tr, X_sub_val, y_sub_tr, y_sub_val = _stratified_split(
            X_train, y_train, test_ratio=0.2, seed=seed + 7
        )
        sub_benign = [row for row, lbl in zip(X_sub_tr, y_sub_tr) if lbl == "BENIGN"]
        if len(sub_benign) >= 15 and X_sub_val:
            for n_est in (100, 150):
                for cont in (0.02, 0.03, 0.05, 0.08, 0.10):
                    cand_pipe = _fit_pipe(sub_benign, n_est, cont)
                    ev = _eval_binary(cand_pipe, X_sub_val, y_sub_val)
                    val_trials.append(
                        {
                            "n_estimators": n_est,
                            "contamination": cont,
                            **ev,
                        }
                    )
            if val_trials:
                low_fpr = [t for t in val_trials if t["benign_fpr"] <= 0.10]
                pool = low_fpr or val_trials
                best_trial = max(
                    pool,
                    key=lambda t: (t["binary_f1"], t["roc_auc"], -t["benign_fpr"]),
                )
                chosen_trees = int(best_trial["n_estimators"])
                chosen_cont = float(best_trial["contamination"])

    benign_train = [row for row, lbl in zip(X_train, y_train) if lbl == "BENIGN"]
    final_pipe = _fit_pipe(benign_train or list(X_train), chosen_trees, chosen_cont)
    test_eval = _eval_binary(final_pipe, X_test, y_test)
    rec_thresh = round(max(0.55, min(0.72, test_eval["benign_p95_score"])), 3)

    return final_pipe, {
        "n_estimators": chosen_trees,
        "contamination": chosen_cont,
        "tuned": bool(tune and len(val_trials) > 0),
        "test_benign_fpr": test_eval["benign_fpr"],
        "test_attack_recall": test_eval["attack_recall"],
        "test_binary_f1": test_eval["binary_f1"],
        "test_roc_auc": test_eval["roc_auc"],
        "benign_p95_score": test_eval["benign_p95_score"],
        "recommended_score_threshold": rec_thresh,
        "validation_trials": sorted(
            val_trials, key=lambda t: (t["binary_f1"], t["roc_auc"]), reverse=True
        )[:6],
    }


def train_hybrid_models(
    *,
    out_dir: str | Path = DEFAULT_ML_DIR,
    csv_path: str | Path | None = None,
    pcap_labeled: Sequence[tuple[str, str | Path]] | None = None,
    include_synthetic: bool = True,
    samples_per_class: int = 300,
    n_estimators: int = 100,
    max_depth: int | None = 12,
    min_samples_leaf: int = 2,
    max_features: str | float = "sqrt",
    iforest_contamination: float = 0.05,
    tune_hyperparameters: bool = False,
    seed: int = 42,
) -> dict[str, Any]:
    """Train scikit-learn RandomForestClassifier + IsolationForest (with optional GridSearchCV tuning)."""
    import joblib
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import GridSearchCV, StratifiedKFold, cross_val_score

    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    stale_fallback = target_dir / "fallback_model.json"
    if stale_fallback.exists():
        stale_fallback.unlink(missing_ok=True)

    X_all: list[tuple[float, ...]] = []
    y_all: list[str] = []

    X_custom, y_custom, src_custom = load_custom_samples_with_sources(target_dir)
    X_all.extend(X_custom)
    y_all.extend(y_custom)

    if csv_path:
        X_csv, y_csv = _load_csv_dataset(csv_path)
        X_all.extend(X_csv)
        y_all.extend(y_csv)

    if pcap_labeled:
        for raw_label, raw_path in pcap_labeled:
            lbl = str(raw_label).strip().upper()
            if lbl not in ML_CLASSES:
                raise ValueError(f"Unsupported PCAP label {lbl!r}; expected one of {ML_CLASSES}")
            vecs = extract_pcap_windows(raw_path, min_packets=2)
            X_all.extend(vecs)
            y_all.extend([lbl] * len(vecs))

    class_counts_real = Counter(y_all)
    if include_synthetic or len(class_counts_real) < 2 or min(class_counts_real.values(), default=0) < 5:
        X_syn, y_syn = generate_synthetic_dataset(samples_per_class=samples_per_class, seed=seed)
        X_all.extend(X_syn)
        y_all.extend(y_syn)

    X_train, X_test, y_train, y_test = _stratified_split(X_all, y_all, test_ratio=0.2, seed=seed)
    class_counts = dict(Counter(y_all))
    trained_at = datetime.now(timezone.utc).isoformat()

    X_all_arr = np.asarray(X_all, dtype=float)
    y_all_arr = np.asarray(y_all)
    X_tr_arr = np.asarray(X_train, dtype=float)
    y_tr_arr = np.asarray(y_train)
    X_te_arr = np.asarray(X_test, dtype=float)

    trees = max(10, int(n_estimators))
    depth: int | None = None if max_depth is None else max(3, int(max_depth))
    leaf = max(1, int(min_samples_leaf))
    feat_sel: str | float = max_features

    tuning_report: dict[str, Any] = {
        "enabled": bool(tune_hyperparameters),
        "method": "GridSearchCV (5-Fold StratifiedKFold, f1_macro)" if tune_hyperparameters else "fixed",
        "candidates_evaluated": 1,
        "baseline_train_cv_f1": 0.0,
        "best_train_cv_f1": 0.0,
        "top_candidates": [],
    }

    if tune_hyperparameters and len(X_train) >= 25:
        train_counts = Counter(y_train)
        gs_splits = min(5, min(train_counts.values())) if train_counts else 0
        if gs_splits >= 2:
            inner_cv = StratifiedKFold(n_splits=gs_splits, shuffle=True, random_state=seed)
            baseline_rf = RandomForestClassifier(
                n_estimators=trees,
                max_depth=depth,
                min_samples_leaf=leaf,
                max_features=feat_sel,
                class_weight="balanced",
                random_state=seed,
                n_jobs=1,
            )
            base_scores = cross_val_score(
                baseline_rf, X_tr_arr, y_tr_arr, cv=inner_cv, scoring="f1_macro", n_jobs=-1
            )
            tuning_report["baseline_train_cv_f1"] = round(float(np.mean(base_scores)), 4)

            param_grid = {
                "n_estimators": [100, 150, 200],
                "max_depth": [10, 14, 18, None],
                "min_samples_leaf": [1, 2, 4],
                "max_features": ["sqrt", 0.5],
            }
            gs = GridSearchCV(
                estimator=RandomForestClassifier(
                    class_weight="balanced",
                    random_state=seed,
                    n_jobs=1,
                ),
                param_grid=param_grid,
                scoring="f1_macro",
                cv=inner_cv,
                n_jobs=-1,
                refit=False,
                return_train_score=False,
            )
            gs.fit(X_tr_arr, y_tr_arr)
            best_p = gs.best_params_
            trees = int(best_p["n_estimators"])
            depth = None if best_p["max_depth"] is None else int(best_p["max_depth"])
            leaf = int(best_p["min_samples_leaf"])
            feat_sel = best_p["max_features"]

            cv_res = gs.cv_results_
            order = np.argsort(cv_res["rank_test_score"])
            top_rows: list[dict[str, Any]] = []
            for idx in order[:10]:
                p = cv_res["params"][int(idx)]
                top_rows.append(
                    {
                        "rank": int(cv_res["rank_test_score"][int(idx)]),
                        "n_estimators": int(p["n_estimators"]),
                        "max_depth": None if p["max_depth"] is None else int(p["max_depth"]),
                        "min_samples_leaf": int(p["min_samples_leaf"]),
                        "max_features": p["max_features"],
                        "cv_f1_mean": round(float(cv_res["mean_test_score"][int(idx)]), 4),
                        "cv_f1_std": round(float(cv_res["std_test_score"][int(idx)]), 4),
                    }
                )
            tuning_report["candidates_evaluated"] = int(len(cv_res["params"]))
            tuning_report["best_train_cv_f1"] = round(float(gs.best_score_), 4)
            tuning_report["top_candidates"] = top_rows

    rf_model = RandomForestClassifier(
        n_estimators=trees,
        max_depth=depth,
        min_samples_leaf=leaf,
        max_features=feat_sel,
        class_weight="balanced",
        random_state=seed,
        n_jobs=-1,
    )

    # 5-fold stratified cross-validation on full merged dataset
    min_cls_n = min(class_counts.values()) if class_counts else 0
    cv_splits = min(5, min_cls_n) if min_cls_n >= 2 else 0
    if cv_splits >= 2:
        cv = StratifiedKFold(n_splits=cv_splits, shuffle=True, random_state=seed)
        cv_est = RandomForestClassifier(
            n_estimators=trees,
            max_depth=depth,
            min_samples_leaf=leaf,
            max_features=feat_sel,
            class_weight="balanced",
            random_state=seed,
            n_jobs=1,
        )
        cv_scores = cross_val_score(
            cv_est, X_all_arr, y_all_arr, cv=cv, scoring="f1_macro", n_jobs=-1
        )
        cv_f1_mean = round(float(np.mean(cv_scores)), 4)
        cv_f1_std = round(float(np.std(cv_scores)), 4)
    else:
        cv_f1_mean = 0.0
        cv_f1_std = 0.0

    rf_model.fit(X_tr_arr, y_train)
    y_pred = rf_model.predict(X_te_arr).tolist()
    y_proba = rf_model.predict_proba(X_te_arr)

    metrics = _compute_metrics_from_predictions(y_test, y_pred, ML_CLASSES)
    roc_auc_macro = 0.0
    try:
        present_labels = set(y_test)
        if len(present_labels) == len(rf_model.classes_) and len(present_labels) >= 2:
            roc_auc_macro = round(
                float(
                    roc_auc_score(
                        y_test,
                        y_proba,
                        labels=rf_model.classes_,
                        multi_class="ovr",
                        average="macro",
                    )
                ),
                4,
            )
    except Exception:
        roc_auc_macro = 0.0

    # Fit (and optionally tune) Unsupervised Isolation Forest strictly on BENIGN training vectors
    iforest_pipe, iforest_eval = _tune_and_fit_isolation_forest(
        X_train,
        y_train,
        X_test,
        y_test,
        seed=seed,
        contamination=iforest_contamination,
        n_estimators=100,
        tune=tune_hyperparameters,
    )

    real_only_eval = _evaluate_real_only_cv(
        X_custom,
        y_custom,
        src_custom,
        n_estimators=trees,
        max_depth=depth,
        min_samples_leaf=leaf,
        max_features=feat_sel,
        seed=seed,
    )
    threshold_sweep = _compute_threshold_sweep(y_test, y_proba, rf_model.classes_)

    importances = rf_model.feature_importances_.tolist()
    feat_imp = sorted(
        [
            {"feature": name, "importance": round(float(val), 4)}
            for name, val in zip(ML_FEATURE_NAMES, importances)
        ],
        key=lambda item: item["importance"],
        reverse=True,
    )

    tuning_report["best_params"] = {
        "n_estimators": trees,
        "max_depth": depth,
        "min_samples_leaf": leaf,
        "max_features": feat_sel,
        "iforest_n_estimators": iforest_eval["n_estimators"],
        "iforest_contamination": iforest_eval["contamination"],
    }
    tuning_report["iforest_eval"] = iforest_eval
    tuning_report["real_only_eval"] = real_only_eval
    tuning_report["threshold_sweep"] = threshold_sweep

    bundle = {
        "backend": "scikit-learn",
        "rf_model": rf_model,
        "iforest_model": iforest_pipe,
        "classes": list(rf_model.classes_),
        "feature_names": list(ML_FEATURE_NAMES),
        "best_params": tuning_report["best_params"],
        "trained_at": trained_at,
    }
    joblib.dump(bundle, target_dir / BUNDLE_FILENAME)

    dataset_summary = get_custom_dataset_summary(target_dir)
    report = {
        "backend": "scikit-learn",
        "model_type": "Hybrid RandomForestClassifier + IsolationForest",
        "n_estimators": trees,
        "max_depth": depth,
        "min_samples_leaf": leaf,
        "max_features": feat_sel,
        "iforest_contamination": iforest_eval["contamination"],
        "classes": list(ML_CLASSES),
        "features": list(ML_FEATURE_NAMES),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "custom_samples": dataset_summary["total_samples"],
        "synthetic_included": bool(include_synthetic),
        "class_distribution": class_counts,
        "metrics": {
            "accuracy": metrics["accuracy"],
            "macro_precision": metrics["macro_precision"],
            "macro_recall": metrics["macro_recall"],
            "macro_f1": metrics["macro_f1"],
            "weighted_f1": metrics["weighted_f1"],
            "roc_auc_macro": roc_auc_macro,
            "cv_folds": cv_splits,
            "cv_f1_mean": cv_f1_mean,
            "cv_f1_std": cv_f1_std,
            "per_class": metrics["per_class"],
        },
        "confusion_matrix": metrics["confusion_matrix"],
        "feature_importance": feat_imp,
        "tuning": tuning_report,
        "trained_at": trained_at,
    }
    (target_dir / METRICS_FILENAME).write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train Hybrid scikit-learn Random Forest + Isolation Forest IDPS models"
    )
    parser.add_argument("--csv", default=None, help="Optional labeled CSV dataset path")
    parser.add_argument(
        "--pcap",
        action="append",
        default=[],
        help="Optional labeled capture in LABEL=/path/to/file.pcap format (repeatable)",
    )
    parser.add_argument(
        "--no-synthetic",
        action="store_true",
        help="Disable synthetic bootstrap samples (use only custom/CSV/PCAP datasets)",
    )
    parser.add_argument(
        "--samples-per-class",
        type=int,
        default=300,
        help="Synthetic baseline samples per class (default: 300)",
    )
    parser.add_argument("--n-estimators", type=int, default=150, help="Random Forest tree count")
    parser.add_argument("--max-depth", type=int, default=16, help="Random Forest max tree depth")
    parser.add_argument("--min-samples-leaf", type=int, default=2, help="Random Forest min samples per leaf")
    parser.add_argument("--max-features", default="sqrt", help="Random Forest max_features (sqrt, log2, or float)")
    parser.add_argument("--iforest-contamination", type=float, default=0.05, help="Isolation Forest contamination")
    parser.add_argument(
        "--tune",
        action="store_true",
        help="Run GridSearchCV hyperparameter tuning for RF + validation tuning for Isolation Forest",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument(
        "--out-dir",
        default=str(DEFAULT_ML_DIR),
        help=f"Output artifact directory (default: {DEFAULT_ML_DIR})",
    )
    parser.add_argument("--json", action="store_true", help="Print full JSON training report")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    pcap_pairs: list[tuple[str, str]] = []
    for item in args.pcap:
        if "=" not in item:
            print(f"Error: --pcap must be LABEL=PATH, got {item!r}", file=sys.stderr)
            return 2
        lbl, path = item.split("=", 1)
        pcap_pairs.append((lbl.strip().upper(), path.strip()))

    raw_mf = str(args.max_features).strip()
    try:
        max_feat: str | float = float(raw_mf)
    except ValueError:
        max_feat = raw_mf

    report = train_hybrid_models(
        out_dir=args.out_dir,
        csv_path=args.csv,
        pcap_labeled=pcap_pairs,
        include_synthetic=not args.no_synthetic,
        samples_per_class=args.samples_per_class,
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        min_samples_leaf=args.min_samples_leaf,
        max_features=max_feat,
        iforest_contamination=args.iforest_contamination,
        tune_hyperparameters=bool(args.tune),
        seed=args.seed,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        m = report["metrics"]
        t = report.get("tuning") or {}
        real_ev = t.get("real_only_eval") or {}
        if_ev = t.get("iforest_eval") or {}
        print(f"=== Hybrid ML Training Complete ({report['backend']}) ===")
        print(
            f"Train: {report['train_samples']} | Test: {report['test_samples']} | "
            f"Custom: {report['custom_samples']} | Trees: {report['n_estimators']} | "
            f"Depth: {report['max_depth']} | MinLeaf: {report['min_samples_leaf']} | "
            f"MaxFeat: {report['max_features']} | Tuned: {t.get('enabled', False)}"
        )
        print(
            f"Accuracy: {m['accuracy'] * 100:.2f}% | Precision: {m['macro_precision'] * 100:.2f}% | "
            f"Recall: {m['macro_recall'] * 100:.2f}% | Macro F1: {m['macro_f1'] * 100:.2f}% | "
            f"5-Fold CV F1: {m['cv_f1_mean'] * 100:.2f}% (+/-{m['cv_f1_std'] * 100:.2f}%) | "
            f"ROC-AUC: {m['roc_auc_macro'] * 100:.2f}%"
        )
        if real_ev.get("real_samples"):
            print(
                f"Real-PCAP Only ({real_ev['real_samples']} wins, {real_ev['unique_sources']} files): "
                f"Stratified {real_ev['stratified_folds']}F F1={real_ev['stratified_cv_f1_mean'] * 100:.2f}% | "
                f"Grouped-by-File {real_ev['grouped_folds']}F F1={real_ev['grouped_cv_f1_mean'] * 100:.2f}%"
            )
        if if_ev:
            print(
                f"IsolationForest (trees={if_ev['n_estimators']}, cont={if_ev['contamination']}): "
                f"Test Attack Recall={if_ev['test_attack_recall'] * 100:.2f}% | "
                f"BENIGN FPR={if_ev['test_benign_fpr'] * 100:.2f}% | "
                f"ROC-AUC={if_ev['test_roc_auc'] * 100:.2f}% | "
                f"RecScoreThresh={if_ev['recommended_score_threshold']}"
            )
        print("Top Features:")
        for fi in report["feature_importance"][:5]:
            print(f"  - {fi['feature']}: {fi['importance'] * 100:.1f}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
