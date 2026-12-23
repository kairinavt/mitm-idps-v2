"""Ingest real labeled PCAP datasets into custom_samples.jsonl and train Hybrid ML models."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import random
from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, cross_val_score

from ml_features import ML_CLASSES, ML_FEATURE_NAMES, extract_pcap_windows
from train_ml import DEFAULT_ML_DIR, train_hybrid_models

# Feature indices matching ml_features.ML_FEATURE_NAMES
IDX_PKT_RATE = 0
IDX_ARP_RATIO = 1
IDX_ARP_REPLY_RATIO = 2
IDX_DNS_RATIO = 3
IDX_UNIQUE_DST_IPS = 4
IDX_UNIQUE_DST_PORTS = 5
IDX_MAX_DNS_ENTROPY = 9


def _matches_class_filter(label: str, vec: tuple[float, ...]) -> bool:
    """Filter multi-host capture windows so background chatter doesn't pollute attack labels."""
    pkt_rate = float(vec[IDX_PKT_RATE])
    arp_ratio = float(vec[IDX_ARP_RATIO])
    arp_reply_ratio = float(vec[IDX_ARP_REPLY_RATIO])
    dns_ratio = float(vec[IDX_DNS_RATIO])
    unique_dst_ips = float(vec[IDX_UNIQUE_DST_IPS])
    unique_dst_ports = float(vec[IDX_UNIQUE_DST_PORTS])
    max_dns_entropy = float(vec[IDX_MAX_DNS_ENTROPY])

    if label == "BENIGN":
        return arp_ratio < 0.25 and unique_dst_ports < 25.0 and max_dns_entropy < 3.6
    if label == "ARP_SPOOF_MITM":
        return (arp_ratio >= 0.08 and arp_reply_ratio >= 0.40) or (
            arp_ratio >= 0.25 and arp_reply_ratio >= 0.25
        )
    if label == "ARP_FLOOD_SCAN":
        return arp_ratio >= 0.50 and (unique_dst_ips >= 4.0 or pkt_rate >= 10.0)
    if label == "DNS_ANOMALY":
        return dns_ratio >= 0.30 and (max_dns_entropy >= 3.6 or pkt_rate >= 20.0)
    if label == "RECON_PORT_SCAN":
        return unique_dst_ports >= 4.0 and arp_ratio < 0.25
    return True


def _sample_balanced_by_file(
    per_file_windows: dict[str, list[tuple[float, ...]]],
    max_per_class: int,
    max_per_file: int,
    rng: random.Random,
) -> list[tuple[str, tuple[float, ...]]]:
    """Spread samples evenly across source files inside one class up to max_per_class."""
    non_empty = {src: list(wins) for src, wins in per_file_windows.items() if wins}
    if not non_empty:
        return []

    for wins in non_empty.values():
        rng.shuffle(wins)

    selected: list[tuple[str, tuple[float, ...]]] = []
    sources = sorted(non_empty.keys())
    cursors = {src: 0 for src in sources}
    file_cap = max(1, int(max_per_file))
    while len(selected) < max_per_class:
        progressed = False
        for src in sources:
            if len(selected) >= max_per_class:
                break
            idx = cursors[src]
            wins = non_empty[src]
            if idx < len(wins) and idx < file_cap:
                selected.append((src, wins[idx]))
                cursors[src] = idx + 1
                progressed = True
        if not progressed:
            break
    return selected


def ingest_real_pcaps(
    dataset_dir: Path,
    out_dir: Path = DEFAULT_ML_DIR,
    *,
    max_per_class: int = 400,
    max_per_file: int = 100,
    samples_per_class: int = 350,
    max_packets_per_file: int = 50_000,
    n_estimators: int = 150,
    max_depth: int = 16,
    seed: int = 42,
) -> dict[str, Any]:
    """Extract clean windows from <dataset_dir>/<CLASS>/*.pcap, write custom_samples.jsonl, and train."""
    if not dataset_dir.is_dir():
        raise FileNotFoundError(f"Dataset directory not found: {dataset_dir}")

    rng = random.Random(seed)
    all_records: list[dict[str, Any]] = []
    real_X: list[tuple[float, ...]] = []
    real_y: list[str] = []
    extraction_stats: dict[str, Any] = {}
    now_iso = datetime.now(timezone.utc).isoformat()

    for label in ML_CLASSES:
        cls_dir = dataset_dir / label
        per_file_raw: dict[str, int] = {}
        per_file_filtered: dict[str, list[tuple[float, ...]]] = {}

        if cls_dir.is_dir():
            files = sorted(
                p
                for p in cls_dir.iterdir()
                if p.is_file() and p.suffix.lower() in {".pcap", ".cap", ".pcapng"}
            )
            for p in files:
                raw_vecs = extract_pcap_windows(
                    p,
                    window_seconds=2.0,
                    min_packets=2,
                    max_packets=max_packets_per_file,
                )
                filtered = [v for v in raw_vecs if _matches_class_filter(label, v)]
                per_file_raw[p.name] = len(raw_vecs)
                if filtered:
                    per_file_filtered[p.name] = filtered

        chosen = _sample_balanced_by_file(
            per_file_filtered,
            max_per_class=max_per_class,
            max_per_file=max_per_file,
            rng=rng,
        )
        chosen_counts = Counter(src for src, _ in chosen)
        for src, vec in chosen:
            all_records.append(
                {
                    "label": label,
                    "source": src,
                    "added_at": now_iso,
                    "features": [float(v) for v in vec],
                }
            )
            real_X.append(vec)
            real_y.append(label)

        extraction_stats[label] = {
            "files": len(per_file_raw),
            "raw_windows": sum(per_file_raw.values()),
            "filtered_windows": sum(len(v) for v in per_file_filtered.values()),
            "selected_windows": len(chosen),
            "by_file_selected": dict(sorted(chosen_counts.items())),
        }

    # Evaluate purely on real PCAP windows via StratifiedKFold before blending bootstrap data
    real_cv_summary: dict[str, Any] = {"cv_splits": 0, "cv_f1_mean": 0.0, "cv_f1_std": 0.0}
    real_counts = Counter(real_y)
    min_real = min(real_counts.values()) if len(real_counts) == len(ML_CLASSES) else 0
    if min_real >= 2:
        splits = min(5, min_real)
        rf_eval = RandomForestClassifier(
            n_estimators=max(10, int(n_estimators)),
            max_depth=max(3, int(max_depth)),
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=seed,
            n_jobs=-1,
        )
        cv = StratifiedKFold(n_splits=splits, shuffle=True, random_state=seed)
        scores = cross_val_score(
            rf_eval,
            np.asarray(real_X, dtype=float),
            np.asarray(real_y),
            cv=cv,
            scoring="f1_macro",
        )
        real_cv_summary = {
            "cv_splits": splits,
            "cv_f1_mean": round(float(np.mean(scores)), 4),
            "cv_f1_std": round(float(np.std(scores)), 4),
            "total_real_windows": len(real_X),
            "counts": dict(real_counts),
        }

    # Write clean custom_samples.jsonl
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_path / "custom_samples.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for rec in all_records:
            fh.write(json.dumps(rec) + "\n")

    # Train production Hybrid RF + IsolationForest bundle (real PCAPs + balanced bootstrap)
    report = train_hybrid_models(
        out_dir=out_path,
        include_synthetic=True,
        samples_per_class=samples_per_class,
        n_estimators=n_estimators,
        max_depth=max_depth,
        seed=seed,
    )

    return {
        "extraction": extraction_stats,
        "real_only_cv": real_cv_summary,
        "production_report": report,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest labeled real PCAP captures and train Hybrid ML.")
    parser.add_argument(
        "--dataset-dir",
        type=Path,
        default=Path("/tmp/real_pcaps"),
        help="Directory organized as <dataset-dir>/<CLASS>/*.pcap",
    )
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_ML_DIR, help="Output ML artifacts directory")
    parser.add_argument("--max-per-class", type=int, default=400)
    parser.add_argument("--max-per-file", type=int, default=100)
    parser.add_argument("--samples-per-class", type=int, default=350)
    parser.add_argument("--n-estimators", type=int, default=150)
    parser.add_argument("--max-depth", type=int, default=16)
    args = parser.parse_args()

    result = ingest_real_pcaps(
        dataset_dir=args.dataset_dir,
        out_dir=args.out_dir,
        max_per_class=args.max_per_class,
        max_per_file=args.max_per_file,
        samples_per_class=args.samples_per_class,
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
    )

    print("=== Real PCAP Extraction Summary ===")
    for cls, info in result["extraction"].items():
        print(
            f"  {cls:16s} | files={info['files']} | raw={info['raw_windows']:5d} | "
            f"filtered={info['filtered_windows']:5d} | selected={info['selected_windows']:3d} | "
            f"sources={info['by_file_selected']}"
        )

    cv = result["real_only_cv"]
    print(
        f"\n=== Real-PCAP-Only Evaluation ({cv['cv_splits']}-Fold Stratified CV) ===\n"
        f"Total Real Windows: {cv.get('total_real_windows', 0)} | "
        f"Macro F1: {cv['cv_f1_mean'] * 100:.2f}% (+/- {cv['cv_f1_std'] * 100:.2f}%)"
    )

    rep = result["production_report"]
    m = rep["metrics"]
    print(
        f"\n=== Combined Production Model ({rep['backend']}, trees={rep['n_estimators']}) ===\n"
        f"Train: {rep['train_samples']} | Test: {rep['test_samples']} | Custom Real: {rep['custom_samples']}\n"
        f"Accuracy: {m['accuracy'] * 100:.2f}% | Precision: {m['macro_precision'] * 100:.2f}% | "
        f"Recall: {m['macro_recall'] * 100:.2f}% | Macro F1: {m['macro_f1'] * 100:.2f}% | "
        f"5-Fold CV F1: {m['cv_f1_mean'] * 100:.2f}% (+/-{m['cv_f1_std'] * 100:.2f}%) | "
        f"ROC-AUC: {m['roc_auc_macro'] * 100:.2f}%"
    )
    print("Top Features:")
    for item in rep["feature_importance"][:6]:
        print(f"  - {item['feature']}: {item['importance'] * 100:.1f}%")
    print("Confusion Matrix:")
    cm = rep["confusion_matrix"]
    print("  Labels:", cm["labels"])
    for lbl, row in zip(cm["labels"], cm["matrix"]):
        print(f"  {lbl:16s}: {row}")


if __name__ == "__main__":
    main()
