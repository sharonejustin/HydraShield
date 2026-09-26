#!/usr/bin/env python3
"""
evaluate.py

HydraShield FYP — Evaluation & Visualization

Runs the full pipeline on all 3 datasets and:
  - Computes detection metrics (Precision, Recall, F1, FPR)
  - Generates comparison plots
  - Saves results to results/ directory

Usage:
    cd ~/FYP/HydraShield
    source .venv/bin/activate
    python3 src/evaluate.py
"""

import os
import sys
import json

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")  # Non-interactive backend
import matplotlib.pyplot as plt

# Add project root to path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

from ssl_anomaly_model import SSLTrainer, compute_aggregate_features
from bdix_security_core import BDIxSecurityAgent


# Dataset definitions: (filename, true_attack, display_name)
DATASETS = [
    ("baseline.csv", False, "Baseline (Normal)"),
    ("jamming.csv", True, "Jamming Attack"),
    ("selective_forwarding.csv", True, "Selective Forwarding"),
]


def evaluate_dataset(trainer, agent, csv_path, is_attack, name):
    """Evaluate a single dataset and return metrics."""

    df = pd.read_csv(csv_path)
    features, _ = compute_aggregate_features(df)
    ssl_result = trainer.infer(features)
    action = agent.deliberate(ssl_result, telemetry_df=df)

    # Ground truth: every window is either attack or normal
    n_windows = len(ssl_result["anomaly_labels"])
    true_labels = np.array([1 if is_attack else 0] * n_windows)
    pred_labels = np.array(ssl_result["anomaly_labels"])
    scores = np.array(ssl_result["anomaly_scores"])

    # Compute metrics
    tp = int(np.sum((pred_labels == 1) & (true_labels == 1)))
    fp = int(np.sum((pred_labels == 1) & (true_labels == 0)))
    tn = int(np.sum((pred_labels == 0) & (true_labels == 0)))
    fn = int(np.sum((pred_labels == 0) & (true_labels == 1)))

    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = (
        2 * precision * recall / max(precision + recall, 1e-9)
    )
    fpr = fp / max(fp + tn, 1)
    accuracy = (tp + tn) / max(tp + fp + tn + fn, 1)

    return {
        "name": name,
        "csv": os.path.basename(csv_path),
        "is_attack": is_attack,
        "n_windows": n_windows,
        "anomaly_rate": ssl_result["anomaly_rate"],
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "accuracy": accuracy,
        "scores": scores,
        "threshold": ssl_result["threshold"],
        "plan": action["plan"],
        "action": action["action"],
        "detected_attack": action["beliefs"]["attack_type"],
        "confidence": action["beliefs"]["attack_confidence"],
        "network_health": action["beliefs"]["network_health"],
    }


def plot_reconstruction_errors(results, output_dir):
    """Plot reconstruction error distributions for all datasets."""

    fig, axes = plt.subplots(1, 3, figsize=(15, 4.5), sharey=False)
    fig.suptitle(
        "HydraShield — Reconstruction Error Distribution",
        fontsize=14, fontweight="bold",
    )

    colors = ["#2ecc71", "#e74c3c", "#f39c12"]
    threshold = results[0]["threshold"]

    for idx, (result, color) in enumerate(zip(results, colors)):
        ax = axes[idx]
        scores = result["scores"]

        ax.hist(
            scores, bins=50, alpha=0.7, color=color,
            edgecolor="white", linewidth=0.5,
        )
        ax.axvline(
            x=threshold,
            color="red", linestyle="--", linewidth=2,
            label=f"Threshold = {threshold:.3f}",
        )
        anom_rate = result["anomaly_rate"]
        ax.set_title(f"{result['name']}\n(Anomaly: {anom_rate:.1%})",
                     fontsize=11)
        ax.set_xlabel("Reconstruction Error (MSE)")
        ax.set_ylabel("Count")
        ax.legend(fontsize=8)

    plt.tight_layout()
    path = os.path.join(output_dir, "reconstruction_errors.png")
    plt.savefig(path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Saved: {path}")


def plot_comparison_bar(results, output_dir):
    """Plot comparison bar chart of anomaly rates and BDIx plans."""

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    fig.suptitle(
        "HydraShield — Detection Performance Comparison",
        fontsize=14, fontweight="bold",
    )

    names = [r["name"].replace(" ", "\n") for r in results]
    colors = ["#2ecc71", "#e74c3c", "#f39c12"]

    # Anomaly rates
    rates = [r["anomaly_rate"] * 100 for r in results]
    bars1 = ax1.bar(names, rates, color=colors, edgecolor="white",
                    linewidth=1.5)
    ax1.set_ylabel("Anomaly Rate (%)")
    ax1.set_title("SSL Anomaly Detection Rate")
    for bar, rate in zip(bars1, rates):
        ax1.text(
            bar.get_x() + bar.get_width() / 2, bar.get_height() + 1,
            f"{rate:.1f}%", ha="center", va="bottom", fontsize=10,
            fontweight="bold",
        )
    ax1.set_ylim(0, max(rates) * 1.3)

    # Plans selected
    health_colors = {
        "NOMINAL": "#2ecc71",
        "DEGRADED": "#f39c12",
        "CRITICAL": "#e74c3c",
    }
    bar_colors = [
        health_colors.get(r["network_health"], "#95a5a6")
        for r in results
    ]
    bars2 = ax2.bar(names, [1] * len(results), color=bar_colors,
                    edgecolor="white", linewidth=1.5)
    ax2.set_ylabel("")
    ax2.set_title("BDIx Security Response")
    ax2.set_yticks([])
    for bar, r in zip(bars2, results):
        ax2.text(
            bar.get_x() + bar.get_width() / 2, 0.5,
            f"{r['plan']}\n{r['action']}\n({r['network_health']})",
            ha="center", va="center", fontsize=9, fontweight="bold",
        )

    plt.tight_layout()
    path = os.path.join(output_dir, "detection_comparison.png")
    plt.savefig(path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Saved: {path}")


def main():
    model_path = os.path.join(
        PROJECT_ROOT, "models", "ssl_encoder_baseline.pt"
    )
    config_path = os.path.join(
        PROJECT_ROOT, "configs", "security_config.json"
    )
    output_dir = os.path.join(PROJECT_ROOT, "results")
    os.makedirs(output_dir, exist_ok=True)

    print("=" * 60)
    print("  HydraShield — Full Evaluation")
    print("=" * 60)
    print()

    # Load model
    print("Loading SSL model...")
    trainer = SSLTrainer()
    trainer.load(model_path)
    print()

    # Evaluate all datasets
    results = []
    for csv_name, is_attack, display_name in DATASETS:
        csv_path = os.path.join(PROJECT_ROOT, "data", csv_name)
        print(f"Evaluating: {display_name}")
        agent = BDIxSecurityAgent(config_path=config_path)
        result = evaluate_dataset(
            trainer, agent, csv_path, is_attack, display_name
        )
        results.append(result)
        print(f"  Anomaly rate: {result['anomaly_rate']:.2%}")
        print(f"  Detected:     {result['detected_attack']}")
        print(f"  Plan:         {result['plan']} — {result['action']}")
        print()

    # Print metrics table
    print("=" * 60)
    print("  DETECTION METRICS")
    print("=" * 60)
    print(f"{'Dataset':<25} {'Anom%':>6} {'Prec':>6} "
          f"{'Recall':>7} {'F1':>6} {'Plan':>5}")
    print("-" * 60)
    for r in results:
        print(
            f"{r['name']:<25} "
            f"{r['anomaly_rate']*100:5.1f}% "
            f"{r['precision']:5.2f}  "
            f"{r['recall']:6.2f}  "
            f"{r['f1']:5.2f}  "
            f"{r['plan']:>4}"
        )
    print("=" * 60)
    print()

    # Generate plots
    print("Generating plots...")
    plot_reconstruction_errors(results, output_dir)
    plot_comparison_bar(results, output_dir)
    print()

    # Save metrics JSON
    metrics_path = os.path.join(output_dir, "evaluation_metrics.json")
    metrics_export = []
    for r in results:
        r_copy = {k: v for k, v in r.items() if k != "scores"}
        r_copy["scores_summary"] = {
            "mean": float(np.mean(r["scores"])) if len(r["scores"]) > 0 else 0,
            "std": float(np.std(r["scores"])) if len(r["scores"]) > 0 else 0,
            "max": float(np.max(r["scores"])) if len(r["scores"]) > 0 else 0,
            "min": float(np.min(r["scores"])) if len(r["scores"]) > 0 else 0,
        }
        metrics_export.append(r_copy)

    with open(metrics_path, "w") as f:
        json.dump(metrics_export, f, indent=2)
    print(f"  Metrics saved to: {metrics_path}")

    print()
    print("=" * 60)
    print("  Evaluation complete!")
    print("=" * 60)


if __name__ == "__main__":
    main()
