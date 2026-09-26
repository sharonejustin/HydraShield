#!/usr/bin/env python3
"""
train_ssl.py

HydraShield FYP — Member 1

Standalone training script for the SSL Masked Autoencoder.
Reads baseline.csv, computes aggregate statistical features,
trains the model, saves weights to models/ssl_encoder_baseline.pt.

Usage:
    cd ~/FYP/HydraShield
    source .venv/bin/activate
    python3 src/train_ssl.py
"""

import os
import sys
import pandas as pd

# Add project root to path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

from ssl_anomaly_model import SSLTrainer, compute_aggregate_features


def main():
    baseline_csv = os.path.join(PROJECT_ROOT, "data", "baseline.csv")
    model_path = os.path.join(
        PROJECT_ROOT, "models", "ssl_encoder_baseline.pt"
    )

    print("=" * 50)
    print("HydraShield — SSL Model Training")
    print("=" * 50)
    print()

    # ── Load Data ──────────────────────────────────
    print(f"Loading baseline data: {baseline_csv}")
    df = pd.read_csv(baseline_csv)
    print(f"  Rows: {len(df)}")
    print()

    # ── Compute Aggregate Features ─────────────────
    print("Computing aggregate statistical features...")
    features, feature_names = compute_aggregate_features(df)
    print(f"  Feature matrix shape: {features.shape}")
    print(f"  Features: {feature_names}")
    print(f"  Time bins: {features.shape[0]}")
    print()

    # Show feature statistics
    print("  Feature statistics (baseline):")
    for i, name in enumerate(feature_names):
        vals = features[:, i]
        print(f"    {name:20s}  "
              f"mean={vals.mean():8.2f}  "
              f"std={vals.std():8.2f}  "
              f"min={vals.min():8.2f}  "
              f"max={vals.max():8.2f}")
    print()

    # ── Train Model ────────────────────────────────
    print("Training Masked Autoencoder...")
    print(f"  Architecture: 2-layer Transformer encoder, 1-layer decoder")
    print(f"  Embedding dim: 64, Attention heads: 4")
    print(f"  Window size: 16, Mask ratio: 25%")
    print(f"  Features: {len(feature_names)} aggregate statistics per bin")
    print()

    trainer = SSLTrainer(n_features=len(feature_names))
    losses = trainer.train(features, epochs=80, lr=1e-3, batch_size=32)

    print()
    print(f"  Final training loss: {losses[-1]:.6f}")

    # ── Save Model ─────────────────────────────────
    print()
    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    trainer.save(model_path)

    # ── Quick Validation ───────────────────────────
    print()
    print("Quick validation on baseline data...")
    result = trainer.infer(features)
    print(f"  Anomaly rate on baseline: {result['anomaly_rate']:.2%}")
    print(f"  (Expected: ~5% false positive rate)")

    # ── Cross-validation on attack data ────────────
    print()
    for attack_csv in ["jamming.csv", "selective_forwarding.csv"]:
        csv_path = os.path.join(PROJECT_ROOT, "data", attack_csv)
        if os.path.exists(csv_path):
            attack_df = pd.read_csv(csv_path)
            attack_features, _ = compute_aggregate_features(attack_df)
            attack_result = trainer.infer(attack_features)
            print(f"  Anomaly rate on {attack_csv}: "
                  f"{attack_result['anomaly_rate']:.2%}")

    print()
    print("=" * 50)
    print("Training complete!")
    print("=" * 50)


if __name__ == "__main__":
    main()
