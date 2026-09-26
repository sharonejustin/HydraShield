#!/usr/bin/env python3
"""
run_system_integration.py

HydraShield FYP — Integration Pipeline

End-to-end orchestrator that:
  1. Reads a telemetry CSV file
  2. Computes aggregate statistical features
  3. Runs SSL model inference → anomaly scores
  4. Feeds scores into BDIx agent → security decisions
  5. Writes outputs to runtime_buffers/ and logs/

Usage:
    cd ~/FYP/HydraShield
    source .venv/bin/activate
    python3 src/run_system_integration.py --input data/baseline.csv
    python3 src/run_system_integration.py --input data/jamming.csv
    python3 src/run_system_integration.py --input data/selective_forwarding.csv
"""

import argparse
import json
import os
import sys

import pandas as pd

# Add project root to path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

from ssl_anomaly_model import SSLTrainer, compute_aggregate_features
from bdix_security_core import BDIxSecurityAgent


def main():
    parser = argparse.ArgumentParser(
        description="HydraShield Integration Pipeline"
    )
    parser.add_argument(
        "--input", "-i",
        required=True,
        help="Path to telemetry CSV file",
    )
    parser.add_argument(
        "--model", "-m",
        default=os.path.join(
            PROJECT_ROOT, "models", "ssl_encoder_baseline.pt"
        ),
        help="Path to trained SSL model",
    )
    parser.add_argument(
        "--config", "-c",
        default=os.path.join(
            PROJECT_ROOT, "configs", "security_config.json"
        ),
        help="Path to security config",
    )
    args = parser.parse_args()

    print("=" * 60)
    print("  HydraShield — System Integration Pipeline")
    print("=" * 60)
    print()

    # ── 1. Load Telemetry ──────────────────────
    print(f"[1/5] Loading telemetry: {args.input}")
    df = pd.read_csv(args.input)
    print(f"       Rows: {len(df)}")

    # Identify attack type from CSV labels (for display only)
    csv_attack_label = "unknown"
    if "attack_type" in df.columns:
        csv_attack_label = df["attack_type"].mode()[0]
    print(f"       CSV attack label: {csv_attack_label}")
    print()

    # ── 2. Compute Aggregate Features ──────────
    print(f"[2/5] Computing aggregate statistical features...")
    features, feature_names = compute_aggregate_features(df)
    print(f"       Time bins: {features.shape[0]}")
    print(f"       Features per bin: {features.shape[1]}")
    print()

    # ── 3. SSL Inference ───────────────────────
    print(f"[3/5] Running SSL anomaly detection...")
    print(f"       Model: {args.model}")

    trainer = SSLTrainer()
    trainer.load(args.model)

    ssl_result = trainer.infer(features)

    print(f"       Anomaly rate: {ssl_result['anomaly_rate']:.2%}")
    print(f"       Threshold:    {ssl_result['threshold']:.6f}")
    print(f"       Windows:      {len(ssl_result['anomaly_scores'])}")

    # Save SSL inference to runtime buffer
    ssl_buffer_path = os.path.join(
        PROJECT_ROOT, "runtime_buffers", "ssl_inference.json"
    )
    os.makedirs(os.path.dirname(ssl_buffer_path), exist_ok=True)
    with open(ssl_buffer_path, "w") as f:
        json.dump({
            "input_file": os.path.basename(args.input),
            "anomaly_rate": ssl_result["anomaly_rate"],
            "threshold": ssl_result["threshold"],
            "n_windows": len(ssl_result["anomaly_scores"]),
            "n_anomalous": sum(ssl_result["anomaly_labels"]),
        }, f, indent=2)
    print(f"       Saved to: {ssl_buffer_path}")
    print()

    # ── 4. BDIx Agent Deliberation ─────────────
    print(f"[4/5] Running BDIx Security Agent deliberation...")

    agent = BDIxSecurityAgent(config_path=args.config)
    action = agent.deliberate(ssl_result, telemetry_df=df)

    agent.print_summary(action)
    print()

    # Save agent action to runtime buffer
    action_buffer_path = os.path.join(
        PROJECT_ROOT, "runtime_buffers", "agent_action.json"
    )
    agent.save_action(action, action_buffer_path)
    print(f"       Action saved to: {action_buffer_path}")

    # Save audit log
    audit_log_path = os.path.join(
        PROJECT_ROOT, "logs", "audit_decision_log.json"
    )
    agent.save_audit_log(audit_log_path)
    print(f"       Audit log saved to: {audit_log_path}")
    print()

    # ── 5. Save Live Telemetry Snapshot ────────
    print(f"[5/5] Saving telemetry snapshot...")
    telemetry_buffer_path = os.path.join(
        PROJECT_ROOT, "runtime_buffers", "live_telemetry.json"
    )
    snapshot = df.tail(10).to_dict(orient="records")
    with open(telemetry_buffer_path, "w") as f:
        json.dump(snapshot, f, indent=2, default=str)
    print(f"       Saved to: {telemetry_buffer_path}")
    print()

    # ── Summary ────────────────────────────────
    print("=" * 60)
    print("  SECURITY POSTURE SUMMARY")
    print("=" * 60)
    print(f"  Input:           {os.path.basename(args.input)}")
    print(f"  CSV Label:       {csv_attack_label}")
    print(f"  SSL Detection:   {ssl_result['anomaly_rate']:.2%} anomaly rate")
    print(f"  BDIx Assessment: {action['beliefs']['attack_type']}")
    print(f"  Response Plan:   {action['plan']} — {action['action']}")
    print(f"  Network Health:  {action['beliefs']['network_health']}")
    print("=" * 60)

    return {
        "input": args.input,
        "ssl_result": ssl_result,
        "action": action,
    }


if __name__ == "__main__":
    main()
