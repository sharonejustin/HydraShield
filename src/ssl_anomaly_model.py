#!/usr/bin/env python3
"""
ssl_anomaly_model.py

HydraShield FYP — Member 1

Self-Supervised Learning (SSL) Anomaly Detection Model.

Architecture: Masked Autoencoder (MAE) for time-series data.
  - Encoder: 2-layer Transformer, 4 attention heads, 64-dim embeddings
  - Decoder: 1-layer lightweight Transformer for reconstruction
  - Masking: 25% random patch masking during training

KEY DESIGN: Uses AGGREGATE STATISTICAL features per time window,
not raw per-packet features. This captures network-level attack
signatures:
  - Jamming → packet density spikes, inter-arrival variance rises
  - Selective fwd → TX/RX ratio drops, fewer unique destinations

References:
  - He et al., "Masked Autoencoders Are Scalable Vision Learners" (2022)
  - TFMAE: Temporal-Frequency Masked Autoencoders for time-series
"""

import numpy as np
import torch
import torch.nn as nn
from sklearn.preprocessing import StandardScaler


# ──────────────────────────────────────────────
# Feature Engineering (Aggregate Statistics)
# ──────────────────────────────────────────────

# Time window for aggregation (in simulation seconds)
AGG_WINDOW_SEC = 1.0

# Sliding window for the MAE (number of aggregated time bins)
WINDOW_SIZE = 16
MASK_RATIO = 0.25


def compute_aggregate_features(df):
    """Compute per-time-bin aggregate statistical features.

    Instead of treating each packet as a sample, we aggregate
    packets into fixed time bins and compute statistics that
    capture network-level behavior changes.

    Returns:
        np.array of shape (n_time_bins, n_features)
        list of feature names
    """
    df = df.copy()

    # Clean columns
    for col in ["inter_arrival_time", "packet_size", "tx_power",
                "frequency", "tx_duration_ns", "num_forwards",
                "node_id", "timestamp"]:
        if col in df.columns:
            df[col] = df[col].replace("", 0).fillna(0)
            df[col] = df[col].astype(float)

    # Create time bins
    df["time_bin"] = (df["timestamp"] / AGG_WINDOW_SEC).astype(int)

    features_list = []

    for _, group in df.groupby("time_bin"):
        tx_events = group[group["direction"] == "Tx"]
        rx_events = group[group["direction"] == "Rx"]

        n_total = len(group)
        n_tx = len(tx_events)
        n_rx = len(rx_events)

        # Feature 1: Packet density (total events in this time bin)
        packet_density = float(n_total)

        # Feature 2: TX/RX ratio (drops in selective forwarding)
        tx_rx_ratio = float(n_tx) / max(float(n_rx), 1.0)

        # Feature 3: Mean inter-arrival time
        iat = group["inter_arrival_time"].values.astype(float)
        mean_iat = float(np.mean(iat)) if len(iat) > 0 else 0.0

        # Feature 4: Std of inter-arrival time (chaos indicator)
        std_iat = float(np.std(iat)) if len(iat) > 1 else 0.0

        # Feature 5: Number of unique active nodes
        n_active_nodes = float(group["node_id"].nunique())

        # Feature 6: Number of unique senders (TX sources)
        n_tx_sources = float(
            tx_events["node_id"].nunique()
        ) if n_tx > 0 else 0.0

        # Feature 7: Max packets from single node (jammer indicator)
        node_counts = group.groupby("node_id").size()
        max_node_packets = float(node_counts.max()) if len(
            node_counts) > 0 else 0.0

        # Feature 8: Concentration ratio (max_node / total)
        # High = one node dominating = potential jammer
        concentration = max_node_packets / max(float(n_total), 1.0)

        # Feature 9: Mean packet size
        sizes = group["packet_size"].values.astype(float)
        mean_pkt_size = float(np.mean(sizes)) if len(sizes) > 0 else 0.0

        # Feature 10: Coefficient of variation of IAT
        cv_iat = std_iat / max(abs(mean_iat), 1e-9)

        # Feature 11: TX burst ratio (TX events / total)
        tx_burst_ratio = float(n_tx) / max(float(n_total), 1.0)

        # Feature 12: Entropy of node activity distribution
        if len(node_counts) > 1:
            probs = node_counts.values / node_counts.sum()
            entropy = float(-np.sum(probs * np.log(probs + 1e-9)))
        else:
            entropy = 0.0

        # Features 13–17: Per-relay forwarding ratio
        # KEY for detecting selective forwarding attacks.
        # A healthy relay receives packets (RX) and forwards them (TX).
        # A malicious relay receives but drops → TX/RX ratio plummets.
        relay_fwd_ratios = []
        for relay_id in [10, 11, 12, 13, 14]:
            relay_rx = len(
                group[(group["node_id"] == relay_id) &
                      (group["direction"] == "Rx")]
            )
            relay_tx = len(
                group[(group["node_id"] == relay_id) &
                      (group["direction"] == "Tx")]
            )
            if relay_rx > 0:
                relay_fwd_ratios.append(
                    float(relay_tx) / float(relay_rx)
                )
            else:
                # No activity at this relay in this time bin
                relay_fwd_ratios.append(1.0)

        # Feature 18: Min relay forwarding ratio
        # (the worst-performing relay — low = possible dropper)
        min_relay_fwd = min(relay_fwd_ratios)

        # Feature 19: Std of relay forwarding ratios
        # (high std = one relay behaving differently from others)
        std_relay_fwd = float(np.std(relay_fwd_ratios))

        features_list.append([
            packet_density,      # 0
            tx_rx_ratio,         # 1
            mean_iat,            # 2
            std_iat,             # 3
            n_active_nodes,      # 4
            n_tx_sources,        # 5
            max_node_packets,    # 6
            concentration,       # 7
            mean_pkt_size,       # 8
            cv_iat,              # 9
            tx_burst_ratio,      # 10
            entropy,             # 11
        ] + relay_fwd_ratios + [  # 12–16: per-relay ratios
            min_relay_fwd,       # 17
            std_relay_fwd,       # 18
        ])

    feature_names = [
        "packet_density", "tx_rx_ratio", "mean_iat", "std_iat",
        "n_active_nodes", "n_tx_sources", "max_node_packets",
        "concentration", "mean_pkt_size", "cv_iat",
        "tx_burst_ratio", "entropy",
        "relay10_fwd", "relay11_fwd", "relay12_fwd",
        "relay13_fwd", "relay14_fwd",
        "min_relay_fwd", "std_relay_fwd",
    ]

    return np.array(features_list, dtype=np.float32), feature_names


def create_windows(data, window_size=WINDOW_SIZE):
    """Create sliding windows from a 2D array.

    Args:
        data: np.array of shape (n_samples, n_features)
        window_size: int, length of each window

    Returns:
        np.array of shape (n_windows, window_size, n_features)
    """
    windows = []
    for i in range(len(data) - window_size + 1):
        windows.append(data[i : i + window_size])
    return np.array(windows)


# ──────────────────────────────────────────────
# Model Architecture
# ──────────────────────────────────────────────

class PositionalEncoding(nn.Module):
    """Sinusoidal positional encoding for Transformer inputs."""

    def __init__(self, d_model, max_len=512):
        super().__init__()
        pe = torch.zeros(max_len, d_model)
        position = torch.arange(0, max_len, dtype=torch.float).unsqueeze(1)
        div_term = torch.exp(
            torch.arange(0, d_model, 2).float()
            * (-np.log(10000.0) / d_model)
        )
        pe[:, 0::2] = torch.sin(position * div_term)
        if d_model % 2 == 0:
            pe[:, 1::2] = torch.cos(position * div_term)
        else:
            pe[:, 1::2] = torch.cos(position * div_term[:-1])
        pe = pe.unsqueeze(0)  # (1, max_len, d_model)
        self.register_buffer("pe", pe)

    def forward(self, x):
        return x + self.pe[:, : x.size(1), :]


class MaskedAutoencoder(nn.Module):
    """Masked Autoencoder for time-series anomaly detection.

    Architecture:
        Input → Linear projection → Positional Encoding
        → Encoder (2-layer Transformer) → Latent representation
        → Decoder (1-layer Transformer) → Reconstruction
        → Linear projection → Output

    During training, a random subset of time steps are masked.
    The model learns to reconstruct the masked portions.
    At inference, the full reconstruction error is computed.
    """

    def __init__(
        self,
        n_features,
        d_model=64,
        n_heads=4,
        n_encoder_layers=2,
        n_decoder_layers=1,
        d_ff=128,
        dropout=0.1,
    ):
        super().__init__()

        self.n_features = n_features
        self.d_model = d_model

        # Input projection
        self.input_proj = nn.Linear(n_features, d_model)

        # Positional encoding
        self.pos_enc = PositionalEncoding(d_model)

        # Mask token (learnable)
        self.mask_token = nn.Parameter(torch.randn(1, 1, d_model))

        # Encoder
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=d_model,
            nhead=n_heads,
            dim_feedforward=d_ff,
            dropout=dropout,
            batch_first=True,
        )
        self.encoder = nn.TransformerEncoder(
            encoder_layer, num_layers=n_encoder_layers
        )

        # Decoder
        decoder_layer = nn.TransformerEncoderLayer(
            d_model=d_model,
            nhead=n_heads,
            dim_feedforward=d_ff,
            dropout=dropout,
            batch_first=True,
        )
        self.decoder = nn.TransformerEncoder(
            decoder_layer, num_layers=n_decoder_layers
        )

        # Output projection
        self.output_proj = nn.Linear(d_model, n_features)

    def forward(self, x, mask_ratio=0.0):
        """Forward pass.

        Args:
            x: (batch, seq_len, n_features)
            mask_ratio: fraction of time steps to mask (0.0 at inference)

        Returns:
            reconstructed: (batch, seq_len, n_features)
            mask: (batch, seq_len) boolean mask of masked positions
        """
        batch_size, seq_len, _ = x.shape

        # Project input
        h = self.input_proj(x)  # (batch, seq_len, d_model)

        # Create random mask
        mask = torch.zeros(batch_size, seq_len, dtype=torch.bool,
                           device=x.device)
        if mask_ratio > 0:
            n_mask = max(1, int(seq_len * mask_ratio))
            for i in range(batch_size):
                mask_idx = torch.randperm(seq_len, device=x.device)[:n_mask]
                mask[i, mask_idx] = True
                h[i, mask_idx] = self.mask_token.squeeze(0)

        # Add positional encoding
        h = self.pos_enc(h)

        # Encode
        h = self.encoder(h)

        # Decode
        h = self.decoder(h)

        # Project to output
        reconstructed = self.output_proj(h)

        return reconstructed, mask


# ──────────────────────────────────────────────
# Training Utilities
# ──────────────────────────────────────────────

class SSLTrainer:
    """Training and inference wrapper for the Masked Autoencoder."""

    def __init__(self, n_features=19, device="cpu"):
        self.device = torch.device(device)
        self.model = MaskedAutoencoder(n_features=n_features).to(self.device)
        self.scaler = StandardScaler()
        self.threshold = None
        self.n_features = n_features

    def train(self, data, epochs=80, lr=1e-3, batch_size=32):
        """Train the MAE on normal (baseline) aggregate features.

        Args:
            data: np.array of shape (n_time_bins, n_features)
            epochs: number of training epochs
            lr: learning rate
            batch_size: training batch size

        Returns:
            list of epoch losses
        """
        # Normalize
        data_scaled = self.scaler.fit_transform(data)

        # Create windows
        windows = create_windows(data_scaled)
        if len(windows) == 0:
            raise ValueError(
                f"Not enough data to create windows. "
                f"Need at least {WINDOW_SIZE} time bins, got {len(data)}."
            )

        print(f"  Time bins: {len(data)}, Windows: {len(windows)}")

        # Convert to tensor
        dataset = torch.FloatTensor(windows).to(self.device)

        # Training
        optimizer = torch.optim.Adam(self.model.parameters(), lr=lr)
        criterion = nn.MSELoss(reduction="none")

        self.model.train()
        losses = []

        for epoch in range(epochs):
            epoch_loss = 0.0
            n_batches = 0

            # Shuffle
            perm = torch.randperm(len(dataset))
            dataset_shuffled = dataset[perm]

            for i in range(0, len(dataset_shuffled), batch_size):
                batch = dataset_shuffled[i : i + batch_size]

                optimizer.zero_grad()

                reconstructed, mask = self.model(
                    batch, mask_ratio=MASK_RATIO
                )

                # Compute loss only on masked positions
                loss_all = criterion(reconstructed, batch)  # (B, T, F)
                loss_per_step = loss_all.mean(dim=-1)       # (B, T)

                if mask.any():
                    loss = loss_per_step[mask].mean()
                else:
                    loss = loss_per_step.mean()

                loss.backward()
                optimizer.step()

                epoch_loss += loss.item()
                n_batches += 1

            avg_loss = epoch_loss / max(n_batches, 1)
            losses.append(avg_loss)

            if (epoch + 1) % 10 == 0 or epoch == 0:
                print(f"  Epoch {epoch+1:3d}/{epochs}  Loss: {avg_loss:.6f}")

        # Compute threshold from training data reconstruction errors
        self._compute_threshold(dataset)

        return losses

    def _compute_threshold(self, dataset):
        """Compute anomaly threshold as 95th percentile of
        training reconstruction errors (full reconstruction, no masking)."""

        self.model.eval()
        errors = []

        with torch.no_grad():
            for i in range(0, len(dataset), 128):
                batch = dataset[i : i + 128]
                reconstructed, _ = self.model(batch, mask_ratio=0.0)
                error = (
                    (reconstructed - batch) ** 2
                ).mean(dim=(1, 2))  # (B,)
                errors.append(error.cpu().numpy())

        errors = np.concatenate(errors)
        self.threshold = float(np.percentile(errors, 95))
        print(f"\n  Anomaly threshold (95th pctl): {self.threshold:.6f}")

    def infer(self, data):
        """Run inference on new aggregate feature data.

        Args:
            data: np.array of shape (n_time_bins, n_features)

        Returns:
            dict with:
                - anomaly_scores: per-window reconstruction error
                - anomaly_labels: binary labels (1 = anomaly)
                - threshold: the threshold used
                - anomaly_rate: fraction of anomalous windows
        """
        # Normalize using training scaler
        data_scaled = self.scaler.transform(data)

        # Create windows
        windows = create_windows(data_scaled)
        if len(windows) == 0:
            return {
                "anomaly_scores": [],
                "anomaly_labels": [],
                "threshold": self.threshold,
                "anomaly_rate": 0.0,
            }

        dataset = torch.FloatTensor(windows).to(self.device)

        self.model.eval()
        all_errors = []

        with torch.no_grad():
            for i in range(0, len(dataset), 128):
                batch = dataset[i : i + 128]
                reconstructed, _ = self.model(batch, mask_ratio=0.0)
                error = (
                    (reconstructed - batch) ** 2
                ).mean(dim=(1, 2))
                all_errors.append(error.cpu().numpy())

        scores = np.concatenate(all_errors)
        labels = (scores > self.threshold).astype(int)

        return {
            "anomaly_scores": scores.tolist(),
            "anomaly_labels": labels.tolist(),
            "threshold": self.threshold,
            "anomaly_rate": float(labels.mean()),
        }

    def save(self, model_path):
        """Save model weights, scaler, and threshold."""
        checkpoint = {
            "model_state_dict": self.model.state_dict(),
            "scaler_mean": self.scaler.mean_.tolist(),
            "scaler_scale": self.scaler.scale_.tolist(),
            "threshold": self.threshold,
            "n_features": self.n_features,
        }
        torch.save(checkpoint, model_path)
        print(f"  Model saved to {model_path}")

    def load(self, model_path):
        """Load model weights, scaler, and threshold."""
        checkpoint = torch.load(
            model_path, map_location=self.device, weights_only=False
        )
        self.n_features = checkpoint["n_features"]
        self.model = MaskedAutoencoder(
            n_features=self.n_features
        ).to(self.device)
        self.model.load_state_dict(checkpoint["model_state_dict"])
        self.scaler.mean_ = np.array(checkpoint["scaler_mean"])
        self.scaler.scale_ = np.array(checkpoint["scaler_scale"])
        self.scaler.n_features_in_ = len(checkpoint["scaler_mean"])
        self.threshold = checkpoint["threshold"]
        print(f"  Model loaded from {model_path}")
        print(f"  Threshold: {self.threshold:.6f}")
