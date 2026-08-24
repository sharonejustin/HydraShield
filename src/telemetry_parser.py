#!/usr/bin/env python3
"""
telemetry_parser.py

HydraShield FYP - Member 3

Parses Aqua-Sim-NG ASCII trace files into structured
telemetry CSV for consumption by:
  - Member 1 (SSL / AI pipeline)
  - Member 2 (BDIx security agent)

Usage:
  python3 telemetry_parser.py
  python3 telemetry_parser.py --input fyp-underwater-trace.asc --output data/baseline.csv
  python3 telemetry_parser.py --input fyp-underwater-trace.asc --output data/jamming.csv \
      --attack-type jamming --attack-node 9

CSV columns:
  timestamp, node_id, sender_addr, destination_addr, packet_id,
  direction, packet_size, tx_power, rx_power, frequency, noise,
  tx_duration_ns, inter_arrival_time, snir, doppler,
  packet_status, num_forwards, attack_type, attack_node
"""

import re
import csv
import sys
import argparse


def parse_trace(input_file, attack_type="none", attack_node=""):
    """Parse Aqua-Sim ASCII trace file into structured rows."""

    rows = []

    with open(input_file, "r", errors="ignore") as f:
        lines = f.readlines()

    for line in lines:
        # Match trace lines:
        #   t <timestamp> /NodeList/<id>/DeviceList/0/$ns3::AquaSimNetDevice/Phy/(Tx|Rx)
        m = re.match(
            r"[tr]\s+([\d.eE+-]+)\s+/NodeList/(\d+)/.*?/Phy/(Tx|Rx)",
            line
        )

        if not m:
            continue

        timestamp = float(m.group(1))
        node = int(m.group(2))
        direction = m.group(3)

        # Extract fields from trace line
        sender = re.search(r"SenderAddr=(\d+)", line)
        dest = re.search(r"DestAddr=(\d+)", line)
        uid = re.search(r"UniqueID=(\d+)", line)
        tx_time = re.search(r"TxTime=\+?([\d.eE+-]+)ns", line)
        size = re.search(r"Size=(\d+)", line)
        power = re.search(r"Pt\(([\d.eE+-]+)\)", line)
        rx_power = re.search(r"Pr\(([\d.eE+-]+)\)", line)
        freq = re.search(r"Freq\(([\d.eE+-]+)\)", line)
        noise_match = re.search(r"Noise\(([\d.eE+-]+)\)", line)
        status = re.search(r"PacketStatus\((.*?)\)", line)
        forwards = re.search(r"NumForwards=(\d+)", line)

        sender_addr = int(sender.group(1)) if sender else ""
        dest_addr = int(dest.group(1)) if dest else ""
        packet_id = int(uid.group(1)) if uid else ""
        tx_duration_ns = float(tx_time.group(1)) if tx_time else ""
        packet_size = int(size.group(1)) if size else ""
        tx_power = float(power.group(1)) if power else ""
        rx_power_value = float(rx_power.group(1)) if rx_power else ""
        frequency = float(freq.group(1)) if freq else ""
        noise_value = float(noise_match.group(1)) if noise_match else ""
        packet_status = status.group(1) if status else ""
        num_forwards = int(forwards.group(1)) if forwards else ""

        # Compute SNIR for RX events where we have both Pr and Noise > 0
        # Do NOT fabricate values - leave empty when data is unavailable
        snir = ""
        if (direction == "Rx"
                and isinstance(rx_power_value, float)
                and isinstance(noise_value, float)
                and noise_value > 0
                and rx_power_value > 0):
            snir = round(rx_power_value / noise_value, 6)

        rows.append({
            "timestamp": timestamp,
            "node_id": node,
            "sender_addr": sender_addr,
            "destination_addr": dest_addr,
            "packet_id": packet_id,
            "direction": direction,
            "packet_size": packet_size,
            "tx_power": tx_power,
            "rx_power": rx_power_value,
            "frequency": frequency,
            "noise": noise_value,
            "tx_duration_ns": tx_duration_ns,
            "snir": snir,
            "doppler": "",  # Not modelled by AquaSimRangePropagation
            "packet_status": packet_status,
            "num_forwards": num_forwards,
            "attack_type": attack_type,
            "attack_node": attack_node,
        })

    # Calculate inter-arrival time per node
    last_time = {}

    for row in rows:
        node = row["node_id"]
        current = row["timestamp"]

        if node in last_time:
            row["inter_arrival_time"] = round(
                current - last_time[node], 9)
        else:
            row["inter_arrival_time"] = 0.0

        last_time[node] = current

    return rows


def write_csv(rows, output_file):
    """Write parsed rows to CSV file."""

    fields = [
        "timestamp",
        "node_id",
        "sender_addr",
        "destination_addr",
        "packet_id",
        "direction",
        "packet_size",
        "tx_power",
        "rx_power",
        "frequency",
        "noise",
        "tx_duration_ns",
        "inter_arrival_time",
        "snir",
        "doppler",
        "packet_status",
        "num_forwards",
        "attack_type",
        "attack_node",
    ]

    with open(output_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(
        description="HydraShield Telemetry Parser")

    parser.add_argument(
        "--input", "-i",
        default="fyp-baseline-trace.asc",
        help="Input Aqua-Sim ASCII trace file")

    parser.add_argument(
        "--output", "-o",
        default="data/sim_telemetry_trace.csv",
        help="Output CSV file")

    parser.add_argument(
        "--attack-type",
        default="none",
        help="Attack type label (none/jamming/selective_forwarding)")

    parser.add_argument(
        "--attack-node",
        default="",
        help="Attack node ID")

    args = parser.parse_args()

    print(f"Parsing: {args.input}")
    print(f"Attack type: {args.attack_type}")

    rows = parse_trace(
        args.input,
        attack_type=args.attack_type,
        attack_node=args.attack_node)

    write_csv(rows, args.output)

    print(f"Created {args.output}")
    print(f"Rows: {len(rows)}")

    # Print summary statistics
    if rows:
        tx_count = sum(1 for r in rows if r["direction"] == "Tx")
        rx_count = sum(1 for r in rows if r["direction"] == "Rx")
        snir_count = sum(1 for r in rows if r["snir"] != "")
        nodes = set(r["node_id"] for r in rows)

        print(f"\nSummary:")
        print(f"  Nodes:       {len(nodes)}")
        print(f"  TX events:   {tx_count}")
        print(f"  RX events:   {rx_count}")
        print(f"  SNIR values: {snir_count}")


if __name__ == "__main__":
    main()
