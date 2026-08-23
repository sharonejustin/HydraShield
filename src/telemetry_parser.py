import re
import csv
import sys

INPUT = "fyp-baseline-trace.asc"
OUTPUT = sys.argv[1] if len(sys.argv) > 1 else "sim_telemetry_trace.csv"

tx = {}

rows = []

with open(INPUT, "r", errors="ignore") as f:
    lines = f.readlines()

for line in lines:
    # Example:
    # t 2.005 /NodeList/0/.../Phy/Tx
    m = re.match(
        r"t\s+([\d.eE+-]+)\s+/NodeList/(\d+)/.*?/Phy/(Tx|Rx)",
        line
    )

    if not m:
        continue

    timestamp = float(m.group(1))
    node = int(m.group(2))
    direction = m.group(3)

    sender = re.search(r"SenderAddr=(\d+)", line)
    dest = re.search(r"DestAddr=(\d+)", line)
    uid = re.search(r"UniqueID=(\d+)", line)
    tx_time = re.search(r"TxTime=\+?([\d.eE+-]+)ns", line)
    size = re.search(r"Size=(\d+)", line)
    power = re.search(r"Pt\(([\d.eE+-]+)\)", line)
    rx_power = re.search(r"Pr\(([\d.eE+-]+)\)", line)
    freq = re.search(r"Freq\(([\d.eE+-]+)\)", line)
    status = re.search(r"PacketStatus\((.*?)\)", line)

    sender_addr = int(sender.group(1)) if sender else ""
    dest_addr = int(dest.group(1)) if dest else ""
    packet_id = int(uid.group(1)) if uid else ""
    tx_duration_ns = float(tx_time.group(1)) if tx_time else ""
    packet_size = int(size.group(1)) if size else ""
    tx_power = float(power.group(1)) if power else ""
    rx_power_value = float(rx_power.group(1)) if rx_power else ""
    frequency = float(freq.group(1)) if freq else ""
    packet_status = status.group(1) if status else ""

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
        "tx_duration_ns": tx_duration_ns,
        "packet_status": packet_status
    })

# Calculate inter-arrival time per node
last_time = {}

for row in rows:
    node = row["node_id"]
    current = row["timestamp"]

    if node in last_time:
        row["inter_arrival_time"] = current - last_time[node]
    else:
        row["inter_arrival_time"] = 0.0

    last_time[node] = current

# Placeholder telemetry fields.
# These will later be populated from the channel/attack model.
for row in rows:
    row["snir"] = ""
    row["doppler"] = ""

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
    "tx_duration_ns",
    "inter_arrival_time",
    "snir",
    "doppler",
    "packet_status"
]

with open(OUTPUT, "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)

print(f"Created {OUTPUT}")
print(f"Rows: {len(rows)}")
