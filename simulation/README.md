# HydraShield - Simulation (Member 3)

## Overview

This directory contains the simulation-related artifacts for the HydraShield project.
The actual ns-3.41 and Aqua-Sim-NG installation lives on the developer's WSL machine
and is NOT committed to this repository.

## Directory Structure

```
simulation/
├── ns3/
│   └── fyp_underwater.cc      # 20-node underwater simulation source
├── bellhop/
│   ├── hydrashield.env         # BELLHOP environment file
│   ├── hydrashield.prt         # BELLHOP run output log
│   ├── run_bellhop.sh          # Script to run BELLHOP
│   └── README.md               # BELLHOP documentation
├── run_experiments.sh           # Master experiment runner
└── README.md                    # This file
```

## Simulation: `fyp_underwater.cc`

20-node underwater acoustic network with configurable attacks.

### Topology

| Layer | Nodes | Depth | Role |
|-------|-------|-------|------|
| 3 | 0-9 | -80m | Sensors (sea floor) |
| 2 | 10-14 | -50m | Relays (intermediate) |
| 1 | 15-18 | -20m | Cluster Heads (near surface) |
| 0 | 19 | 0m | Surface Buoy |

### Traffic Flow

```
Sensors → Relays → Cluster Heads → Surface Buoy
```

### Configuration

| Parameter | Default |
|-----------|---------|
| Simulation time | 60 s |
| TX range | 200 m |
| TX power | 20 W |
| Packet size | 50 B |
| MAC | ALOHA |
| Routing | Dummy (explicit) |
| PHY | AquaSimPhyCmn |
| Propagation | AquaSimRangePropagation |

## Running the Simulation

### Prerequisites

```bash
# ns-3.41 installed at:
~/FYP/simulation/ns-allinone-3.41/ns-3.41

# Aqua-Sim-NG module integrated

# fyp_underwater.cc placed at:
src/aqua-sim-ng/examples/fyp/fyp_underwater.cc

# Registered in CMakeLists.txt as FypUnderwater
```

### Build

```bash
cd ~/FYP/simulation/ns-allinone-3.41/ns-3.41
./ns3 build
```

### Run Scenarios

```bash
# Baseline (no attack)
./ns3 run FypUnderwater

# Jamming attack (Node 9 floods the channel)
./ns3 run "FypUnderwater --enableJamming=1 --jammerNode=9"

# Selective forwarding (Node 10 drops 50% of packets)
./ns3 run "FypUnderwater --enableDropAttack=1 --dropNode=10 --dropRate=0.5"

# Combined
./ns3 run "FypUnderwater --enableJamming=1 --jammerNode=9 --enableDropAttack=1 --dropNode=10 --dropRate=0.5"
```

### Generate Telemetry CSV

```bash
python3 ~/FYP/HydraShield/src/telemetry_parser.py \
    --input fyp-underwater-trace.asc \
    --output ~/FYP/HydraShield/data/baseline.csv
```

### Run All Experiments

```bash
bash ~/FYP/HydraShield/simulation/run_experiments.sh
```

## Attack Models

### Jamming (AquaSimAttackDos)

The jammer node broadcasts high-frequency packets to flood the acoustic channel.

| Parameter | Flag | Default |
|-----------|------|---------|
| Enable | `--enableJamming=1` | false |
| Jammer node | `--jammerNode=N` | 9 |
| Start time | `--jamStart=T` | 10 s |
| End time | `--jamEnd=T` | 50 s |
| Frequency | `--jamFreq=T` | 0.5 s |

### Selective Forwarding (AquaSimAttackSelective)

A malicious relay node drops a configurable fraction of received packets.

| Parameter | Flag | Default |
|-----------|------|---------|
| Enable | `--enableDropAttack=1` | false |
| Drop node | `--dropNode=N` | 10 |
| Drop rate | `--dropRate=P` | 0.5 |

## Telemetry CSV Schema

| Column | Description | Source |
|--------|-------------|--------|
| timestamp | Simulation time (s) | Trace |
| node_id | NS-3 node index | Trace |
| sender_addr | Aqua-Sim sender address | Header |
| destination_addr | Aqua-Sim destination address | Header |
| packet_id | Unique packet ID | Header |
| direction | Tx or Rx | Trace |
| packet_size | Packet size (bytes) | Header |
| tx_power | Transmit power (W) | PacketStamp |
| rx_power | Received power | PacketStamp |
| frequency | Carrier frequency | PacketStamp |
| noise | Channel noise | PacketStamp |
| tx_duration_ns | Transmission duration (ns) | Header |
| inter_arrival_time | Time since last event at node | Computed |
| snir | Signal-to-noise ratio | Computed (Pr/Noise) |
| doppler | Doppler shift | Not modelled |
| packet_status | INVALID/RECV etc. | PacketStamp |
| num_forwards | Hop count | Header |
| attack_type | none/jamming/selective_forwarding | Label |
| attack_node | Attacker node ID | Label |

## Known Limitations

1. **Doppler**: Not modelled by `AquaSimRangePropagation` with static nodes
2. **SNIR**: Only populated on RX events with non-zero noise
3. **BELLHOP**: Not directly coupled to Aqua-Sim; used for channel characterization
4. **Replay attack**: Not implemented in the simulator; handled by Member 2's cryptographic checks
