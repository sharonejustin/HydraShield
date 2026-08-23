# HydraShield

**Secure Intelligent Underwater Acoustic Communication Framework**

A Final Year Project integrating underwater acoustic network simulation, self-supervised anomaly detection, and distributed BDI-based security agents.

## Architecture

```
                 ┌───────────────────────┐
                 │   Underwater Network  │
                 │                       │
                 │ Sensors → Relays →    │
                 │ Cluster Heads → Buoy  │
                 └───────────┬───────────┘
                             │
                             ▼
                    Aqua-Sim-NG / NS-3
                             │
                             ▼
                     Acoustic Channel
                             ▲
                             │
                          BELLHOP
                             │
                             ▼
                        Telemetry
                             │
                ┌────────────┴────────────┐
                │                         │
                ▼                         ▼
         SSL Anomaly               Crypto Checks
         Detection                       │
                │                         │
                └────────────┬────────────┘
                             ▼
                       BDIx Security
                          Agent
                             │
                ┌────────────┼────────────┐
                ▼            ▼            ▼
          Anti-jamming    Replay      Selective
                         containment  forwarding
                             │
                             ▼
                     Audit Decision Log
```

## Team

| Member | Focus | Key Deliverables |
|--------|-------|-----------------|
| Member 1 | AI & SSL | `models/ssl_encoder_baseline.pt`, anomaly detection pipeline |
| Member 2 | Security & Agents | `src/bdix_security_core.py`, BDIx plan library |
| Member 3 | Simulation & Physics | `simulation/`, `src/telemetry_parser.py`, telemetry CSV |

## Repository Structure

```
HydraShield/
├── configs/
│   └── security_config.json         # Security configuration
├── data/
│   ├── baseline.csv                  # Normal traffic telemetry
│   ├── jamming.csv                   # Jamming attack telemetry
│   └── selective_forwarding.csv      # Selective forwarding telemetry
├── models/
│   └── ssl_encoder_baseline.pt       # SSL encoder weights
├── runtime_buffers/
│   ├── live_telemetry.json           # Live telemetry feed
│   ├── ssl_inference.json            # SSL anomaly scores
│   └── agent_action.json             # BDIx agent actions
├── simulation/
│   ├── ns3/
│   │   └── fyp_underwater.cc         # 20-node simulation source
│   ├── bellhop/
│   │   ├── hydrashield.env           # BELLHOP environment
│   │   ├── run_bellhop.sh            # BELLHOP runner
│   │   └── README.md                 # BELLHOP documentation
│   ├── run_experiments.sh            # Experiment runner
│   └── README.md                     # Simulation documentation
├── src/
│   ├── telemetry_parser.py           # Trace → CSV parser
│   ├── bdix_security_core.py         # BDIx security agent
│   └── run_system_integration.py     # Integration orchestrator
├── logs/
│   └── audit_decision_log.json       # Security audit log
└── README.md                         # This file
```

## Quick Start

### 1. Run Simulation

```bash
cd ~/FYP/simulation/ns-allinone-3.41/ns-3.41

# Baseline
./ns3 run FypUnderwater

# With jamming attack
./ns3 run "FypUnderwater --enableJamming=1 --jammerNode=9"

# With selective forwarding
./ns3 run "FypUnderwater --enableDropAttack=1 --dropNode=10 --dropRate=0.5"
```

### 2. Generate Telemetry CSV

```bash
python3 src/telemetry_parser.py \
    --input fyp-underwater-trace.asc \
    --output data/baseline.csv
```

### 3. Run All Experiments

```bash
bash simulation/run_experiments.sh
```

## Data Pipeline

```
Aqua-Sim-NG Simulation
        ↓
  ASCII Trace (.asc)
        ↓
  telemetry_parser.py
        ↓
  Telemetry CSV
        ↓
  ┌─────┴─────┐
  ↓           ↓
SSL Model   BDIx Agent
  ↓           ↓
  └─────┬─────┘
        ↓
  Security Decision
        ↓
  Audit Log
```

## Dependencies

- **NS-3.41** with Aqua-Sim-NG module
- **BELLHOP** (Acoustics Toolbox) for channel modelling
- **Python 3** for telemetry parsing
- **PyTorch** for SSL model (Member 1)
- **WSL2 / Ubuntu** development environment

## License

Academic project — University of [your university].
