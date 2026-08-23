#!/bin/bash
#
# run_experiments.sh
#
# HydraShield FYP - Member 3 Experiment Runner
#
# Runs all simulation scenarios and generates telemetry CSVs.
#
# Prerequisites:
#   - ns-3.41 with Aqua-Sim-NG built
#   - FypUnderwater registered and compiled
#
# Usage:
#   cd ~/FYP/simulation/ns-allinone-3.41/ns-3.41
#   bash ~/FYP/HydraShield/simulation/run_experiments.sh

set -e

NS3_DIR="$HOME/FYP/simulation/ns-allinone-3.41/ns-3.41"
HYDRA_DIR="$HOME/FYP/HydraShield"
PARSER="$HYDRA_DIR/src/telemetry_parser.py"
DATA_DIR="$HYDRA_DIR/data"

echo "========================================"
echo " HydraShield Experiment Runner"
echo "========================================"
echo ""

cd "$NS3_DIR"

# Ensure data directory exists
mkdir -p "$DATA_DIR"


echo "========================================" 
echo " [1/3] BASELINE (no attack)"
echo "========================================"
echo ""

./ns3 run "FypUnderwater --simStop=60"

python3 "$PARSER" \
    --input fyp-underwater-trace.asc \
    --output "$DATA_DIR/baseline.csv"

echo ""


echo "========================================"
echo " [2/3] JAMMING ATTACK"
echo "========================================"
echo ""

./ns3 run "FypUnderwater --simStop=60 --enableJamming=1 --jammerNode=9 --jamFreq=0.5"

python3 "$PARSER" \
    --input fyp-underwater-trace.asc \
    --output "$DATA_DIR/jamming.csv" \
    --attack-type jamming \
    --attack-node 9

echo ""


echo "========================================"
echo " [3/3] SELECTIVE FORWARDING ATTACK"
echo "========================================"
echo ""

./ns3 run "FypUnderwater --simStop=60 --enableDropAttack=1 --dropNode=10 --dropRate=0.5"

python3 "$PARSER" \
    --input fyp-underwater-trace.asc \
    --output "$DATA_DIR/selective_forwarding.csv" \
    --attack-type selective_forwarding \
    --attack-node 10

echo ""


echo "========================================"
echo " ALL EXPERIMENTS COMPLETE"
echo "========================================"
echo ""
echo "Generated CSVs:"
ls -la "$DATA_DIR"/*.csv
echo ""
echo "Row counts:"
wc -l "$DATA_DIR"/*.csv
echo ""
