#!/bin/bash
#
# run_bellhop.sh
#
# HydraShield FYP - BELLHOP Ray-Tracing
#
# Runs BELLHOP on the HydraShield shallow water environment.
#
# Prerequisites:
#   BELLHOP executable built from Acoustics Toolbox
#   Location: ~/FYP/simulation/bellhop/AcousticToolbox/at_2020_11_4/Bellhop/bellhop.exe
#
# Usage:
#   cd ~/FYP/HydraShield/simulation/bellhop
#   bash run_bellhop.sh

set -e

BELLHOP_BIN="$HOME/FYP/simulation/bellhop/AcousticToolbox/at_2020_11_4/Bellhop/bellhop.exe"
ENV_FILE="hydrashield"

echo "========================================"
echo " HydraShield BELLHOP Ray-Tracing"
echo "========================================"
echo ""

# Check BELLHOP binary exists
if [ ! -f "$BELLHOP_BIN" ]; then
    echo "ERROR: BELLHOP binary not found at:"
    echo "  $BELLHOP_BIN"
    echo ""
    echo "Build the Acoustics Toolbox first:"
    echo "  cd ~/FYP/simulation/bellhop/AcousticToolbox/at_2020_11_4"
    echo "  make clean && make"
    exit 1
fi

# Check .env file exists
if [ ! -f "${ENV_FILE}.env" ]; then
    echo "ERROR: Environment file not found: ${ENV_FILE}.env"
    exit 1
fi

echo "Running BELLHOP on: ${ENV_FILE}.env"
echo "Binary: $BELLHOP_BIN"
echo ""

# Run BELLHOP
# BELLHOP expects the filename WITHOUT the .env extension
$BELLHOP_BIN $ENV_FILE

echo ""
echo "BELLHOP completed."
echo ""

# List generated output files
echo "Generated files:"
ls -la ${ENV_FILE}.* 2>/dev/null || echo "  (no output files found)"

echo ""
echo "Key output files:"
echo "  ${ENV_FILE}.shd  - Shade file (transmission loss field)"
echo "  ${ENV_FILE}.ray  - Ray file (ray paths)"
echo "  ${ENV_FILE}.prt  - Print file (run log)"
echo ""
