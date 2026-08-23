# HydraShield - BELLHOP Acoustic Channel Modelling

## Overview

BELLHOP is used to model the underwater acoustic channel for the HydraShield project.
It performs ray-tracing to compute transmission loss in the shallow-water environment
used by our Aqua-Sim-NG simulation.

## Environment: `hydrashield.env`

| Parameter | Value |
|-----------|-------|
| Frequency | 10 kHz |
| Water depth | 100 m |
| Source depth | 50 m (relay layer) |
| Receiver depths | 0, 20, 50, 80, 100 m |
| Range | 0 - 500 m |
| Bottom type | Acoustic half-space (sand) |
| Sound speed (surface) | 1500 m/s |
| Sound speed (bottom) | 1491 m/s |

### Sound Speed Profile

The environment models a negative gradient (downward refracting) shallow water channel:

```
Depth (m)  | Speed (m/s)
-----------|------------
    0      |  1500
   20      |  1498
   40      |  1495
   60      |  1493
   80      |  1492
  100      |  1491
```

## Running BELLHOP

```bash
cd ~/FYP/HydraShield/simulation/bellhop
bash run_bellhop.sh
```

### Prerequisites

BELLHOP binary must be built from the Acoustics Toolbox:
```
~/FYP/simulation/bellhop/AcousticToolbox/at_2020_11_4/Bellhop/bellhop.exe
```

## Output Files

| File | Description |
|------|-------------|
| `hydrashield.prt` | Run log with beam traces |
| `hydrashield.shd` | Transmission loss shade file |

## Integration with Aqua-Sim-NG

BELLHOP is **not directly coupled** to Aqua-Sim-NG in this implementation.

The integration approach:
1. BELLHOP generates the acoustic channel profile for our environment
2. The transmission loss characteristics inform the Aqua-Sim propagation model parameters
3. Aqua-Sim's `AquaSimRangePropagation` uses the Urick model with matching environmental parameters (temperature=25°C, salinity=35 ppt, frequency=25 Hz carrier)

This approach is documented rather than hard-coupled because:
- Aqua-Sim-NG uses its own internal propagation models
- Direct BELLHOP-to-NS3 coupling would require modifying the Aqua-Sim core
- The academic contribution is demonstrating the channel modelling workflow
