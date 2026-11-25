# OmniHash v0.3.0 Power & Energy Efficiency Analysis

**Electricity Tariff Baseline:** `$0.1200 / kWh` (configurable via `--kwh-cost <USD/kWh>`)  
**Hardware:** AMD Ryzen 5 4600H (CPU) + NVIDIA GeForce GTX 1650 Ti Mobile (GPU)

---

## 1. Sensor Provenance & Measurement Integrity

OmniHash strictly separates hardware sensors from software estimates in telemetry tables and CSV exports (`power_provenance`):

| Component | Source Label | Underlying Mechanism | Wall-Power Relationship |
| :--- | :--- | :--- | :--- |
| **Discrete GPU** | **`NVML_SENSOR`** | NVIDIA Management Library (`nvmlDeviceGetPowerUsage`) on GTX 1650 Ti board | Board power (`~28.5 W` clamped / `~49 W` cool boost); excludes AC/DC adapter & cooling fan losses |
| **CPU Package** | **`OS_TDP_ESTIMATE`** | Windows user-space model based on active thread count, utilization & 4600H 45W TDP envelope | Software estimate (Windows lacks unprivileged Ryzen RAPL MSR read without kernel ring-0 driver) |
| **Combined Sum** | `OS_TDP_ESTIMATE+NVML_SENSOR` | `cpu_watts + gpu_watts` (`~54–94 W` monitored) | **Explicitly NOT total laptop wall power** (excludes AC/DC efficiency ~85–90%, VRM, chipset, RAM, panel, SSD) |

---

## 2. Energy Efficiency Matrix (`v0.2.0` vs `v0.3.0`)

| Configuration | Hashrate (`MH/s`) | CPU Est W | GPU Board W (`NVML`) | Combined Monitored W | CPU Efficiency (`H/s/W`) | GPU Efficiency (`H/s/W`) | Combined Efficiency (`H/s/W`) | Energy Intensity (`J/TH`) | Energy / 60s Run (`kJ`) | Daily Est (`kWh/d`) | Daily Cost (`$0.12/kWh`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **v0.2.0 Combined (6T+GPU, 60s mean)** | `354.50` | — | — | `70.85 W` | — | — | `5.00e6` | `199,866` | `~4.25 kJ` | `~1.70 kWh` | `~$0.204/day` |
| **v0.2.0 GPU-only (`28.16 W` cap, 60s)** | `380.52` | `0.00 W` | `28.16 W` | `28.16 W` | `0` | `1.352e7` | `1.352e7` | `73,991` | `~1.69 kJ` | `~0.676 kWh` | `~$0.081/day` |
| **v0.2.0 CPU-only (6T, 60s)** | `45.17` | `29.69 W` | `0.00 W` | `29.69 W` | `1.522e6` | `0` | `1.522e6` | `657,178` | `~1.78 kJ` | `~0.713 kWh` | `~$0.086/day` |
| **v0.3.0 Combined (6T+GPU, 60s × 3 boost)** | `775.61` | `~29.98 W` | `~48.77 W` | `78.74 W` | `3.365e6` | `1.383e7` | `9.849e6` | `101,539` | `4.75 kJ` | `1.890 kWh` | `$0.227/day` |
| **v0.3.0 Combined (6T+GPU, 60s × 3 sustained)** | `654.51` | `34.18 W` | `28.61 W` | `62.79 W` | `3.220e6` | `1.903e7` | `1.042e7` | `95,938` | `3.775 kJ` | `1.507 kWh` | `$0.181/day` |
| **v0.3.0 Combined 15-min Stability (`900.1s`)** | `626.88` | `35.05 W` | `27.60 W` | `62.65 W` | `3.050e6` | `1.884e7` | `1.001e7` | `99,947` | `56.40 kJ` (900s) | `1.504 kWh` | `$0.180/day` |
| **v0.3.0 GPU-only (`WG=64, 28.52 W`, 60s)** | `543.53` | `0.00 W` | `28.52 W` | `28.52 W` | `0` | `1.906e7` | `1.906e7` | `52,480` | `1.713 kJ` | `0.685 kWh` | `$0.082/day` |
| **v0.3.0 GPU-only (`WG=32, 28.76 W`, 15s × 3 mean)** | **`573.49`** | `0.00 W` | `28.76 W` | **`28.76 W`** | `0` | **`1.994e7`** (`2.002e7` peak) | **`1.994e7`** | **`50,149`** (`49,951` peak) | `0.432 kJ` (15s) | **`0.690 kWh`** | **`$0.083/day`** |
| **v0.3.0 CPU-only (6T, 60s)** | `108.30` | `33.69 W` | `0.00 W` | `33.69 W` | `3.214e6` | `0` | `3.214e6` | `311,098` | `2.024 kJ` | `0.809 kWh` | `$0.097/day` |

---

## 3. Empirical MEP Governor Profiles (Laptop Steady-State Sweep)

Selected directly from live hardware telemetry by `omnihash-engine mep-sweep` (`V030_BENCHMARK_RESULTS.csv`):

1. **`EFFICIENCY` Profile — `0T CPU + GPU OpenCL (WG=64/32, K=1)`**
   - Measured in sweep: `565.23 MH/s` @ `28.89 W` -> **`1.957e7 H/J`** (`WG=32` pushed `573.49 MH/s` / **`1.994e7 H/J`** at `28.76 W`).
   - Eliminates `~34 W` CPU draw (~`3.2 MH/J` CPU vs `~19–20 MH/J` GPU — GPU is **~6x more energy-efficient** per hash on SHA-256d!).
2. **`BALANCED` Profile — `4T CPU + GPU OpenCL`**
   - Measured in sweep: `639.24 MH/s` @ `54.34 W` (`1.176e7 H/J`), leaving 8 logical threads available for system & OpenCL responsiveness.
3. **`PERFORMANCE` Profile — `6T CPU (Physical Cores Only) + GPU OpenCL`**
   - Measured in sweep: `654.55 MH/s` (`654.51 MH/s` sustained 60s × 3) @ `62.79 W` (`1.042e7 H/J`), `69–71 °C`, avoiding the `10T` driver starvation penalty (`627.55` sweep / `524.03 MH/s` 60s).
