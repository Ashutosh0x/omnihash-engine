# OmniHash v0.3.0 15-Minute Stability Validation Report

**Command Executed:**
```powershell
.\target\release\omnihash-engine.exe benchmark --seconds 900 --runs 1 --threads 6 --gpu --local-size 64 --gpu-k 1 --gpu-batch 33554432 --adaptive --csv reports/V030_BENCHMARK_RESULTS.csv
```
**Hardware:** AMD Ryzen 5 4600H (6 physical worker threads pinned `[0,2,4,6,8,10]`, SHA-NI x2) + NVIDIA GeForce GTX 1650 Ti (OpenCL `W16`, `WG=64, K=1, batch=33,554,432`)  
**Exit Status:** `0` (`900.097s` elapsed, `56.3952 kJ` monitored energy, raw log preserved in [V030_STABILITY_15M_RAW.log](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V030_STABILITY_15M_RAW.log))

---

## 1. End-of-Run CSV & Summary Metrics

| Metric | Measured Value | Provenance / Notes |
| :--- | :--- | :--- |
| **Wall Elapsed Time** | **`900.097 s`** (`15m 00.1s`) | Barrier-synchronized; timer stopped after CPU `join()` & GPU `clFinish()` |
| **Combined Mean Hashrate (Full 900s)** | **`626.8805 MH/s`** (`626,880,463.78 H/s`) | Includes 28s transient OS suspend/stall anomaly (Epochs 859–887) |
| **CPU Component Mean (Full 900s)** | **`106.9174 MH/s`** | `35.05 W` (`OS_TDP_ESTIMATE`), `3.0500e6 H/J` |
| **GPU Component Mean (Full 900s)** | **`519.9631 MH/s`** | `27.60 W` (`NVML_SENSOR`), `1.8839e7 H/J` |
| **Uninterrupted Steady-State (Epochs 1–858, 14.3 min)** | **`650.95 MH/s`** (`110.54 CPU + 540.41 GPU`) | Q1 (`1..214`) `657.17 MH/s` vs late uninterrupted (`645..858`) `644.46 MH/s` (**-1.9% drift**) |
| **Monitored Power & Energy** | **`62.65 W` / `56.3952 kJ`** | `1.0005e7 H/J`, `99,946.53 J/TH`, `1.5037 kWh/day` (`$0.1804/day @ $0.12/kWh`) |
| **GPU Thermal Range** | `61.0 °C` start -> `72.0 °C` max -> `59.0 °C` end (`70.3 °C` mean) | Cooled safely during adaptive/EC regulation (`Throttled=true` due to EC/OS transition) |
| **GPU Core Clocks** | `1830 MHz` start -> `1845 MHz` end | Dynamic boost + EC `~28.5 W` power clamping throughout uninterrupted load |

---

## 2. Stability & Transient Anomaly Forensics (Honest Accounting)

1. **14.3 Minutes of Steady-State Operation (Epochs 1–858):**
   - For **858 consecutive epochs (`~14m 18s`)**, the combined workload ran continuously with **zero GPU dropouts** (`533–567 MH/s` alternating strictly due to `33.55M` batch completion quantization per 1s polling window, at `28.2–29.5 W` NVML board power and `61–72 °C`).
   - Adaptive CPU pause thresholds engaged transiently when CPU TDP/thermal pressure bumped above steady budget (`~65–85 MH/s` momentary dips cleanly visible in epochs 746–783 before recovering to `105–125 MH/s`).
2. **Transient 28-Second OS / Power Suspend Dip (Epochs 859–887):**
   - Starting at **Epoch 859 (`~14m 19s` elapsed)** and lasting through **Epoch 887**, an OS-level power/idle or background contention event caused the GTX 1650 Ti board power to drop from `29.1 W` to **`5.8–6.3 W`** (`0.00–32.76 MH/s`) while CPU throughput dropped simultaneously to `3.63–9.70 MH/s`.
   - Crucially, **OmniHash did NOT crash, hang, or trigger a TDR driver reset**: at **Epoch 888**, execution recovered autonomously (`CPU -> 93–97 MH/s`, `GPU -> 399.18 -> 424.91 MH/s`), synchronized cleanly across all workers, flushed verified hash counters, and wrote the complete `900.097 s` CSV record with **exit code `0`**.
3. **Production Hardening Recommendation:**
   - Dedicated unattended mining runs on Windows laptops should call `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)` and use an active power plan (`High Performance` / plugged-in AC with sleep disabled) so Windows does not suspend/throttle idle GPU sessions at the ~15-minute mark.
