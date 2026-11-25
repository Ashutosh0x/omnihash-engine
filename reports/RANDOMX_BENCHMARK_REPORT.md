# Monero RandomX Benchmark Report (`v0.4.1`)

**Host Hardware:**
- **CPU:** AMD Ryzen 5 4600H (6 physical cores / 12 logical SMT threads, 8 MiB shared L3 across two 4 MiB CCX clusters)
- **ISA & Accel:** AES-NI (`true`), SSSE3 (`true`), AVX2 (`true`), Argon2-AVX2 (`true`), x86_64 MASM JIT (`true`)
- **System RAM:** 15.36 GiB Total (~4.12 GiB free during run -> Fast 2,080 MiB dataset fits cleanly)
- **2 MiB Huge Pages:** `false` (`SeLockMemoryPrivilege` not granted on non-elevated Windows session -> clean fallback to 4 KiB pages)
- **GPU (Co-Execution):** NVIDIA GeForce GTX 1650 Ti (4,096 MiB VRAM, NVML power telemetry active)
- **CPU Power Note:** Windows blocks MSR RAPL reads without a signed ring-0 driver; CPU watts use `OS_TDP_ESTIMATE`, clearly separated from hardware NVML GPU board power.

Raw measurements are stored in [`reports/RANDOMX_BENCHMARK_RESULTS.csv`](RANDOMX_BENCHMARK_RESULTS.csv).

---

## 1. Light Mode (`256 MiB` Cache) vs Fast Mode (`2,080 MiB` Dataset) Thread Scaling

### A. Fast Mode (`2,080 MiB` Dataset + `256 MiB` Cache = `2,336 MiB`, JIT + Hard-AES, 4 KiB pages)

| Threads | Topology | Scratchpads | Mean H/s | Median H/s | StdDev H/s | Min / Max H/s | H/s per Thread | Est CPU W | H/W (Eff.) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1T** | 1P + 0 SMT | 2 MiB | 306.87 | 306.87 | 32.99 | 283.55 / 330.20 | 306.87 | 19.73 | 15.55 |
| **4T** | 4P + 0 SMT | 8 MiB (<= L3) | 864.66 | 864.66 | 83.14 | 805.88 / 923.45 | 216.17 | 27.68 | 31.24 |
| **6T (Default)** | **6P + 0 SMT** | **12 MiB** | **1,135.56** | **1,138.75** | 63.26 | 1,070.77 / **1,197.17** | 189.26 | 32.68 | **34.74** |
| **8T** | 6P + 2 SMT | 16 MiB | 1,068.20 | 1,068.20 | 24.26 | 1,051.05 / 1,085.35 | 133.53 | 39.93 | 26.75 |
| **12T** | 6P + 6 SMT | 24 MiB | 1,163.82 | 1,163.82 | 6.70 | 1,159.08 / 1,168.56 | 96.99 | 44.30 | 26.27 |

**Key Engineering Findings (Fast Mode):**
- **6 physical cores (`6T`) maximizes efficiency at `34.74 H/W`** (`1,135.56 H/s` mean, `1,197.17 H/s` peak) and **beats `8T` (`1,068.20 H/s`) outright**!
- Enabling SMT (`8T`–`12T`) doubles scratchpad demand from `12 MiB` to `24 MiB` against an `8 MiB` shared L3 cache while forcing SMT siblings to contend on the same L1/L2 caches and floating-point pipes: `12T` only extracts `+2.5%` marginal throughput (`1,163.82` vs `1,135.56 H/s`) while increasing estimated power `+35.5%` (`44.30 W` vs `32.68 W`), dropping efficiency `-24.4%`. This empirically validates OmniHash's **physical-core default policy (`threads = 6`)**.
- Fast Dataset initialization across 6 cores averaged **`5,222–5,500 ms`** (~5.3 seconds), compared to **`374–483 ms`** for the 256 MiB Argon2 cache.

### B. Light Mode (`256 MiB` Cache Only, JIT + Hard-AES, 4 KiB pages)

| Threads | Topology | Mean H/s | Median H/s | StdDev H/s | Min / Max H/s | Est CPU W | H/W (Eff.) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1T** | 1P + 0 SMT | 41.29 | 40.78 | 6.98 | 34.57 / 48.51 | 19.80 | 2.08 |
| **2T** | 2P + 0 SMT | 110.12 | 110.12 | 0.09 | 110.03 / 110.22 | 17.86 | 6.17 |
| **4T** | 4P + 0 SMT | 216.62 | 217.50 | 1.55 | 214.83 / 217.54 | 24.55 | 8.82 |
| **6T** | 6P + 0 SMT | 287.33 | 287.41 | 3.12 | 284.17 / 290.41 | 30.87 | 9.31 |
| **8T** | 6P + 2 SMT | 338.69 | 340.44 | 4.24 | 333.85 / 341.77 | 37.49 | 9.03 |
| **10T** | 6P + 4 SMT | 365.54 | 359.59 | 14.33 | 355.14 / 381.88 | 43.14 | 8.47 |
| **12T** | 6P + 6 SMT | **436.54** | 436.08 | 1.53 | 435.29 / 438.25 | 44.08 | 9.90 |

Unlike Fast Mode (DRAM dataset-latency bound), **Light Mode executes SuperscalarHash cache mixes in ALU/compute**, allowing SMT threads (`12T`) to scale linearly up to `436.54 H/s` (`+51.9%` over `6T` Light). At `6T`, **Fast Mode is `3.95x` faster** (`1,135.56` vs `287.33 H/s`).

---

## 2. Execution Backend & Hardware AES Ablation (`6T`, Light Mode)

| Configuration (`6T` Physical) | Mean H/s | Speedup vs Interpreter | Est CPU W | H/W |
| :--- | :---: | :---: | :---: | :---: |
| **Light + Portable C++ Interpreter (Hard-AES)** | 12.50 | `1.00x` | 31.54 | 0.40 |
| **Light + x86_64 JIT + Soft-AES** | 266.68 | `21.33x` | 31.49 | 8.47 |
| **Light + x86_64 JIT + Hard-AES (AES-NI)** | 287.33 | `22.99x` | 30.87 | 9.31 |
| **Fast (2080 MiB) + JIT + Hard-AES (AES-NI)** | **1,135.56** | **`90.84x`** | 32.68 | **34.74** |

---

## 3. Concurrent CPU Monero (RandomX) + GPU Bitcoin (SHA-256d) Co-Execution

Measuring thermal and laptop shared-power contention when running **CPU Monero RandomX (`Fast 6T`)** alongside **GPU Bitcoin SHA-256d (`GTX 1650 Ti OpenCL`)**:

| Workload Configuration | GPU BTC (MH/s) | GPU NVML Power | GPU Temp | CPU RandomX (H/s) | CPU Est W |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **GPU-Only BTC SHA-256d Baseline** | **735.17** | 49.11 W | 62.0 -> 64.0 C | — | Idle |
| **CPU-Only Monero RandomX Fast 6T Baseline** | — | Idle | — | **1,135.56** | 32.68 W |
| **Simultaneous GPU BTC + CPU Monero Fast 6T** | **727.25** (`-1.08%`) | 48.67 W | 65.0 -> 68.0 C | **1,068.94** (`-5.87%`) | 35.28 W |

Both engines ran concurrently cleanly inside safe thermal bounds (`<= 68 C` GPU, zero crashes or throttling), costing only `-1.08%` GPU hashrate and `-5.87%` CPU RandomX throughput from shared cooling and host OpenCL dispatch overhead.

---

## 4. Calibrated Profitability Economics (`@ 1,135.56 H/s`, Zero Fabrication)

Evaluated using `omnihash-engine randomx profitability --hashrate 1135.56 --watts 32.68 --network-diff 773000000000 --xmr-usd 500 --kwh-cost 0.12 --offline` (Nov 2026 reference Monero difficulty `7.730e11`, `~6.442 GH/s` network, `0.60 XMR` tail emission, `$500/XMR`):

- **CPU Consumption:** `32.68 W` (`0.784 kWh/day` -> **`$0.0941/day`** @ `$0.12/kWh`)
- **Daily Yield Estimate:** `0.00007615 XMR/day` gross | **`0.00007539 XMR/day`** after `1.0%` pool fee (`$0.0377/day`)
- **Net Daily P&L:** **`-$0.0564/day`** (`-$1.72/month`)
- **Break-Even Electricity Rate:** **`$0.04806/kWh`** (`UNPROFITABLE ON PAID GRID POWER` above `~$0.048/kWh`)
