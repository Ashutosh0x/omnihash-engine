# OmniHash `v0.3.1` — Multi-Algorithm Max-Stress, Litecoin Scrypt, Interleaved A/B & Optimization Report

**Hardware Under Test:** AMD Ryzen 5 4600H (6P / 12L) + NVIDIA GeForce GTX 1650 Ti Mobile (4 GiB GDDR6) + 15.36 GiB RAM  
**Verification Suites:** MSVC `/W4` (`CMAKE=0`), `cargo fmt --check` (`0`), `cargo clippy -- -D warnings` (`0`), `cargo test --all` (`9/9` unit + `4/4` integration passed, `0` skipped), `omnihash-engine verify` (`EXIT=0`)

---

## 1. Full-System Concurrent Stress Test (`stress-max`: GPU + All 12 CPU Threads Together)

**Command Executed:**
```powershell
.\target\release\omnihash-engine.exe stress-max --seconds 90 --max-temp 85 --csv reports/V031_MAX_STRESS.csv
```

To answer *"what happens to our system if we run Bitcoin, Litecoin, and memory-hard Monero-style L3/RAM workloads simultaneously at 100% max potential?"*, `stress-max` pins workloads across **every available hardware resource simultaneously** (`90.42 s` measured wall duration, raw second-by-second trace in [V031_MAX_STRESS.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V031_MAX_STRESS.csv)):

| Concurrent Stream | Assignment | Consensus / Reality Status | Sustained Rate (`90.42s` Avg) | Resource Bottleneck / Behavior |
| :--- | :--- | :--- | :--- | :--- |
| **1. Bitcoin (`BTC`) `SHA-256d`** | **GPU OpenCL `W16` (`WG=32, 32M`)** | **REAL Consensus PoW** | **`512.48 MH/s`** | `-8.6%` vs `560.98 MH/s` solo (`28.4 W` EC clamp; 12 CPU threads contend slightly for PCIe/driver time) |
| **2. Bitcoin (`BTC`) `SHA-256d`** | **CPU `4` Threads (`SHA-NI x2`)** | **REAL Consensus PoW** | **`50.54 MH/s`** | Shares 6 Zen 2 cores & `45 W` TDP cap with 8 other busy threads |
| **3. Litecoin (`LTC`) `Scrypt-1024-1-1`** | **CPU `4` Threads (`128 KiB` ROMix)** | **REAL Consensus PoW (`RFC 7914`)** | **`6.87 kH/s`** | L1/L2 cache + 128 KiB scratchpad thrashing alongside active cores |
| **4. `2 MiB` L3 Scratchpad + `Blake2b-256`** | **CPU `4` Threads (`8 MiB` total working set)** | **Synthetic L3/RAM Stress (`NOT Monero Consensus RandomX`)** | **`165.96 kH/s`** | Hammers Zen 2 L3 cache & dual-channel DDR4 memory bus |

### Hardware Health, Thermals, Clocks & Stability Verdict
- **Crash / TDR / Instability Events:** **`0`** (zero OpenCL errors, zero GPU driver resets, clean barrier join and CSV flush).
- **Thermal Guardrail (`<= 85.0 °C`):** Peak GPU temp **`67.0 °C`**, end **`66.0 °C`**, Soft Backoff triggered **`0`** times, Hard Pause **`0`** times! Why didn't it overheat? Because the notebook EC locked the GTX 1650 Ti cleanly at **`28.4 W` mean board power (`NVML_SENSOR`)** and **`1335–1455 MHz`** core clocks while the CPU saturated its **`45.0 W` package TDP cap (`OS_TDP_ESTIMATE`)** at **`100%` utilization** and `76–78%` RAM occupancy (`73.4 W` mean / `74.5 W` peak monitored power, excluding wall/display/VRM draw).
- **Important Honesty Check on Monero & Other Altcoins:**
  - **Bitcoin (`SHA-256d`)** and **Litecoin (`Scrypt-1024-1-1`)** ran as genuine verified consensus PoW implementations (`omnihash-engine verify` solves both Bitcoin Genesis Block #0 and Litecoin Genesis Block #0 + RFC 7914).
  - **Monero (`RandomX`)**, **Ergo (`Autolykos2`)**, and **Ethereum Classic (`Etchash`)** remain **`NOT IMPLEMENTED`** inside OmniHash; Stream 4 provides realistic L3/DDR4 memory-bus thermal stress rather than claiming synthetic loops are Monero blocks.
  - Even on Litecoin Scrypt, measured `16.2 kH/s` GPU + `13.8 kH/s` 6T CPU (`~30 kH/s` total vs multi-GH/s Scrypt ASICs) confirms zero consumer mining profitability.

---

## 2. Code & Optimization Improvements Delivered (`v0.3.1`)

### A. Honest Baseline Accounting (`v0.1.0` -> `v0.2.0` Regression -> `v0.3.1`)

Addressing baseline clarity from independent performance review: `v0.2.0`'s `45.17 MH/s` CPU rate suffered an SMT core-collision regression relative to `v0.1.0` (`63.87 MH/s`). Measuring cleanly against the **non-regressed `v0.1.0` baseline** as well as `v0.2.0` gives complete engineering transparency:

| Workload | `v0.1.0` Legacy | `v0.2.0` | `v0.3.0` (`28.5 W`) | `v0.3.1` (`28.7 W` Steady / Burst) | Net Gain vs `v0.1.0` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`EFFICIENCY` (GPU-Only `WG=32`)** | `274.86 MH/s` | `380.52 MH/s` | `543.53–573.49 MH/s` | **`560.98 MH/s`** @ `28.74 W` (**`1.952e7 H/J`**) | **`+104.1%` vs v0.1.0** (`1.83x` more efficient than Combined!) |
| **`CPU-Only` (`6T` Sustained / Burst)** | `63.87 MH/s` | `45.17 MH/s` | `108.30–126.81 MH/s` | **`141.88 MH/s`** mean (`145.51` peak @ `29.5 W`, `4.80e6 H/J`) | **`+70%–+122%` vs v0.1.0** (`+11.9%` from Pass-2 R60–61 exit) |
| **`Combined` (`6T + GPU`, `~28.7 W` EC)** | `338.72 MH/s` | `354.50 MH/s` | `654.51 MH/s` | **`670.09 MH/s`** (`StdDev 0.02`, `112.83 CPU + 557.26 GPU`, `62.64 W`) | **`+97.8%` vs v0.1.0** (`~2.0x` overall!) |
| **`Combined Cool Boost` (`~49 W` Window)** | — | — | `775.61 MH/s` (`818.14` 5s) | Boost window preserved (`~49 W` cool state) | — |

### B. Micro-Architecture & Scheduling Gains Measured in [V031_EXPERIMENTS.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V031_EXPERIMENTS.csv)

1. **CPU `SHA-NI x2` Pass-2 Round 60–61 Early Exit (`src/cpu_engine.cpp`):**
   - Skipping Pass-2 Rounds `62–63` (`abef = sha256rnds2`) when zero-latency lane-0 extraction (`_mm_cvtsi128_si32(cdgh) + IV[7]`) eliminates candidates immediately lifted `6T` CPU-only SHA-NI from `126.81 MH/s` (`v0.3.0`) to **`141.88 MH/s` mean / `145.51 MH/s` peak** (`5.23e6 H/J`, `+11.9%`).
2. **Non-Spinning `clFlush` + Adaptive Yield & SMT-11 GPU Feeder (`src/gpu_opencl.cpp`, `src/mep.rs`):**
   - NVIDIA's `clFinish()` spins 100% on a logical core while kernels run. Adding `OMNI_WORK_GPU_YIELD` (`clFlush` + `0.65 × avg_kernel_ms` sleep capped at 42 ms) and pinning the GPU feeder thread to SMT sibling `11` raised sustained `6T + GPU` at equal `~28.7 W` power from `654.51 MH/s` -> **`670.09 MH/s`** (`StdDev 0.02 MH/s` across runs, `1.07e7 H/J`, `0` throttling!).
   - Also tested **`5T + GPU`** (`642.88` / `636.49`, Mean `639.68 MH/s`): keeping physical core #6 on SHA-NI (`6T + GPU`) wins combined throughput by `+30.4 MH/s`.
3. **Interleaved `A/B/A/B` Statistical Proof (`WG=32 vs WG=64`, [V031_AB_WG32_VS_64.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V031_AB_WG32_VS_64.csv)):**
   - Alternated `WG=32` and `WG=64` across 4 matched 15-second pairs (`8` runs) at stabilized `60–63 °C` (`28.74–28.76 W`, `1365–1380 MHz`):
   - `WG=32`: **`560.98 MH/s`** (`StdDev 2.09`, `1.952e7 H/J`)
   - `WG=64`: `559.41 MH/s` (`StdDev 2.56`, `1.945e7 H/J`)
   - **Paired Delta:** **`+1.57 MH/s` (`+0.28%`), 95% CI: `[+0.31, +2.82] MH/s`** — eliminating thermal bias proves `WG=32` has a small, statistically real (`CI > 0`) advantage over `WG=64` on Turing `TU117`.
4. **Consensus Litecoin (`LTC`) `Scrypt-1024-1-1` (`src/scrypt.hpp`, CPU & OpenCL GPU):**
   - Verified RFC 7914 vector (`"password"`, `"NaCl"`, `N=1024, r=8, p=16` -> `fdbabe1c...`) and Litecoin Genesis Block #0 (`0000050c34a64b415b6b15b37f2216634b5b1669cb9a2e38d76f7213b0671e00`, `nonce = 2084524493`) identically on CPU and GTX 1650 Ti OpenCL GPU (`16.2 kH/s` GPU @ `29.8 W`, `12.3–15.4 kH/s` 6T CPU).
5. **Repo Hygiene, CI & Parser Fuzzing:**
   - Added [LICENSE](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/LICENSE) (MIT), [.github/workflows/ci.yml](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/.github/workflows/ci.yml) (`windows-latest`), and `test_adversarial_json_and_stratum_parser_fuzzing` (`500+` mutated JSON/Stratum/address inputs, `9/9` unit + `4/4` integration passing cleanly).
