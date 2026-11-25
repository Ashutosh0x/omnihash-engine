# OmniHash v0.3.0 Performance Optimization & Production Hardening Report

**System Under Test:** AMD Ryzen 5 4600H (6C/12T) + NVIDIA GeForce GTX 1650 Ti Mobile (4 GiB) + 15.36 GiB RAM (Windows)  
**Compiler / Toolchain:** MSVC `/W4` (CMake Release), Rust `cargo clippy -- -D warnings`, OpenCL 3.0

---

## 1. Executive Comparison (`v0.1.0` vs `v0.2.0` vs `v0.3.0`)

Because notebook EC thermal power caps (`~49 W` cool boost vs `~28.5 W` sustained warm clamp) strongly govern mobile GPU clocks, fair engineering comparisons must contrast **both identical `~28.5 W` steady-state power** and **cool `~49 W` boost state**:

| Metric / Workload | `v0.1.0` (Legacy Harness) | `v0.2.0` Baseline (Pre-Opt) | `v0.3.0` Sustained (`~28.5 W` EC Cap) | `v0.3.0` Cool Boost (`~49 W` Window) | Equal-Power Gain (`v0.3.0` vs `v0.2.0`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Combined `6T + GPU` (60s × 3 Mean)** | `338.72 MH/s` | `354.50 MH/s` (`70.85 W`) | **`654.51 MH/s`** (`62.79 W`, 0 throttling) | **`775.61 MH/s`** (Peak `799.07`, 5s peak `818.14`) | **`+84.6%` sustained** (`+118.8%` boost) |
| **GPU-Only OpenCL (60s @ ~28.5 W)** | `274.86 MH/s` (early OpenCL) | `380.52 MH/s` (`28.16 W`) | **`543.53 MH/s`** (`28.52 W`, `1.91e7 H/J`) | **`666.06–724.56 MH/s`** (Peak `749.95`) | **`+42.8%` (`+163.0 MH/s` @ ~28.5 W)** |
| **GPU-Only Tuned `WG=32` (15s × 3 @ 28.8 W)** | — | — | **`573.49 MH/s`** (`28.76 W`, **`1.994e7 H/J`**) | — | **`+50.7%` vs v0.2.0 GPU-only** |
| **CPU-Only `6T` (60s Sustained)** | `63.87 MH/s` | `45.17 MH/s` (`29.69 W`) | **`108.30–115.85 MH/s`** | `126.81–129.80 MH/s` | **`+139.7% – +156.5%`** |
| **Combined Efficiency (`H/J` / `H/s/W`)** | — | `5.00e6 H/J` (`199,866 J/TH`) | **`1.042e7 H/J`** (`95,938 J/TH`) | **`9.85e6 H/J`** (`101,539 J/TH`) | **`+108.4%` energy efficiency** |
| **GPU-Only Efficiency (`H/J`)** | — | `1.352e7 H/J` (`73,991 J/TH`) | **`1.906e7 H/J`** (`WG=32`: **`1.994e7 H/J`**) | `1.441e7 H/J` | **`+41.0% – +47.5%` H/J** |
| **15-Minute (`900s`) Stability** | Not run | Not run | **`626.88 MH/s` full 900s (`650.95 MH/s` Epochs 1–858)** | N/A | **Completed 900.1s exit `0`** |

---

## 2. Architecture & Code Changes Delivered in `v0.3.0`

1. **Zero-Warning ABI-Verified C++/Rust Bridge (`include/omnihash_bridge.h`, `src/ffi.rs`):**
   - Resolved MSVC `C4324` structure padding cleanly via explicit alignment padding fields (`OmniHashWorkPayload` exact `128B`, `OmniHashResult` exact `256B`), enforced by C++ `static_assert` and Rust `offset_of!`.
   - Fixed concurrent GPU init/teardown handle races (`std::mutex g_hw_mu` + `g_hw_refcount` in `src/telemetry.cpp`).
2. **Dual-Issue CPU SHA-NI & Physical-Core-First Pinning (`src/cpu_engine.cpp`, `src/telemetry.cpp`):**
   - `build_windows_physical_first_map()` eliminated Windows SMT core-colliding scheduling where 6 workers previously ran on only 3 physical Zen 2 cores.
   - `sha256d_batch_shani_x2` hides `sha256rnds2` latency via 2-way ILP, invariant Chunk-2 hoisting, register-resident Pass-1->Pass-2 state transfer, and zero per-batch syscall polling (`OMNI_WORK_FAST_BENCH`). Added AVX2 8-way acceleration (`sha256d_batch_avx2`).
3. **Register-Resident Turing OpenCL Kernel (`src/gpu_opencl.cpp`):**
   - Replaced `W[64]` array spills with 16 circular registers (`sha256d_w16`), leveraged `bitselect` -> `LOP3.LUT` ops, hoisted Pass-1 Rounds `0–2` + `c16/c17` to host, added Pass-2 Round-60 `f7` early-out, consolidated buffer transfers (`d_params` / `d_res`), defaulted `batch=32M`, and added runtime device capability querying (`omnihash_query_gpu_kernel_caps`).
   - Forensic investigation confirmed `WG=32, K=1` (`573.49 MH/s` mean @ `28.76 W`) outperforms `WG=64` (`562.24 MH/s`) by `+2.0%` by matching Turing's 32-thread warp width, and proved the alternating `~534` / `~567 MH/s` epoch cadence is exact 16-vs-17 kernel completion quantization (`33.55M` nonces/launch).
4. **Scientific Telemetry, Verification & Empirical MEP Governor (`src/mep.rs`, `src/main.rs`):**
   - Added warm-up phases, barrier-synchronized timing ended after `join()` + `clFinish()`, cache-line padded per-worker counters, standard deviation across multiple reps, separate CPU vs GPU `H/J`, empirical `EFFICIENCY` / `BALANCED` / `PERFORMANCE` profiles, and 5-backend differential verification (`omnihash-engine verify`).
   - Preserved complete historical baseline in [BENCHMARK_RESULTS.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/BENCHMARK_RESULTS.csv) alongside [V030_BENCHMARK_RESULTS.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V030_BENCHMARK_RESULTS.csv) and [V030_GPU_WG32_EXPERIMENT.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V030_GPU_WG32_EXPERIMENT.csv).

---

## 3. Recommended Production Profiles & Multi-Coin Reality Check

- **Best Verified Sustained SHA-256d Throughput (`PERFORMANCE`):** `6` physical CPU threads + GPU OpenCL (`WG=64` or `WG=32`, `K=1`, `32M` batch) -> **`~654.5 MH/s`** sustained (`62.8 W`), zero throttling (`69–71 °C`).
- **Best Energy Efficiency (`EFFICIENCY`):** `0` CPU threads + GPU OpenCL (`WG=32, K=1, 32M` batch) -> **`~573.5 MH/s`** @ **`28.76 W`** (**`1.994e7 H/J`**, `50,149 J/TH`).
- **Profitability Reality Check:** Even after nearly doubling combined SHA-256d throughput (+84.6% sustained), consumer SHA-256d yields ~$0.000015–$0.000018/day gross against `$0.18/day` monitored electricity (`$0.12/kWh`) at `~1.348e14` Bitcoin difficulty. Any future Pivot to altcoin earnings must add real GPU-compatible PoW engines and check live 4 GiB VRAM DAG bounds first (see [KNOWN_LIMITATIONS.md](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/KNOWN_LIMITATIONS.md)).
