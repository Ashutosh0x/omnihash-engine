# OmniHash v0.3.0 CPU Performance Analysis (`AMD Ryzen 5 4600H`)

**Hardware:** AMD Ryzen 5 4600H (6 Physical Zen 2 Cores / 12 Logical Threads, SHA-NI + AVX2 supported)  
**Comparison Metric:** Consensus `SHA-256d` double-hashes per second (`MH/s`), barrier-synchronized monotonic wall clock (`join()` complete before timer stop).

---

## 1. Root Causes Fixed Between v0.2.0 and v0.3.0

1. **Windows Logical-Core Affinity Collisions (`src/telemetry.cpp`):**
   - Naive `0, 1, 2, 3, 4, 5` OS logical IDs pinned 6 workers onto just 3 physical cores (SMT pairs `0+1`, `2+3`, `4+5`), leaving half of the Zen 2 execution cores completely idle during `6T` runs!
   - **Fix:** `build_windows_physical_first_map()` queries `GetLogicalProcessorInformationEx(RelationProcessorCore)` and schedules workers onto physical cores `[0, 2, 4, 6, 8, 10]` first before SMT siblings `[1, 3, 5, 7, 9, 11]`.
2. **Instruction-Level Parallelism (`sha256d_batch_shani_x2` in `src/cpu_engine.cpp`):**
   - `sha256rnds2` has a 2-cycle latency per pair on Zen 2; single-stream dependency chains stalled execution ports.
   - **Fix:** Dual-nonce `2-way` ILP interleaves nonces `n` and `n+1`, pre-hoists job-invariant Chunk-2 Rounds `0–1`, `wk_r4_c2`, `wk_r8_c2`, `pre_m1_c2`, `pre_m2_c2`, keeps Pass-1 -> Pass-2 entirely in `__m128i` XMM registers (zero stack roundtrips), and adds 8-way AVX2 fallback (`sha256d_batch_avx2`).
3. **Per-Batch Syscall Elimination (`OMNI_WORK_FAST_BENCH`):**
   - Removed per-batch `omnihash_get_telemetry()` Win32/NVML kernel calls inside hot worker loops and skipped diagnostic last-hash writes unless requested.

---

## 2. ISA & Thread Scaling (`v0.2.0` vs `v0.3.0`)

### A. ISA Comparison (`src/cpu_engine.cpp`, Cool Boost State)

| ISA Path | Threads | Hashrate (`MH/s`) | Speedup vs Scalar | CPU H/J (`OS_TDP_ESTIMATE`) |
| :--- | :--- | :--- | :--- | :--- |
| `CPU C++20 Scalar` | 6 | `11.28` | `1.00x` | `3.46e5` |
| `CPU AVX2 8-Way` | 6 | `53.00` | `4.70x` | `1.70e6` |
| `CPU x86 SHA-NI x2` | 6 | **`129.80`** | **`11.50x`** | **`4.22e6`** |

*(Under warm sustained `4T` in `V030_BENCHMARK_RESULTS.csv`: Scalar `7.25 MH/s`, AVX2 `33.39 MH/s`, SHA-NI x2 `88.17 MH/s`.)*

### B. Thread Scaling Matrix (`v0.2.0` vs `v0.3.0`)

| Threads | v0.2.0 SHA-NI (`MH/s`) | v0.3.0 Boost Mean (`MH/s`) | v0.3.0 Warm Sweep (`MH/s`) | Speedup vs v0.2.0 | Observation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1T** | `10.82` | `23.68` | `23.37` | **+116% – +119%** | Physical core 0 (`2x` ILP speedup) |
| **2T** | `18.03` | `45.55` | `46.36` | **+153% – +157%** | Linear 2-core scaling |
| **4T** | `37.30` | `89.50` | **`93.46`** (`3.99e6 H/J`) | **+140% – +151%** | **Best CPU Efficiency** (`H/J` winner at warm steady state) |
| **6T** | `50.89` (60s: `45.17`) | **`126.81`** (60s: `115.85`) | `89.06` (60s: `108.30`) | **+140% – +156%** (60s) | All 6 physical cores busy (`1T/core`); leaves SMT siblings free |
| **8T** | `64.42` | `127.52` | `84.61` | **+98%** | SMT contention + EC package budget sharing |
| **10T** | `67.75` | `132.32` | `86.82` | **+95%** | Diminishing return; **starves OpenCL driver** when GPU is active |
| **12T** | `73.21` | **`145.25`** | **`110.64`** | **+98%** | Max short-burst CPU-only throughput |

---

## 3. CPU-Only Sustained 60-Second Verification

| Version | Duration | Mean Hashrate | Est. Power (`OS_TDP_ESTIMATE`) | Efficiency (`H/J`) | Improvement |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **v0.2.0** (6T) | 60s (1 run) | `45.17 MH/s` | `29.69 W` | `1.52e6 H/J` | Baseline |
| **v0.3.0** Pre-Earlyout (6T) | 60s × 3 | `115.85 MH/s` | `30.26 W` | `3.83e6 H/J` | **+156.5%** |
| **v0.3.0** Final (6T) | 60s (1 run) | `108.30 MH/s` | `33.69 W` | `3.21e6 H/J` | **+139.7%** |

---

## 4. Why Combined CPU+GPU Favors `4T` or `6T` Over `10T/12T`

- In 60s combined tests (`V030_PRE_EARLYOUT_BENCHMARKS.csv`), running `10T + GPU` dropped total throughput to `524.03 MH/s` (`428.06 GPU + 95.97 CPU`) and triggered throttling/stalls because Windows host threads handling OpenCL command submission competed for Zen 2 core cycles against 10 CPU SHA-NI threads.
- Pinning **6 threads (one per physical core)** preserves 6 SMT hardware threads and full L1/L2 bandwidth balance so the NVIDIA OpenCL driver stays saturated (`654.51 MH/s` sustained 60s×3 mean in warm `28.5 W` state; `775.61 MH/s` in cool `~49 W` state).
