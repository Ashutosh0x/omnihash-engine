# OmniHash v0.3.0 GPU OpenCL Optimization & Telemetry Forensic Analysis

**Hardware:** NVIDIA GeForce GTX 1650 Ti Mobile (Turing TU117, 16 CUs / 1024 CUDA cores, 4 GiB GDDR6, OpenCL 3.0)

---

## 1. Key Kernel Optimizations (`src/gpu_opencl.cpp`)

1. **Eliminated Private-Array Spills (`W[64]` -> `16` Register Words `W[16]`):**
   - Replaced `uint W[64]` (256 bytes/thread) with a circular 16-word register sliding window (`W0..Wf`), eliminating local memory stack pressure on Turing's register file.
2. **Hardware Bitwise `bitselect` (`LOP3.LUT` Mapping):**
   - Replaced multi-op `(e & f) ^ ((~e) & g)` (`Ch`) and `(a & b) ^ (a & c) ^ (b & c)` (`Maj`) with `bitselect(g, f, e)` and `bitselect(a, c, a ^ b)` to lower directly into NVIDIA single-cycle `LOP3` LUT instructions.
3. **Host-Precomputed Invariants:**
   - Precomputed Chunk-2 Rounds `0–2` (`params[19..26]`) and `W[16]`/`W[17]` (`c16`, `c17`) on the host once per job/payload so GPU threads start directly at Round 3 (`t = 3`) in Pass 1.
4. **Pass-2 Round-60 Early-Out:**
   - When `OMNI_WORK_WRITE_LAST_HASH` is `0` (normal mining / fast bench), Pass 2 terminates immediately after Round 60 by testing the MSB word `h_out + H_IV[7]` (`f7`) against `target_be[0]`, pruning trailing SHA-256 rounds on rejected candidates.
5. **Consolidated Buffer Transfers + Auto Capability Discovery:**
   - Replaced multi-buffer transfers with consolidated `d_params` (`29 uints`) and `d_res` (`2 uints`), enabled `-cl-mad-enable`, defaulted batch size to **`33,554,432` nonces** (`32M`), and discovered `CL_DEVICE_MAX_WORK_GROUP_SIZE`, `CL_KERNEL_WORK_GROUP_SIZE`, and `CL_KERNEL_PREFERRED_WORK_GROUP_SIZE_MULTIPLE` (`32` on Turing) via `omnihash_query_gpu_kernel_caps`.

---

## 2. Forensic Reconciliation of Historical GPU Rates & Telemetry Alternation

Previous runs displayed seemingly contradictory rates (`55.44`, `274.86`, `318–352`, `380.52`, `492`, `543.53`, `724.56 MH/s`). Every number is explained by hardware power regime + code revision:

| Observed Rate (`MH/s`) | Version / Context | NVML Power | GPU Temp / Clock | Root Cause |
| :--- | :--- | :--- | :--- | :--- |
| `55.44 MH/s` | v0.1.0 initial small-batch test | N/A | Idle/launch dominated | Tiny batch size (`~1M`) dominated by PCIe transfer & kernel launch overhead |
| `274.86 MH/s` | v0.1.0 early OpenCL | `~36–46 W` | Boost state | Unoptimized `W[64]` array spilling to local memory |
| `318.77 – 352.32 MH/s` | v0.2.0 combined snapshot | `36.9–46.7 W` | `57–61 °C` | Host contention + pre-W16 kernel under shared power |
| `380.52 MH/s` | **v0.2.0 60s GPU-only baseline** | **`28.16 W`** | `60–64 °C`, `1500 MHz` | **Laptop EC `~28.5 W` clamp**, v0.2.0 kernel |
| **`543.53 MH/s`** (`534–567`) | **v0.3.0 60s GPU-only** | **`28.52 W`** | `69–71 °C`, `1320 MHz` | **Equal-power `+42.8%` speedup** (`1.91e7 H/J`, `52,480 J/TH`) under same `~28.5 W` EC cap |
| `565–566 MH/s` (sweep) | v0.3.0 warm steady-state | `28.9 W` | `~70 °C` | Same `~28.5–29 W` EC cap with `WG=64 K=1` |
| `710.59 – 749.95 MH/s` | **v0.3.0 cool boost burst** | **`49.0–49.3 W`** | `53–62 °C`, `1740–1785 MHz` | Before EC thermal timer engages `28.5 W` cap (5s A/B `32M`: `724.56 MH/s` mean, `749.95 MH/s` peak) |

### Why 1-Second Epochs Alternate Between `~534 MH/s` and `~567 MH/s`

This regular `[534, 534, 567, 534, 534, 567]` pattern is **not** dual-kernel switching or broken asynchronous counting — it is **discrete batch quantization**:
- Each OpenCL kernel launch processes **`33,554,432` hashes** (`33.554M`), taking `~61.2 ms` (`~548 MH/s` true rate = `~16.36` batches/sec) when clamped to `~28.5 W`.
- In each `~1.005s` telemetry epoch, either **16 kernels complete** (`16 × 33.554432M / 1.005s ≈ 534.2 MH/s`) or **17 kernels complete** (`17 × 33.554432M / 1.005s ≈ 567.6 MH/s`)!
- Final run rates use barrier synchronization + `clFinish` over the full 60s window (`543.53 MH/s`), smoothing out per-second batch boundary rounding completely.

---

## 3. Work-Group (`WG`), Stride (`K`), and Batch Size Tuning

### A. `WG` × `Stride K` Sweep (3 Reps Each)

| Work-Group (`local_size`) | Stride (`K`) | Cool Boost Mean (`49.0 W`, Pre-Earlyout) | Warm Steady Mean (`28.9 W`, Final) | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **64** | **1** | **`710.59 MH/s`** (`1.44e7 H/J`) | **`566.65 MH/s`** (`1.96e7 H/J`) | **Best Overall (`WG=64, K=1`)** |
| 64 | 2 | `641.06 MH/s` | `535.00 MH/s` | Register pressure increases (`K=2` live states) |
| 64 | 4 | `644.81 MH/s` | `531.54 MH/s` | Higher occupancy loss from register spilling |
| 128 | 1 | `691.88 MH/s` | `565.04 MH/s` | Close second at `K=1` |
| 128 | 2 | `645.41 MH/s` | `529.53 MH/s` | Slower |
| 128 | 4 | `651.66 MH/s` | `527.61 MH/s` | Slowest |
| 256 | 1 | `695.29 MH/s` | `564.64 MH/s` | Competitive `K=1`, slightly below `WG=64` |
| 256 | 2 | `705.24 MH/s` | `565.45 MH/s` | Better occupancy than `WG=128 K=2` |
| 256 | 4 | `705.75 MH/s` | `564.18 MH/s` | Good, still trails `WG=64 K=1` |

*(Work-group size `32`, matching Turing warp width, was tested empirically below.)*

### B. `WG=32` vs `WG=64` Follow-Up Experiment (`15s × 3` Each, Equal `~28.6–28.8 W` EC Steady State)

| Work-Group (`local_size`) | Stride (`K`) | Run 1 (`MH/s`) | Run 2 (`MH/s`) | Run 3 (`MH/s`) | Mean (`MH/s`) | Mean Efficiency |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`32`** | **`1`** | `579.03` (`2.002e7 H/J`) | `571.98` | `569.45` | **`573.49 MH/s`** (`28.76 W`) | **`1.994e7 H/J`** (`50,149 J/TH`) |
| `64` | `1` | `565.45` | `561.67` | `559.60` | `562.24 MH/s` (`28.60 W`) | `1.966e7 H/J` (`50,872 J/TH`) |

- **`WG=32, K=1` wins sustained equal-power GPU hashing by `+11.25 MH/s` (`+2.00%`)** and crosses **`20.02 MH/J`** (`49,951 J/TH`) in Run 1 because one 32-thread OpenCL work-group maps 1:1 to a single NVIDIA Turing warp with zero multi-warp scheduling overhead (`CL_KERNEL_PREFERRED_WORK_GROUP_SIZE_MULTIPLE = 32`).

### C. Batch Size Tuning (`49.0–49.3 W` Cool Boost, 5s A/B)

| Batch Size | GPU Mean Hashrate | GPU Peak Epoch | Power | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `16,777,216` (`16M`) | `721.56 MH/s` | — | `49.31 W` | Slightly higher WDDM launch overhead |
| **`33,554,432` (`32M`)** | **`724.56 MH/s`** | **`749.95 MH/s`** | `49.00 W` | **Optimal launch overhead vs epoch cadence (`Default`)** |
| `67,108,864` (`64M`) | `723.21 MH/s` | — | `~49.0 W` | Marginally lower; coarsens 1s telemetry granularity (`~93 ms/kernel`) |
