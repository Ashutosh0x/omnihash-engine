<div align="center">

# OmniHash-Engine (`v0.3.1`)

**Zero-Dependency Rust + C++20 / OpenCL / CUDA Cryptographic Hashing, Hardware Telemetry, MEP Governor & Non-Custodial Wallet Platform**

[![Rust](https://img.shields.io/badge/Rust-2021%20(Zero%20Crates)-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![C++20](https://img.shields.io/badge/C%2B%2B20-SHA--NI%20%7C%20AVX2%20%7C%20Scrypt-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![OpenCL](https://img.shields.io/badge/OpenCL-3.0%20W16%20%2B%20Scrypt-FF6F00?style=for-the-badge&logo=opencl&logoColor=white)](https://www.khronos.org/opencl/)
[![CUDA](https://img.shields.io/badge/CUDA-Optional%20nvcc%20PTX-76B900?style=for-the-badge&logo=nvidia&logoColor=white)](https://developer.nvidia.com/cuda-zone)
[![NVIDIA NVML](https://img.shields.io/badge/NVML-Hardware%20Board%20Telemetry-76B900?style=for-the-badge&logo=nvidia&logoColor=white)](https://developer.nvidia.com/management-library-nvml)
[![CMake](https://img.shields.io/badge/CMake-%2FW4%20Zero%20Warnings-064F8C?style=for-the-badge&logo=cmake&logoColor=white)](https://cmake.org/)
[![Windows](https://img.shields.io/badge/Windows-WinHTTP%20TLS%20(SChannel%20Unverified%20Live)-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://learn.microsoft.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](LICENSE)

### Supported Networks & Verification Status

![Bitcoin](https://img.shields.io/badge/Bitcoin-BTC%20SHA--256d%20(Verified%20PoW)-F7931A?style=flat-square&logo=bitcoin&logoColor=white)
![Litecoin](https://img.shields.io/badge/Litecoin-LTC%20Scrypt--1024--1--1%20(Verified%20PoW)-345D9D?style=flat-square&logo=litecoin&logoColor=white)
![Monero](https://img.shields.io/badge/Monero-XMR%20(Wallet%20%26%20RPC%20Only%20%7C%20No%20RandomX)-FF6600?style=flat-square&logo=monero&logoColor=white)
![Ergo](https://img.shields.io/badge/Ergo-ERG%20(Wallet%20Only%20%7C%204GB%20DAG%20Blocked)-000000?style=flat-square)
![Ethereum Classic](https://img.shields.io/badge/Ethereum%20Classic-ETC%20(Wallet%20Only%20%7C%204GB%20DAG%20Blocked)-328332?style=flat-square&logo=ethereum&logoColor=white)

</div>

---

## Overview

**OmniHash-Engine (`v0.3.1`)** is a scratch-built, zero-fee (`0.00%` dev fee) systems benchmarking, verification, telemetry, and non-custodial wallet suite written in **pure `std` Rust (`0` external crates)** backed by an **ABI-checked C++20 / OpenCL / optional CUDA native engine**:

- **Verified Proof-of-Work & Hash Backends:**
  - **Bitcoin `SHA-256d`:** CPU dual-issue **SHA-NI (`sha256d_batch_shani_x2` with Pass-2 Round 60–61 early exit)**, **AVX2 8-Way SIMD**, **C++20 Scalar**, and **OpenCL `W16`** (`WG=32` Turing warp alignment, `bitselect`/`LOP3`, Pass-1 Round 0–2 host precompute, Round-60 early exit, non-spinning `clFlush` yield). Solves **Bitcoin Genesis Block #0** across all 5 backends.
  - **Litecoin `Scrypt-1024-1-1` (`RFC 7914`):** Consensus CPU (`src/scrypt.hpp`) and coalesced-VRAM OpenCL GPU (`scrypt_ltc_gpu_kernel`) engines verified against **RFC 7914 (`password`/`NaCl`)** and **Litecoin Genesis Block #0**.
  - **`Blake2b-256` (`RFC 7693`) & `2 MiB` L3 Scratchpad:** Verified `Blake2b-256` (CPU/GPU) plus a clearly labeled synthetic `2 MiB` L3 cache/RAM stress benchmark (explicitly **not** Monero consensus RandomX).
- **Scientific Benchmarking & Interleaved A/B (`ab-test`, `mep-sweep`, `stress-max`):** Barrier-synchronized monotonic timers, cache-line padded counters, **interleaved `A/B/A/B` 95% confidence-interval comparisons**, **EMPIRICAL `EFFICIENCY` (GPU-only `WG=32`) / `BALANCED` / `PERFORMANCE` profiles**, and full **12-thread CPU + GPU simultaneous max-potential stress testing** (`stress-max`).
- **Module 17 Non-Custodial Wallet Manager (`wallet`):** Watch-only multi-chain receiving address validation (`BTC`, `XMR`, `ERG`, `LTC`, `ETC`), private-key/WIF/xprv/mnemonic blocking, read-only JSON-RPC allowlist, credential redaction, and `SimulatedLocal` vs on-chain `Confirmed` TX segregation.

---

## Measured Performance & Benchmark Tables (`AMD Ryzen 5 4600H` + `GTX 1650 Ti 4 GiB`, Windows)

### 1. Cross-Version Progression (`v0.1.0` -> `v0.3.1`, Non-Regressed `v0.1.0` Baseline)

All percentage gains compare against the non-regressed `v0.1.0` baseline alongside `v0.2.0` (noting `v0.2.0` suffered an SMT core-collision regression to `45.17 MH/s` on CPU):

| Profile / Workload | `v0.1.0` Baseline | `v0.2.0` | `v0.3.0` (`~28.5 W` EC) | `v0.3.1` (`~28.7 W` Steady) | Net Gain vs `v0.1.0` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`EFFICIENCY` (GPU-Only `WG=32`)** | `274.86 MH/s` | `380.52 MH/s` (`28.16 W`) | `543.53–573.49 MH/s` | **`560.98 MH/s`** @ `28.74 W` (**`1.952e7 H/J`**) | **`+104.1%` (`1.83×` more H/J than Combined)** |
| **`PERFORMANCE` (`6T + GPU`, Sustained)** | `338.72 MH/s` | `354.50 MH/s` (`70.85 W`) | `654.51 MH/s` (`62.79 W`) | **`670.09 MH/s`** (`StdDev 0.02`, `62.64 W`, `1.07e7 H/J`) | **`+97.8%` (`~2.0×`)** |
| **`CPU-Only` (`6T` Physical Cores)** | `63.87 MH/s` | `45.17 MH/s` *(SMT regressed)* | `108.30–126.81 MH/s` | **`141.88 MH/s`** mean (`145.51` peak @ `29.5 W`, `4.80e6 H/J`) | **`+70% – +122%`** (`+11.9%` from R60–61 exit) |
| **Cool Boost Burst Window (`~49 W` GPU)** | — | — | `775.61 MH/s` (60s×3, `818.14` 5s) | Cool boost window preserved | `~49 W` pre-EC thermal clamp |
| **15-Minute Stability (`900.1s`, `v0.3.0`)** | — | — | `626.88 MH/s` (`650.95` Epochs 1–858) | Clean `exit 0`, auto-recovered from 28s OS idle dip | Peak `72.0 °C`, `0` crashes |

### 2. Latest `v0.3.1` Controlled Experiments ([V031_EXPERIMENTS.csv](reports/V031_EXPERIMENTS.csv) & [V031_AB_WG32_VS_64.csv](reports/V031_AB_WG32_VS_64.csv))

| Experiment | Config | Measured Throughput | Mean Power & Efficiency | Statistical / Engineering Note |
| :--- | :--- | :--- | :--- | :--- |
| **CPU R60–61 Early Exit (`10s × 3`)** | `6T` SHA-NI x2 (`CPU-only`) | `137.63`, `142.48`, **`145.51 MH/s`** | `29.53 W` Est (`4.80e6 H/J`, `5.23e6` peak) | Mean **`141.88 MH/s` (`StdDev 3.98`)** |
| **Interleaved `A/B/A/B` (`4 pairs × 15s`)** | `WG=32` vs `WG=64` (`GPU-only`) | **`560.98`** vs `559.41 MH/s` | `28.74 W` vs `28.76 W` (`1.952e7` vs `1.945e7 H/J`) | **`+1.57 MH/s` (`+0.28%`), `95% CI [+0.31, +2.82]`** |
| **Core Contention (`15s × 2`)** | `5T + GPU` (`WG=32, clFlush`) | `642.88`, `636.49 MH/s` | `63.12 W` (`1.01e7 H/J`) | Mean `639.68 MH/s` (losing 1 core hurts) |
| **Core Contention + Yield (`15s × 2`)** | `6T + GPU` (`WG=32, clFlush` + SMT-11) | `670.08`, **`670.11 MH/s`** | `62.64 W` (`1.07e7 H/J`, GPU `1.94e7 H/J`) | Mean **`670.09 MH/s` (`StdDev 0.02`, `0` throttle)** |
| **Litecoin `Scrypt-1024-1-1` (`GPU`)** | `GTX 1650 Ti` OpenCL (`WG=32`) | `16.20`, `16.23 kH/s` | `29.84 W` (`543.4 H/J`) | Consensus `RFC 7914` + Block #0 verified |
| **Litecoin `Scrypt-1024-1-1` (`CPU 6T`)** | `Ryzen 5 4600H` `6T` | `12.27`, `15.40 kH/s` | `37.09 W` Est (`373 H/J`, `309–447` range) | Combined CPU+GPU `~30.1 kH/s` |

### 3. Full-System Simultaneous `stress-max` Test (`90.42 s`, GPU + All 12 CPU Threads, [V031_MAX_STRESS.csv](reports/V031_MAX_STRESS.csv))

| Concurrent Stream | Assignment | Consensus Status | Sustained Rate (`90.42s`) | System & Thermal Observations |
| :--- | :--- | :--- | :--- | :--- |
| **1. Bitcoin `SHA-256d`** | **GPU OpenCL `W16` (`WG=32, 32M`)** | **Real PoW** | **`512.48 MH/s`** | `28.4 W` mean `NVML_SENSOR`, `1335–1455 MHz` |
| **2. Bitcoin `SHA-256d`** | **CPU `4T` (`SHA-NI x2`)** | **Real PoW** | **`50.54 MH/s`** | Shares `45.0 W` package TDP & SMT siblings |
| **3. Litecoin `Scrypt-1024-1-1`** | **CPU `4T` (`128 KiB` ROMix)** | **Real PoW (`RFC 7914`)** | **`6.87 kH/s`** | Concurrent L1/L2 cache & scratchpad stress |
| **4. `2 MiB` L3 Scratchpad + `Blake2b`** | **CPU `4T` (`8 MiB` total working set)** | **Synthetic Stress (`NOT RandomX`)** | **`165.96 kH/s`** | Hammers Zen 2 L3 & DDR4 bus (`76–78%` RAM) |
| **Overall Hardware Safety** | All 6P/12L CPU (`100%`) + GPU | `0` errors / TDR resets | **`73.4 W` mean (`74.5 W` peak)** | Peak **`67.0 °C`**, End **`66.0 °C`**, `0` thermal backoffs |

### 4. Verification & Build Quality Matrix

| Check / Suite | Scope | Latest Result |
| :--- | :--- | :--- |
| **CMake `/W4` Native Build** | `cpu_engine.cpp`, `gpu_opencl.cpp`, `telemetry.cpp`, `net_tls.cpp`, `scrypt.hpp` | **PASS (`0` warnings, `EXIT=0`)** |
| **Rust `fmt` & `clippy`** | `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings` | **PASS (`0` warnings, `EXIT=0`)** |
| **Rust Unit + Fuzz + Integration Tests** | `cargo test --all` (NIST SHA-256, `500+` parser fuzz, Stratum sim, wallet) | **PASS (`9/9` unit + `4/4` integration)** |
| **Cryptographic Verify (`verify`)** | BTC Block #0 (5 backends), 32 random, `u32::MAX` wrap, `Blake2b`, `RFC 7914` Scrypt, LTC Block #0 | **PASS (`EXIT=0`, CPU == GPU Scrypt)** |
| **Module 17 Wallet Suite (`wallet test`)** | Address codecs, wrong-net reject, secret/RPC blocks, HTTP 401, live Hal Finney TX (`--live-lookup`) | **PASS (`13/13` checks, `0` failed)** |
| **Transport & TLS Status** | WinHTTP HTTPS APIs & local/public TCP Stratum vs Windows SChannel TLS | **HTTPS & TCP Live PASS · SChannel TLS Compiled Only / Unverified Live** |

> **Engineering Reality Disclosures:**
> 1. **1-Second Alternation (`~534` vs `~567 MH/s`):** Discrete batch completion quantization (`33.55M` nonces/launch ≈ `61.2 ms`) yields `16` vs `17` completed batches per `1.005s` polling window; total run stats use post-`clFinish` barriers.
> 2. **Economics:** Even at `~1.95e7 H/J`, consumer SHA-256d (`~0.02 GH/J`) is `~3,000–5,500×` below break-even (`~60–110 GH/J` at `1.348e14` BTC diff & `$0.12/kWh`), and `~30 kH/s` LTC Scrypt is non-competitive vs Scrypt ASICs. Late-2026 **Etchash / KawPow / Autolykos2** DAGs exceed 4 GiB usable Windows VRAM, and **RandomX** (`XMR`) is **NOT IMPLEMENTED**.
> 3. **Telemetry Labels:** GPU watts use hardware **`NVML_SENSOR`**, while Windows CPU watts use **`OS_TDP_ESTIMATE`** (`!= total laptop wall power`).

---

## Architecture

```mermaid
flowchart TB
    CLI["Rust CLI Entrypoint (src/main.rs - Pure std, 0 External Crates)"]

    subgraph Core["Rust Orchestration, Benchmarks & Security Modules"]
        MEP["MEP Governor, A/B Test & stress-max (src/mep.rs)"]
        STR["Stratum V1 Client & Local Sim (src/stratum.rs)"]
        ARB["Profitability & VRAM DAG Arbiter (src/arbiter.rs)"]
        NET["Live Network & Subscribe Probes (src/network.rs)"]
        WAL["Module 17 Non-Custodial Wallet (src/wallet.rs)"]
        CFG["Config & Secret Redaction (src/config.rs)"]
    end

    subgraph ABI["ABI-Checked FFI Bridge & CI"]
        FFI["Rust FFI + offset_of! Guards (src/ffi.rs)"]
        HDR["64B-Aligned C Bridge (include/omnihash_bridge.h)"]
        CI["MIT LICENSE + GitHub Actions CI (.github/workflows/ci.yml)"]
    end

    subgraph Native["Native C++20 / OpenCL / Optional CUDA Engine (CMake /W4)"]
        CPU["CPU: SHA-NI x2 R60, AVX2, Scalar, Scrypt, Blake2b, L3 (src/cpu_engine.cpp + scrypt.hpp)"]
        OCL["OpenCL 3.0: W16 LOP3 + clFlush Yield + Scrypt GPU (src/gpu_opencl.cpp)"]
        CUDA["Optional Native CUDA Kernel via nvcc (src/gpu_engine.cu)"]
        TEL["Physical-First Pinning, NVML Sensors, OS TDP Est (src/telemetry.cpp)"]
        TLS["WinHTTP HTTPS (Live) & SChannel TLS (Compiled Only) (src/net_tls.cpp)"]
    end

    CLI --> MEP
    CLI --> STR
    CLI --> ARB
    CLI --> NET
    CLI --> WAL
    CLI --> CFG

    MEP --> FFI
    STR --> FFI
    ARB --> FFI
    NET --> FFI
    WAL --> FFI

    FFI <-->|"128B WorkPayload / 256B Result"| HDR
    HDR --> CPU
    HDR --> OCL
    HDR --> CUDA
    HDR --> TEL
    HDR --> TLS
```

---

## Build & Verification

```powershell
# 1. Clean native C++20 /W4 CMake verification build (must emit 0 warnings)
cmake -S . -B target/cmake_verify -DCMAKE_BUILD_TYPE=Release
cmake --build target/cmake_verify --config Release --clean-first

# 2. Rust formatting, strict Clippy lints, and all unit + parser-fuzz + integration tests
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all

# 3. Release binary build (links C++20/OpenCL automatically via build.rs)
cargo build --release
```

---

## CLI Command Reference

```powershell
# Hardware sensors, physical/logical topology, NVML & VRAM audit
.\target\release\omnihash-engine.exe hardware

# Consensus check: SHA-256d (5 backends), Blake2b-256, RFC 7914 Scrypt & Litecoin Block #0 (CPU+GPU)
.\target\release\omnihash-engine.exe verify

# Full self-test suite (crypto, Stratum simulator, VRAM guard, stability smoke)
.\target\release\omnihash-engine.exe test-all

# GPU-only EFFICIENCY mode (WG=32 -> ~1.95e7 H/J) or PERFORMANCE combined mode
.\target\release\omnihash-engine.exe benchmark --seconds 15 --runs 3 --threads 0 --gpu --local-size 32
.\target\release\omnihash-engine.exe benchmark --seconds 60 --runs 3 --threads 6 --gpu --local-size 32

# Litecoin Scrypt benchmark (CPU 6T or OpenCL GPU)
.\target\release\omnihash-engine.exe benchmark --algo scrypt --seconds 10 --runs 2 --no-cpu --gpu

# Interleaved A/B/A/B WG=32 vs WG=64 benchmark with 95% confidence interval
.\target\release\omnihash-engine.exe ab-test --seconds 15 --pairs 4 --wg-a 32 --wg-b 64 --csv reports/V031_AB_WG32_VS_64.csv

# Full-system concurrent stress across ALL 12 CPU threads + OpenCL GPU
.\target\release\omnihash-engine.exe stress-max --seconds 90 --max-temp 85 --csv reports/V031_MAX_STRESS.csv

# Live network reachability, profitability arbiter, local Stratum simulator & non-custodial wallet
.\target\release\omnihash-engine.exe network-status
.\target\release\omnihash-engine.exe arbiter --kwh-cost 0.12 --pool-fee 1.0
.\target\release\omnihash-engine.exe stratum --dry-run
.\target\release\omnihash-engine.exe wallet list
.\target\release\omnihash-engine.exe wallet test --live-lookup
```

---

## Detailed Engineering Reports (`reports/`)

| Report | Contents |
| :--- | :--- |
| [V031_OPTIMIZATION_AND_STRESS_REPORT.md](reports/V031_OPTIMIZATION_AND_STRESS_REPORT.md) | `stress-max` 12T+GPU verdict, `RFC 7914` LTC Scrypt, interleaved `A/B` 95% CI, CPU R60 & `clFlush` yield |
| [V030_OPTIMIZATION_REPORT.md](reports/V030_OPTIMIZATION_REPORT.md) | Core `v0.3.0` architecture overhaul & baseline comparison |
| [V030_CPU_ANALYSIS.md](reports/V030_CPU_ANALYSIS.md) | Ryzen 5 4600H `1..12T` scaling, physical-core pinning fix, Scalar vs AVX2 vs SHA-NI |
| [V030_GPU_ANALYSIS.md](reports/V030_GPU_ANALYSIS.md) | GTX 1650 Ti `W16` kernel & `534/567` batch quantization forensics |
| [V030_POWER_ANALYSIS.md](reports/V030_POWER_ANALYSIS.md) | Component `H/s/W`, `J/TH`, kWh/day @ `$0.12/kWh`, `NVML_SENSOR` vs `OS_TDP_ESTIMATE` |
| [V030_STABILITY_REPORT.md](reports/V030_STABILITY_REPORT.md) | `900.097s` (15-min) stability run & transient OS suspend diagnostics |
| [V030_CRYPTOGRAPHIC_VALIDATION.md](reports/V030_CRYPTOGRAPHIC_VALIDATION.md) | Consensus Block #0, 32-vector fuzzing, `u32::MAX` wraparound & RFC 7693 Blake2b |
| [TEST_RESULTS.md](reports/TEST_RESULTS.md) | Verbatim pass/fail test matrix across CMake, Cargo & CLI suites |
| [PRODUCTION_READINESS_REPORT.md](reports/PRODUCTION_READINESS_REPORT.md) | 10-category production engineering rubric & scoped deployment verdict |
| [SECURITY_AUDIT.md](reports/SECURITY_AUDIT.md) | WinHTTP TLS, SChannel status, Module 17 guardrails & ABI safety audit |
| [NETWORK_VALIDATION.md](reports/NETWORK_VALIDATION.md) | Verified separation of local sims, live TLS APIs, timeouts & unconfigured blocks |
| [KNOWN_LIMITATIONS.md](reports/KNOWN_LIMITATIONS.md) | Unimplemented altcoin kernels, 4 GiB VRAM DAG bounds, EC power clamp & Windows RAPL |
| Raw CSVs | [V031_MAX_STRESS.csv](reports/V031_MAX_STRESS.csv) · [V031_AB_WG32_VS_64.csv](reports/V031_AB_WG32_VS_64.csv) · [V031_EXPERIMENTS.csv](reports/V031_EXPERIMENTS.csv) · [V030_BENCHMARK_RESULTS.csv](reports/V030_BENCHMARK_RESULTS.csv) · [BENCHMARK_RESULTS.csv](reports/BENCHMARK_RESULTS.csv) |

---

## License

MIT License — see [LICENSE](LICENSE). `0.00%` Developer Fee. Strictly Non-Custodial.
