<div align="center">

# OmniHash-Engine (`v0.3.0`)

**Zero-Dependency Rust + C++20 / OpenCL / CUDA Cryptographic Hashing, Hardware Telemetry, MEP Governor & Non-Custodial Wallet Platform**

[![Rust](https://img.shields.io/badge/Rust-2021%20(Zero%20Crates)-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![C++20](https://img.shields.io/badge/C%2B%2B20-SHA--NI%20%7C%20AVX2%20%7C%20Scalar-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![OpenCL](https://img.shields.io/badge/OpenCL-3.0%20W16%20Kernel-FF6F00?style=for-the-badge&logo=opencl&logoColor=white)](https://www.khronos.org/opencl/)
[![CUDA](https://img.shields.io/badge/CUDA-Optional%20nvcc%20PTX-76B900?style=for-the-badge&logo=nvidia&logoColor=white)](https://developer.nvidia.com/cuda-zone)
[![NVIDIA NVML](https://img.shields.io/badge/NVML-Hardware%20Board%20Telemetry-76B900?style=for-the-badge&logo=nvidia&logoColor=white)](https://developer.nvidia.com/management-library-nvml)
[![CMake](https://img.shields.io/badge/CMake-%2FW4%20Zero%20Warnings-064F8C?style=for-the-badge&logo=cmake&logoColor=white)](https://cmake.org/)
[![Windows](https://img.shields.io/badge/Windows-WinHTTP%20%7C%20SChannel%20TLS-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://learn.microsoft.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](Cargo.toml)

### Supported Wallet Networks (Module 17 — Non-Custodial Watch-Only)

![Bitcoin](https://img.shields.io/badge/Bitcoin-BTC%20(Verified%20PoW)-F7931A?style=flat-square&logo=bitcoin&logoColor=white)
![Monero](https://img.shields.io/badge/Monero-XMR%20(Wallet%20%26%20RPC%20Only)-FF6600?style=flat-square&logo=monero&logoColor=white)
![Ergo](https://img.shields.io/badge/Ergo-ERG%20(Wallet%20Validation%20Only)-000000?style=flat-square)
![Litecoin](https://img.shields.io/badge/Litecoin-LTC%20(Wallet%20Validation%20Only)-345D9D?style=flat-square&logo=litecoin&logoColor=white)
![Ethereum Classic](https://img.shields.io/badge/Ethereum%20Classic-ETC%20(Gated%20%2F%204GB%20Limit)-328332?style=flat-square&logo=ethereum&logoColor=white)

</div>

---

## Overview

**OmniHash-Engine (`v0.3.0`)** is a scratch-built, zero-fee (`0.00%` dev fee) heterogeneous systems engine built in **pure `std` Rust (`0` external crates)** paired with an **ABI-verified C++20 / OpenCL / optional CUDA native core**. Designed around empirical measurement and strict financial honesty, it combines:

- **Consensus Bitcoin Double-SHA-256 (`SHA-256d`) Engines:**
  - CPU dual-issue x86 **SHA-NI (`sha256d_batch_shani_x2`)**, **8-way AVX2 SIMD (`sha256d_batch_avx2`)**, and **C++20 Scalar** fallback with physical-cores-first Windows thread affinity.
  - GPU **OpenCL (`W16`)** kernel featuring circular 16-word registers (`W[16]`), Turing `bitselect` (`LOP3.LUT`) instructions, host-precomputed Chunk-2 Rounds `0–2` & `c16/c17`, Pass-2 Round-60 early target rejection, `32M` default batching, and automatic work-group capability discovery.
  - Optional native CUDA C++ kernel (`src/gpu_engine.cu`) when `nvcc` is available, plus verified **RFC 7693 `Blake2b-256`**.
- **Scientific Benchmarking & Empirical MEP Governor:** Barrier-synchronized timing (closed strictly after `join()` and `clFinish()`), cache-line padded worker counters, warm-up windows, multi-repetition mean/median/stddev/min/max, separate CPU/GPU efficiency (`H/J` & `J/TH`), and empirical `EFFICIENCY` / `BALANCED` / `PERFORMANCE` profiles.
- **Strict Hardware Telemetry Provenance:** Separates direct NVIDIA `NVML_SENSOR` board readings from software CPU package estimates (`OS_TDP_ESTIMATE`) and explicitly distinguishes monitored component draw from laptop wall power.
- **Production Stratum V1 & Live Network Audit:** Native coinbase/merkle 80-byte block header builder, local loopback protocol simulator (`--dry-run` / `--local-test`), strict OS-verified WinHTTP HTTPS telemetry, read-only public Stratum subscribe probes, and SChannel TLS client support (compiled; plaintext simulator & public probes verified live).
- **Module 17 Non-Custodial Wallet & Payout Manager (`wallet`):** Pure-Rust checksum validation (`Base58Check`, `Bech32`/`Bech32m`, `Monero Block-Base58`, `Blake2b-256`, `Keccak-256`/`EIP-55`), cross-network mismatch alerts, private-key/mnemonic blocking, read-only JSON-RPC allowlisting, watch-only Bitcoin Core support, on-chain explorer TX lookups, credential redaction, and segregation of `SimulatedLocal` vs `Confirmed` payouts.

---

## Measured Performance (`AMD Ryzen 5 4600H` + `GTX 1650 Ti 4 GiB`, Windows)

All benchmarks compare unmodified `v0.2.0` against tuned `v0.3.0` under identical warm-up, barrier synchronization, and equal laptop Embedded Controller (EC) power envelopes (`~28.5 W` sustained warm clamp vs `~49 W` cool boost window):

| Workload / Mode | `v0.1.0` Legacy | `v0.2.0` Baseline | `v0.3.0` Sustained (`~28.5 W` EC) | `v0.3.0` Cool Boost (`~49 W`) | Gain vs `v0.2.0` (Equal Power) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Combined `6T + GPU` (60s × 3 Mean)** | `338.72 MH/s` | `354.50 MH/s` (`70.85 W`) | **`654.51 MH/s`** (`62.79 W`, 0 throttling) | **`775.61 MH/s`** (Peak `799.07`, 5s `818.14`) | **`+84.6%` sustained** (`+118.8%` boost) |
| **GPU-Only OpenCL (60s @ ~28.5 W)** | `274.86 MH/s` | `380.52 MH/s` (`28.16 W`) | **`543.53 MH/s`** (`28.52 W`, `1.91e7 H/J`) | `666.06–724.56 MH/s` (Peak `749.95`) | **`+42.8%`** (`+163.0 MH/s` @ ~28.5 W) |
| **GPU-Only Tuned `WG=32` (15s × 3 @ 28.8 W)** | — | — | **`573.49 MH/s`** (`28.76 W`, **`1.994e7 H/J`**) | — | **`+50.7%`** (`20.02 MH/J` peak!) |
| **CPU-Only `6T` (60s Sustained)** | `63.87 MH/s` | `45.17 MH/s` (`29.69 W`) | **`108.30–115.85 MH/s`** | `126.81–129.80 MH/s` | **`+139.7% – +156.5%`** |
| **Combined Energy Efficiency** | — | `5.00e6 H/J` | **`1.042e7 H/J`** (`95,938 J/TH`) | `9.85e6 H/J` (`101,539 J/TH`) | **`+108.4%`** |
| **15-Minute Stability (`900.1s`)** | — | — | **`626.88 MH/s` full / `650.95 MH/s` (Epochs 1–858)** | — | **Exit `0`** (recovered cleanly from transient 28s OS idle dip) |

> **Forensic Note on 1-Second Epoch Alternation (`~534` vs `~567 MH/s`):** At `~28.5 W`, each `33,554,432`-nonce GPU launch finishes in `~61.2 ms`. Each `~1.005 s` polling window therefore observes either **16 completed batches (`534 MH/s`)** or **17 batches (`567 MH/s`)**. Final run rates integrate verified counters after `clFinish()`, eliminating boundary quantization.  
> **Honest Profitability Note:** Consumer `SHA-256d` at `~654.5 MH/s` yields ~`$0.000017/day` gross against `~$0.136–$0.181/day` electricity at `$0.12/kWh` (`~1.348e14` BTC difficulty). Altcoin kernels (`RandomX`, `Autolykos2`, `Etchash`, `Scrypt`) are **NOT IMPLEMENTED** (`4 GiB` VRAM is exceeded by late-2026 `Etchash`/`KawPow`/`Autolykos2` DAG sizes).

---

## Architecture

```mermaid
flowchart TB
    CLI["Rust CLI Entrypoint (src/main.rs - Pure std, 0 External Crates)"]

    subgraph Core["Rust Orchestration & Protocol Modules"]
        MEP["MEP Governor & Barrier Benchmarks (src/mep.rs)"]
        STR["Stratum V1 Client & Local Sim (src/stratum.rs)"]
        ARB["Profitability & VRAM DAG Arbiter (src/arbiter.rs)"]
        NET["Live Network & Subscribe Probes (src/network.rs)"]
        WAL["Module 17 Non-Custodial Wallet (src/wallet.rs)"]
        CFG["Config & Secret Redaction (src/config.rs)"]
    end

    subgraph ABI["ABI-Checked FFI Bridge"]
        FFI["Rust FFI + offset_of! Guards (src/ffi.rs)"]
        HDR["64B-Aligned C Bridge Structs (include/omnihash_bridge.h)"]
    end

    subgraph Native["Native C++20 / GPU / OS Engine (CMake /W4)"]
        CPU["CPU SHA-256d: SHA-NI x2 ILP, AVX2 8-Way, Scalar + Blake2b (src/cpu_engine.cpp)"]
        OCL["OpenCL 3.0 W16 Kernel: LOP3 bitselect, R60 Early-Out (src/gpu_opencl.cpp)"]
        CUDA["Optional Native CUDA Kernel via nvcc (src/gpu_engine.cu)"]
        TEL["Physical-First Pinning, NVML Sensors, OS TDP Est (src/telemetry.cpp)"]
        TLS["Windows WinHTTP HTTPS & SChannel TLS (src/net_tls.cpp)"]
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

## Build & Verification Instructions

### Prerequisites

- **Rust toolchain** (MSVC target on Windows, `cargo` & `clippy`)
- **CMake (>= 3.20)** + **Visual Studio 2022 / MSVC (`/W4`, C++20)**
- **OpenCL ICD / GPU Drivers** (NVIDIA CUDA/OpenCL runtime preinstalled on GeForce laptops)
- Optional: **NVIDIA CUDA Toolkit (`nvcc`)** for building `src/gpu_engine.cu`

### Clean Build & Full Test Suite

```powershell
# 1. Clean native C++20 /W4 CMake verification build (must emit 0 warnings)
cmake -S . -B target/cmake_verify -DCMAKE_BUILD_TYPE=Release
cmake --build target/cmake_verify --config Release --clean-first

# 2. Rust formatting, strict Clippy lints, and all unit + integration tests
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all

# 3. Release binary build (automatically links native C++20/OpenCL via build.rs)
cargo build --release
```

---

## CLI Command Reference & Usage Examples

### 1. Hardware Telemetry & Differential Consensus Check

```powershell
# Inspect CPU ISA, physical/logical core map, NVML sensors, VRAM & OpenCL caps
.\target\release\omnihash-engine.exe hardware

# Verify Bitcoin Genesis #0, 32 random headers, u32::MAX wrap & Blake2b across all 5 backends
.\target\release\omnihash-engine.exe verify

# Run integrated self-tests (crypto, Stratum simulator, VRAM guard, stability smoke)
.\target\release\omnihash-engine.exe test-all
```

### 2. Reproducible Benchmarks & Empirical MEP Tuning

```powershell
# Combined CPU (6 physical cores) + GPU OpenCL benchmark (3 x 60s runs, WG=64, 32M batch)
.\target\release\omnihash-engine.exe benchmark --seconds 60 --runs 3 --threads 6 --gpu --local-size 64 --gpu-k 1 --gpu-batch 33554432 --csv reports/V030_BENCHMARK_RESULTS.csv

# GPU-only high-efficiency Turing warp-aligned run (WG=32, 0 CPU threads -> ~1.99e7 H/J)
.\target\release\omnihash-engine.exe benchmark --seconds 15 --runs 3 --threads 0 --gpu --local-size 32 --gpu-k 1 --gpu-batch 33554432

# Force specific CPU ISA paths for scientific comparison
.\target\release\omnihash-engine.exe benchmark --seconds 10 --runs 1 --threads 6 --scalar
.\target\release\omnihash-engine.exe benchmark --seconds 10 --runs 1 --threads 6 --avx2

# Run full empirical MEP sweep (CPU 1..12T, GPU WG/K variants, auto EFFICIENCY/BALANCED/PERFORMANCE selection)
.\target\release\omnihash-engine.exe mep-sweep --step-ms 1200 --runs 3 --csv reports/V030_BENCHMARK_RESULTS.csv
```

### 3. Live Network Audit, Profitability Arbiter & Stratum V1

```powershell
# Check live Bitcoin block height, difficulty, spot price & read-only Stratum reachability
.\target\release\omnihash-engine.exe network-status

# Hardware-calibrated BTC profitability calculation vs real electricity tariff
.\target\release\omnihash-engine.exe arbiter --kwh-cost 0.12 --pool-fee 1.0

# Run local loopback Stratum V1 simulator (accept + reject + extranonce update + reconnect)
.\target\release\omnihash-engine.exe stratum --dry-run

# Authorized live Stratum mining (requires explicit credentials; exits cleanly with code 2 if omitted)
.\target\release\omnihash-engine.exe stratum --live --host solo.ckpool.org:3333 --user YOUR_BTC_ADDRESS.rig1 --pass x --jobs 1
```

### 4. Module 17: Non-Custodial Multi-Chain Wallet & Payout Manager

```powershell
# Display supported chains, hardware/impl readiness gates & saved watch-only payout profiles
.\target\release\omnihash-engine.exe wallet list

# Run all 13 wallet security, codec, RPC allowlist, HTTP 401 & live Hal Finney TX tests
.\target\release\omnihash-engine.exe wallet test --live-lookup

# Validate a receiving address and catch cross-network mismatches cleanly
.\target\release\omnihash-engine.exe wallet validate --network btc --env mainnet bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4j

# Register a separate public payout profile (NO private keys/seeds ever accepted)
.\target\release\omnihash-engine.exe wallet add --network btc --env testnet --address tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx --pool testnet.pool:3333 --worker rig4600h

# Inspect live TX confirmation status & payout ledger (segregates SimulatedLocal vs Confirmed)
.\target\release\omnihash-engine.exe wallet payout-history --lookup-txid f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
```

---

## Detailed Engineering Documentation (`reports/`)

| Report | Contents |
| :--- | :--- |
| [V030_OPTIMIZATION_REPORT.md](reports/V030_OPTIMIZATION_REPORT.md) | Complete `v0.1.0` -> `v0.2.0` -> `v0.3.0` summary, architecture deltas & profile selections |
| [V030_CPU_ANALYSIS.md](reports/V030_CPU_ANALYSIS.md) | Ryzen 5 4600H `1..12T` scaling, physical-core pinning fix, Scalar vs AVX2 vs SHA-NI x2 |
| [V030_GPU_ANALYSIS.md](reports/V030_GPU_ANALYSIS.md) | GTX 1650 Ti `W16` kernel, `WG=32` discovery, `534/567` batch quantization forensics |
| [V030_POWER_ANALYSIS.md](reports/V030_POWER_ANALYSIS.md) | Component `H/s/W`, `J/TH`, kWh/day @ `$0.12/kWh`, `NVML_SENSOR` vs `OS_TDP_ESTIMATE` |
| [V030_STABILITY_REPORT.md](reports/V030_STABILITY_REPORT.md) | Full `900.097s` (15-min) stability run & Epoch 859–887 OS power suspend diagnostics |
| [V030_CRYPTOGRAPHIC_VALIDATION.md](reports/V030_CRYPTOGRAPHIC_VALIDATION.md) | Consensus Block #0, 32-vector fuzzing, wraparound & RFC 7693 Blake2b differential proof |
| [TEST_RESULTS.md](reports/TEST_RESULTS.md) | Verbatim pass/fail test matrix across CMake, Cargo, CLI & live/local suites |
| [PRODUCTION_READINESS_REPORT.md](reports/PRODUCTION_READINESS_REPORT.md) | 10-category production engineering rubric & scoped deployment verdict |
| [SECURITY_AUDIT.md](reports/SECURITY_AUDIT.md) | WinHTTP TLS, SChannel status, Module 17 guardrails & ABI safety audit |
| [NETWORK_VALIDATION.md](reports/NETWORK_VALIDATION.md) | Verified separation of local sims, live TLS APIs, timeouts & unconfigured blocks |
| [KNOWN_LIMITATIONS.md](reports/KNOWN_LIMITATIONS.md) | Unimplemented altcoin kernels, 4 GiB VRAM DAG bounds, EC power clamp & Windows RAPL |
| [V030_BENCHMARK_RESULTS.csv](reports/V030_BENCHMARK_RESULTS.csv) | Raw telemetry CSV (`1..12T` sweep, `60s × 3`, `900s` run) |
| [V030_GPU_WG32_EXPERIMENT.csv](reports/V030_GPU_WG32_EXPERIMENT.csv) | Raw `15s × 3` empirical `WG=32` vs `WG=64` comparison dataset |
| [BENCHMARK_RESULTS.csv](reports/BENCHMARK_RESULTS.csv) | Preserved unmodified `v0.2.0` baseline CSV dataset |

---

## License

MIT License — see [Cargo.toml](Cargo.toml). `0.00%` Developer Fee. Strictly Non-Custodial.
