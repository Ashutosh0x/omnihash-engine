# OmniHash-Engine Test & Verification Report (`v0.3.0`)

**Execution Date:** 2026-11-25  
**Target Environment:** Windows x86_64 | AMD Ryzen 5 4600H (6C/12T) | NVIDIA GeForce GTX 1650 Ti (4096 MiB, Free 3843 MiB, Effective DWM-Guarded 3587 MiB)

---

## 1. Master Test Verification Matrix

| Test | Expected | Actual | Status | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| Clean CMake Native Build (`/W4`, C++20) | 0 warnings, `omnihash_native.lib` compiled | 0 warnings, `EXIT=0`, static ABI `static_assert`s passed | **PASS** | `cmake --build target/cmake_verify --config Release --clean-first` & incremental build |
| `cargo fmt --all -- --check` | Zero formatting diffs | 0 diffs, `EXIT=0` | **PASS** | `cargo fmt --all -- --check` |
| `cargo clippy --all-targets --all-features -- -D warnings` | Zero compiler/lint warnings | 0 warnings, `EXIT=0` | **PASS** | `cargo clippy ... -D warnings` |
| Rust Unit Tests (`cargo test --all`) | 9/9 pass, 0 fail, 0 skipped | `9 passed; 0 failed; 0 ignored` | **PASS** | SHA-256 NIST, nBits, config/redaction, Stratum parsers, adversarial JSON/Stratum fuzz (`500+`), wallet crypto/security, Genesis differential, local Stratum E2E |
| Rust Integration Tests (`cargo test --all`) | 4/4 pass, 0 fail, 0 skipped | `4 passed; 0 failed; 0 ignored` | **PASS** | CLI `--live` block, Stratum simulator, hardware+verify, wallet CLI (`EXIT=0`) |
| 5-Backend Consensus Verification (`verify`) | Bitwise match across Block #0 (BTC & LTC), `RFC 7914` Scrypt, 32 random headers, `u32::MAX` wrap, Blake2b | Exact match across Rust, Scalar, AVX2, SHA-NI x2, OpenCL `W16` & OpenCL `Scrypt-1024` | **PASS** | `.\target\release\omnihash-engine.exe verify` (`EXIT=0`) |
| Interleaved `WG=32 vs WG=64` (`ab-test`, 4 pairs × 15s) | Thermal-matched `A/B/A/B` statistical delta | `WG=32`: `560.98` vs `WG=64`: `559.41 MH/s` (`+1.57 MH/s`, 95% CI `[+0.31, +2.82]`) | **PASS** | [V031_AB_WG32_VS_64.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V031_AB_WG32_VS_64.csv) |
| Full-System `stress-max` (12 CPU threads + GPU, `90.42s`) | Concurrent BTC GPU + BTC CPU + LTC Scrypt + L3 Scratchpad (`max_temp <= 85 C`) | `512.48` GPU BTC + `50.54` CPU BTC + `6.87 kH` LTC + `165.96 kH` L3 (`67.0 C` max, `0` crashes) | **PASS** | [V031_MAX_STRESS.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V031_MAX_STRESS.csv) |
| Module 17 Multi-Chain Wallet (`wallet test --live-lookup`) | Address codecs, wrong-net reject, secret/xprv block, spend-RPC block, local RPC + 401 fail, live TX lookup | `13 PASSED, 0 FAILED` (including Hal Finney block #170 TX `confs=977362` via `blockchain.info/rawtx`) | **PASS** | `.\target\release\omnihash-engine.exe wallet test --live-lookup` (`EXIT=0`) |
| Local Stratum V1 Simulator (`stratum --local-test`) | Subscribe, authorize, reconnect, difficulty update, extranonce update, 1 valid share accept + 1 invalid reject | `conns=2 reconnects=1 jobs=1 extranonce_upd=1 accepted=1 rejected=1` | **PASS** | `.\target\release\omnihash-engine.exe stratum --local-test` (`EXIT=0`) |
| Unconfigured Live Stratum Guard (`stratum --live`) | Refuse unconfigured live pool connection cleanly | Prints `[BLOCKED]` credential requirement, exit code `2` | **PASS** | `.\target\release\omnihash-engine.exe stratum --live` (`EXIT=2`) |
| Live Network & Stratum Probes (`network-status`) | Honest separation of live TLS data vs timeouts vs read-only Stratum subscribe | `blockchain.info` + `api.coinbase.com` PASS (`Height 977531`, `$58,028.53`), `solo.ckpool.org:3333` & `public-pool.io:21496` PASS, `mempool.space:443` `BLOCKED / TIMEOUT` | **PASS** | `.\target\release\omnihash-engine.exe network-status` (`EXIT=0`) |
| Hardware-Calibrated Arbiter (`arbiter`) | Detect CPU/GPU sensors, VRAM check, calculate real live BTC yield vs energy cost | `638.4 MH/s` measured (`$-0.136083/day` net loss @ `$0.12/kWh`) | **PASS** | `.\target\release\omnihash-engine.exe arbiter` (`EXIT=0`) |
| Sustained 60s × 3 Combined Benchmark | Barrier-synchronized 60s runs, 0 throttling under `~28.5 W` EC cap | `654.51 MH/s` mean (`660.27`, `650.55`, `652.71`), `62.79 W`, `0` throttling | **PASS** | [V030_BENCHMARK_RESULTS.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V030_BENCHMARK_RESULTS.csv) |
| GPU Work-Group `32` vs `64` A/B (`15s × 3`) | Compare Turing warp width `32` vs `64` at equal power | `WG=32`: **`573.49 MH/s`** (`1.994e7 H/J`) vs `WG=64`: `562.24 MH/s` (`1.966e7 H/J`) | **PASS** | [V030_GPU_WG32_EXPERIMENT.csv](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V030_GPU_WG32_EXPERIMENT.csv) |
| 15-Minute Stability Validation (`900s`) | Complete 900s run cleanly without crash or TDR reset | `900.097s`, `626.88 MH/s` full (`650.95 MH/s` Epochs 1–858 before 28s transient OS power dip + autonomous recovery), `EXIT=0` | **PASS (WITH OS DIP)** | [V030_STABILITY_REPORT.md](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/V030_STABILITY_REPORT.md) |
| Stratum over SChannel TLS (`stratum+ssl://`) | Live pool TLS session verification | Compiled & linked in `net_tls.cpp`; live pool handshake not executed | **COMPILED / NOT LIVE-TESTED** | [NETWORK_VALIDATION.md](file:///C:/Users/ashut/Downloads/bitcoin%20left/omnihash-engine/reports/NETWORK_VALIDATION.md) |
| NVIDIA CUDA `nvcc` Backend (`gpu_engine.cu`) | Compiled CUDA PTX fallback | `CUDA PTX Compiled : false` (`nvcc` not installed on Windows host) | **SKIPPED (SDK ABSENT)** | `omnihash-engine hardware` (`EXIT=0`) |
