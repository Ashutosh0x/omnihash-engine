<div align="center">

# OmniHash-Engine (`v0.6.0`)

**Zero-Fee Late-2026 PoW & AI/Grid Control Plane, Pure-`std` Stratum V2 Noise_NX + ASIC Fleet Engine, 13-Screen Ratatui TUI & C++20 / OpenCL / RandomX / Optional CUDA Runtime**

[![Rust](https://img.shields.io/badge/Rust-2021%20(Zero--Crate%20Core)-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Ratatui](https://img.shields.io/badge/Ratatui-0.30.2%20%2B%20Crossterm%200.29-00BCD4?style=for-the-badge&logo=rust&logoColor=white)](https://ratatui.rs/)
[![C++20](https://img.shields.io/badge/C%2B%2B20-SHA--NI%20%7C%20AVX2%20%7C%20RandomX-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![OpenCL](https://img.shields.io/badge/OpenCL-3.0%20W16%20%2B%20Scrypt-FF6F00?style=for-the-badge&logo=opencl&logoColor=white)](https://www.khronos.org/opencl/)
[![CUDA](https://img.shields.io/badge/CUDA-Optional%20nvcc%20PTX-76B900?style=for-the-badge&logo=nvidia&logoColor=white)](https://developer.nvidia.com/cuda-zone)
[![NVIDIA NVML](https://img.shields.io/badge/NVML-Hardware%20Board%20Telemetry-76B900?style=for-the-badge&logo=nvidia&logoColor=white)](https://developer.nvidia.com/management-library-nvml)
[![CMake](https://img.shields.io/badge/CMake-%2FW4%20Zero%20Warnings-064F8C?style=for-the-badge&logo=cmake&logoColor=white)](https://cmake.org/)
[![Windows](https://img.shields.io/badge/Windows-WinHTTP%20%2B%20Live%20SChannel%20WS-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://learn.microsoft.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT%20%2B%20BSD--3--Clause-blue.svg?style=for-the-badge)](THIRD_PARTY_NOTICES.md)

### Supported Networks & Verification Status

![Bitcoin](https://img.shields.io/badge/Bitcoin-BTC%20SHA--256d%20(Verified%20PoW)-F7931A?style=flat-square&logo=bitcoin&logoColor=white)
![Monero](https://img.shields.io/badge/Monero-XMR%20RandomX%20(19%2F19%20Consensus%20%2B%20Watch--Only%20RPC)-FF6600?style=flat-square&logo=monero&logoColor=white)
![Litecoin](https://img.shields.io/badge/Litecoin-LTC%20Scrypt--1024--1--1%20(Verified%20PoW)-345D9D?style=flat-square&logo=litecoin&logoColor=white)
![Ethereum](https://img.shields.io/badge/Ethereum-ETH%20Proof--of--Stake%20Beacon%20(0%20PoW)-627EEA?style=flat-square&logo=ethereum&logoColor=white)
![Ergo](https://img.shields.io/badge/Ergo-ERG%20(Wallet%20Only%20%7C%20Autolykos2%20Kernel%20Absent)-000000?style=flat-square)
![Ethereum Classic](https://img.shields.io/badge/Ethereum%20Classic-ETC%20(Wallet%20Only%20%7C%204GB%20DAG%20Blocked)-328332?style=flat-square&logo=ethereum&logoColor=white)

</div>

---

## Overview

**OmniHash-Engine (`v0.6.0`)** is a zero-fee (`0.00%` dev fee) unified persistent mining engine, industrial ASIC/grid control plane, live cryptocurrency intelligence platform, consensus verifier, and non-custodial watch-only wallet suite. Its core cryptography, FFI bridge, live pool/Stratum V1 & V2 Noise_NX workers, platform governance/telemetry core, wallet guardrails, and HTTPS/WebSocket/SOCKS5 adapters compile with **pure `std` Rust (`0` external crates under `--no-default-features`)**, optionally paired with an interactive **13-screen `Ratatui 0.30.2` + `Crossterm 0.29.0` Terminal UI** (`default = ["tui"]`) and backed by an **ABI-checked C++20 / OpenCL / optional CUDA / `tevador/RandomX` native engine**:

- **Late-2026 `P1`–`P12` Platform Upgrades (`v0.6.0`):**
  - **`P1` Full Stratum V2 Noise_NX + Bitcoin Core v30+ IPC Readiness (`sv2_pool.rs`, `node_rpc.rs`, `sv2-test`):** Pure-`std` RFC 7748 `X25519` + RFC 8439 `ChaCha20-Poly1305` AEAD + `HKDF-SHA256` `Noise_NX_25519_ChaChaPoly_SHA256` encrypted SV2 framing, `SetupConnection` / `DeclareMiningJob`, plus read-only `getmempoolinfo`/`getblocktemplate` Cluster Mempool & Core v30+ audit.
  - **`P2` Monero HugePages, P2Pool Tier Advisor & Tari (`XTM`) AuxPoW (`randomx_engine.cpp`, `randomx/mod.rs`, `randomx/pool.rs`):** `omni_rx_check_or_grant_hugepages` (Windows `SeLockMemoryPrivilege` LSA grant + Linux 1 GiB/2 MiB probe via `randomx enable-hugepages`), `P2Pool Main/Mini/Nano` tier recommendation (`recommend_p2pool_tier`), and CryptoNote `tari_rx`/`mm_extra` merge-mining detection.
  - **`P3`–`P5` Industrial ASIC Fleet Control, Grid Arbitrage & Hybrid AI/PoW (`fleet.rs`, `energy.rs`, `power.rs`, `governor.rs`):** CGMiner/LuxOS/Whatsminer BTMiner TCP `4028` poller, gated Braiins OS+ REST wattage scaling, Modbus-TCP `0x03`/`0x05` PDU read/curtailment behind `--authorize-curtailment`, 2026 regional grid presets/TOU schedules (`ERCOT`, `UK`, `Finland`, `Paraguay`, etc.), and `WorkloadGovernor v2` (`wear_penalty_usd_hr` + `probe_local_ai_inference_slot`).
  - **`P6`–`P9` Consensus Plugins, PawnIO/RAPL Telemetry, Merge Economics & Macro Explorer (`algo_plugin.rs`, `economics.rs`, `ledger.rs`, `blockchain.rs`):** `EtchashPlugin` (`ECIP-1099` Ep. 429 `4.35 GiB`) & `Autolykos2Plugin` (`Ep. 26` `6.77 GiB`) CPU consensus vectors while strictly enforcing 4 GiB GTX 1650 Ti `BlockedInsufficientVram`, optional CUDA SHA-256d launcher (`omnihash_execute_cuda_sha256d_batch`), `PawnIO`/LHM JSON bridge & Linux RAPL `sample_linux_rapl_watts`, BTC Hashprice (`$/PH/s/day`) + 2028 Epoch 6 `1.5625 BTC` stress model, `LTC + DOGE` & `XMR + XTM` AuxPoW economics/tax CSV lots, and halving `1,050,000` countdown.
  - **`P10`–`P12` MCP `2025-11-25` + SEP-1865 UI, Watch Descriptors, SOCKS5h, Keep-Awake & Pareto Auto-Tuner (`server.rs`, `guard.rs`, `wallet.rs`, `mep.rs`, `.github/workflows/ci.yml`):** Stateless `Mcp-Method` HTTP transport + `ui://omnihash/dashboard` HTML card + LAN Bearer enforcement (`--bind`), BIP-380 `wpkh`/`tr`/`wsh` descriptor validation, `Dogecoin` (`DOGE`) + `Tari` (`XTM`) watch-only formats, pure-`std` `SOCKS5h` & WinHTTP proxy support, Win32 `SetThreadExecutionState` keep-awake during `--continuous`, `auto-tune` Pareto sweep + 15–20 ms GPU batch sizing, and dual `windows-latest` + `ubuntu-latest` CI.

- **Persistent Overnight Mining & Unified Supervisor (`v0.5.2`–`v0.5.3` — `run-all --continuous`, `stop`, `src/mining_engine.rs`):**
  - Upgrades `omnihash-engine run-all` into a persistent multi-coin mining supervisor (`--continuous`, `--wallet-config <PATH>`, `--pool-config <PATH>`, `--threads auto|N`, `--memory-limit auto|PCT`, `--gpu auto|on|off`, `--monitor-interval <SECS>`) alongside `omnihash-engine stop` and native Win32/POSIX Ctrl+C signal handling.
  - Enforces a single-instance PID lockfile (`omnihash_runall.lock`), self-contained executable SHA-256 integrity verification, autonomous per-coin worker restart loops with `catch_unwind` + exponential backoff, failover pool rotation (`--backup-btc-pool`, `--backup-xmr-pool`, `--backup-ltc-pool`, `config/pools.toml`), periodic non-blocking read-only wallet RPC / explorer reconciliation, and `omnihash_get_detailed_telemetry` ABI v2 (`process_rss_bytes`, `ram_avail_bytes`).
  - Side-by-side multi-backend comparison via `omnihash-engine benchmark --compare-all` (C++ Scalar vs AVX2 8-Way vs SHA-NI x2 vs OpenCL GPU vs RandomX CPU) with differential reference verification against Pure Rust `SHA-256d` and `19/19` RandomX vectors.
  - Enforces strict honesty boundaries: never fabricates pool credentials or payout addresses (`[LIVE MODE BLOCKED]` refuses unconfigured live runs), never claims pool ACKs before server response, separates **Local Live Mining**, **Benchmark Calibration**, **Pool-Reported**, and **Global Network** hashrates, separates unconfirmed pool work estimates from confirmed watch-only wallet RPC receipts, and persists `session_<id>.json`, `session_<id>.log`, and `daily_summary.json` under `reports/mining/`.
- **Pure-`std` Platform Core (`v0.5.1` — `src/platform/`):**
  - Zero-dependency extensible `MiningAlgorithm` trait + dynamic `Autolykos2Plugin` DAG/VRAM preflight (`algo_plugin.rs`), normalized secret rejection guard (`guard.rs`), Smart-PDU / calibrated wall power abstraction (`power.rs`), deterministic-guarded `WorkloadGovernor` (`governor.rs`, `governor-eval`), Stratum V2 6-byte LE framing + `PoolFailoverController` (`sv2_pool.rs`), multi-node `FleetRegistry` canary rollback (`fleet.rs`), cost-basis tax CSV ledger (`ledger.rs`, `export-ledger`), and local HTTP `/metrics` (OpenMetrics) + `/api/v1/status` + read-only `/mcp` JSON-RPC daemon (`server.rs`, `daemon`).
- **Real-Time Intelligence TUI (`v0.5.0`–`v0.5.1` — `tui`, `run-all --tui`):**
  - **13 Interactive Screens:** `Overview`, `Hardware` (per-core `NtQuerySystemInformation` % & `CallNtPowerInformation` MHz, NVML GPU temp/clocks/power/throttle), `Market Intelligence` (live USD/INR via Kraken SChannel WebSocket v2 + CoinGecko + `open.er-api.com`), `Network Explorer` (BTC/XMR/LTC/ETC/ERG PoW + ETH Beacon PoS validators with explicit `0` PoW), `Mining Engine` (plus `[F1]`–`[F6]` modals & live authorization/dry-run toggles), `Benchmarks`, `Cryptographic Verification` (`PASS`/`FAIL`/`SKIPPED`/`UNAVAILABLE`/`UNVERIFIED`), `Wallet Security`, `Profitability`, `Stress Testing` (explicit `[Y/N]` operator gate), `Network Diagnostics`, `Reports` (`JSON`/`CSV`/`MD` snapshot export), and `Settings`.
  - **Pure-`std` Network & Explorer Adapters (`src/adapters/`):** Zero-dependency RFC 8259 JSON parser (`json.rs`), RFC 6455 SChannel TLS WebSocket client (`ws_feed.rs`), TTL-cached market/FX/blockchain adapters (`market.rs`, `blockchain.rs`), and localhost TCP RPC port scanner (`node_rpc.rs`).
- **Verified Proof-of-Work & Hash Backends:**
  - **Monero (`XMR`) Consensus `RandomX` (`v0.4.0`):** Real `tevador/RandomX` integration (BSD-3-Clause, `third_party/randomx/`) passing **`19/19` official test vectors** across Light Interpreter, x86_64 MASM JIT, Soft-AES, Commitment, and `2,080 MiB` Fast Mode dataset (`Fast == Light` verified). Features physical-core default pinning (`6P` on Ryzen 5 4600H), safe Fast->Light and LargePage->4KiB fallbacks, real CryptoNote JSON-RPC 2.0 Stratum (`login`/`job`/`submit`/`keepalived`), live `seed_hash` epoch switching, and isolated `--local-test` simulator.
  - **Monero Read-Only Wallet RPC & Security Isolation (`v0.4.1`):** Watch-only public Monero address support + RFC 2617 HTTP Digest Auth JSON-RPC 2.0 client (`get_version`, `get_address`, `get_balance`, `get_transfers`, `get_height`, `get_info`), permanent blocking of spend keys, view keys, 25-word mnemonics, and transfer RPCs, plus strict separation between estimated pool work and confirmed RPC balances (`piconero -> XMR`).
  - **Bitcoin `SHA-256d`:** CPU dual-issue **SHA-NI (`sha256d_batch_shani_x2` with Pass-2 Round 60–61 early exit)**, **AVX2 8-Way SIMD**, **C++20 Scalar**, and **OpenCL `W16`** (`WG=32` Turing warp alignment, `bitselect`/`LOP3`, Pass-1 Round 0–2 host precompute, Round-60 early exit, non-spinning `clFlush` yield). Solves **Bitcoin Genesis Block #0** across all 5 backends.
  - **Litecoin `Scrypt-1024-1-1` (`RFC 7914`):** Consensus CPU (`src/scrypt.hpp`) and coalesced-VRAM OpenCL GPU (`scrypt_ltc_gpu_kernel`) engines verified against **RFC 7914 (`password`/`NaCl`)** and **Litecoin Genesis Block #0**.
  - **`Blake2b-256` (`RFC 7693`) & `2 MiB` L3 Scratchpad:** Verified `Blake2b-256` (CPU/GPU) plus a separate synthetic `2 MiB` L3 cache/RAM stress benchmark (strictly isolated from consensus RandomX).
- **Scientific Benchmarking & Interleaved A/B (`ab-test`, `mep-sweep`, `stress-max`):** Barrier-synchronized monotonic timers, cache-line padded counters, **interleaved `A/B/A/B` 95% confidence-interval comparisons**, **EMPIRICAL `EFFICIENCY` (GPU-only `WG=32`) / `BALANCED` / `PERFORMANCE` profiles**, and full **12-thread CPU + GPU simultaneous max-potential stress testing** (`stress-max`).
- **Module 17 Non-Custodial Wallet Manager (`wallet`):** Watch-only multi-chain receiving address validation (`BTC`, `XMR`, `ERG`, `LTC`, `ETC`), private-key/WIF/xprv/mnemonic blocking, read-only JSON-RPC allowlist, credential redaction, and `SimulatedLocal` vs on-chain `Confirmed` TX segregation.

---

## Multi-Coin Live Network Hashrates, Supply Remaining & Measured Benchmarks

> **Live RPC & Local Wallet Balance Audit (`omnihash-engine` Localhost Scan):**
> - **Localhost RPC Daemons (`bitcoind:8332/18332`, `litecoind:9332`, `monerod:18081`, `monero-wallet-rpc:18082`):** All 8 standard ports `NOT LISTENING (Offline)` on this workstation.
> - **Watch-Only Wallet Profiles & Pool Accounting (`wallet status` / `wallet monero rewards`):** `0` profiles saved (`omnihash_wallets.toml` / `omnihash_xmr_wallet.toml` unconfigured); confirmed RPC balance **N/A**, local unpaid accounting **`0.000000000000 XMR`** *(0 hashes mined on live pools)*.
> - **Live BTC RPC/HTTPS Telemetry (`network-status`):** Block Height **`977,545`**, Difficulty **`1.348e14` (`134.82 T`)**, Network Hashrate **`931.60 EH/s`**, Spot Price **`$59,707.93 USD`**.

| Coin | Network & Ticker | Consensus / Algorithm | OmniHash Measured Hashrate (`Ryzen 5 4600H` + `GTX 1650 Ti`) | Ongoing Global Network Hashrate | Max Supply Cap | Circulating Supply | Remaining Supply Left to Mine | Solo Economics / Status (`$0.12/kWh`) |
| :---: | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| <img src="assets/icons/btc.svg" width="24" height="24" alt="BTC" /> | **Bitcoin (`BTC`)** | `SHA-256d` (PoW) | **`560.98 MH/s`** GPU Efficiency (`28.7 W`, `1.95e7 H/J`)<br>**`670.09 MH/s`** `6T+GPU` · **`735.17 MH/s`** GPU Cool · **`727.25 MH/s`** Co-Exec | **`931.60 EH/s`**<br>*(Diff `1.348e14`, Blk `977,545`)* | `21,000,000 BTC` | `~20.11M BTC` *(~95.8%)* | **`~882.7k – 892k BTC`** *(`3.125 BTC/blk`)* | **~2.8×10⁷ yrs** solo block · `~3,000–5,500×` below ASIC break-even |
| <img src="assets/icons/xmr.svg" width="24" height="24" alt="XMR" /> | **Monero (`XMR`)** | `RandomX v1` (CPU PoW) | **`1,135.56 H/s`** Fast `6T` (`32.7 W`, `34.74 H/W`) · **`1,197.17 H/s`** Peak<br>**`1,068.94 H/s`** Co-Exec · **`436.54 H/s`** Light `12T` · **`12.50 H/s`** Interp | **`~6.44 – 6.60 GH/s`**<br>*(Diff `~770–776 G`, ~`$500`)* | **∞ (No Cap)** *(Tail Emission)* | `~18.82M XMR` | **Unlimited** *(`0.60 XMR` / ~2 min = `432 XMR/day`)* | `0.0000754 XMR/day` (`$0.038`) vs `$0.094` elec = **`-$0.0564/day`** (`<=$0.048/kWh` break-even) |
| <img src="assets/icons/ltc.svg" width="24" height="24" alt="LTC" /> | **Litecoin (`LTC`)** | `Scrypt-1024-1-1` (PoW) | **`16.20–16.23 kH/s`** GPU (`29.8 W`, `543 H/J`)<br>**`12.27–15.40 kH/s`** CPU `6T` · **`~30.1 kH/s`** Combined | **`~2.5 – 2.7 PH/s`**<br>*(Merge-mined w/ DOGE)* | `84,000,000 LTC` | `~77.8M LTC` *(~92.6%)* | **`~6.2M LTC`** *(Halving schedule)* | Non-competitive vs industrial Scrypt ASICs (`GH/s` class) |
| <img src="assets/icons/eth.svg" width="24" height="24" alt="ETH" /> | **Ethereum (`ETH`)** | **Proof-of-Stake** *(PoW Retired Sept 2022)* | **Not Mineable** (`0 H/s` PoW — The Merge retired Ethash PoW) | **`0 H/s` PoW**<br>*(Validator Staking Only)* | **No Hard Cap** *(Staking + EIP-1559 burn)* | `~122.25M ETH` | **PoW Retired** *(Continuous validator issuance minus burn)* | CPU/GPU PoW permanently impossible post-Merge |
| <img src="assets/icons/etc.svg" width="24" height="24" alt="ETC" /> | **Ethereum Classic (`ETC`)** | `Etchash` (GPU PoW) | **Blocked / Unimplemented** *(Free VRAM `3.54 GiB` < `~3.95 GiB` DAG)* | **`~175 – 180 TH/s`** | `210,700,000 ETC` | `~159.1M ETC` *(~75.5%)* | **`~51.6M ETC`** *(`5M20` `-20%` per 5M blks)* | DAG exceeds GTX 1650 Ti 4 GiB usable Windows VRAM |
| <img src="assets/icons/erg.svg" width="24" height="24" alt="ERG" /> | **Ergo (`ERG`)** | `Autolykos2` (GPU PoW) | **Wallet-Only / Unimplemented** *(No kernel; `~7+ GiB` 2026 dataset exceeds 4 GiB VRAM via `Autolykos2Plugin` preflight)* | **`~540 – 610 GH/s`** | `97,739,924 ERG` | `~83.5M ERG` *(~85.5%)* | **`~14.2M ERG`** *(Extended emission to ~2057)* | Address codec verified; mining omitted until kernel added |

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

### 4. Monero RandomX Consensus Benchmarks (`v0.4.0` / `v0.4.1`, [RANDOMX_BENCHMARK_RESULTS.csv](reports/RANDOMX_BENCHMARK_RESULTS.csv))

Measured directly on `AMD Ryzen 5 4600H` (`AES-NI + AVX2 + x86_64 JIT`, Windows `4 KiB` pages because `SeLockMemoryPrivilege` is disabled on non-elevated sessions):

| Configuration (`Ryzen 5 4600H`) | Mode & Alloc | Mean H/s | Peak H/s | Est CPU W (`OS_TDP_ESTIMATE`) | Efficiency (H/W) | Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Light + C++ Interpreter (`6T`)** | `256 MiB`, Hard-AES | `12.50 H/s` | `12.68 H/s` | `31.54 W` | `0.40 H/W` | Portable reference fallback (`1.00×`) |
| **Light + JIT + Soft-AES (`6T`)** | `256 MiB`, Soft-AES | `266.68 H/s` | `270.40 H/s` | `31.49 W` | `8.47 H/W` | `21.3×` over Interpreter |
| **Light + JIT + Hard-AES (`6T`)** | `256 MiB`, AES-NI | `287.33 H/s` | `290.41 H/s` | `30.87 W` | `9.31 H/W` | `12T` SMT scales Light to **`436.54 H/s`** (`9.90 H/W`) |
| **Fast (`1T` Physical)** | `2,336 MiB`, JIT + AES-NI | `306.87 H/s` | `330.20 H/s` | `19.73 W` | `15.55 H/W` | Dataset init `5,307.8 ms` |
| **Fast (`4T` Physical, `8 MiB` <= L3)** | `2,336 MiB`, JIT + AES-NI | `864.66 H/s` | `923.45 H/s` | `27.68 W` | `31.24 H/W` | Fits cleanly in 8 MiB Ryzen L3 |
| **Fast (`6T` Physical — Default)** | `2,336 MiB`, JIT + AES-NI | **`1,135.56 H/s`** | **`1,197.17 H/s`** | `32.68 W` | **`34.74 H/W`** | **Peak H/W (`90.8×` vs Interp)**; beats `8T` |
| **Fast (`8T` SMT)** | `2,336 MiB`, JIT + AES-NI | `1,068.20 H/s` | `1,085.35 H/s` | `39.93 W` | `26.75 H/W` | **Regresses `-6%`** vs `6T` due to L3/SMT contention |
| **Fast (`12T` All SMT)** | `2,336 MiB`, JIT + AES-NI | `1,163.82 H/s` | `1,168.56 H/s` | `44.30 W` | `26.27 H/W` | Only `+2.5%` H/s for `+35.5%` power (`-24% H/W`) |
| **Simultaneous GPU BTC + CPU XMR** | `6T` Fast XMR + `GTX 1650 Ti` BTC | **`1,068.94 H/s`** XMR + **`727.25 MH/s`** BTC | — | `35.3 W` CPU + `48.7 W` GPU | — | Both steady `<= 68 °C` (`-1.08%` GPU / `-5.87%` CPU vs solo) |

> **Honest Economics:** At `1,135.56 H/s` (`32.68 W`), `7.730e11` Monero difficulty (`~6.442 GH/s`), `~$500/XMR`, and `$0.12/kWh`: gross yield is `0.00007615 XMR/day` (`$0.0377/day` after 1% fee) vs `$0.0941/day` electricity = **`-$0.0564/day`** (`Break-Even <= $0.04806/kWh`).

### 5. Verification & Build Quality Matrix

| Check / Suite | Scope | Latest Result |
| :--- | :--- | :--- |
| **CMake `/W4` Native Build** | `cpu_engine.cpp`, `gpu_opencl.cpp`, `telemetry.cpp` (`omnihash_get_detailed_telemetry`), `net_tls.cpp`, **`randomx_engine.cpp`** | **PASS (`0` warnings on OmniHash files, `EXIT=0`)** |
| **Rust `fmt` & Dual-Feature `clippy`** | `cargo fmt --all --check`, `cargo clippy --no-default-features --all-targets -- -D warnings`, `cargo clippy --all-targets -- -D warnings` | **PASS (`0` warnings across zero-crate core + TUI)** |
| **Rust Unit + TUI + Integration Suites (`v0.5.3`)** | `cargo test --all` (`34` unit tests incl. Ratatui 13-screen `TestBackend`, worker auto-restart, lockfile, wallet RPC recovery & `12s` sustained stability + `8` CLI integration tests) | **PASS (`34/34` unit + `8/8` integration)** |
| **Monero RandomX Verify (`randomx verify`)** | `19/19` official `tevador/RandomX` vectors: Light Interp == Light JIT == Soft-AES == Fast 2080 MiB + Commitment | **PASS (`19/19` PASSED, `EXIT=0`)** |
| **Crypto Multi-Algo Verify (`verify`)** | BTC Block #0 (5 backends), 32 random, `u32::MAX` wrap, `Blake2b`, `RFC 7914` Scrypt, LTC Block #0 | **PASS (`EXIT=0`, CPU == GPU Scrypt)** |
| **Module 17 Wallet Suite (`wallet test`)** | BTC/LTC/XMR/ERG/ETC codecs, wrong-net/secret blocks, HTTP 401 Digest/Basic, Monero secret isolation | **PASS (`13/13` legacy + Monero proofs PASSED)** |
| **Transport & Live Adapter Status** | WinHTTP HTTPS APIs (CoinGecko, Blockchair, Blockchain.info, Litecoinspace, Publicnode Beacon PoS, Blockscout, Ergo), **SChannel RFC 6455 WS v2 (`ws.kraken.com`)**, CryptoNote TCP + HTTP Digest RPC | **LIVE VERIFIED (`6/6` coin explorers, WS + FX, 12-core `NtQuerySystemInformation`)** |

> **Engineering Reality Disclosures:**
> 1. **1-Second Alternation (`~534` vs `~567 MH/s`):** Discrete batch completion quantization (`33.55M` nonces/launch ≈ `61.2 ms`) yields `16` vs `17` completed batches per `1.005s` polling window; total run stats use post-`clFinish` barriers.
> 2. **Economics:** Even at `~1.95e7 H/J`, consumer SHA-256d (`~0.02 GH/J`) is `~3,000–5,500×` below break-even (`~60–110 GH/J`), `~30 kH/s` LTC Scrypt cannot compete with Scrypt ASICs, and RandomX at `~1.14 kH/s` breaks even only below `~$0.048/kWh`. Late-2026 **Etchash / KawPow / Autolykos2** GPU DAGs exceed 4 GiB usable Windows VRAM.
> 3. **Telemetry Labels:** GPU watts use hardware **`NVML_SENSOR`**, while Windows CPU watts use **`OS_TDP_ESTIMATE`** (`!= total laptop wall power`).

---

## Architecture

```mermaid
flowchart TB
    CLI["Rust CLI & TUI Entrypoint (src/main.rs | --no-default-features Zero-Crate Core or Default TUI)"]

    subgraph TUI["Live Orchestrator, Intelligence TUI & Platform Core (v0.5.0 -> v0.5.1)"]
        RUI["Ratatui 0.30.2 + Crossterm 0.29 13-Screen UI + F1-F6 Modals (src/tui/*)"]
        ORC["EngineCoordinator Multi-Thread Orchestrator (src/orchestrator.rs)"]
        MNG["LiveMiningSupervisor, Auth & Session Persistence (src/mining_engine.rs)"]
        DSH["Headless Work-Proof Dashboard + RawModeGuard (src/mining_dashboard.rs)"]
        PLT["Pure-std Platform: Governor, Sv2Frame, Fleet, Power, Ledger, Daemon (src/platform/*)"]
        REP["JSON / CSV / Markdown Snapshot Exporter (src/reports_gen.rs)"]
        ADP["Pure-std Adapters: Kraken WS v2, CoinGecko, Blockchair, Beacon PoS, Node RPC (src/adapters/*)"]
    end

    subgraph Core["Rust Hashing, Pool, Wallet & Security Core (Pure std)"]
        MEP["MEP Governor, A/B Test & stress-max (src/mep.rs)"]
        RXM["Monero RandomX Miner & Continuous CryptoNote Pool (src/randomx/*)"]
        STR["BTC/LTC Continuous Stratum V1 + Adaptive GPU Steering + Local Sim (src/stratum.rs)"]
        ARB["Profitability & VRAM DAG Arbiter (src/arbiter.rs)"]
        WAL["Module 17 Wallet & Monero Read-Only Digest RPC (src/wallet.rs + monero_wallet.rs)"]
        CFG["Config & Secret Redaction (src/config.rs)"]
    end

    subgraph ABI["ABI-Checked FFI Bridges & CI"]
        FFI["Rust Core FFI + offset_of! Guards (src/ffi.rs)"]
        HDR["Core & Per-Core Telemetry C ABI Bridge (include/omnihash_bridge.h)"]
        RXH["Versioned RandomX C ABI Bridge (include/randomx_engine.hpp)"]
        CI["MIT + BSD-3 Notices + GitHub Actions CI (.github/workflows/ci.yml)"]
    end

    subgraph Native["Native C++20 / OpenCL / RandomX / Optional CUDA Engine (CMake /W4)"]
        CPU["CPU: SHA-NI x2 R60, AVX2, Scalar, Scrypt, Blake2b, L3 (src/cpu_engine.cpp + scrypt.hpp)"]
        RXC["RandomX Wrapper: HugePages/NUMA Probe, Light/Fast, Pipelined Batch (src/randomx_engine.cpp)"]
        RX3["Upstream tevador/RandomX BSD-3 Core: Argon2, Superscalar, MASM JIT (third_party/randomx/)"]
        OCL["OpenCL 3.0: W16 LOP3 + clFlush Yield + Scrypt GPU (src/gpu_opencl.cpp)"]
        CUDA["Optional Native CUDA Kernel via nvcc (src/gpu_engine.cu)"]
        TEL["Per-Core NtQuery/CallNtPower, NVML Clocks/Throttle, OS TDP Est (src/telemetry.cpp)"]
        TLS["WinHTTP HTTPS, SChannel TLS & WSAPoll Non-Blocking Socket Poll (src/net_tls.cpp)"]
    end

    CLI --> RUI
    CLI --> ORC
    CLI --> DSH
    CLI --> PLT
    RUI --> ORC
    RUI --> MNG
    ORC --> MNG
    ORC --> ADP
    ORC --> REP
    ORC --> MEP
    ORC --> RXM
    ORC --> WAL
    MNG --> STR
    MNG --> RXM
    MNG --> WAL
    DSH --> MNG
    PLT --> MNG
    CLI --> MEP
    CLI --> RXM
    CLI --> STR
    CLI --> ARB
    CLI --> WAL
    CLI --> CFG

    ADP --> FFI
    MEP --> FFI
    STR --> FFI
    ARB --> FFI
    WAL --> FFI
    RXM --> RXH
    RXM --> WAL

    FFI <-->|"128B Payload / 256B Result / DetailedTelemetry"| HDR
    HDR --> CPU
    HDR --> OCL
    HDR --> CUDA
    HDR --> TEL
    HDR --> TLS
    RXH --> RXC
    RXC --> RX3
```

---

## Build & Verification

```powershell
# 1. Clean native C++20 /W4 CMake verification build (must emit 0 warnings)
cmake -S . -B target/cmake_verify -DCMAKE_BUILD_TYPE=Release
cmake --build target/cmake_verify --config Release --clean-first

# 2. Rust formatting, strict Clippy lints (both pure-std zero-crate core AND default TUI), and all tests
cargo fmt --all -- --check
cargo clippy --no-default-features --all-targets -- -D warnings
cargo clippy --all-targets -- -D warnings
cargo test --all

# 3. Release binary build (links C++20/OpenCL automatically via build.rs)
cargo build --release
```

---

## CLI Command Reference

```powershell
# Persistent Multi-Algorithm Mining & 13-Screen Intelligence TUI (v0.6.0)
.\target\release\omnihash-engine.exe tui
.\target\release\omnihash-engine.exe run-all --continuous --authorize --wallet-config config/wallets.toml --pool-config config/pools.toml
.\target\release\omnihash-engine.exe run-all --tui --continuous --authorize
.\target\release\omnihash-engine.exe run-all --dry-run --seconds 10 --monitor-interval 5  # Isolated BTC+XMR+LTC simulators
.\target\release\omnihash-engine.exe run-all --no-mining             # Verification + calibration + readiness report only (0 mining)
.\target\release\omnihash-engine.exe run-all --cpu-only --gpu off --threads auto --memory-limit 88 --authorize --btc-pool host:port --btc-user wallet.rig
.\target\release\omnihash-engine.exe run-all --gpu-only --max-temp 80 --reports-dir reports/mining
.\target\release\omnihash-engine.exe stop                            # Signal active persistent `run-all` / TUI session to stop cleanly
.\target\release\omnihash-engine.exe benchmark --compare-all --seconds 5  # Scalar vs AVX2 vs SHA-NI vs OpenCL GPU vs RandomX CPU + parity check
.\target\release\omnihash-engine.exe auto-tune --seconds 2 --out config/profiles.toml  # Pareto CPU/GPU WG + 15-20ms GPU batch optimizer
.\target\release\omnihash-engine.exe explain-mining                  # Plain-English PoW share/job/target/confirmation architecture guide

# Pure-std Platform Operations: SV2 Noise_NX, Fleet Control, Daemon (MCP 2025-11-25), Governor & Ledger
.\target\release\omnihash-engine.exe sv2-test                        # Verify Stratum V2 Noise_NX_25519_ChaChaPoly_SHA256 loopback + optional Core RPC
.\target\release\omnihash-engine.exe fleet-poll --host 192.168.1.50:4028 --vendor cgminer  # Read-only ASIC poller / gated Braiins & Modbus PDU
.\target\release\omnihash-engine.exe daemon --bind 127.0.0.1 --port 9108  # OpenMetrics (/metrics), JSON status & MCP 2025-11-25 (/mcp + SEP-1865 UI)
.\target\release\omnihash-engine.exe governor-eval --zone ERCOT --kwh-cost 0.12  # Grid arbitrage + local AI inference + wear-cost governor
.\target\release\omnihash-engine.exe export-ledger --csv reports/mining/tax_ledger.csv  # Tax CSV separating CONFIRMED vs AUXPOW_MERGED_LOT

# Consensus check: SHA-256d (5 backends), Blake2b-256, RFC 7914 Scrypt, LTC Block #0, Etchash, Autolykos2 & CUDA parity
.\target\release\omnihash-engine.exe verify

# Monero RandomX subsystem (hardware probe, HugePages grant helper, consensus check, bench, local pool sim, profitability)
.\target\release\omnihash-engine.exe randomx hardware
.\target\release\omnihash-engine.exe randomx enable-hugepages        # Probe or grant SeLockMemoryPrivilege (Admin) / Linux 2MiB+1GiB HugePages
.\target\release\omnihash-engine.exe randomx verify
.\target\release\omnihash-engine.exe randomx benchmark --threads 6 --mode fast --seconds 5 --runs 3 --csv reports/RANDOMX_BENCHMARK_RESULTS.csv
.\target\release\omnihash-engine.exe randomx pool --local-test --p2pool-tier auto
.\target\release\omnihash-engine.exe randomx profitability --hashrate 1135.56 --watts 32.68 --network-diff 773000000000 --xmr-usd 500 --offline

# Multi-Chain Watch-Only Wallets (BTC/XMR/LTC/DOGE/XTM/ERG/ETC + BIP-380 Descriptors)
.\target\release\omnihash-engine.exe wallet validate-descriptor "wpkh([d34db33f/84h/0h/0h]xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKp/0/*)"

# Monero read-only watch-only wallet & unified dashboard (spend/view/seed keys strictly rejected)
.\target\release\omnihash-engine.exe wallet monero connect --address <PUBLIC_XMR_ADDR> --wallet-rpc http://127.0.0.1:18082/json_rpc --rpc-user ro --rpc-pass-env OMNIHASH_XMR_RPC_PASS
.\target\release\omnihash-engine.exe wallet monero status
.\target\release\omnihash-engine.exe monero dashboard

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
| [V060_P1_P12_IMPROVEMENT_REPORT.md](reports/V060_P1_P12_IMPROVEMENT_REPORT.md) | `v0.6.0` `P1`–`P12` Late-2026 Architecture, SV2 Noise_NX, Fleet/Modbus Control, Etchash/Autolykos2, MCP 2025-11-25, Pareto Auto-Tuner & empirical benchmarks |
| [V053_OVERNIGHT_AND_BENCHMARK_REPORT.md](reports/V053_OVERNIGHT_AND_BENCHMARK_REPORT.md) | `v0.5.3` Persistent supervisor, single-instance lock, OS Ctrl+C/`stop`, `--compare-all` benchmark ledger, GPU yield fix & `34/34` + `8/8` verification |
| [V051_LIVE_MINING_AND_PLATFORM_REPORT.md](reports/V051_LIVE_MINING_AND_PLATFORM_REPORT.md) | `v0.5.1` Unified `run-all` live mining orchestrator, work-proof dashboard, `WSAPoll` Stratum fix & `platform` core |
| [V050_TUI_ARCHITECTURE_AND_VERIFICATION.md](reports/V050_TUI_ARCHITECTURE_AND_VERIFICATION.md) | `v0.5.0` 13-screen Ratatui TUI, per-core telemetry ABI, live Kraken WS/explorer checks & dual-feature isolation |
| [RANDOMX_IMPLEMENTATION_REPORT.md](reports/RANDOMX_IMPLEMENTATION_REPORT.md) | `v0.4.0` C++20/C ABI bridge over `tevador/RandomX`, Fast/Light/JIT, scheduler & CryptoNote pool |
| [RANDOMX_BENCHMARK_REPORT.md](reports/RANDOMX_BENCHMARK_REPORT.md) | `1T–12T` Fast vs Light scaling, JIT vs Interp, Soft-AES, XMR+BTC co-execution & profitability |
| [RANDOMX_SECURITY_AUDIT.md](reports/RANDOMX_SECURITY_AUDIT.md) | `Arc<RandomXContext>` lifetime proof, FFI bounds guards, credential filters & huge-page diagnostics |
| [RANDOMX_VERIFICATION_REPORT.md](reports/RANDOMX_VERIFICATION_REPORT.md) | `19/19` RandomX reference vector verification + preserved BTC/LTC/Blake2b test ledger |
| [MONERO_WALLET_INTEGRATION.md](reports/MONERO_WALLET_INTEGRATION.md) | `v0.4.1` Watch-only XMR address + HTTP Digest `monero-wallet-rpc` integration |
| [MONERO_WALLET_SECURITY_AUDIT.md](reports/MONERO_WALLET_SECURITY_AUDIT.md) | 11/11 Zero-key-material isolation proofs, read-only RPC allowlist & auth error sanitization |
| [MONERO_POOL_ACCOUNTING.md](reports/MONERO_POOL_ACCOUNTING.md) | Separation of estimated pool shares vs `piconero` confirmed wallet RPC receipts |
| [MONERO_INTEGRATION_VERIFICATION.md](reports/MONERO_INTEGRATION_VERIFICATION.md) | End-to-end mock Digest wallet RPC, local Monero pool simulator & CLI roundtrip results |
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
| Raw CSVs | [RANDOMX_BENCHMARK_RESULTS.csv](reports/RANDOMX_BENCHMARK_RESULTS.csv) · [V031_MAX_STRESS.csv](reports/V031_MAX_STRESS.csv) · [V031_AB_WG32_VS_64.csv](reports/V031_AB_WG32_VS_64.csv) · [V031_EXPERIMENTS.csv](reports/V031_EXPERIMENTS.csv) · [V030_BENCHMARK_RESULTS.csv](reports/V030_BENCHMARK_RESULTS.csv) · [BENCHMARK_RESULTS.csv](reports/BENCHMARK_RESULTS.csv) |

---

## License & Third-Party Attribution

MIT License — see [LICENSE](LICENSE). `0.00%` Developer Fee. Strictly Non-Custodial.
Vendored `third_party/randomx/` (`tevador/RandomX`) is distributed under the **BSD-3-Clause License** — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
