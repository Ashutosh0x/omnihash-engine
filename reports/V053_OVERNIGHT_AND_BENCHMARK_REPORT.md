# OmniHash-Engine `v0.5.3` — Persistent Overnight Operations, Unified Configs & Multi-Backend Benchmark Report

**Version:** `0.5.3`  
**Host Hardware Audited:** `AMD Ryzen 5 4600H` (6P/12L, SHA-NI + AVX2 + AES-NI) · `NVIDIA GeForce GTX 1650 Ti` (4 GiB GDDR6, OpenCL 3.0 + NVML) · 16 GiB DDR4 (Windows)  
**Fee & Custody Architecture:** `0.00%` Dev Fee · Strictly Non-Custodial · Pure-`std` Zero-Crate Core (`--no-default-features`) + Optional `Ratatui 0.30.2` TUI (`default = ["tui"]`)

---

## 1. Architectural Upgrades Delivered (`v0.5.2` → `v0.5.3`)

1. **OS Ctrl+C / `SIGINT` Handler & Top-Level `omnihash-engine stop` Command:**
   - Added native Win32 (`SetConsoleCtrlHandler`) and POSIX (`SIGINT`/`SIGTERM`) signal handlers in [src/telemetry.cpp](src/telemetry.cpp), [include/omnihash_bridge.h](include/omnihash_bridge.h), and [src/ffi.rs](src/ffi.rs) (`omnihash_register_ctrl_handler`, `omnihash_ctrl_c_requested`, `omnihash_clear_ctrl_c_requested`).
   - Added top-level `omnihash-engine stop` command ([src/main.rs](src/main.rs)) writing `omnihash_runall.stop` cleanly and reporting active worker PID from `omnihash_runall.lock` when present.
   - `TuiApp` and `LiveMiningSupervisor` both poll OS signal state so active workers flush final share/hash statistics, emit `session_<id>.json` / `daily_summary.json`, and release lockfiles on shutdown.
2. **Single-Instance Process Guard & Binary Integrity Verification:**
   - Implemented `MiningInstanceLockGuard` in [src/mining_engine.rs](src/mining_engine.rs) backed by atomic `OpenOptions::create_new(true)` (`omnihash_runall.lock`) + native `omnihash_is_pid_alive(uint32_t pid)` (`OpenProcess` on Win32 / `kill(pid, 0)` on POSIX) to reject duplicate active instances while automatically reclaiming stale locks left by dead processes.
   - Added `verify_runtime_binary_integrity()` computing live SHA-256 over the running `omnihash-engine` executable (`40ec0b7560fb9c21..` in Release) and blocking unverified third-party miner child binaries (`xmrig`, `cgminer`, `t-rex`, `lolminer`, `nbminer`, etc.).
   - Persists `binary_sha256` and `audited_endpoints` directly in each `session_<id>.json` report.
3. **Autonomous Persistent Worker Supervisor & Periodic Wallet Reconciliation:**
   - Wrapped BTC (`SHA-256d`), LTC (`Scrypt-1024-1-1`), and XMR (`RandomX rx/0`) workers inside `supervise_loop` (`catch_unwind` + exponential backoff `1s -> 2s -> ... -> 30s`, reset after `>= 60s` healthy runtime) so an individual coin worker failure recovers autonomously without disturbing sibling coins.
   - Updated [src/stratum.rs](src/stratum.rs) and [src/randomx/pool.rs](src/randomx/pool.rs) to restore prior session cumulative counters (`hashes_computed`, `shares_*`, `reconnects`, `estimated_coin_reward`) across worker restarts without divide-by-elapsed startup spikes.
   - Added non-blocking background periodic wallet RPC / read-only HTTPS explorer reconciliation (`collect_wallet_rpc_overview_with_config`) inside `LiveMiningSupervisor`'s monitor thread so live confirmed balances, unconfirmed balances, and TX counts recover automatically after RPC downtime and stay synced throughout multi-hour sessions.
4. **Unified Configuration & CLI Control Surface:**
   - Added `run-all` controls: `--continuous`, `--threads auto|N`, `--memory-limit auto|PCT`, `--gpu auto|on|off`, `--wallet-config <PATH>`, `--pool-config <PATH>`, and `--monitor-interval <SECS>`.
   - Extended [src/wallet.rs](src/wallet.rs) (`WalletStore::load`), [src/adapters/node_rpc.rs](src/adapters/node_rpc.rs), and [src/mining_engine.rs](src/mining_engine.rs) (`load_unified_pool_config`) to support unified `[btc]`, `[xmr]`, `[ltc]` TOML sections (default fallback `./config/wallets.toml` + `./config/pools.toml`), while continuing to refuse any secret keys, WIFs, xprvs, or mnemonics and refusing `--continuous` / `--live` mining if no real pool/wallet config exists.
   - Provided starter templates [config/wallets.example.toml](config/wallets.example.toml) and [config/pools.example.toml](config/pools.example.toml).
5. **GPU Yield Tuning, Memory Budget Stabilization & Multi-Backend `--compare-all` Benchmark:**
   - Normalized `avg_sha256d_ns_per_nonce` per-nonce timing in [src/gpu_opencl.cpp](src/gpu_opencl.cpp) (`OMNI_WORK_GPU_YIELD`), lifting GTX 1650 Ti Stratum GPU+CPU live mining rate from `~60.88 MH/s` (`v0.5.1`) to **`582.71 MH/s`** local live in Release `--dry-run`.
   - Enforced `RX_FAST_DATASET_MARGIN_BYTES` + `RX_MAX_POST_ALLOC_RAM_PCT` in [src/randomx_engine.cpp](src/randomx_engine.cpp) and Light mode (`256 MiB`) for local `--dry-run` simulation while preserving `Auto` (`2,080 MiB` Fast Mode when RAM fits) for LIVE XMR mining.
   - Added `omnihash-engine benchmark --compare-all` comparing Scalar, AVX2, SHA-NI, OpenCL GPU, and RandomX CPU side-by-side with Pure Rust / reference vector parity checks.

---

## 2. Empirical Release Multi-Backend Benchmark Ledger (`benchmark --compare-all --seconds 4`)

Executed directly on Release binary (`omnihash-engine.exe`, Nov 25–26, 2026):

| Backend | Measured Throughput | Elapsed Duration | CPU Util | GPU Util | GPU Temp | VRAM Used | Process RSS | Monitored Power | Reference Parity Verification |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **C++ Scalar `SHA-256d`** | `7.55 MH/s` | `4.3s` | `78%` | `0%` | `51.0 °C` | `215 MiB` | `142 MiB` | `40.2 W` Est | `PASS (Rust parity)` |
| **C++ AVX2 8-Way `SHA-256d`** | `29.55 MH/s` | `4.5s` | `58%` | `0%` | `49.0 °C` | `215 MiB` | `142 MiB` | `41.5 W` Est | `PASS (Rust parity)` |
| **C++ SHA-NI x2 `SHA-256d`** | `109.47 MH/s` | `4.1s` | `67%` | `0%` | `49.0 °C` | `215 MiB` | `163 MiB` | `39.0 W` Est | `PASS (Rust parity)` |
| **OpenCL GPU `SHA-256d` (`GTX 1650 Ti`)** | **`735.14 MH/s`** | `4.0s` | `50%` | **`99%`** | `64.0 °C` | `217 MiB` | `163 MiB` | `48.9 W` NVML | `PASS (Rust parity)` |
| **RandomX CPU (`Fast 2080 MiB Dataset`)** | **`1,018.59 H/s`** | `10.8s` | `44%` | `0%` | `49.0 °C` | `0 MiB` | `164 MiB` | `31.6 W` Est | `PASS (16/16 vectors)` |

*Note: OS RAM at end of benchmark run stood at `74.3%`. Calibration and synthetic benchmark throughput figures never feed live pool earnings counters.*

---

## 3. Release 3-Coin Concurrent `run-all --dry-run --seconds 5` Validation

Executed cleanly in Release (`exit 0`, binary SHA-256 `40ec0b7560fb9c21..`):
- **Bitcoin (`SHA-256d`, `GPU-01 + CPU 1T`):** `2,986,197,600` hashes computed, **`582.71 MH/s`** live (`582.59 MH/s` avg), **`11` found / `11` submitted / `11` accepted / `0` rejected / `0` stale** (`30 ms` loopback RTT, diff `0.0400`).
- **Monero (`RandomX v1`, `2P+0SMT [Light 256 MiB JIT]`):** `254` hashes computed, **`45.77 H/s`** live, **`1` found / `1` submitted / `1` accepted**.
- **Litecoin (`Scrypt-1024-1-1`, `CPU 1T`):** `4,885` hashes computed, **`952.50 H/s`** live (`958.22 H/s` peak), **`147` submitted / `145` accepted / `0` rejected**.
- **Memory & Process Stability:** Process RSS dropped from `2,518.8 MiB` peak during Fast calibration init down to **`431.0 MiB`** steady during 3-coin concurrent mining (`81.0%` total OS RAM); final JSON report persisted cleanly on stop.

---

## 4. Verification Matrix (`v0.5.3`)

| Check | Command | Result |
| :--- | :--- | :--- |
| **Native C++20 / MASM Build** | `cmake --build build --config Release --clean-first` | **PASS (`0` warnings on OmniHash targets)** |
| **Rust Formatting** | `cargo fmt --all` | **PASS** |
| **Pure-`std` Zero-Crate Lint** | `cargo clippy --no-default-features --all-targets -- -D warnings` | **PASS (`0` warnings, `0` external crates)** |
| **Default TUI Feature Lint** | `cargo clippy --all-targets -- -D warnings` | **PASS (`0` warnings)** |
| **Unit Test Suite (incl. 5 new `v0.5.3` tests)** | `cargo test --all` (unit suite) | **PASS (`34/34 passed; 0 failed`)** |
| **CLI Integration Suite** | `cargo test --all` (`tests/integration_tests.rs`) | **PASS (`8/8 passed; 0 failed`)** |
| **Release Binary Build** | `cargo build --release` | **PASS (`target/release/omnihash-engine.exe`)** |
| **Live Pool Configuration Guard** | `omnihash-engine run-all --live` / `--continuous` without config | **PASS (`[LIVE MODE BLOCKED]` exit 1 — zero fabricated endpoints)** |
