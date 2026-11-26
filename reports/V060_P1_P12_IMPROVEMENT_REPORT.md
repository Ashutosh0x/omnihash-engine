# OmniHash-Engine `v0.6.0` Engineering Verification & Benchmark Report (`P1`–`P12`)

**Release Tag / Version:** `v0.6.0` (`omnihash-engine`, pure-`std` zero-crate Rust core + optional `Ratatui 0.30.2` TUI + C++20/OpenCL/`tevador/RandomX`/optional CUDA engine)  
**Test Workstation:** AMD Ryzen 5 4600H (`6P / 12L`, `SHA-NI`, `AVX2`, `AES-NI`, `15.36 GiB` RAM) + NVIDIA GeForce GTX 1650 Ti (`4,096 MiB` VRAM, `3,625 MiB` effective usable free VRAM under Windows DWM guard)

---

## 1. Summary of `P1`–`P12` Architectural Upgrades Implemented

| Pillar | Scope | Key Modules / Entrypoints | Verification Status |
| :--- | :--- | :--- | :--- |
| **`P1`** | Pure-`std` Stratum V2 `Noise_NX_25519_ChaChaPoly_SHA256` (RFC 7748 `X25519` + RFC 8439 `ChaCha20-Poly1305` + `HKDF-SHA256`), `SetupConnection`/`DeclareMiningJob`, Bitcoin Core v30+ Cluster Mempool & GBT RPC audit | `src/platform/sv2_pool.rs`, `src/adapters/node_rpc.rs`, `sv2-test` | **PASS** (RFC 7748 Sec 6.1, RFC 8439 Sec 2.8.2, 1-bit tag tamper reject, full loopback Noise_NX handshake) |
| **`P2`** | Monero RandomX HugePages privilege helper (`SeLockMemoryPrivilege` via LSA + Linux 1 GiB/2 MiB probe), P2Pool Main/Mini/Nano tier advisor, Tari (`XTM`) AuxPoW job detection | `src/randomx_engine.cpp`, `src/randomx/{mod,engine,pool}.rs`, `randomx enable-hugepages` | **PASS** (`rc=-1` honest non-admin guidance on Windows, P2Pool `Nano` recommendation for `1135.56 H/s`) |
| **`P3`** | Industrial ASIC fleet poller (CGMiner/LuxOS/Whatsminer BTMiner TCP `4028`) + Braiins OS+ HTTP/REST wattage scaling behind explicit curtailment authorization | `src/platform/fleet.rs`, `fleet-poll` | **PASS** (loopback TCP/HTTP mocks, unauthorized scaling blocked) |
| **`P4`** | Regional 2026 grid tariffs/TOU presets (`ERCOT`, `Siberia APG`, `Finland Jul 2026`, `Paraguay ANDE`, `Ethiopia GERD`, `UAE/Oman`) + Modbus-TCP MBAP `0x03`/`0x05` PDU control | `src/adapters/energy.rs`, `src/platform/power.rs`, `governor-eval --zone ERCOT` | **PASS** (loopback Modbus-TCP `0x03`/`0x05` server + curtailment auth gate) |
| **`P5`** | `WorkloadGovernor v2` incorporating `wear_penalty_usd_hr` and local AI inference slot probe | `src/platform/governor.rs`, `governor-eval --ai-slot` | **PASS** (`IdleCurtailment` decision verified at `$0.22/kWh`) |
| **`P6`** | `EtchashPlugin` (`ECIP-1099` Ep. 429 `4.35 GiB`) & `Autolykos2Plugin` (`Ep. 26` `6.77 GiB`) CPU consensus vectors + strict 4 GiB GTX 1650 Ti `BlockedInsufficientVram` guard + optional CUDA SHA-256d launcher | `src/platform/algo_plugin.rs`, `src/gpu_engine.cu`, `src/telemetry.cpp`, `src/arbiter.rs` | **PASS** (`verify` Step `[8]` + `arbiter` honestly block mainnet ETC/ERG on 4 GiB VRAM) |
| **`P7`** | LibreHardwareMonitor / `PawnIO` HTTP JSON sensor bridge (`PAWNIO_LHM_SENSOR`, zero `WinRing0`) + Linux `powercap` RAPL delta sampler | `src/platform/power.rs`, `src/telemetry.cpp` | **PASS** (loopback LHM `/data.json` tree & flat key test) |
| **`P8`** | BTC Hashprice (`$/PH/s/day`, `BTC/PH/s/day`), 2028 Epoch 6 `1.5625 BTC` halving stress model, `LTC + DOGE` & `XMR + XTM` merge economics + AuxPoW tax CSV separation | `src/platform/economics.rs`, `src/platform/ledger.rs`, `arbiter`, `export-ledger` | **PASS** (measured `$30.11/PH/s/day` Epoch 5 vs `$15.24/PH/s/day` Epoch 6 stress) |
| **`P9`** | BTC Halving `#5` (`1,050,000`) countdown, Cluster Mempool / Core v30 IPC / Citrea-BitVM2 / `OP_CAT` / `FCMP++` explorer telemetry | `src/adapters/blockchain.rs`, `src/tui/screens_net.rs` | **PASS** (live block `977,704` macro metrics rendered in CLI & TUI) |
| **`P10`** | MCP `2025-11-25` stateless HTTP (`Mcp-Method`), SEP-1865 HTML card (`ui://omnihash/dashboard`), `omnihash_get_hashprice_telemetry`, and non-loopback Bearer enforcement (`--bind`) | `src/platform/server.rs`, `daemon` | **PASS** (`0.0.0.0` w/o >=12-char token rejected; loopback `initialize`, `resources/list`, `resources/read` pass) |
| **`P11`** | Watch-only `Dogecoin` (`DOGE`), `Tari` (`XTM`), BIP-380 descriptors (`wpkh`/`tr`/`wsh`), pure-`std` `SOCKS5h` & WinHTTP proxy support | `src/platform/guard.rs`, `src/wallet.rs`, `src/net_tls.cpp`, `src/adapters/mod.rs` | **PASS** (loopback SOCKS5 ATYP=0x03 handshake + BIP-380 & DOGE/XTM checks pass) |
| **`P12`** | Win32 `SetThreadExecutionState` keep-awake during `--continuous`, 15–20 ms GPU batch tuner, Pareto `auto-tune` (`profiles.toml`), dual Windows + Ubuntu CI | `src/telemetry.cpp`, `src/mining_engine.rs`, `src/mep.rs`, `.github/workflows/ci.yml` | **PASS** (7-point Pareto sweep & batch bounds verified) |

---

## 2. Reproducible Live Verification & Benchmark Results (`v0.6.0` Release Binary)

All builds and checks were executed directly on this host against clean source code compiled with MSVC C++20 (`/O2 /W4 /arch:AVX2`) and `rustc --release`:

### Build & Automated Test Matrix
- **Clean CMake Build (`cmake --build build --config Release --clean-first`):** `exit 0` (`randomx.lib` + `omnihash_native.lib`, 0 warnings).
- **Formatting & Dual Strict Clippy (`-- -D warnings`):**
  - `cargo fmt --all -- --check`: **PASS**
  - `cargo clippy --no-default-features --all-targets -- -D warnings`: **PASS** (pure-`std` zero-crate core)
  - `cargo clippy --all-targets --all-features -- -D warnings`: **PASS**
- **Rust Unit & Integration Suite (`cargo test --all`):**
  - Unit suite (`src/main.rs`): **37 passed; 0 failed; 0 ignored**
  - Integration suite (`tests/integration_tests.rs`): **8 passed; 0 failed; 0 ignored**

### Live Sustained Multi-Backend Benchmark Ledger (`benchmark --compare-all --seconds 2`)

| Backend | Measured Throughput | Duration | CPU% | GPU% | GPU Temp | VRAM | Process RSS | Power | Reference Parity |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **C++ Scalar `SHA-256d`** | **10.82 MH/s** | 2.2s | 38% | 0% | 51.0 °C | 215 MB | 141 MB | 27.0 W | **PASS** (Rust parity) |
| **C++ AVX2 8-Way `SHA-256d`** | **47.26 MH/s** | 2.2s | 41% | 0% | 52.0 °C | 215 MB | 141 MB | 30.9 W | **PASS** (Rust parity) |
| **C++ SHA-NI x2 `SHA-256d`** | **138.58 MH/s** | 2.0s | 53% | 0% | 50.0 °C | 215 MB | 141 MB | 27.1 W | **PASS** (Rust parity) |
| **OpenCL GPU `SHA-256d` (`GTX 1650 Ti`)** | **586.45 MH/s** | 2.1s | 58% | 99% | 58.0 °C | 217 MB | 141 MB | 29.0 W | **PASS** (Rust parity) |
| **RandomX CPU (`Light 256 MiB`, Memory-Guarded)** | **193.35 H/s** | 3.0s | 62% | 0% | 51.0 °C | 0 MB | 141 MB | 36.6 W | **PASS** (16/16 vectors) |

*Note: Host RAM was 82.0% utilized (`3.58 GiB` physical free out of `15.36 GiB`), so OmniHash's memory-budget guard automatically selected RandomX Light Mode (`256 MiB`) instead of exhausting RAM on the `2,080 MiB` Fast dataset.*

### Pareto Auto-Tuner Sweep (`auto-tune --seconds 1`)

- **CPU `1T`:** `11.23 MH/s` @ `17.1 W` (`657,953 H/W`)
- **CPU `3T`:** `41.68 MH/s` @ `21.9 W` (`1,901,650 H/W`)
- **CPU `6T` (Physical):** `107.37 MH/s` @ `29.9 W` (`3,590,169 H/W`)
- **CPU `12T` (SMT):** `131.55 MH/s` @ `45.0 W` (`2,923,403 H/W`)
- **GPU OpenCL `WG=32`:** `585.49 MH/s` @ `29.1 W` (`20,106,986 H/W`, 18 ms batch `10,537,984`)
- **GPU OpenCL `WG=64` *(Pareto Optimal)*:** **`590.11 MH/s`** @ **`29.2 W`** (**`20,208,639 H/W`**, 18 ms batch `10,620,928`, `56.0 °C`)
- **GPU OpenCL `WG=128`:** `583.30 MH/s` @ `29.3 W` (`19,880,350 H/W`, 18 ms batch `10,499,072`)

### Honest Live Safety, Arbiter & Dry-Run Checks
- `verify`: **ALL CRYPTOGRAPHIC & DIFFERENTIAL CONSENSUS TESTS PASSED** (Steps `[1]`–`[8]`, including `32/32` differential fuzzing, `u32::MAX` wraparound, LTC Block #0 CPU+GPU, `Etchash` & `Autolykos2` consensus vectors, and honest `CUDA toolkit (nvcc) not compiled in this binary` reporting).
- `arbiter` (Live Bitcoin height **`977,704`**, spot **`$60,655.28`**):
  - **BTC Hashprice:** **`$30.11/PH/s/day`** (`0.00049637 BTC/PH/s/day`)
  - **2028 Epoch 6 (`1.5625 BTC`) Stress:** **`$15.24/PH/s/day`** (Break-even `<= 12.7 J/TH` @ `$0.05/kWh` or `<= 5.3 J/TH` @ `$0.12/kWh`)
  - **LTC + DOGE AuxPoW Estimate:** Combined `$0.000066/day` (`90.3%` DOGE share at `30.1 kH/s` baseline)
  - **GTX 1650 Ti 4 GiB VRAM Preflight:** Rejects mainnet Etchash (`4.35 GiB`) and Ergo Autolykos2 (`6.77 GiB`) cleanly as `REJECTED (Insufficient free VRAM)`.
- `run-all --dry-run --seconds 4`: Completed isolated local BTC + XMR + LTC simulators (`125` local sim shares accepted, `0` rejected, persisted session report JSON).
- `run-all --live --continuous` (with empty config): Exited cleanly (`exit 1`) with `[LIVE MODE BLOCKED]` and **zero outbound live pool packets**.
