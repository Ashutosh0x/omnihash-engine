# OmniHash-Engine v0.5.0 — Real-Time Intelligence TUI Architecture & Verification

## 1. Executive Summary

`v0.5.0` transforms OmniHash-Engine into a real-time 13-screen Terminal User Interface (`Ratatui 0.30.2` + `Crossterm 0.29.0`) orchestrated by a multi-threaded background coordinator (`src/orchestrator.rs`), while preserving **zero external crates** for the pure-`std` cryptography, hardware telemetry, FFI, non-custodial wallet, and live data adapter core (`cargo check --no-default-features`).

---

## 2. Module & Feature Boundary Architecture

| Layer | Paths | Dependencies | Purpose |
| :--- | :--- | :--- | :--- |
| **Native Telemetry & TLS C ABI** | `include/omnihash_bridge.h`, `src/telemetry.cpp`, `src/net_tls.cpp` | Windows Win32 (`ntdll`, `powrprof`), NVML, WinHTTP, SChannel | `omnihash_get_detailed_telemetry` (per-core util + MHz + NVML clocks/throttle), `https_get_string_with_cap`, TLS sockets |
| **Pure-`std` Live Adapters** | `src/adapters/{mod,json,ws_feed,market,blockchain,node_rpc}.rs` | `std` only (`0` crates) | RFC 8259 JSON parser, Kraken SChannel WebSocket v2 (`EXCHANGE_WS+REST`), CoinGecko + `open.er-api.com` USD/INR FX, 6-coin explorers + Ethereum Beacon PoS, localhost RPC scanner |
| **Orchestration & Exports** | `src/orchestrator.rs`, `src/reports_gen.rs` | `std` only (`0` crates) | 3 background threads (1s hardware, async network polling, execution queue with Pause/Cancel/Auth gate) + JSON/CSV/MD export |
| **Ratatui Interactive TUI** | `src/tui/{mod,theme,widgets,app,screens_sys,screens_net}.rs` | Optional `tui` feature (`ratatui 0.30.2`, `crossterm 0.29.0`) | Dark-navy/cyan/teal UI, persistent sidebar, sparklines/barcharts, `/` table search, mouse + keyboard navigation, Help & `[Y/N]` Stress Auth modals |

---

## 3. Native Per-Core Telemetry Upgrade (`OMNIHASH_TELEMETRY_ABI_VERSION 1`)

Added `OmniHashDetailedTelemetry` and `omnihash_get_detailed_telemetry` in `include/omnihash_bridge.h` and `src/telemetry.cpp`:
- **Windows (`Win32_NtQuery_CallNtPower`):** Queries `ntdll!NtQuerySystemInformation(SystemProcessorPerformanceInformation = 8)` delta counters per logical core (up to `OMNIHASH_MAX_LOGICAL_CORES = 64`), `CallNtPowerInformation(ProcessorInformation = 11)` per-core current and max MHz, `GlobalMemoryStatusEx` physical/commit RAM metrics, and `nvmlDeviceGetCurrentClocksThrottleReasons` thermal/power throttle flags.
- **Linux Readiness Scaffold:** `#else` compilation path reading `/sys/devices/system/cpu/cpu*/cpufreq/scaling_cur_freq` cleanly without breaking CMake `/W4` compilation.
- **Sensor Provenance Separation:** Explicitly preserves `NVML_SENSOR` for GPU power/temperature vs `OS_TDP_ESTIMATE` for CPU package estimates.

---

## 4. Live Network Adapter & Explorer Verification (`omnihash-engine.exe run-all`)

Observed live execution output on workstation (`AMD Ryzen 5 4600H` 6P/12L + `NVIDIA GeForce GTX 1650 Ti`):

```text
[TELEMETRY] Backend=Win32_NtQuery_CallNtPower | CPU 67% @ 3000MHz 32.0W (OS_TDP_ESTIMATE) [12 cores: C0:100%@3000MHz C1:34%@3000MHz C2:100%@3000MHz C3:75%@3000MHz C4:100%@3000MHz C5:66%@3000MHz] | GPU 49.0C 3.6W (NVML_SENSOR) Throttle=NONE | RAM 88.0%
  [BTC] Spot=$59894.60 (INR 5565719.66) | Height=977555 | MktSrc=EXCHANGE_WS+REST | NetSrc=blockchair+blockchain.info | suggested ~2 sat/vB (Blockchair)
  [XMR] Spot=$515.80 (INR 47930.84) | Height=3814272 | MktSrc=COINGECKO_REST | NetSrc=blockchair/monero | mempool txs=96 (median fee API optional)
  [LTC] Spot=$42.31 (INR 3931.67) | Height=3219312 | MktSrc=EXCHANGE_WS+REST | NetSrc=litecoinspace.org | fastest 1 litoshi/vB
  [ETH] Spot=$1683.79 (INR 156466.58) | Height=26494041 | MktSrc=EXCHANGE_WS+REST | NetSrc=publicnode-beacon + eth.blockscout | PoS Beacon Slot 15734152 | Justified Ep 491691 | Finalized Ep 491690 | Proposer #2395990
  [ETC] Spot=$5.82 (INR 540.82) | Height=25804560 | MktSrc=COINGECKO_REST | NetSrc=etc.blockscout.com | avg gas 1.84 Gwei
  [ERG] Spot=$0.19 (INR 17.36) | Height=1924648 | MktSrc=COINGECKO_REST | NetSrc=api.ergoplatform.com | 0.0011 ERG min fee
[RESULT] BTC=737.45 MH/s | XMR=201.48 H/s | Final=COMPLETE (All checks & calibration passed)
```

Live validation resolved two real-world protocol findings discovered during testing:
1. `blockchain.info/latestblock` (~133.8 KiB) exceeded the legacy 64 KiB `https_get_string` buffer; upgraded `fetch_btc_metrics` to `https_get_string_with_cap(..., 524_288)` alongside `api.blockchair.com/bitcoin/stats` and replaced the ISP-timeout `mempool.space` call.
2. `beaconcha.in/api/v1/epoch/latest` returned `HTTP 401 Unauthorized`; replaced with unauthenticated `ethereum-beacon-api.publicnode.com` (`/eth/v1/beacon/headers/head` + `/eth/v1/beacon/states/head/finality_checkpoints`) paired with `eth.blockscout.com/api/v2/stats` while strictly forcing `difficulty = None` and `network_hashrate_hs = None` for Ethereum PoS.

---

## 5. UI Screens, Safety Controls & Test Coverage

- **13 TUI Screens:** `1` Overview · `2` Hardware · `3` Market Intelligence · `4` Network Explorer · `5` Mining Engine · `6` Benchmarks · `7` Cryptographic Verification (`PASS`/`FAIL`/`SKIPPED`/`UNAVAILABLE`/`UNVERIFIED`) · `8` Wallet Security · `9` Profitability · `10` Stress Testing · `11` Network Diagnostics · `12` Reports · `13` Settings.
- **Explicit Authorization Gates:** `Stress Testing` triggers require an interactive `[Y/N]` modal (`pending_stress_auth`) and live pool submissions remain blocked without explicit credentials.
- **Terminal Sizing & Navigation Tests:** Ratatui `TestBackend` tests (`test_all_13_tui_screens_render_across_terminal_sizes`, `test_tui_keyboard_state_navigation_and_stress_auth_gate`) verify clean rendering across `140x42`, `100x30`, and `72x22` viewports.
- **Pool Reconnect Fix (`src/randomx/pool.rs`):** Fixed write-error socket disconnects (`WSAECONNRESET`) in `run_monero_pool_session` so `stats.reconnects` increments reliably and queued Stratum responses drain before subsequent share submissions (`test_local_monero_pool_simulator_end_to_end` verified 3/3 consecutive passes).
