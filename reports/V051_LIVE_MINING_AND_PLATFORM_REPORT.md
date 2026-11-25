# OmniHash-Engine `v0.5.1` — Unified Live Mining Orchestrator & Pure-`std` Platform Core

**Release Baseline:** Upgraded from `v0.5.0` (`1fea11d`)  
**Compilation Profiles:** `0` external crates (`--no-default-features`) and `Ratatui 0.30.2` + `Crossterm 0.29.0` (`default = ["tui"]`)  
**Developer Fee:** `0.00%` | **Custody Model:** Strictly Non-Custodial Watch-Only + Read-Only Digest RPC

---

## 1. Summary of `v0.5.1` Enhancements

1. **Unified End-to-End `run-all` Live Mining Pipeline (`src/mining_engine.rs`, `src/main.rs`):**
   - Executes cryptographic backend verification (including `2,080 MiB` RandomX Fast Dataset when available RAM allows), localhost daemon RPC & pool connectivity checks, live blockchain/market intelligence fetches, CPU/GPU baseline calibration, configuration/authorization validation, continuous **CPU + GPU** worker execution, hardware/thermal monitoring, and final session report persistence (`session_<id>.json`, `session_<id>.log`, `daily_summary.json`).
   - Supports `--dry-run`, `--no-mining`, `--cpu-only`, `--gpu-only`, `--authorize`, `--explain-mining`, `--stop`, `--seconds`, `--max-temp`, `--btc-pool`/`--btc-user`, `--xmr-pool`/`--xmr-user`, `--ltc-pool`/`--ltc-user`, `--tls`, `--api-port`, and `--reports-dir`.
2. **Honest Four-Metric & Balance Separation (`src/mining_dashboard.rs`, `src/tui/`):**
   - Strictly separates **Local Live Mining Rate**, **Benchmark Calibration Baseline**, **Pool-Reported Rate**, and **Global Network Hashrate**, plus **Estimated Unconfirmed Pool Work** vs **Confirmed Watch-Only Wallet RPC Balance**.
   - Refuses to invent pool endpoints or payout addresses, never claims shares are accepted before pool acknowledgement (`result: true`), leaves Ethereum (`ETH`) strictly **Monitoring Only (PoS)**, and marks Ethereum Classic (`ETC`) and Ergo (`ERG`) as **Unsupported** until complete validated solvers fit the target GPU VRAM.
   - Provides interactive panes `[F1]` Explain Mining, `[F2]` Hardware, `[F3]` Live Pool & Shares, `[F4]` Earnings & Wallet, `[F5]` Event Log, `[F6]` Session History, `[S]` Stop, and `[Q]` Stop & Quit in both headless CLI (`RawModeGuard` RAII cleanup) and Ratatui TUI (`[L]` live auth modal, `[D]` dry-run simulator).
3. **Continuous Streaming Stratum V1 / CryptoNote Workers & `WSAPoll` Fix (`src/stratum.rs`, `src/randomx/pool.rs`, `src/net_tls.cpp`, `src/ffi.rs`):**
   - Added `omnihash_tls_poll_readable` (`WSAPoll`, `omnihash_bridge.h`) and unified `StratumStream::Plain(TcpStream, Vec<u8>)` buffered polling so non-blocking `try_read_line()` never suffers Windows `try_clone()` timeout mismatches or stalls UI/worker telemetry flushes.
   - Added adaptive ~18ms OpenCL GPU batch steering (`src/stratum.rs`), `RandomX` `seed_hash` epoch monitoring, and `monitor_handle` post-stop worker flush (`1500ms` bounded drain) so final hashes, share counts, and `[STOP]` events persist cleanly.
4. **Pure-`std` `v1.0.0` Foundation Modules (`src/platform/`):**
   - `guard.rs`: `scan_for_prohibited_secret` with SecretRejectionReason (whitespace/case-normalized private key, WIF, `xprv`, spend/view key, mnemonic rejection).
   - `algo_plugin.rs`: `MiningAlgorithm` trait + `Autolykos2Plugin` dynamic DAG size / VRAM preflight.
   - `power.rs`: `PowerSourceKind`, `PowerSample`, and `poll_local_smart_pdu_watts` / `extract_watts_from_pdu_json`.
   - `governor.rs`: Deterministic `ImmutableSafetyPolicy` + `WorkloadGovernor` (`governor-eval` CLI command).
   - `sv2_pool.rs`: `Sv2Frame` 6-byte little-endian transport framing (`Sv2Subprotocol`, `Sv2CipherTransport`) + `PoolFailoverController` + `FourStageShareLedger`.
   - `fleet.rs`: `FleetRegistry` canary config snapshot & rollback tracking.
   - `ledger.rs`: `FinancialLedgerRow` & `export_tax_csv` / `build_tax_csv_from_mining_reports` (`export-ledger` CLI command).
   - `server.rs`: Pure-`std` HTTP/1.1 `LocalApiDaemon` serving `/metrics` (OpenMetrics), `/api/v1/status`, and read-only JSON-RPC `/mcp` with `constant_time_eq` bearer check (`daemon` CLI command).

---

## 2. Observed Verification Results

### 2.1 Build, Lints & Automated Tests
- **`cargo fmt --all -- --check`**: Passed cleanly (zero formatting diffs).
- **`cargo clippy --no-default-features --all-targets -- -D warnings`**: Passed with `0` warnings (pure `std`, zero external crates).
- **`cargo clippy --all-targets -- -D warnings`**: Passed with `0` warnings (`tui` feature enabled).
- **Unit Tests (`cargo test --all`)**: **`26 passed; 0 failed; 0 ignored`** (`7.64s`), including `mining_engine::tests::test_mining_config_validation_refuses_secrets_and_unconfigured_defaults`, `mining_engine::tests::test_dry_run_live_mining_supervisor_end_to_end_and_persistence`, and all 3 `platform::tests::*` suites.
- **CLI Integration Tests (`tests/integration_tests.rs`)**: **`7 passed; 0 failed; 0 ignored`** (`24.16s`), including `integration_cli_v051_dry_run_explain_and_governor`.

### 2.2 Observed Release CLI Runs (`AMD Ryzen 5 4600H` + `NVIDIA GeForce GTX 1650 Ti 4 GiB`, Windows)
- **`verify`**: `ALL CRYPTOGRAPHIC & DIFFERENTIAL CONSENSUS TESTS PASSED` (`32/32` randomized headers + `u32::MAX` wraparound identical across Pure Rust, C++20 Scalar, AVX2 8-Way, x86 SHA-NI x2, and OpenCL GPU; RFC 7693 Blake2b-256; RFC 7914 Scrypt & Litecoin Block #0 solved across CPU + GPU).
- **`explain-mining`**: Printed 9-step BTC/XMR/LTC share-vs-block and confirmation guide plus ETH/ETC/ERG status boundaries cleanly.
- **`governor-eval --kwh-cost 0.12`**: `Decision=IdleCurtailment | Net=$0.00000/hr | Tariff=$0.120/kWh | Reason=Net $/hr negative (-0.00296) at $0.1200/kWh; curtailing`.
- **`run-all --dry-run --seconds 5`**:
  - Isolated loopback BTC simulator (`127.0.0.1:51614`): `GPU-01 + CPU (3T)` computed `594,891,817` SHA-256d hashes, `4 found / 4 submitted / 4 accepted / 0 rejected / 0 stale` (`Local Live Rate: 111.86 MH/s` = CPU `50.98 MH/s` + GPU `60.88 MH/s`, Peak `139.73 MH/s`), strictly separated from Calibration Baseline `735.45 MH/s` and Global Network `1039.61 EH/s`.
  - Isolated loopback XMR simulator (`127.0.0.1:51615`): initialized `Fast (2080 MiB Dataset) JIT` (`~4.5s` dataset build, hitting the 5s timer right as mining started; longer `--seconds 10+` runs continuously generate RandomX shares).
  - Persisted `session_omh-1795638971-29984.json` (`4829` bytes), `session_omh-1795638971-29984.log` (`1866` bytes), and `daily_summary.json` (`243` bytes).
- **`run-all --no-mining`**: Verified RandomX `19/19` vectors (`FastTested=PASS`) and `2,080 MiB` Fast Mode `3/3` official vectors, reported `[CALIBRATION BASELINE ONLY] BTC=735.67 MH/s | XMR=808.06 H/s`, displayed live intelligence (`BTC` `977566`, `XMR` `3814316`, `LTC` `3219352`, `ETH` `26494033` PoS Slot `15734583`, `ETC` `25804560`, `ERG` `1924696`), and kept BTC/XMR/LTC `DISABLED (MODE)`, ETH `MONITORING ONLY`, and ETC/ERG `UNSUPPORTED`.
