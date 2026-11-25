# OmniHash-Engine Security Audit (`v0.3.0`)

**Repository:** `omnihash-engine`  
**Audit Date:** 2026-11-25  
**Scope:** Network transport (HTTPS & Stratum TLS), non-custodial multi-chain wallet management (Module 17), FFI boundary safety, credential storage/redaction, and mining profitability honesty.

---

## 1. Executive Summary

| Security Domain | Mechanism | Status | Evidence |
| :--- | :--- | :--- | :--- |
| Public API HTTPS | Windows `WinHTTP` with strict OS CA certificate & hostname validation | **VERIFIED LIVE** | `blockchain.info` & `api.coinbase.com` TLS succeeded; unverified certs never bypassed |
| Stratum TLS Client | Windows `SChannel` (`UNISP_NAME_A`, `SCH_USE_STRONG_CRYPTO`, OS chain check) | **COMPILED / NOT LIVE-TESTED** | Compiles cleanly under MSVC `/W4`; not live-tested against a public `stratum+ssl://` endpoint |
| Non-Custodial Guardrails | Module 17 (`src/wallet.rs`) rejects private keys, WIFs, xprvs, and mnemonics | **PASS (13/13)** | Tested via `omnihash-engine wallet test --live-lookup` (`13 PASSED, 0 FAILED`) |
| Read-Only RPC Allowlist | Blocks `sendtoaddress`, `sendmany`, `dumpprivkey`, `importprivkey`, `walletcreatefundedpsbt` | **PASS** | Enforced before RPC dispatch in `src/wallet.rs` |
| Credential Redaction | Strips passwords, bearer tokens, basic-auth credentials, and file secrets from logs | **PASS** | Automated redaction test in `wallet test` (`REDACTED`) + `.gitignore` rules |
| FFI / ABI Memory Safety | Exact-size & offset-checked C structs between Rust and C++20 | **PASS** | Compile-time `static_assert`s (`src/telemetry.cpp`) & `offset_of!` (`src/ffi.rs`), 0 `/W4` warnings |
| Stratum Input Safety | Strict length & hex validation before 80-byte block header construction | **PASS** | Verified in `tests/integration_tests.rs` & unit tests (`cargo test --all`) |

---

## 2. Transport Security & TLS Verification

1. **WinHTTP Market & Blockchain Telemetry (`src/net_tls.cpp`, `src/network.rs`, `src/wallet.rs`):**
   - Uses native Windows WinHTTP APIs relying on the OS certificate store.
   - No `SECURITY_FLAG_IGNORE_UNKNOWN_CA`, `SECURITY_FLAG_IGNORE_CERT_CN_INVALID`, or self-signed bypass flags are present in production HTTPS code paths.
   - All live probes to `blockchain.info` and `api.coinbase.com` executed over verified TLS on port 443.
   - `mempool.space:443` timed out from the test network and was reported candidly as `BLOCKED / TIMEOUT` rather than faked or downgraded to plaintext HTTP.

2. **Stratum V1 & SChannel TLS (`src/stratum.rs`, `src/net_tls.cpp`):**
   - Plaintext TCP Stratum (`stratum+tcp://`) was verified against a local Stratum simulator (`--local-test`) and read-only public `mining.subscribe` handshakes (`solo.ckpool.org:3333`, `public-pool.io:21496`).
   - Live Stratum mining (`--live`) requires explicit opt-in flags and worker credentials; invoking `--live` without explicit authorization exits cleanly with `[BLOCKED]` (exit code `2`) to prevent unconfigured mainnet submission.
   - Encrypted Stratum (`stratum+ssl://`) delegates handshake and encryption to Windows `SChannel` (`UNISP_NAME_A`) with `SCH_USE_STRONG_CRYPTO` and mandatory certificate validation (no `SCH_CRED_MANUAL_CRED_VALIDATION` override). **Honest Status:** compiled cleanly into `omnihash-engine.exe` v0.3.0, **not live-tested** against a live TLS Stratum pool during this audit.

---

## 3. Non-Custodial Wallet & Payout Security (`Module 17` / `src/wallet.rs`)

- **No Key Custody / Signing:** OmniHash never requests, generates, stores, or processes private keys, seed phrases, mnemonics (BIP-39), extended private keys (`xprv`/`tprv`/`zprv`), WIF strings, or spending passwords. Attempting to pass secret-like strings into wallet inputs triggers explicit validation rejection.
- **Mining Pool Payouts Only:** Wallet configuration strictly accepts public receiving addresses (`BTC`, `XMR`, `ERG`, `LTC`, and gated `ETC`) validated via pure cryptographic checksums (`Base58Check`, `Bech32`/`Bech32m`, `Monero Block-Base58`, multi-block `Blake2b-256`, `Keccak-256` / `EIP-55`) alongside cross-network mismatch rejection.
- **RPC Read-Only Quarantine:** Local node watch-only integration (e.g., Bitcoin Core `getblockchaininfo`, `getreceivedbyaddress`, `gettransaction`) strictly allowlists read-only JSON-RPC methods and denies all wallet-mutation or fund-transfer RPC calls.
- **On-Chain Integrity:** Local simulated payouts are stamped `SimulatedLocal` and are strictly segregated from `Confirmed` on-chain payouts verified via RPC or explorer TX lookup.
- **Git & Config Hygiene:** `.gitignore` explicitly excludes `/target/`, `/build/`, `omnihash.toml`, `omnihash_wallets.toml`, `omnihash_payouts.toml`, `*.cookie`, `*.key`, `*.pem`, `*.log`, and `*.pdb` so local configs, credentials, and logs are never committed to version control.

---

## 4. Memory & ABI Safety (`C++20 <-> Rust FFI`)

- Fixed MSVC warning `C4324` (`include/omnihash_bridge.h`) cleanly by replacing implicit trailing compiler padding with explicit reserved fields (`flags`, `gpu_local_size`, `gpu_stride_k`, `reserved[5]` in `OmniHashWorkPayload`, and `_pad0`, `_pad1[6]`, `_pad_tail` in `OmniHashResult`).
- Enforced exact structure symmetry:
  - `sizeof(OmniHashWorkPayload) == 128`, `alignof == 64`
  - `sizeof(OmniHashResult) == 256`, `alignof == 64`
  - Every field offset verified identically on both sides via C++ `static_assert` and Rust `core::mem::offset_of!`.
- Fixed concurrent GPU lifecycle initialization races via `std::mutex` (`g_hw_mu`) + reference counting (`g_hw_refcount`) in `src/telemetry.cpp`, eliminating teardown races under parallel test threads (`cargo test --all`).

---

## 5. Honest Financial & Operational Disclosures

- All consumer SHA-256d throughput numbers (`~654.51 MH/s` sustained combined / `~775.61 MH/s` boost) are explicitly audited in `src/arbiter.rs` against live Bitcoin difficulty (`~1.348e14`) and electricity cost (`$0.12/kWh`), candidly disclosing expected net losses (`~-$0.14` to `-$0.18 USD/day`) rather than misrepresenting benchmark speed as passive profit.
- Unimplemented altcoin PoW kernels (`RandomX`, `Autolykos2`, `Scrypt`, `Etchash`) are blocked from earnings claims and tagged `NOT IMPLEMENTED`.
