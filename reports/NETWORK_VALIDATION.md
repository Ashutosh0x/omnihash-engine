# OmniHash-Engine Network & Protocol Validation (`v0.3.0`)

This report strictly segregates verified local simulation results, live public API/socket probes, network timeouts/blocks, and compiled-only transport paths. No offline simulation is presented as a live mainnet payout or pool acceptance.

---

## 1. Classification Matrix

| Target / Subsystem | Classification | Outcome | Measured Evidence |
| :--- | :--- | :--- | :--- |
| `omnihash-engine stratum --local-test` | **LOCAL TEST** | **PASS** | Local loopback Stratum V1 server: `mining.subscribe`, `mining.authorize`, `mining.notify`, `mining.set_difficulty`, merkle assembly, share validation & acceptance verified |
| `blockchain.info` (`/q/getblockcount`, `/q/getdifficulty`, `/q/hashrate`) | **LIVE NETWORK** | **PASS** | HTTPS WinHTTP TLS: `Height=977523`, `Diff=1.348e14`, `Hashrate=931.60 EH/s` |
| `api.coinbase.com` (`/v2/prices/BTC-USD/spot`) | **LIVE NETWORK** | **PASS** | HTTPS WinHTTP TLS: Live BTC spot observed at `$58,280.10–$58,348.64 USD` |
| `blockchain.info/rawtx/...` (Module 17 Hal Finney TX) | **LIVE NETWORK** | **PASS** | TX `f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16`: `Confirmed=true`, `Confirmations=977356`, `Block=Some(170)` |
| `solo.ckpool.org:3333` (`mining.subscribe` read-only) | **LIVE NETWORK** | **PASS** | TCP Stratum V1 subscribe handshake reply received (no auth, no mining) |
| `public-pool.io:21496` (`mining.subscribe` read-only) | **LIVE NETWORK** | **PASS** | TCP Stratum V1 subscribe handshake reply received (no auth, no mining) |
| `mempool.space:443` (`/api/blocks/tip/height`) | **BLOCKED / TIMEOUT** | **TIMEOUT** | WinHTTP HTTPS probe timed out cleanly and reported `BLOCKED / TIMEOUT` |
| `omnihash-engine stratum --live` (default unconfigured) | **BLOCKED (SAFETY)** | **EXIT 2 (`[BLOCKED]`)** | Refuses unconfigured live mainnet submission unless explicit worker credentials & pool flags are supplied |
| Bitcoin Core Watch-Only Local RPC + 401 Auth Failure | **LOCAL TEST** | **PASS** | `omnihash-engine wallet test --live-lookup`: `13 PASSED, 0 FAILED` (verifies read-only allowlist & HTTP 401 error propagation) |
| Stratum over SChannel TLS (`stratum+ssl://`) | **COMPILED / NOT LIVE-TESTED** | **COMPILED** | Implemented in `src/net_tls.cpp` (`UNISP_NAME_A`, `SCH_USE_STRONG_CRYPTO`), linked & compiled cleanly; no live TLS Stratum session executed |

---

## 2. Stratum V1 Block Header & Difficulty Validation (`src/stratum.rs`)

- **Block Header Assembly:** `assemble_block_header` builds standard 80-byte little-endian Bitcoin block headers from `mining.notify` fields:
  - Bytes `[0..4]`: little-endian `version`
  - Bytes `[4..36]`: 32-bit word-swapped `prevhash` (`swap_words_32`)
  - Bytes `[36..68]`: `sha256d(coinb1 + extranonce1 + extranonce2 + coinb2)` folded iteratively with all `merkle_branches`
  - Bytes `[68..72]`: little-endian `ntime`
  - Bytes `[72..76]`: little-endian `nbits`
  - Bytes `[76..80]`: nonce iterated across CPU/GPU workers (wire format submitted as big-endian hex `nonce_be_hex` via `mining.submit`).
- **Midstate Reuse:** Precomputes the first 64-byte SHA-256 block compression (`midstate[8]`) once per job/extranonce2 change on host CPU and streams `(midstate, tail12_words, target_be)` into CPU AVX2/SHA-NI and OpenCL kernels.

---

## 3. Live Network Economic Reality (`omnihash-engine arbiter`)

Using live `blockchain.info` + `api.coinbase.com` data fetched at `~654–775 MH/s` (actual GTX 1650 Ti + Ryzen 5 4600H throughput):
- Network difficulty `~1.348e14` (`~931.60 EH/s` implied) renders consumer SHA-256d mining mathematically negative on net electricity:
  - Measured at `$0.12/kWh`: **`$-0.139843 USD/day`** net loss.
  - Measured at `$0.00/kWh`: **`$+0.000015 USD/day`** theoretical gross revenue (unreachable below pool minimum payout thresholds of `0.0005–0.005 BTC`).
- Module 17 payout tracking maintains a strict state separation between `SimulatedLocal` (local test shares) and `Confirmed` (on-chain RPC/explorer lookup with block height and confirmation count).
