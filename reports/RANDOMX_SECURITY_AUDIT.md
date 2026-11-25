# Monero RandomX Engine Security Audit (`v0.4.0` / `v0.4.1`)

## 1. Threat Model & Scope

This audit covers the native RandomX C/C++20 bridge (`include/randomx_engine.hpp`, `src/randomx_engine.cpp`), FFI bindings (`src/randomx/engine.rs`), Monero pool client (`src/randomx/pool.rs`), configuration validator (`src/randomx/config.rs`), and resource scheduler (`src/randomx/scheduler.rs`).

---

## 2. FFI & Memory Safety Invariants

| Hazard | Control Implemented | Verification |
| :--- | :--- | :--- |
| **ABI Layout Drift** | Versioned ABI (`OMNIHASH_RANDOMX_ABI_VERSION = 1`) checked in `omni_rx_probe_hardware` and `omni_rx_context_create`; fixed-width integer types and `#[repr(C)]` structs match header field-for-field. | `cargo test` release & debug FFI checks pass. |
| **Use-After-Free (`cache`/`dataset` outliving VMs)** | `RandomXVm` owns an `Arc<RandomXContext>` clone whose `Drop` runs *after* `omni_rx_vm_destroy` drops the raw `randomx_vm*`. Rust compiler enforces `cache`/`dataset` cannot be freed while any VM exists. | `test_randomx_multithread_safety_and_bounds` spawns 4 concurrent threads sharing one `Arc<RandomXContext>`. |
| **Data Race on `randomx_vm`** | Each worker creates its own thread-local `RandomXVm` (`!Sync`); `RandomXContext` exposes immutable cache/dataset after init with zero unsynchronized mutability. | 4-thread concurrency test + simulator worker runs. |
| **Epoch Switching Race** | Live `seed_hash` changes allocate a new immutable `Arc<RandomXContext>` and bump an `AtomicU64` epoch counter; workers drop their old VM before creating a new VM bound to the new `Arc`. | `test_local_monero_pool_simulator_end_to_end` exercises live async epoch push. |
| **Buffer Overread / Nonce Offset Out-of-Bounds** | `omni_rx_mine_batch` rejects `blob_len < 43`, `nonce_offset + 4 > blob_len`, `blob_len > 1024`, and `count == 0` before any memory read or write. | Explicitly verified in `test_randomx_multithread_safety_and_bounds`. |
| **Low-RAM Crash (`2080 MiB` OOM)** | Probes `GlobalMemoryStatusEx` (`ullAvailPhys`, `ullAvailPageFile`) before allocation and checks `randomx_alloc_dataset` for `NULL`, falling back cleanly to 256 MiB Light mode (unless `--no-fallback` is requested). | Verified clean fallback diagnostics for large pages & strict bounds checks. |

---

## 3. Protocol Parsing, Credential Isolation & Network Safety

1. **Public-Only Mining Identity (`validate_mining_credentials_safe`, `validate_public_monero_login_address`):**
   - Strictly forbids private spend keys, private view keys, 12–25 word mnemonics, 64-hex secrets, extended keys (`xprv`/`tprv`), and secret keywords (`spend_key`, `view_key`, `mnemonic`, `transfer`, `sign_transfer`) in both `--user` and `--pass`.
   - Live mainnet pool logins additionally validate Base58/Keccak-256 network prefixes matching `--env`.
2. **Adversarial JSON / Hex Pool Parsing (`src/randomx/pool.rs`):**
   - `parse_xmr_target_hex` validates even-length valid hex, restricts lengths strictly to 4, 8, or 32 bytes, and rejects zero targets (`"00000000"`) before division.
   - `parse_monero_job_line` verifies `blob.len() >= 43`, `seed_hash.len() == 32`, and rejects unsupported PoW `algo` variants (`"cn/r"`, etc.) instead of hashing invalid jobs.
   - Slicing inside `"result"` for session ID parsing avoids confusion between JSON-RPC message `"id": 1` and session `"id": "..."`.
3. **Credential Redaction & Local vs Live Separation:**
   - Pool logins printed to console pass through `config::redact_credential(...)` (`44AF****3A`).
   - Live pool sessions require explicit `--live --host H:P --user <XMR_ADDR>`; omitting them cleanly executes or requires local simulator flags without leaking traffic to external servers.
   - TLS transport uses OS-verified Windows SChannel (`omnihash_tls_connect`) when `--tls` is specified.
4. **Hardware / Thermal / RAM Guardrails:**
   - Default CPU core count limits execution to physical cores (`6`), avoiding SMT ALU starvation and 8 MiB L3 thrashing.
   - Thermal (`max_cpu_temp_c`, when OS temperature sensors are available) and RAM (`max_ram_used_pct` default `96.5%`) abort mining cleanly before system instability.

---

## 4. Known Platform Caveat

- On Windows non-elevated user sessions lacking `SeLockMemoryPrivilege` (`Lock Pages in Memory`), RandomX `2 MiB` large pages cannot be allocated and OmniHash transparently reports `LargePages=false` + `[FALLBACK NOTICE] Large pages unavailable; using 4 KiB pages` without misreporting huge-page gains.
- On consumer Windows hosts where MSR power telemetry is kernel-restricted without an elevated signed ring-0 driver, CPU power falls back to `OS_TDP_ESTIMATE` and CPU temperature displays `N/A (OS sensor restricted)` rather than inventing fake telemetry.
