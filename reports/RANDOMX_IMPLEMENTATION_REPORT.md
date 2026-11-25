# Monero RandomX Implementation Report (`v0.4.0` / `v0.4.1`)

## 1. Architecture Summary & Design Decision

To achieve 100% consensus bit-exactness with Monero (`rx/0`) without introducing consensus divergence bugs, **OmniHash-Engine** integrates the official upstream reference engine [`tevador/RandomX`](https://github.com/tevador/RandomX) (pinned commit `6fe0e390acc28a50bfe7f59603c2a6effae4a7cd`, BSD-3-Clause) under `third_party/randomx/` behind an ABI-versioned C++20/C wrapper (`include/randomx_engine.hpp` + `src/randomx_engine.cpp`) and RAII-enforced Rust modules (`src/randomx/`).

Existing Bitcoin (`SHA-256d`), Blake2b-256, Litecoin (`Scrypt-1024-1-1`), and synthetic `2 MiB` L3 Scratchpad benchmark code paths remain untouched and isolated cleanly from Monero consensus mining.

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         CLI & Scheduler Layer (Rust)                    │
│  src/main.rs ──► src/randomx/{mod,config,scheduler,telemetry,miner,pool} │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ ABI v1 (OMNIHASH_RANDOMX_ABI_VERSION = 1)
┌───────────────────────────────▼─────────────────────────────────────────┐
│                Isolated Native Bridge (C++20 / MSVC /W4)                │
│     include/randomx_engine.hpp  +  src/randomx_engine.cpp               │
│  • Hardware/CPU/AES-NI/SSSE3/AVX2/JIT/NUMA/LargePage probing             │
│  • RAII-managed OmniRxContext (cache + parallel dataset init)            │
│  • Thread-local OmniRxVm + pipelined first/next/last nonce scanning      │
│  • Graceful fallback: LargePages -> 4KiB; Fast (2080MiB) -> Light (256MiB)│
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ Static linkage (randomx.lib)
┌───────────────────────────────▼─────────────────────────────────────────┐
│           Vendored Consensus Core (third_party/randomx, BSD-3)          │
│  • Argon2d (SSSE3/AVX2) 256 MiB cache  • SuperscalarHash Dataset (2080M)│
│  • x86_64 MASM JIT (`jit_compiler_x86_static.asm`) + Portable Interpreter│
│  • Hardware AES-NI + Soft-AES fallback + Consensus IEEE-754 FPU rounding │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Implemented Features & Modules

### Native Layer (`include/randomx_engine.hpp`, `src/randomx_engine.cpp`)
- **Capability & Memory Probing (`omni_rx_probe_hardware`):**
  - Detects `AES-NI`, `SSSE3`, `AVX2` via CPUID, `randomx_get_flags()` JIT/Hard-AES/Argon2 flags, NUMA node count (`GetNumaHighestNodeNumber`), physical/logical topology, and real free physical + commit memory (`GlobalMemoryStatusEx`).
  - Probes Windows `SeLockMemoryPrivilege` via `OpenProcessToken` + `LookupPrivilegeValueA(SE_LOCK_MEMORY_NAME)` + `AdjustTokenPrivileges` and runs a 2 MiB `VirtualAlloc(..., MEM_LARGE_PAGES)` smoke probe rather than assuming privilege availability.
- **Epoch Context & Memory Modes (`omni_rx_context_create`, `omni_rx_context_rekey`):**
  - **Light Mode:** `256 MiB` Argon2 cache (`OMNI_RX_MEM_LIGHT`).
  - **Fast Mode:** `256 MiB` cache + multithreaded `2,080 MiB` (`2,181,038,080 B`, `34,078,720` items) dataset (`OMNI_RX_MEM_FAST`), initialized in parallel across physical cores (`init_dataset_parallel`).
  - **Safe Degradation:** When `allow_fallback` is true, large-page failure falls back cleanly to 4 KiB pages, insufficient RAM for Fast mode falls back cleanly to Light mode with explicit diagnostic reasons (`fallback_reason`), and OS-blocked JIT falls back cleanly to Interpreter.
- **Mining Pipeline (`omni_rx_mine_batch`):**
  - Validates `blob_len >= 43`, `nonce_offset + 4 <= blob_len`, `count > 0`, and non-null VM handle.
  - Injects 32-bit little-endian nonce at offset `39` (`nonce_offset`), executes `randomx_calculate_hash_first` -> `randomx_calculate_hash_next` -> `randomx_calculate_hash_last`, checks top 64 bits `u64::from_le_bytes(hash[24..32]) < target64`, and polls atomic stop signal between batches.

### Rust Subsystem (`src/randomx/`)
- **`engine.rs`:** `Arc<RandomXContext>` lifetime ownership inside `RandomXVm` (`Send`, `!Sync`) enforcing memory safety by construction: backing cache/dataset outlives every thread-local VM.
- **`scheduler.rs`:** Resolves `threads == 0` to `physical_cores` (`6` on Ryzen 5 4600H) and pins workers physical-first via `omnihash_pin_current_thread` so cores `0..5` never collide on SMT siblings or thrash the shared 8 MiB L3 cache unless SMT is explicitly requested.
- **`telemetry.rs` & `miner.rs`:** Barrier-synchronized multi-run benchmarking, statistical spread (`mean`, `median`, `stddev`, `min`, `max`), per-thread attribution, CSV export, thermal/RAM guardrails (`max_cpu_temp_c`, `max_ram_used_pct`), external stop state (`omnihash_xmr_runtime.state`), and zero-fabrication profitability math.
- **`pool.rs`:** CryptoNote / Monero JSON-RPC 2.0 Stratum (`login`, `job`, `submit`, `keepalived`), 4/8/32-byte little-endian target parser (`parse_xmr_target_hex`), `algo` gating (`rx/0` / `randomx`), TLS SChannel transport + exponential backoff reconnect, live `seed_hash` epoch switching, and isolated localhost simulator (`--local-test`).

---

## 3. Build Integration & Third-Party Licensing

- `CMakeLists.txt` mounts `third_party/randomx` with `EXCLUDE_FROM_ALL`, enables MSVC ASM_MASM for `jit_compiler_x86_static.asm`, silences two harmless upstream C4804/C4067 MSVC warnings strictly inside target `randomx`, and keeps `omnihash_native` (including `src/randomx_engine.cpp`) strictly at `/W4` with zero warnings.
- `build.rs` statically links `randomx.lib` alongside `omnihash_native.lib` and `advapi32` on Windows, keeping `Cargo.toml` at **zero external Rust crate dependencies**.
- Full BSD-3-Clause attribution is recorded in [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
