# OmniHash v0.3.0 Cryptographic & Consensus Validation Report

**Verification Command:** `.\target\release\omnihash-engine.exe verify` + `cargo test --all` + `omnihash-engine wallet test --live-lookup`

---

## 1. Exact Proof-of-Work Identification (`SHA256d W16`)

Inspecting `src/sha256_scalar.hpp`, `src/cpu_engine.cpp`, `src/gpu_opencl.cpp`, `src/stratum.rs`, and `src/ffi.rs` confirms **OmniHash executes genuine consensus Bitcoin Double-SHA-256 (`SHA256d`)**, **not** a synthetic dummy hash loop:

1. **Input Format:** Standard 80-byte Bitcoin block header (`version || prevhash || merkle_root || ntime || nbits || nonce`).
2. **Precomputation (Midstate):** Chunk 1 (bytes `0..63`) is compressed once into `midstate[0..7]` on host (`ffi.rs` / `stratum.rs`).
3. **Pass 1 (Chunk 2):** Each work item compresses bytes `64..79`: `tail12_words[0..2]` + byte-swapped nonce `bswap32(nonce)` + FIPS 180-4 terminator `0x80000000` + zeros + 640-bit length `0x00000280`.
4. **Pass 2:** Hashes the 32-byte Pass-1 digest `s1[0..7]` + `0x80000000` + zeros + 256-bit length `0x00000100` from standard SHA-256 IV `0x6a09e667..0x5be0cd19`.
5. **Diff/Target Check Inside Hardware Kernels:** Both CPU (`sha256d_batch_shani_x2`, `avx2`, `scalar`) and OpenCL GPU (`sha256d_w16`) reverse digest endianness into Bitcoin's 256-bit little-endian integer interpretation and compare word-by-word against `target_be[0..7]`.
   - In OpenCL `sha256d_w16`, Pass-2 compression stops at **Round 60** on `h_out + H_IV[7]` (`f7` check against `target_be[0]`) unless `OMNI_WORK_WRITE_LAST_HASH` (verification mode) is set, eliminating `~30%` of Pass-2 ALU work on non-winning hashes without losing a single valid share.
   - `sha256d_w16` refers to the 16-word (`W[16]` circular sliding register array) optimization, not a non-standard SHA variant.

---

## 2. Five-Backend Differential Verification Matrix

Every backend was verified bit-for-bit against pure Rust reference SHA-256d across:

| Test Vector / Suite | Rust Ref | C++20 Scalar | CPU AVX2 (8-Way) | CPU SHA-NI x2 | OpenCL GPU (`W16`) | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Bitcoin Genesis Block #0 (`nonce = 2083236893`) | Match `000000000019d668...` | Exact Match | Exact Match | Exact Match | Exact Match | **PASS** |
| Low-Nonce Target Capture + `u32::MAX` Boundary Wraparound | Match | Exact Match | Exact Match | Exact Match | Exact Match | **PASS** |
| 32 Randomized 80-Byte Block Headers | Match | Exact Match | Exact Match | Exact Match | Exact Match | **PASS** |
| OpenCL Kernel Geometry Matrix (`WG = 64, 128, 256` x `K = 1, 2, 4`) | Match | Exact Match | Exact Match | Exact Match | Exact Match (all 9 combos) | **PASS** |
| Pass-2 Round-60 Early-Out Target Match (Synthetic Low Difficulty) | Match | Match | Match | Match | Captures exact `found_nonce` | **PASS** |
| RFC 7693 `Blake2b-256` (`""` empty & `"abc"` vectors) | Ref Match | Exact Match | — | — | Exact Match | **PASS** |

---

## 3. Unit, Integration & Wallet Cryptography Tests

- **`cargo test --all` (post-v0.3.0 final edits):**
  - `8/8` unit tests passed (`0` skipped).
  - `4/4` integration tests passed (`0` skipped) — concurrent CPU & GPU OpenCL execution race condition (`g_hw_mu` + `g_hw_refcount`) permanently resolved.
- **Module 17 Address & TX Crypto (`omnihash-engine wallet test --live-lookup`):**
  - **`13/13` PASSED (`0` FAILED)**: pure implementations of `Keccak-256`, `Blake2b-256`, `Base58Check`, `Bech32`/`Bech32m`, `EIP-55`, `Monero Block-Base58`, cross-network mismatch rejection (`BTC` vs `LTC` vs `ERG` vs `XMR` vs `ETC`), secret/WIF/xprv rejection, RPC allowlist, HTTP 401 failure, credential redaction, and live Hal Finney block #170 TX lookup (`977,356` confirmations).
