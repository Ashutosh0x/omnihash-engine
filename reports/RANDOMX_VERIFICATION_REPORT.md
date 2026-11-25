# Monero RandomX Consensus & Systems Verification Report (`v0.4.1`)

## 1. Official Reference Consensus Verification (`omnihash-engine randomx verify`)

Executed directly on the compiled release binary (`target\release\omnihash-engine.exe randomx verify`):

- **Vectors Verified:** **`19 / 19` PASSED**
- **Light Mode + Portable C++ Interpreter:** `PASS`
- **Light Mode + x86_64 MASM JIT:** `PASS`
- **Soft-AES Execution Parity:** `PASS`
- **Official Commitment Vector (`RANDOMX_FLAG_V2`):** `PASS` (`133be717399046b03ae82ce8ddd9d1ee4d3ea7fca03a50dec09b6848cbb98e18`)
- **Fast Mode (`2,080 MiB` Dataset) Cross-Verification:** `PASS` (bit-identical hashes across Light vs Fast!)

Vectors tested (`test_a`, `test_b`, `test_c`, `test_d`, `test_f`, commitment):
- `"test key 000"` + `"This is a test"` -> `639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f`
- `"test key 000"` + `"Lorem ipsum dolor sit amet"` -> `300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969`
- `"test key 000"` + `"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua"` -> `c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8`
- `"test key 001"` rekey + `"sed do eiusmod..."` -> `e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc`
- `"test key 001"` + 82-byte hex header (`test_f`) -> `c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1`

---

## 2. Preserved Legacy & Multi-Algorithm Consensus (`verify` & `test-all`)

Verified bit-exact compatibility with all pre-existing `v0.3.1` workloads after integrating `v0.4.1`:
- **Bitcoin Genesis Block #0 (`SHA-256d`):** Rust, C++ Scalar, C++ `SHA-NI x2`, C++ `AVX2 8-Way`, and OpenCL `GTX 1650 Ti` all solved nonce `2083236893` -> `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f`.
- **Differential Fuzzing:** `32/32` randomized 80-byte headers matched identically across all 5 backends.
- **RFC 7693 Blake2b-256:** Matches empty vector `0e5751c0...12fe3a8` and RandomX commitment cross-check (`blake2b(input || hash)`).
- **Litecoin Block #0 (`Scrypt-1024-1-1`):** RFC 7914 test vector + CPU & OpenCL GPU Scrypt solved LTC Genesis nonce `2084524493`.
- **`test-all` Smoke & Guards:** Local BTC Stratum simulator (`conns=2, reconnects=1, accepted=1, rejected=1`), `12 GB` VRAM DAG rejection on 4 GiB GPU (`PASS`), combined `809.83 MH/s` smoke test (`PASS`).

---

## 3. Build Hygiene & Automated Test Suites

| Check | Result |
| :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** (0 diffs) |
| `cargo clippy --all-targets -- -D warnings` | **PASS** (0 warnings across Rust targets) |
| Native CMake C++20 (`omnihash_native` `/W4`) | **PASS** (0 compiler warnings on OmniHash files) |
| `cargo build --release` | **PASS** (`omnihash-engine.exe` v0.4.1 linked with `randomx.lib` & `omnihash_native.lib`) |
| `cargo test --all` (Unit Tests) | **17 / 17 PASSED** (0 failed, 0 ignored) |
| `cargo test --all` (CLI Integration Tests) | **5 / 5 PASSED** (0 failed, 0 ignored) |
