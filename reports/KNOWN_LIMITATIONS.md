# OmniHash-Engine Known Limitations & Hardware Constraints (`v0.3.0`)

**Measured System:** AMD Ryzen 5 4600H (6C/12T) + NVIDIA GeForce GTX 1650 Ti Mobile (4 GiB GDDR6 VRAM) + 15.36 GiB RAM (Windows 11)

---

## 1. Cryptographic Algorithm Coverage

| Network / Coin | PoW Algorithm | Implementation Status | Hardware Feasibility on GTX 1650 Ti (4 GB) + 4600H |
| :--- | :--- | :--- | :--- |
| **Bitcoin (BTC)** | `SHA-256d` | **IMPLEMENTED & VERIFIED** (`Scalar`, `AVX2`, `SHA-NI x2`, `OpenCL`) | Functional (`543–749 MH/s` GPU, `108–145 MH/s` CPU), economically uncompetitive vs SHA-256 ASICs |
| **Blake2b-256** | `RFC 7693 Blake2b` | **IMPLEMENTED & VERIFIED** (`CPU Scalar`, `OpenCL`) | Cryptographic primitive verified; not a standalone coin Stratum pipeline |
| **Monero (XMR)** | `RandomX` | **NOT IMPLEMENTED** | CPU-feasible (~1.3–1.4 kH/s on 4600H in external miners; OmniHash includes only a synthetic 2 MiB L3 scratchpad test, blocked from XMR claims) |
| **Ergo (ERG)** | `Autolykos2` | **NOT IMPLEMENTED** | **Blocked in 2026:** Current mainnet DAG size (`~4.1–4.4 GB`) exceeds GTX 1650 Ti 4 GiB usable VRAM under Windows |
| **Ethereum Classic (ETC)** | `Etchash` | **NOT IMPLEMENTED / GATED** | **Blocked in 2026:** Current Etchash DAG (`~4.2 GB`) exceeds GTX 1650 Ti 4 GiB VRAM |
| **Ravencoin (RVN)** | `KawPow` | **NOT IMPLEMENTED** | **Blocked on 4 GB Windows:** Late-2026 KawPow DAG (`>5 GB` in current mainnet epochs) exceeds 4 GiB VRAM |
| **Litecoin (LTC)** | `Scrypt` | **IMPLEMENTED & VERIFIED (`CPU` & `OpenCL`)** | Consensus `RFC 7914` & Block #0 verified (`~16.2 kH/s` GPU + `~13.8 kH/s` CPU); non-competitive vs Scrypt ASICs (`MH/s`–`GH/s`) |

> **Important Note on `arbiter.rs` Static DAG Display:** The static VRAM capacity table in `src/arbiter.rs` displays older reference sizes (`Autolykos2 ~2.7 GB`, `Etchash ~3.85 GB`, `KawPow ~4.05 GB`). Those sizes correspond to earlier chain epochs; as of November 2026, mainnet DAG growth has pushed Etchash, KawPow, and Autolykos2 past safe 4 GiB Windows DWM allocation thresholds (~3.7–3.8 GiB usable on a 4 GiB card). Updating DAG size lookups dynamically from live block height is recommended for future versions.

---

## 2. Hardware, Driver & Laptop Power Constraints

1. **VBIOS-Locked Mobile GPU EC Thermal/Power Clamp (`50 W -> 28.5 W`):**
   - The notebook Embedded Controller (EC) allows the GTX 1650 Ti to boost to `~49 W` (`1740–1860 MHz`) when cool, achieving `~710–750 MH/s` GPU (`~775–818 MH/s` combined).
   - Once sustained thermal thresholds or combined CPU+GPU package power rules trigger, the EC enforces a hardware power clamp at **`~28.5 W`** (`~1320 MHz` solo GPU or sustained `~69–71 °C`), yielding **`~543.5 MH/s`** GPU-only and **`~654.5 MH/s`** combined without software thermal throttling errors.
   - OmniHash does not bypass VBIOS/EC driver protections or apply unsafe voltage/clock overrides.
2. **CPU Power Telemetry Provenance (`OS_TDP_ESTIMATE` vs Hardware Sensors):**
   - GPU board power is measured directly via **`NVML_SENSOR`** (`nvmlDeviceGetPowerUsage`).
   - On Windows without an external signed kernel ring-0 driver (`WinRing0` / AMD SMU MSR access), unprivileged user-space processes cannot read AMD Ryzen package RAPL energy counters directly. CPU power is therefore labeled **`OS_TDP_ESTIMATE`** based on core utilization and 4600H TDP curves — it is **not** direct MSR sensor telemetry and combined `CPU + GPU` watts exclude PSU losses, VRMs, display, and motherboard draw (wall power is higher).
3. **CUDA Toolkit (`nvcc`) Not Installed in Build Environment:**
   - Native CUDA kernel source exists (`src/gpu_engine.cu`), compiled conditionally by `CMakeLists.txt`. Because `nvcc` / CUDA Toolkit is not installed on this Windows host, runtime GPU execution uses the optimized **OpenCL (`W16`)** path (`32-bit` NVIDIA Turing LOP3/register kernel), which runs natively on GTX 1650 Ti without requiring the CUDA SDK.
4. **SChannel Stratum TLS Runtime Verification:**
   - The Windows SChannel TLS Stratum wrapper (`src/net_tls.cpp`) is compiled and linked with zero warnings, but live handshake tests were run over **WinHTTP TLS** (`blockchain.info`, `api.coinbase.com`) and **plaintext TCP Stratum** (`local-test` simulator and read-only public `mining.subscribe` probes). Live `stratum+ssl://` pool handshake testing remains unverified at runtime.
5. **CPU Oversubscription Under Concurrent GPU Mining:**
   - Running **10 CPU worker threads** alongside OpenCL GPU dispatch causes host OpenCL command-queue starvation on a 6-core/12-thread laptop (`524.03 MH/s` combined vs `608–655 MH/s` with `4–6` CPU threads). Leave at least 2–6 logical threads available for OS + NVIDIA OpenCL host driver submission, or use `4–6` threads (`BALANCED`/`PERFORMANCE`) or `0` threads (`EFFICIENCY`).
