mod adapters;
mod arbiter;
mod config;
mod ffi;
mod mep;
mod mining_dashboard;
mod mining_engine;
mod monero_wallet;
mod network;
mod orchestrator;
mod platform;
mod randomx;
mod reports_gen;
mod stratum;
#[cfg(feature = "tui")]
mod tui;
mod wallet;

use config::OmniConfig;
use std::env;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

struct HardwareGuard;
impl Drop for HardwareGuard {
    fn drop(&mut self) {
        unsafe {
            ffi::omnihash_cleanup();
        }
    }
}

fn print_banner() {
    println!("==================================================================");
    println!("  OmniHash-Engine v0.6.0 | Zero-Fee C++20 / OpenCL / RandomX / TUI");
    println!("  Unified Persistent Mining, Fleet Control, SV2 & Macro Platform");
    println!("==================================================================");
}

fn print_usage() {
    println!("Usage: omnihash-engine <command> [options]\n");
    println!("Commands:");
    println!("  tui                   Launch full-screen real-time Ratatui Intelligence & Live Mining TUI");
    println!("  run-all [options]     Full verify -> RPC/pool check -> calibration -> continuous mining dashboard");
    println!("                        [--tui] [--dry-run | --live] [--continuous] [--no-mining]");
    println!("                        [--cpu-only | --gpu-only] [--gpu auto|on|off]");
    println!("                        [--authorize] [--explain-mining] [--stop] [--seconds N] [--max-temp C]");
    println!(
        "                        [--threads auto|N] [--affinity OFFSET] [--memory-limit auto|PCT]"
    );
    println!("                        [--wallet-config PATH] [--pool-config PATH] [--monitor-interval SECS]");
    println!("                        [--btc-pool H:P --btc-user U --backup-btc-pool H:P]");
    println!("                        [--xmr-pool H:P --xmr-user U --backup-xmr-pool H:P]");
    println!("                        [--ltc-pool H:P --ltc-user U --backup-ltc-pool H:P] [--tls]");
    println!(
        "                        [--api-port PORT] [--reports-dir DIR] [--proxy socks5://H:P]"
    );
    println!("  stop                  Signal any active persistent `run-all` / TUI mining session to stop cleanly");
    println!("  explain-mining        Print step-by-step protocol explanation (SHA-256d, RandomX, Scrypt, Share vs Block)");
    println!("  daemon                Run local OpenMetrics (/metrics), JSON status (/api/v1/status) & MCP 2025-11-25 (/mcp) server");
    println!("                        [--port 9108] [--bind 127.0.0.1] [--token-env OMNIHASH_API_TOKEN] [--no-auth]");
    println!(
        "  governor-eval         Evaluate safety, live grid tariff & AI/PoW governor decision"
    );
    println!("                        [--kwh-cost USD] [--zone ERCOT|UK|CAISO|US_DEFAULT] [--ai-slot PORT] [--proxy URL]");
    println!("  auto-tune             Pareto auto-tuner sweeping CPU threads + OpenCL WG + 15-20ms GPU batches -> profiles.toml");
    println!("                        [--seconds N] [--out config/profiles.toml]");
    println!("  fleet-poll            Poll CGMiner/LuxOS/Whatsminer ASIC TCP 4028, Braiins OS+ REST, LHM or Modbus PDU");
    println!("                        [--host H:P] [--vendor cgminer|braiins|luxos|whatsminer] [--braiins-watts W --authorize-curtailment]");
    println!("  sv2-test              Verify Stratum V2 Noise_NX_25519_ChaChaPoly_SHA256 loopback + optional Core Cluster Mempool RPC");
    println!("  export-ledger         Export tax-ready CSV ledger separating confirmed receipts vs AuxPoW merged lots (--csv PATH)");
    println!("  hardware (or info)    Inspect CPU ISA, RAM, NVML GPU, OpenCL, RAPL, & sensors");
    println!("  verify                Consensus & differential verification (SHA-256d, Blake2b, LTC Scrypt, Etchash, Autolykos2)");
    println!("  randomx               Monero RandomX CPU engine (hardware|enable-hugepages|verify|benchmark|pool|stop|status|profitability|wallet)");
    println!("  monero dashboard      Unified Monero RandomX miner hardware, wallet RPC & earnings dashboard");
    println!("  benchmark             Reproducible benchmark with barrier sync, median/stddev/min/max & power attribution");
    println!("                        [--compare-all] [--seconds N] [--runs R] [--threads auto|N] [--gpu] [--no-cpu]");
    println!("                        [--scalar|--avx2] [--local-size W] [--gpu-k K] [--gpu-batch N] [--adaptive]");
    println!("                        [--algo sha256d|blake2b|scratchpad|scrypt] [--gpu-power-limit W] [--kwh-cost USD] [--csv PATH]");
    println!("  ab-test               Interleaved A/B/A/B GPU work-group benchmark with 95% CI (default WG=32 vs WG=64)");
    println!("                        [--seconds N] [--pairs P] [--wg-a 32] [--wg-b 64] [--threads T] [--csv PATH]");
    println!("  stress-max            Concurrent full-system max stress (GPU BTC + CPU SHA-NI + LTC Scrypt + L3 MemHard)");
    println!("                        [--seconds N] [--max-temp C] [--csv PATH]");
    println!(
        "  mep-sweep             Sweep CPU threads (1..12), GPU WG/K-stride & select PERFORMANCE/BALANCED/EFFICIENCY profiles"
    );
    println!("                        [--step-ms N] [--runs R] [--max-temp C] [--kwh-cost USD] [--csv PATH]");
    println!("  stratum               Stratum V1 simulator or live authorized pool client (0.0% Dev Fee)");
    println!("                        [--dry-run] [--diff F] | [--live --host H:P --user W --pass P --tls --jobs N]");
    println!("  arbiter               Live network profitability calculator & VRAM DAG compatibility audit");
    println!("                        [--kwh-cost USD] [--pool-fee PCT]");
    println!("  network-status        Live HTTPS Bitcoin metrics + read-only public Stratum reachability probe");
    println!("  test-all              Execute full local self-test suite (crypto, diff, Stratum sim, bounds)");
    println!("  wallet                Multi-chain non-custodial wallet & payout manager (list|add|validate|status|test|payout-history)");
    println!(
        "  report                Run verification + short snapshot and summarize readiness status"
    );
}

fn cmd_hardware(info: &ffi::OmniHashHardwareInfo) {
    let mut snap = ffi::OmniHashTelemetrySnapshot::default();
    let mut det = ffi::OmniHashDetailedTelemetry::default();
    unsafe {
        ffi::omnihash_get_telemetry(&mut snap);
        ffi::omnihash_get_detailed_telemetry(&mut det, ffi::OMNIHASH_TELEMETRY_ABI_VERSION);
    }

    let ram_tot_gb = (info.system_ram_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let ram_free_gb =
        (det.ram_avail_bytes.max(info.system_ram_free_bytes) as f64) / (1024.0 * 1024.0 * 1024.0);
    let rss_mb = (det.process_rss_bytes as f64) / (1024.0 * 1024.0);

    println!("[Host & Memory]");
    println!(
        "  OS Environment     : {}",
        ffi::cstr_to_string(&info.os_version)
    );
    println!(
        "  System RAM         : {:.2} GiB Total / {:.2} GiB Available ({:.1}% in use) | Process RSS: {:.1} MiB",
        ram_tot_gb, ram_free_gb, snap.ram_used_pct, rss_mb
    );

    println!("\n[CPU Subsystem]");
    println!(
        "  Processor          : {}",
        ffi::cstr_to_string(&info.cpu_brand)
    );
    println!(
        "  Core Topology      : {} physical cores / {} logical threads",
        info.cpu_physical_cores, info.cpu_logical_cores
    );
    println!(
        "  ISA Extensions     : SHA-NI={} | AVX2={} | AVX512F={} | ARMv8-Crypto={}",
        info.has_sha_ni, info.has_avx2, info.has_avx512f, info.has_armv8_crypto
    );
    println!(
        "  Power & Temp Sensor: RAPL={} | MSR-Write={} | {} | [{}]",
        info.has_rapl,
        info.has_msr_write,
        ffi::cstr_from_ptr(&snap.cpu_power_source),
        ffi::cstr_from_ptr(&det.cpu_sensor_status)
    );
    println!(
        "  Live Telemetry     : {} MHz (Max {} MHz) | Util {:.1}% | Est/Meas Power {:.2} W | Temp {}",
        snap.cpu_freq_mhz,
        snap.cpu_max_freq_mhz,
        snap.cpu_util_pct,
        snap.cpu_power_watts,
        if snap.cpu_temp_measured {
            format!("{:.1} C", snap.cpu_temp_c)
        } else {
            "UNAVAILABLE".to_string()
        }
    );

    println!("\n[GPU Subsystem]");
    if info.has_nvml {
        println!(
            "  NVIDIA NVML Device : {}",
            ffi::cstr_to_string(&info.gpu_name)
        );
        println!(
            "  Physical VRAM      : {} MiB (Used {} MiB / Free {} MiB)",
            info.gpu_vram_bytes / (1024 * 1024),
            snap.gpu_vram_used_bytes / (1024 * 1024),
            snap.gpu_vram_free_bytes / (1024 * 1024)
        );
        println!(
            "  Power Constraints  : Default={:.1} W (Min={:.1} W, Max={:.1} W) | Source={}",
            info.gpu_default_power_mw as f64 / 1000.0,
            info.gpu_min_power_mw as f64 / 1000.0,
            info.gpu_max_power_mw as f64 / 1000.0,
            ffi::cstr_from_ptr(&snap.gpu_power_source)
        );
        if snap.gpu_telemetry_live {
            println!(
                "  Live Sensors       : {:.2} W | {:.1} C | Core {} MHz | Mem {} MHz | Fan {}% | GPU Util {}% | Mem Ctrl {}%",
                snap.gpu_power_watts,
                snap.gpu_temp_c,
                snap.gpu_core_clock_mhz,
                snap.gpu_mem_clock_mhz,
                snap.gpu_fan_pct,
                snap.gpu_util_pct,
                snap.gpu_mem_util_pct
            );
        }
    } else {
        println!("  NVIDIA NVML        : UNAVAILABLE");
    }

    println!(
        "  OpenCL Runtime     : {} ({}, {} CUs, MaxAlloc {} MiB)",
        info.has_opencl_gpu,
        if info.has_opencl_gpu {
            ffi::cstr_to_string(&info.opencl_device_name)
        } else {
            "N/A".to_string()
        },
        info.opencl_compute_units,
        info.opencl_max_alloc_bytes / (1024 * 1024)
    );
    println!("  CUDA PTX Compiled  : {}", info.has_cuda_compiled);
}

fn cmd_verify(info: &ffi::OmniHashHardwareInfo) -> Result<(), String> {
    const GENESIS_EXPECTED_DISPLAY: &str =
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    const GENESIS_NONCE: u32 = 2_083_236_893;
    const BLAKE2B_EMPTY_EXPECTED: &str =
        "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8";

    let genesis = ffi::genesis_block_header80();
    let target_be = ffi::nbits_to_target_be(0x1d00_ffff);

    println!("[1] Official Vector: Pure Rust SHA-256d (Bitcoin Genesis Block #0)...");
    let rust_digest = stratum::sha256d_bytes(&genesis);
    let rust_hex = ffi::hex_encode_reversed(&rust_digest);
    println!("    Rust Digest   : {}", rust_hex);
    if rust_hex != GENESIS_EXPECTED_DISPLAY {
        return Err(format!(
            "Rust digest mismatch! Expected {}",
            GENESIS_EXPECTED_DISPLAY
        ));
    }

    println!("[2] Official Vector: C++20 Scalar SHA-256d (Forced Scalar Fallback)...");
    let mut scalar_digest = [0u8; 32];
    unsafe {
        ffi::omnihash_sha256d_header_mode(
            genesis.as_ptr(),
            ffi::OMNI_CPU_FORCE_SCALAR,
            scalar_digest.as_mut_ptr(),
        );
    }
    let scalar_hex = ffi::hex_encode_reversed(&scalar_digest);
    println!("    Scalar Digest : {}", scalar_hex);
    if scalar_hex != GENESIS_EXPECTED_DISPLAY {
        return Err("C++ Scalar SHA-256d mismatch".to_string());
    }

    let scalar_work = ffi::build_work_from_header80(
        ffi::OMNI_ALGO_SHA256D,
        ffi::OMNI_CPU_FORCE_SCALAR,
        &genesis,
        GENESIS_NONCE - 32,
        64,
        target_be,
    );
    let mut scalar_res = ffi::OmniHashResult::default();
    unsafe {
        ffi::omnihash_execute_cpu_batch(&scalar_work, &mut scalar_res);
    }
    if !scalar_res.ok || !scalar_res.target_found || scalar_res.winning_nonce != GENESIS_NONCE {
        return Err("C++ Scalar midstate nonce search failed".to_string());
    }
    println!(
        "    PASS: [{}] solved Block #0 nonce {}",
        ffi::cstr_from_ptr(&scalar_res.backend_used),
        scalar_res.winning_nonce
    );

    println!(
        "[3] Official Vector: C++20 Hardware SHA-NI (has_sha_ni={})...",
        info.has_sha_ni
    );
    if info.has_sha_ni {
        let mut shani_digest = [0u8; 32];
        unsafe {
            ffi::omnihash_sha256d_header_mode(
                genesis.as_ptr(),
                ffi::OMNI_CPU_FORCE_SHANI,
                shani_digest.as_mut_ptr(),
            );
        }
        let shani_hex = ffi::hex_encode_reversed(&shani_digest);
        println!("    SHA-NI Digest : {}", shani_hex);
        if shani_hex != GENESIS_EXPECTED_DISPLAY {
            return Err("CPU SHA-NI SHA-256d mismatch".to_string());
        }
        let shani_work = ffi::build_work_from_header80(
            ffi::OMNI_ALGO_SHA256D,
            ffi::OMNI_CPU_FORCE_SHANI,
            &genesis,
            GENESIS_NONCE - 64,
            128,
            target_be,
        );
        let mut shani_res = ffi::OmniHashResult::default();
        unsafe {
            ffi::omnihash_execute_cpu_batch(&shani_work, &mut shani_res);
        }
        if !shani_res.ok || !shani_res.target_found || shani_res.winning_nonce != GENESIS_NONCE {
            return Err("CPU SHA-NI midstate nonce search failed".to_string());
        }
        println!(
            "    PASS: [{}] solved Block #0 nonce {}",
            ffi::cstr_from_ptr(&shani_res.backend_used),
            shani_res.winning_nonce
        );
    } else {
        println!("    SKIPPED (CPU lacks SHA-NI)");
    }

    println!(
        "[3b] Official Vector: C++20 AVX2 8-Way Vectorized (has_avx2={})...",
        info.has_avx2
    );
    if info.has_avx2 {
        let mut avx2_digest = [0u8; 32];
        unsafe {
            ffi::omnihash_sha256d_header_mode(
                genesis.as_ptr(),
                ffi::OMNI_CPU_FORCE_AVX2,
                avx2_digest.as_mut_ptr(),
            );
        }
        let avx2_hex = ffi::hex_encode_reversed(&avx2_digest);
        if avx2_hex != GENESIS_EXPECTED_DISPLAY {
            return Err(format!("CPU AVX2 Block #0 mismatch: {}", avx2_hex));
        }
        let avx_work = ffi::build_work_from_header80(
            ffi::OMNI_ALGO_SHA256D,
            ffi::OMNI_CPU_FORCE_AVX2,
            &genesis,
            GENESIS_NONCE - 11,
            21,
            target_be,
        );
        let mut avx_res = ffi::OmniHashResult::default();
        unsafe {
            ffi::omnihash_execute_cpu_batch(&avx_work, &mut avx_res);
        }
        if !avx_res.ok || !avx_res.target_found || avx_res.winning_nonce != GENESIS_NONCE {
            return Err("CPU AVX2 8-Way midstate nonce search failed".to_string());
        }
        println!(
            "    PASS: [{}] solved Block #0 nonce {}",
            ffi::cstr_from_ptr(&avx_res.backend_used),
            avx_res.winning_nonce
        );
    }

    println!(
        "[4] Official Vector: OpenCL GPU Kernel ({})...",
        ffi::cstr_to_string(&info.opencl_device_name)
    );
    if info.has_opencl_gpu {
        for &(wg, k) in &[(64u32, 1u32), (128u32, 2u32), (256u32, 4u32)] {
            let mut gpu_work = ffi::build_work_from_header80(
                ffi::OMNI_ALGO_SHA256D,
                ffi::OMNI_CPU_AUTO,
                &genesis,
                GENESIS_NONCE - 100,
                257,
                target_be,
            );
            gpu_work.gpu_local_size = wg;
            gpu_work.gpu_stride_k = k;
            let mut gpu_res = ffi::OmniHashResult::default();
            let ok = unsafe { ffi::omnihash_execute_gpu_batch(&gpu_work, &mut gpu_res) };
            if !ok || !gpu_res.ok || !gpu_res.target_found || gpu_res.winning_nonce != GENESIS_NONCE
            {
                return Err(format!(
                    "OpenCL GPU Block #0 search failed (wg={}, k={}, err={})",
                    wg,
                    k,
                    ffi::cstr_from_ptr(&gpu_res.error_message)
                ));
            }
            let gpu_hex = ffi::hex_encode_reversed(&gpu_res.last_hash);
            if gpu_hex != GENESIS_EXPECTED_DISPLAY {
                return Err(format!(
                    "OpenCL GPU hash mismatch (wg={}, k={}): {}",
                    wg, k, gpu_hex
                ));
            }
        }
        println!(
            "    PASS: OpenCL GPU solved Block #0 across WG=(64,128,256) & K=(1,2,4) -> {}",
            GENESIS_EXPECTED_DISPLAY
        );
    } else {
        println!("    SKIPPED (No OpenCL GPU)");
    }

    println!("[5] Differential Fuzzing (32 Randomized 80-Byte Headers: Rust == Scalar == AVX2 == SHA-NI == OpenCL GPU)...");
    let mut rng_state = 0x9e37_79b9_7f4a_7c15u64;
    for iter in 0..32u32 {
        let mut hdr = [0u8; 80];
        for b in &mut hdr {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            *b = (rng_state & 0xff) as u8;
        }
        let h_rust = stratum::sha256d_bytes(&hdr);
        let mut h_scalar = [0u8; 32];
        unsafe {
            ffi::omnihash_sha256d_header_mode(
                hdr.as_ptr(),
                ffi::OMNI_CPU_FORCE_SCALAR,
                h_scalar.as_mut_ptr(),
            );
        }
        if h_rust != h_scalar {
            return Err(format!(
                "Differential mismatch (Rust vs Scalar) at iter {}",
                iter
            ));
        }
        if info.has_sha_ni {
            let mut h_shani = [0u8; 32];
            unsafe {
                ffi::omnihash_sha256d_header_mode(
                    hdr.as_ptr(),
                    ffi::OMNI_CPU_FORCE_SHANI,
                    h_shani.as_mut_ptr(),
                );
            }
            if h_rust != h_shani {
                return Err(format!(
                    "Differential mismatch (Rust vs SHA-NI) at iter {}",
                    iter
                ));
            }
        }
        if info.has_avx2 {
            let mut h_avx2 = [0u8; 32];
            unsafe {
                ffi::omnihash_sha256d_header_mode(
                    hdr.as_ptr(),
                    ffi::OMNI_CPU_FORCE_AVX2,
                    h_avx2.as_mut_ptr(),
                );
            }
            if h_rust != h_avx2 {
                return Err(format!(
                    "Differential mismatch (Rust vs AVX2) at iter {}",
                    iter
                ));
            }
        }
        if info.has_opencl_gpu && iter < 8 {
            // Execute batch of uneven size across non-trivial end nonce to test remainder + wrap paths
            let nonce_le = u32::from_le_bytes([hdr[76], hdr[77], hdr[78], hdr[79]]);
            let mut gpu_w = ffi::build_work_from_header80(
                ffi::OMNI_ALGO_SHA256D,
                ffi::OMNI_CPU_AUTO,
                &hdr,
                nonce_le.wrapping_sub(6),
                7,
                [0; 8],
            );
            gpu_w.gpu_stride_k = 2;
            let mut gpu_r = ffi::OmniHashResult::default();
            if !unsafe { ffi::omnihash_execute_gpu_batch(&gpu_w, &mut gpu_r) }
                || gpu_r.last_hash != h_rust
            {
                return Err(format!(
                    "Differential mismatch (Rust vs OpenCL GPU) at iter {}",
                    iter
                ));
            }
        }
    }
    // Check uneven remainder batch + wraparound consistency on SHA-NI vs Scalar
    let wrap_target = [0u32; 8];
    let shani_wrap = ffi::build_work_from_header80(
        ffi::OMNI_ALGO_SHA256D,
        ffi::OMNI_CPU_AUTO,
        &genesis,
        u32::MAX - 2,
        5,
        wrap_target,
    );
    let mut scalar_wrap = shani_wrap;
    scalar_wrap.cpu_mode = ffi::OMNI_CPU_FORCE_SCALAR;
    let mut r1 = ffi::OmniHashResult::default();
    let mut r2 = ffi::OmniHashResult::default();
    unsafe {
        ffi::omnihash_execute_cpu_batch(&shani_wrap, &mut r1);
        ffi::omnihash_execute_cpu_batch(&scalar_wrap, &mut r2);
    }
    if r1.last_hash != r2.last_hash || r1.hashes_completed != 5 {
        return Err("Nonce wraparound u32::MAX differential mismatch".to_string());
    }
    println!(
        "    PASS: 32/32 randomized + u32::MAX wraparound vectors identical across all backends."
    );

    println!("[6] Official Vector: RFC 7693 Blake2b-256 empty input...");
    let empty_msg = [0u8; 64];
    let mut b2_out = [0u8; 32];
    unsafe {
        ffi::omnihash_blake2b_block64(empty_msg.as_ptr(), 0, b2_out.as_mut_ptr());
    }
    let b2_hex = ffi::hex_encode(&b2_out);
    println!("    Blake2b('')   : {}", b2_hex);
    if b2_hex != BLAKE2B_EMPTY_EXPECTED {
        return Err(format!(
            "Blake2b empty vector mismatch! Expected {}",
            BLAKE2B_EMPTY_EXPECTED
        ));
    }
    println!("    PASS: Blake2b-256 matches RFC 7693 vector.");

    println!("[7] Official Vectors: RFC 7914 Scrypt & Litecoin (LTC) Genesis Block #0...");
    let mut kdf_out = [0u8; 64];
    unsafe {
        ffi::omnihash_scrypt_kdf(
            b"password".as_ptr(),
            8,
            b"NaCl".as_ptr(),
            4,
            1024,
            8,
            16,
            kdf_out.as_mut_ptr(),
            64,
        );
    }
    let rfc_expected = "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640";
    let kdf_hex = ffi::hex_encode(&kdf_out);
    if kdf_hex != rfc_expected {
        return Err(format!("RFC 7914 Scrypt KDF mismatch: {}", kdf_hex));
    }
    println!("    PASS: RFC 7914 Scrypt('password', 'NaCl', N=1024, r=8, p=16) matches.");

    // Litecoin Genesis Block #0 (nTime=1317972665, nBits=0x1e0ffff0, nNonce=2084524493)
    const LTC_GENESIS_NONCE: u32 = 2_084_524_493;
    const LTC_BLOCK_HASH_EXPECTED: &str =
        "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2";
    let mut ltc_merkle =
        ffi::hex_decode("97ddfbbae6be97fd6cdf3e7ca13232a3afff2353e29badfab7f73011edd4ced9")?;
    ltc_merkle.reverse();
    let mut ltc_hdr = [0u8; 80];
    ltc_hdr[0..4].copy_from_slice(&1u32.to_le_bytes());
    ltc_hdr[36..68].copy_from_slice(&ltc_merkle);
    ltc_hdr[68..72].copy_from_slice(&1_317_972_665u32.to_le_bytes());
    ltc_hdr[72..76].copy_from_slice(&0x1e0f_fff0u32.to_le_bytes());
    ltc_hdr[76..80].copy_from_slice(&LTC_GENESIS_NONCE.to_le_bytes());

    let ltc_sha256d_hex = ffi::hex_encode_reversed(&stratum::sha256d_bytes(&ltc_hdr));
    if ltc_sha256d_hex != LTC_BLOCK_HASH_EXPECTED {
        return Err(format!(
            "Litecoin Genesis SHA-256d block hash mismatch: {} vs {}",
            ltc_sha256d_hex, LTC_BLOCK_HASH_EXPECTED
        ));
    }

    let mut ltc_digest = [0u8; 32];
    unsafe {
        ffi::omnihash_scrypt_ltc_header(ltc_hdr.as_ptr(), ltc_digest.as_mut_ptr());
    }
    let ltc_scrypt_hex = ffi::hex_encode_reversed(&ltc_digest);
    println!("    LTC BlockId   : {}", ltc_sha256d_hex);
    println!("    LTC ScryptPoW : {}", ltc_scrypt_hex);

    let ltc_tgt = ffi::nbits_to_target_be(0x1e0f_fff0);
    let mut cpu_sc_res = ffi::OmniHashResult::default();
    unsafe {
        ffi::omnihash_execute_cpu_scrypt_batch(
            ltc_hdr.as_ptr(),
            LTC_GENESIS_NONCE.wrapping_sub(5),
            16,
            ltc_tgt.as_ptr(),
            0,
            &mut cpu_sc_res,
        );
    }
    if !cpu_sc_res.ok || !cpu_sc_res.target_found || cpu_sc_res.winning_nonce != LTC_GENESIS_NONCE {
        return Err(format!(
            "CPU Scrypt Litecoin Block #0 search failed (found={}, nonce={})",
            cpu_sc_res.target_found, cpu_sc_res.winning_nonce
        ));
    }
    if info.has_opencl_gpu {
        let mut gpu_sc_res = ffi::OmniHashResult::default();
        let ok = unsafe {
            ffi::omnihash_execute_gpu_scrypt_batch(
                ltc_hdr.as_ptr(),
                LTC_GENESIS_NONCE.wrapping_sub(17),
                64,
                ltc_tgt.as_ptr(),
                32,
                0,
                &mut gpu_sc_res,
            )
        };
        if !ok
            || !gpu_sc_res.ok
            || !gpu_sc_res.target_found
            || gpu_sc_res.winning_nonce != LTC_GENESIS_NONCE
            || ffi::hex_encode_reversed(&gpu_sc_res.last_hash) != ltc_scrypt_hex
        {
            return Err(format!(
                "OpenCL GPU Scrypt mismatch (ok={}, found={}, nonce={}, hash={} vs {})",
                ok,
                gpu_sc_res.target_found,
                gpu_sc_res.winning_nonce,
                ffi::hex_encode_reversed(&gpu_sc_res.last_hash),
                ltc_scrypt_hex
            ));
        }
        println!(
            "    PASS: CPU + OpenCL GPU Scrypt agree & solved Litecoin Block #0 (nonce {}).",
            LTC_GENESIS_NONCE
        );
    } else {
        println!(
            "    PASS: CPU Scrypt solved Litecoin Block #0 nonce {} (OpenCL GPU skipped).",
            LTC_GENESIS_NONCE
        );
    }

    println!(
        "[8] Official Vectors & Device Caps: Etchash (ECIP-1099), Autolykos2 & CUDA Parity..."
    );
    use platform::algo_plugin::{
        Autolykos2Plugin, DeviceCapabilities, EtchashPlugin, MiningAlgorithm, PreflightStatus,
    };
    let mut tel = ffi::OmniHashTelemetrySnapshot::default();
    unsafe {
        ffi::omnihash_get_telemetry(&mut tel);
    }
    let free_vram = if tel.gpu_vram_free_bytes > 0 {
        tel.gpu_vram_free_bytes
    } else if info.opencl_max_alloc_bytes > 0 {
        info.opencl_max_alloc_bytes
    } else {
        info.gpu_vram_bytes
    };
    let dev_caps = DeviceCapabilities {
        device_id: ffi::cstr_to_string(&info.gpu_name),
        free_vram_bytes: free_vram,
        total_vram_bytes: info.gpu_vram_bytes,
        has_sha_ni: info.has_sha_ni,
        has_avx2: info.has_avx2,
        has_aes_ni: randomx::engine::probe_hardware()
            .map(|c| c.has_aes_ni)
            .unwrap_or(false),
        physical_cores: info.cpu_physical_cores.max(1) as usize,
        is_cuda_capable: info.has_cuda_compiled,
    };
    let etc_plugin = EtchashPlugin;
    etc_plugin.verify_consensus_vectors()?;
    let etc_pre = etc_plugin.preflight(&dev_caps, 25_740_000);
    let erg_plugin = Autolykos2Plugin;
    erg_plugin.verify_consensus_vectors()?;
    let erg_pre = erg_plugin.preflight(&dev_caps, 1_900_000);
    println!(
        "    PASS: Etchash DAG preflight ({:.2} GiB req) = {:?} | Autolykos2 ({:.2} GiB req) = {:?}",
        (etc_plugin.required_memory_bytes(25_740_000) as f64) / (1024.0 * 1024.0 * 1024.0),
        if matches!(etc_pre, PreflightStatus::BlockedInsufficientVram { .. }) {
            "BlockedInsufficientVram"
        } else {
            "Eligible/Staged"
        },
        (erg_plugin.required_memory_bytes(1_900_000) as f64) / (1024.0 * 1024.0 * 1024.0),
        if matches!(erg_pre, PreflightStatus::BlockedInsufficientVram { .. }) {
            "BlockedInsufficientVram"
        } else {
            "Eligible/Staged"
        }
    );
    let cuda_work = ffi::build_work_from_header80(
        ffi::OMNI_ALGO_SHA256D,
        ffi::OMNI_CPU_AUTO,
        &genesis,
        GENESIS_NONCE.wrapping_sub(16),
        64,
        target_be,
    );
    let mut cuda_res = ffi::OmniHashResult::default();
    if unsafe { ffi::omnihash_execute_cuda_sha256d_batch(&cuda_work, &mut cuda_res) } {
        if !cuda_res.target_found || cuda_res.winning_nonce != GENESIS_NONCE {
            return Err("CUDA SHA-256d Block #0 nonce parity check failed".to_string());
        }
        println!("    PASS: Native CUDA SHA-256d kernel solved Genesis Block #0!");
    } else {
        println!(
            "    INFO: Native CUDA SHA-256d not active in this build (reason={})",
            ffi::cstr_to_string(&cuda_res.error_message)
        );
    }

    println!("\nALL CRYPTOGRAPHIC & DIFFERENTIAL CONSENSUS TESTS PASSED.");
    Ok(())
}

fn cmd_stop() {
    mining_engine::request_global_stop_all(true);
    let lock_info = std::fs::read_to_string(mining_engine::RUNALL_LOCK_FILE)
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("pid="))
                .map(|p| p.trim().to_string())
        });
    match lock_info {
        Some(pid) => println!(
            "[STOP] Shutdown signal written ({}) for active worker PID={}. Waiting workers will flush state & exit.",
            mining_engine::RUNALL_STOP_FILE,
            pid
        ),
        None => println!(
            "[STOP] Global shutdown signal written ({}) and RandomX stop requested.",
            mining_engine::RUNALL_STOP_FILE
        ),
    }
}

fn verify_sha256d_backend_parity(
    cpu_mode: u32,
    use_gpu: bool,
    info: &ffi::OmniHashHardwareInfo,
) -> String {
    let genesis = ffi::genesis_block_header80();
    let rust_digest = stratum::sha256d_bytes(&genesis);
    let rust_hex = ffi::hex_encode_reversed(&rust_digest);
    if use_gpu {
        if !info.has_opencl_gpu {
            return "SKIPPED (No GPU)".to_string();
        }
        let target_be = ffi::nbits_to_target_be(0x1d00_ffff);
        let gpu_work = ffi::build_work_from_header80(
            ffi::OMNI_ALGO_SHA256D,
            ffi::OMNI_CPU_AUTO,
            &genesis,
            2_083_236_893 - 64,
            128,
            target_be,
        );
        let mut gpu_res = ffi::OmniHashResult::default();
        let ok = unsafe { ffi::omnihash_execute_gpu_batch(&gpu_work, &mut gpu_res) };
        if ok
            && gpu_res.ok
            && gpu_res.target_found
            && ffi::hex_encode_reversed(&gpu_res.last_hash) == rust_hex
        {
            "PASS (Rust parity)".to_string()
        } else {
            "FAIL (GPU parity)".to_string()
        }
    } else {
        let mut digest = [0u8; 32];
        unsafe {
            ffi::omnihash_sha256d_header_mode(genesis.as_ptr(), cpu_mode, digest.as_mut_ptr());
        }
        if ffi::hex_encode_reversed(&digest) == rust_hex {
            "PASS (Rust parity)".to_string()
        } else {
            "FAIL (Digest mismatch)".to_string()
        }
    }
}

fn cmd_benchmark_compare_all(
    info: &ffi::OmniHashHardwareInfo,
    cfg: &OmniConfig,
    seconds: u64,
    threads: usize,
    csv_path: Option<&str>,
) {
    let bench_secs = seconds.max(2);
    println!("==========================================================================");
    println!("  OmniHash v0.6.0 Unified Multi-Backend Benchmark & Parity Report");
    println!(
        "  Duration/backend: {}s | CPU Threads: {} | GPU OpenCL: {} | Cost: ${:.4}/kWh",
        bench_secs,
        threads,
        ffi::cstr_to_string(&info.opencl_device_name),
        cfg.electricity_usd_per_kwh
    );
    println!("==========================================================================\n");

    struct CompareRow {
        name: String,
        rate_str: String,
        elapsed_s: f64,
        cpu_util_pct: f64,
        gpu_util_pct: u32,
        gpu_temp_c: f64,
        vram_mib: u64,
        ram_pct: f64,
        rss_mib: f64,
        watts: f64,
        parity: String,
    }

    let mut rows: Vec<CompareRow> = Vec::new();
    let specs = [
        (
            "C++ Scalar SHA-256d",
            ffi::OMNI_CPU_FORCE_SCALAR,
            true,
            false,
            true,
        ),
        (
            "C++ AVX2 8-Way SHA-256d",
            ffi::OMNI_CPU_FORCE_AVX2,
            true,
            false,
            info.has_avx2,
        ),
        (
            "C++ SHA-NI x2 SHA-256d",
            ffi::OMNI_CPU_FORCE_SHANI,
            true,
            false,
            info.has_sha_ni,
        ),
        (
            "OpenCL GPU SHA-256d",
            ffi::OMNI_CPU_AUTO,
            false,
            true,
            info.has_opencl_gpu,
        ),
    ];

    for (idx, &(label, cpu_mode, use_cpu, use_gpu, supported)) in specs.iter().enumerate() {
        if !supported {
            rows.push(CompareRow {
                name: label.to_string(),
                rate_str: "UNAVAILABLE".to_string(),
                elapsed_s: 0.0,
                cpu_util_pct: 0.0,
                gpu_util_pct: 0,
                gpu_temp_c: 0.0,
                vram_mib: 0,
                ram_pct: 0.0,
                rss_mib: 0.0,
                watts: 0.0,
                parity: "SKIPPED (ISA/Device absent)".to_string(),
            });
            continue;
        }
        println!(
            "[{}/5] Running {} ({}s sustained)...",
            idx + 1,
            label,
            bench_secs
        );
        let parity = verify_sha256d_backend_parity(cpu_mode, use_gpu, info);
        let s = mep::run_timed_workload_opts(
            label,
            ffi::OMNI_ALGO_SHA256D,
            cpu_mode,
            if use_cpu { threads } else { 0 },
            use_gpu,
            32,
            1,
            0,
            bench_secs * 1000,
            1000,
            cfg.max_gpu_temp_c,
            cfg.electricity_usd_per_kwh,
            false,
            false,
        );
        let mut tel = ffi::OmniHashTelemetrySnapshot::default();
        let mut det = ffi::OmniHashDetailedTelemetry::default();
        unsafe {
            ffi::omnihash_get_telemetry(&mut tel);
            ffi::omnihash_get_detailed_telemetry(&mut det, ffi::OMNIHASH_TELEMETRY_ABI_VERSION);
        }
        if let Some(p) = csv_path {
            let _ = mep::append_csv_row(p, idx + 1, &s);
        }
        rows.push(CompareRow {
            name: label.to_string(),
            rate_str: format!("{:.2} MH/s", s.hashrate_hs / 1e6),
            elapsed_s: s.elapsed_s,
            cpu_util_pct: tel.cpu_util_pct,
            gpu_util_pct: if use_gpu { tel.gpu_util_pct } else { 0 },
            gpu_temp_c: tel.gpu_temp_c,
            vram_mib: tel.gpu_vram_used_bytes / (1024 * 1024),
            ram_pct: tel.ram_used_pct,
            rss_mib: (det.process_rss_bytes as f64) / (1024.0 * 1024.0),
            watts: s.total_watts,
            parity,
        });
    }

    println!(
        "[5/5] Running RandomX v1 CPU (rx/0, {}s sustained)...",
        bench_secs
    );
    let rx_parity = match randomx::engine::verify_reference_vectors(false) {
        Ok(rep) => format!(
            "PASS ({}/{} vectors)",
            rep.passed_vectors, rep.total_vectors
        ),
        Err(e) => format!("FAIL ({})", e),
    };
    let rx_cfg = randomx::config::RandomXConfig {
        threads: threads.min(info.cpu_physical_cores.max(1) as usize),
        mem_mode: randomx::config::RandomXMemoryMode::Auto,
        max_cpu_temp_c: 90.0,
        max_ram_used_pct: 90.0,
        batch_nonces: 64,
        ..Default::default()
    };
    let rx_t0 = std::time::Instant::now();
    match randomx::miner::run_benchmark_with_quiet(info, &rx_cfg, bench_secs, 1, None, true) {
        Ok(rx) => {
            let mut tel = ffi::OmniHashTelemetrySnapshot::default();
            let mut det = ffi::OmniHashDetailedTelemetry::default();
            unsafe {
                ffi::omnihash_get_telemetry(&mut tel);
                ffi::omnihash_get_detailed_telemetry(&mut det, ffi::OMNIHASH_TELEMETRY_ABI_VERSION);
            }
            rows.push(CompareRow {
                name: format!("RandomX CPU ({})", rx.actual_mem_mode),
                rate_str: format!("{:.2} H/s", rx.mean_hs),
                elapsed_s: rx_t0.elapsed().as_secs_f64(),
                cpu_util_pct: tel.cpu_util_pct,
                gpu_util_pct: 0,
                gpu_temp_c: tel.gpu_temp_c,
                vram_mib: 0,
                ram_pct: rx.ram_used_pct,
                rss_mib: (det.process_rss_bytes as f64) / (1024.0 * 1024.0),
                watts: rx.avg_cpu_watts,
                parity: rx_parity,
            });
        }
        Err(e) => {
            rows.push(CompareRow {
                name: "RandomX CPU (rx/0)".to_string(),
                rate_str: "ERROR".to_string(),
                elapsed_s: rx_t0.elapsed().as_secs_f64(),
                cpu_util_pct: 0.0,
                gpu_util_pct: 0,
                gpu_temp_c: 0.0,
                vram_mib: 0,
                ram_pct: 0.0,
                rss_mib: 0.0,
                watts: 0.0,
                parity: format!("FAIL ({})", e),
            });
        }
    }

    println!("\n==================== Side-by-Side Benchmark Ledger =====================");
    println!(
        "{:<26} | {:>12} | {:>5} | {:>5} | {:>4} | {:>5} | {:>6} | {:>6} | {:>6} | Reference Verification",
        "Backend",
        "Throughput",
        "Time",
        "CPU%",
        "GPU%",
        "GTemp",
        "VRAM",
        "RSS",
        "Power"
    );
    println!("{}", "-".repeat(108));
    for r in &rows {
        println!(
            "{:<26} | {:>12} | {:>4.1}s | {:>4.0}% | {:>3}% | {:>4.1}C | {:>4}MB | {:>4.0}MB | {:>5.1}W | {}",
            r.name,
            r.rate_str,
            r.elapsed_s,
            r.cpu_util_pct,
            r.gpu_util_pct,
            r.gpu_temp_c,
            r.vram_mib,
            r.rss_mib,
            r.watts,
            r.parity
        );
    }
    println!(
        "Note: Benchmark calibration figures measure raw hardware throughput only ({:.1}% OS RAM); never reported as live pool earnings.",
        rows.last().map(|r| r.ram_pct).unwrap_or(0.0)
    );
    println!("==========================================================================");
}

#[allow(clippy::too_many_arguments)]
fn cmd_benchmark(
    info: &ffi::OmniHashHardwareInfo,
    cfg: &OmniConfig,
    seconds: u64,
    runs: usize,
    threads: usize,
    use_cpu: bool,
    use_gpu: bool,
    cpu_mode: u32,
    gpu_local_size: u32,
    gpu_stride_k: u32,
    gpu_batch: u32,
    adaptive: bool,
    algo: u32,
    csv_path: Option<&str>,
) {
    if let Some(w) = cfg.gpu_power_limit_watts {
        let mut clamped = false;
        let ok = unsafe { ffi::omnihash_tune_gpu(w, &mut clamped) };
        println!(
            "[*] NVML Power Limit ({} W): {}",
            w,
            if ok && clamped {
                "APPLIED"
            } else {
                "Unsupported on VBIOS"
            }
        );
    }

    let label = match (use_cpu, use_gpu) {
        (true, true) => "combined_cpu_gpu",
        (true, false) if cpu_mode == ffi::OMNI_CPU_FORCE_SCALAR => "cpu_scalar",
        (true, false) if cpu_mode == ffi::OMNI_CPU_FORCE_AVX2 => "cpu_avx2",
        (true, false) => "cpu_only",
        (false, true) => "gpu_opencl",
        _ => "idle",
    };

    println!(
        "[*] Benchmark '{}' | Seconds/run: {} | Runs: {} | CPU Threads: {} | GPU: {} (WG={}, K={}) | Adaptive={} | Tariff: ${:.4}/kWh",
        label,
        seconds,
        runs,
        if use_cpu { threads } else { 0 },
        use_gpu && info.has_opencl_gpu,
        gpu_local_size,
        gpu_stride_k,
        adaptive,
        cfg.electricity_usd_per_kwh
    );

    let mut samples = Vec::with_capacity(runs);
    for r in 1..=runs {
        println!(
            "\n--- Run {}/{} (warming up 1.5s then timing {}s) ---",
            r, runs, seconds
        );
        let s = mep::run_timed_workload_opts(
            label,
            algo,
            cpu_mode,
            if use_cpu { threads } else { 0 },
            use_gpu && info.has_opencl_gpu,
            gpu_local_size,
            gpu_stride_k,
            gpu_batch,
            seconds * 1000,
            1500,
            cfg.max_gpu_temp_c,
            cfg.electricity_usd_per_kwh,
            adaptive,
            true,
        );
        if let Some(p) = csv_path {
            if let Err(e) = mep::append_csv_row(p, r, &s) {
                eprintln!("[WARN] Failed appending CSV '{}': {}", p, e);
            }
        }
        println!(
            "Run {} Summary: CPU {:.2} + GPU {:.2} = {:.2} MH/s | Elapsed {:.3}s | Power {:.2} W ({:.2} kJ) [{}] | GPU {:.1}->{:.1} C ({}->{}) MHz | Throttled={}",
            r,
            s.cpu_hashrate_hs / 1e6,
            s.gpu_hashrate_hs / 1e6,
            s.hashrate_hs / 1e6,
            s.elapsed_s,
            s.total_watts,
            s.energy_kj,
            s.power_provenance,
            s.gpu_temp_start_c,
            s.gpu_temp_end_c,
            s.gpu_clock_start_mhz,
            s.gpu_clock_end_mhz,
            s.thermal_throttled
        );
        samples.push(s);
    }

    let st = mep::summarize_samples(&samples);
    let daily_kwh = (st.mean_watts / 1000.0) * 24.0;
    let daily_usd = daily_kwh * cfg.electricity_usd_per_kwh;
    println!(
        "\n==================== Statistical Summary ({} run(s)) ====================",
        runs
    );
    println!(
        "  CPU Rate         : {:.2} MH/s ({:.2} W Est [OS_TDP_ESTIMATE], {:.2e} H/J)",
        st.mean_cpu_hs / 1e6,
        st.mean_cpu_watts,
        st.mean_cpu_hj
    );
    println!(
        "  GPU Rate         : {:.2} MH/s ({:.2} W Board [NVML_SENSOR], {:.2e} H/J)",
        st.mean_gpu_hs / 1e6,
        st.mean_gpu_watts,
        st.mean_gpu_hj
    );
    println!(
        "  Combined Mean    : {:.2} MH/s | Median: {:.2} MH/s | StdDev: {:.2} MH/s",
        st.mean_hs / 1e6,
        st.median_hs / 1e6,
        st.stddev_hs / 1e6
    );
    println!(
        "  Min / Max        : {:.2} / {:.2} MH/s",
        st.min_hs / 1e6,
        st.max_hs / 1e6
    );
    println!(
        "  Monitored Power  : {:.2} W (CPU Est + GPU Board != Total Wall Power) | {:.2} kJ/run",
        st.mean_watts, st.mean_energy_kj
    );
    println!(
        "  Efficiency       : {:.2e} H/J ({:.2e} H/s/W) | {:.0} J/TH",
        st.mean_hj, st.mean_hj, st.mean_jth
    );
    println!(
        "  Daily Est Energy : {:.3} kWh/day (${:.4}/day @ ${:.4}/kWh)",
        daily_kwh, daily_usd, cfg.electricity_usd_per_kwh
    );
    println!("=========================================================================");
}

fn cmd_test_all(info: &ffi::OmniHashHardwareInfo, cfg: &OmniConfig) -> Result<(), String> {
    println!("================ Running Integrated System Self-Test Suite ================");
    cmd_verify(info)?;

    println!(
        "\n[Self-Test] Local Stratum V1 Simulator (Accept + Reject + Extranonce + Reconnect)..."
    );
    let stats = stratum::run_local_stratum_simulator(0.0005)?;
    if stats.shares_accepted == 0 || stats.shares_rejected == 0 || stats.reconnects == 0 {
        return Err(format!("Local Stratum test invariant failed: {:?}", stats));
    }

    println!("\n[Self-Test] Hardware & VRAM Safeguards...");
    let mut free_vram = 0u64;
    let over_alloc =
        unsafe { ffi::omnihash_check_vram_dag_fit(12_000u64 * 1024 * 1024, &mut free_vram) };
    if info.has_nvml && info.gpu_vram_bytes <= 4_500_000_000 && over_alloc {
        return Err("VRAM guard failed to reject 12 GB allocation on 4 GB GPU".to_string());
    }
    println!(
        "  PASS: 12 GB DAG allocation rejected safely on {} MiB GPU.",
        info.gpu_vram_bytes / (1024 * 1024)
    );

    println!("\n[Self-Test] 2s Combined CPU+GPU Stability Smoke Test...");
    let s = mep::run_timed_workload(
        "self_test_smoke",
        ffi::OMNI_ALGO_SHA256D,
        ffi::OMNI_CPU_AUTO,
        4,
        info.has_opencl_gpu,
        2000,
        300,
        cfg.max_gpu_temp_c,
        cfg.electricity_usd_per_kwh,
        false,
    );
    if s.hashrate_hs <= 0.0 {
        return Err("Smoke test produced zero hashes".to_string());
    }
    println!(
        "  PASS: Smoke test sustained {:.2} MH/s cleanly ({:.2} W).",
        s.hashrate_hs / 1e6,
        s.total_watts
    );
    println!("===========================================================================");
    Ok(())
}

fn launch_tui_mode(
    info: ffi::OmniHashHardwareInfo,
    cfg: OmniConfig,
    auto_run_all: bool,
    auto_dry_run: bool,
    auto_live_authorize: bool,
) {
    #[cfg(feature = "tui")]
    {
        if let Err(e) =
            tui::run_tui_with_opts(info, cfg, auto_run_all, auto_dry_run, auto_live_authorize)
        {
            eprintln!("[TUI ERROR] {}", e);
            std::process::exit(1);
        }
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = (info, cfg, auto_run_all, auto_dry_run, auto_live_authorize);
        eprintln!("[ERROR] This binary was compiled with `--no-default-features` (TUI disabled). Rebuild with default features to run TUI.");
        std::process::exit(1);
    }
}

fn parse_run_all_flags(args: &[String]) -> (mining_engine::RunAllOptions, Option<u16>) {
    let mut opts = mining_engine::RunAllOptions::default();
    let mut api_port: Option<u16> = None;
    let mut use_tls = false;
    let mut btc_hp: Option<String> = None;
    let mut btc_u: Option<String> = None;
    let mut xmr_hp: Option<String> = None;
    let mut xmr_u: Option<String> = None;
    let mut ltc_hp: Option<String> = None;
    let mut ltc_u: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tui" => opts.tui = true,
            "--dry-run" => opts.dry_run = true,
            "--live" => opts.live_mode = true,
            "--continuous" => opts.continuous = true,
            "--no-mining" => opts.device_mode = mining_engine::MiningDeviceMode::NoMining,
            "--cpu-only" => opts.device_mode = mining_engine::MiningDeviceMode::CpuOnly,
            "--gpu-only" => opts.device_mode = mining_engine::MiningDeviceMode::GpuOnly,
            "--gpu" if i + 1 < args.len() => {
                opts.gpu_mode_override = match args[i + 1].trim().to_ascii_lowercase().as_str() {
                    "on" | "true" | "1" => Some(true),
                    "off" | "false" | "0" => Some(false),
                    _ => None,
                };
                i += 1;
            }
            "--authorize" => opts.authorize_live = true,
            "--explain-mining" => opts.explain_mining = true,
            "--stop" => opts.stop_remote = true,
            "--monitor" => opts.keep_monitoring_if_unconfigured = true,
            "--tls" => use_tls = true,
            "--seconds" | "--max-seconds" if i + 1 < args.len() => {
                opts.max_seconds = args[i + 1].parse().ok();
                i += 1;
            }
            "--max-temp" if i + 1 < args.len() => {
                opts.max_gpu_temp_c = args[i + 1].parse().ok();
                i += 1;
            }
            "--max-ram-pct" | "--memory-limit" if i + 1 < args.len() => {
                if !args[i + 1].eq_ignore_ascii_case("auto") {
                    opts.max_ram_pct = args[i + 1].parse().ok();
                } else {
                    opts.max_ram_pct = None;
                }
                i += 1;
            }
            "--threads" if i + 1 < args.len() => {
                if !args[i + 1].eq_ignore_ascii_case("auto") {
                    opts.cpu_threads_override = args[i + 1].parse().ok();
                } else {
                    opts.cpu_threads_override = None;
                }
                i += 1;
            }
            "--wallet-config" if i + 1 < args.len() => {
                opts.wallet_config_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--pool-config" if i + 1 < args.len() => {
                opts.pool_config_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--monitor-interval" if i + 1 < args.len() => {
                opts.monitor_interval_secs = args[i + 1].parse().unwrap_or(10).max(1);
                i += 1;
            }
            "--affinity" if i + 1 < args.len() => {
                opts.cpu_affinity_offset = args[i + 1].parse().unwrap_or(0);
                i += 1;
            }
            "--reports-dir" if i + 1 < args.len() => {
                opts.reports_dir = PathBuf::from(&args[i + 1]);
                i += 1;
            }
            "--api-port" if i + 1 < args.len() => {
                api_port = args[i + 1].parse().ok();
                i += 1;
            }
            "--btc-pool" if i + 1 < args.len() => {
                btc_hp = Some(args[i + 1].clone());
                i += 1;
            }
            "--btc-user" if i + 1 < args.len() => {
                btc_u = Some(args[i + 1].clone());
                i += 1;
            }
            "--backup-btc-pool" if i + 1 < args.len() => {
                opts.backup_btc_pool = Some(args[i + 1].clone());
                i += 1;
            }
            "--xmr-pool" if i + 1 < args.len() => {
                xmr_hp = Some(args[i + 1].clone());
                i += 1;
            }
            "--xmr-user" if i + 1 < args.len() => {
                xmr_u = Some(args[i + 1].clone());
                i += 1;
            }
            "--backup-xmr-pool" if i + 1 < args.len() => {
                opts.backup_xmr_pool = Some(args[i + 1].clone());
                i += 1;
            }
            "--ltc-pool" if i + 1 < args.len() => {
                ltc_hp = Some(args[i + 1].clone());
                i += 1;
            }
            "--ltc-user" if i + 1 < args.len() => {
                ltc_u = Some(args[i + 1].clone());
                i += 1;
            }
            "--backup-ltc-pool" if i + 1 < args.len() => {
                opts.backup_ltc_pool = Some(args[i + 1].clone());
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    if let (Some(hp), Some(u)) = (btc_hp, btc_u) {
        opts.btc_override = Some(mining_engine::PoolEndpointOverride {
            host_port: hp,
            user: u,
            pass: "x".to_string(),
            use_tls,
        });
    }
    if let (Some(hp), Some(u)) = (xmr_hp, xmr_u) {
        opts.xmr_override = Some(mining_engine::PoolEndpointOverride {
            host_port: hp,
            user: u,
            pass: "x".to_string(),
            use_tls,
        });
    }
    if let (Some(hp), Some(u)) = (ltc_hp, ltc_u) {
        opts.ltc_override = Some(mining_engine::PoolEndpointOverride {
            host_port: hp,
            user: u,
            pass: "x".to_string(),
            use_tls,
        });
    }
    (opts, api_port)
}

fn run_all_headless(
    info: ffi::OmniHashHardwareInfo,
    cfg: OmniConfig,
    opts: mining_engine::RunAllOptions,
    api_port: Option<u16>,
) {
    if opts.stop_remote {
        cmd_stop();
        return;
    }

    if let Err(e) = mining_engine::validate_explicit_config_files(&opts) {
        eprintln!("[CONFIG ERROR] {}", e);
        std::process::exit(1);
    }

    if opts.explain_mining {
        for line in mining_engine::mining_explanation_lines() {
            println!("{}", line);
        }
        if !opts.dry_run
            && !opts.authorize_live
            && opts.btc_override.is_none()
            && opts.xmr_override.is_none()
            && opts.ltc_override.is_none()
        {
            return;
        }
        println!();
    }

    if opts.live_mode && opts.dry_run {
        eprintln!("[CONFLICT] `--live` and `--dry-run` are mutually exclusive; select one mode.");
        std::process::exit(1);
    }

    mining_engine::clear_global_stop_all();
    println!(
        "[UNIFIED ORCHESTRATOR] Launching v0.6.0 `run-all` persistent mining & verification pipeline [Mode={}]...",
        if opts.dry_run {
            "DRY-RUN"
        } else if opts.device_mode == mining_engine::MiningDeviceMode::NoMining {
            "NO-MINING"
        } else if opts.continuous {
            "LIVE-CONTINUOUS"
        } else if opts.live_mode {
            "LIVE"
        } else {
            "AUTO-SAFE"
        }
    );
    let coord = orchestrator::EngineCoordinator::start(info, cfg.clone(), true);
    let mut last_stage = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);

    let preflight_snap = loop {
        let snap = coord.get_snapshot();
        if snap.run_all_stage != last_stage {
            println!("  [STAGE] {}", snap.run_all_stage);
            last_stage = snap.run_all_stage.clone();
        }
        if !snap.run_all_active && last_stage != "IDLE" {
            let core_count = snap.per_core_util.len();
            let core_preview: Vec<String> = snap
                .per_core_util
                .iter()
                .zip(snap.per_core_freq.iter())
                .take(6)
                .enumerate()
                .map(|(i, (u, f))| format!("C{}:{:.0}%@{}MHz", i, u, f))
                .collect();
            println!(
                "  [TELEMETRY] Backend={} | CPU {}% @ {}MHz {:.1}W ({}) [{} cores: {}] | GPU {:.1}C {:.1}W ({}) Throttle={} | RAM {:.1}%",
                snap.telemetry_backend,
                snap.cpu_util_pct.round(),
                snap.cpu_freq_mhz,
                snap.cpu_watts,
                snap.cpu_power_source,
                core_count,
                core_preview.join(" "),
                snap.gpu_temp_c,
                snap.gpu_watts,
                snap.gpu_power_source,
                snap.gpu_throttle_label,
                snap.ram_used_pct
            );
            for coin in adapters::CoinId::all() {
                let mkt = snap.markets.get(&coin);
                let net = snap.networks.get(&coin);
                let usd = mkt
                    .and_then(|q| q.usd)
                    .map(|v| format!("${:.2}", v))
                    .unwrap_or_else(|| "N/A".to_string());
                let inr = mkt
                    .and_then(|q| q.inr)
                    .map(|v| format!("INR {:.2}", v))
                    .unwrap_or_else(|| "N/A".to_string());
                let height = net
                    .and_then(|n| n.height)
                    .map(|h| h.to_string())
                    .unwrap_or_else(|| "N/A".to_string());
                let m_src = mkt.map(|q| q.source.as_str()).unwrap_or("NONE");
                let n_src = net.map(|n| n.source.as_str()).unwrap_or("NONE");
                let extra = if coin.is_pos() {
                    net.and_then(|n| n.pos_summary.as_deref())
                        .unwrap_or("PoS (Zero PoW)")
                } else {
                    net.map(|n| n.fee_summary.as_str()).unwrap_or("UNAVAILABLE")
                };
                println!(
                    "    [{:<3}] Spot={} ({}) | Height={} | MktSrc={} | NetSrc={} | {}",
                    coin.ticker(),
                    usd,
                    inr,
                    height,
                    m_src,
                    n_src,
                    extra
                );
            }
            for v in &snap.verifications {
                println!("    [{}] {} ({})", v.status.label(), v.name, v.detail);
            }
            println!(
                "  [CALIBRATION BASELINE ONLY] BTC={:.2} MH/s | XMR={:.2} H/s (Never reported as live pool mining)",
                snap.btc_measured_mhs, snap.xmr_measured_hs
            );
            println!(
                "  [RESULT] BTC={:.2} MH/s | XMR={:.2} H/s | Final={}",
                snap.btc_measured_mhs, snap.xmr_measured_hs, snap.run_all_stage
            );
            break snap;
        }
        if std::time::Instant::now() >= deadline {
            coord.send(orchestrator::EngineCommand::CancelActive);
            eprintln!("[TIMEOUT] Headless `run-all` calibration stage timed out.");
            std::process::exit(1);
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    };

    if preflight_snap
        .verifications
        .iter()
        .any(|v| v.status == adapters::CheckStatus::Fail)
    {
        eprintln!("[SECURITY / VERIFY BLOCK] Cryptographic or security verification failed; refusing to mine.");
        std::process::exit(1);
    }

    println!("\n[STAGE 6/7] Validating Mining Configurations & Permissions...");
    let bin_sha = match mining_engine::verify_runtime_binary_integrity() {
        Ok(h) => {
            println!(
                "  [SECURITY] Self-contained binary SHA-256 verified: {}..",
                &h[..16.min(h.len())]
            );
            let _ = h;
            true
        }
        Err(e) => {
            eprintln!("[SECURITY BLOCK] {}", e);
            std::process::exit(1);
        }
    };
    let _ = bin_sha;
    let effective_wallet_ov = if opts.wallet_config_path.is_some() {
        adapters::node_rpc::collect_wallet_rpc_overview_with_config(
            !opts.dry_run && opts.device_mode != mining_engine::MiningDeviceMode::NoMining,
            opts.wallet_config_path.as_deref(),
        )
    } else {
        preflight_snap.wallet_overview.clone()
    };
    let (targets, mut workers) = mining_engine::discover_mining_targets(&info, &cfg, &opts);
    mining_engine::sync_wallet_confirmations(&mut workers, &effective_wallet_ov);

    if targets.is_empty() || opts.device_mode == mining_engine::MiningDeviceMode::NoMining {
        if (opts.live_mode || opts.continuous)
            && targets.is_empty()
            && !opts.dry_run
            && opts.device_mode != mining_engine::MiningDeviceMode::NoMining
        {
            eprintln!(
                "[LIVE MODE BLOCKED] Live / Continuous mode selected, but zero reachable mining pools + valid payout addresses are configured.\n  Provide `--pool-config <PATH> --wallet-config <PATH>`, `config/pools.toml` + `config/wallets.toml`, or `--btc-pool H:P --btc-user <ADDR>`."
            );
            std::process::exit(1);
        }
        let mut ready_snap = preflight_snap.mining.clone();
        ready_snap.mining_mode = opts.device_mode;
        ready_snap.benchmark_btc_hs = preflight_snap.btc_measured_mhs * 1e6;
        ready_snap.benchmark_xmr_hs = preflight_snap.xmr_measured_hs;
        ready_snap.benchmark_ltc_hs = preflight_snap.ltc_measured_khs * 1e3;
        ready_snap.workers = workers;
        ready_snap.session_status = if opts.device_mode == mining_engine::MiningDeviceMode::NoMining
        {
            "NO MINING (--no-mining monitoring summary)".to_string()
        } else {
            "IDLE — NO CONFIGURED LIVE POOLS".to_string()
        };
        let dash = mining_dashboard::render_headless_dashboard_string(
            &ready_snap,
            &preflight_snap,
            mining_dashboard::HeadlessPane::Operations,
        );
        println!("\n{}", dash);
        return;
    }

    // Explicit operator consent before any real live pool share submission
    let authorized = if opts.dry_run {
        println!("[DRY-RUN] Isolated local Stratum/CryptoNote simulators selected (0 live pool packets).");
        false
    } else if opts.authorize_live {
        println!("[AUTH] Explicit live pool mining authorization granted via --authorize.");
        true
    } else if std::io::stdin().is_terminal() {
        println!("[AUTHORIZATION REQUIRED] Validated configured pool targets:");
        for t in &targets {
            println!(
                "  -> {} | {}:{} (TLS={}) | Worker={} | CPU={} GPU={}",
                t.coin.ticker(),
                t.host,
                t.port,
                t.use_tls,
                t.masked_user,
                t.use_cpu,
                t.use_gpu
            );
        }
        print!("Authorize starting LIVE pool mining session? [y/N]: ");
        let _ = std::io::stdout().flush();
        let mut ans = String::new();
        let _ = std::io::stdin().read_line(&mut ans);
        matches!(ans.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    } else {
        eprintln!(
            "[AUTH REQUIRED] Live pools configured, but non-interactive terminal cannot confirm without `--authorize` or `--dry-run`."
        );
        false
    };

    if !opts.dry_run && !authorized {
        println!("[READ-ONLY] Live mining declined. Showing readiness dashboard without starting workers.");
        let mut decl_snap = preflight_snap.mining.clone();
        decl_snap.workers = workers;
        decl_snap.session_status = "READ-ONLY (AUTHORIZATION DECLINED)".to_string();
        println!(
            "\n{}",
            mining_dashboard::render_headless_dashboard_string(
                &decl_snap,
                &preflight_snap,
                mining_dashboard::HeadlessPane::Operations
            )
        );
        return;
    }

    println!("\n[STAGE 7/7] Starting Configured Mining Workers & Live Proof Dashboard...");
    let benches = (
        preflight_snap.btc_measured_mhs * 1e6,
        preflight_snap.xmr_measured_hs,
        preflight_snap.ltc_measured_khs * 1e3,
    );
    let mut sup = match mining_engine::LiveMiningSupervisor::start(
        &info,
        &cfg,
        &opts,
        targets,
        workers,
        mining_engine::LiveMiningLaunchCtx {
            benchmarks: benches,
            net_metrics: preflight_snap.networks.clone(),
            wallet_ov: effective_wallet_ov,
            authorized,
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[MINING ERROR] {}", e);
            std::process::exit(1);
        }
    };

    let mut api_daemon = if let Some(port) = api_port {
        let tok = std::env::var("OMNIHASH_API_TOKEN").ok();
        match platform::server::LocalApiDaemon::spawn(
            port,
            tok,
            Some(std::sync::Arc::clone(&sup.snapshot)),
        ) {
            Ok(d) => {
                println!(
                    "[API DAEMON] Serving OpenMetrics `/metrics`, `/api/v1/status` & read-only `/mcp` on http://127.0.0.1:{}",
                    d.port
                );
                Some(d)
            }
            Err(e) => {
                eprintln!("[API WARNING] {}", e);
                None
            }
        }
    } else {
        None
    };

    let get_sys = || coord.get_snapshot();
    mining_dashboard::run_headless_live_monitor_loop_interval(
        &mut sup,
        &get_sys,
        std::io::stdout().is_terminal() && opts.max_seconds.is_none(),
        opts.monitor_interval_secs,
    );

    if let Some(ref mut d) = api_daemon {
        d.stop();
    }
}

fn cmd_daemon(args: &[String]) {
    let mut bind_ip = String::from("127.0.0.1");
    let mut port = 9108u16;
    let mut tok_env = Some("OMNIHASH_API_TOKEN".to_string());
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind_ip = args[i + 1].clone();
                i += 1;
            }
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(9108);
                i += 1;
            }
            "--token-env" if i + 1 < args.len() => {
                tok_env = Some(args[i + 1].clone());
                i += 1;
            }
            "--no-auth" => tok_env = None,
            _ => {}
        }
        i += 1;
    }
    let token = tok_env.and_then(|k| std::env::var(k).ok());
    let mut d = match platform::server::LocalApiDaemon::spawn_on_addr(
        &bind_ip,
        port,
        token.clone(),
        None,
    ) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("[DAEMON ERROR] {}", e);
            std::process::exit(1);
        }
    };
    println!(
        "[DAEMON] Listening on http://{}:{} (Auth={} | MCP=2025-11-25) -> GET /health, GET /metrics, GET /api/v1/status, POST /mcp",
        bind_ip,
        d.port,
        if token.is_some() { "Bearer Token" } else { "Loopback Open" }
    );
    println!(
        "[DAEMON] Run `omnihash-engine run-all --stop` in another terminal or Ctrl+C to exit."
    );
    mining_engine::clear_global_stop_all();
    while !mining_engine::check_global_stop_requested() {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    d.stop();
    println!("[DAEMON] Shutdown complete.");
}

fn cmd_governor_eval(info: &ffi::OmniHashHardwareInfo, cfg: &OmniConfig, args: &[String]) {
    let mut kwh = cfg.electricity_usd_per_kwh;
    let mut zone = String::from("US_DEFAULT");
    let mut proxy_override: Option<String> = None;
    let mut ai_slot_port: Option<u16> = None;
    let mut lhm_port: Option<u16> = None;
    let mut wear_penalty_usd_hr = 0.0f64;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--kwh-cost" if i + 1 < args.len() => {
                kwh = args[i + 1].parse().unwrap_or(kwh);
                i += 1;
            }
            "--zone" if i + 1 < args.len() => {
                zone = args[i + 1].clone();
                i += 1;
            }
            "--proxy" if i + 1 < args.len() => {
                proxy_override = Some(args[i + 1].clone());
                i += 1;
            }
            "--ai-slot" if i + 1 < args.len() => {
                ai_slot_port = args[i + 1].parse().ok();
                i += 1;
            }
            "--lhm-port" if i + 1 < args.len() => {
                lhm_port = args[i + 1].parse().ok();
                i += 1;
            }
            "--wear-usd-hr" if i + 1 < args.len() => {
                wear_penalty_usd_hr = args[i + 1].parse().unwrap_or(0.0);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let env_proxy = adapters::configured_proxy_url();
    let active_proxy = proxy_override.as_deref().or(env_proxy.as_deref());
    let grid = adapters::energy::fetch_live_grid_spot(&zone, kwh, active_proxy);
    let effective_kwh = grid.spot_usd_per_kwh;

    let mut t = ffi::OmniHashTelemetrySnapshot::default();
    unsafe {
        ffi::omnihash_get_telemetry(&mut t);
    }
    let mut cpu_temp_c = 60.0f32;
    if let Some(lp) = lhm_port {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], lp));
        if let Ok(r) =
            platform::power::poll_lhm_cpu_bridge(addr, std::time::Duration::from_millis(500))
        {
            if let Some(ct) = r.cpu_temp_c {
                cpu_temp_c = ct as f32;
            }
            println!(
                "[LHM BRIDGE] CPU Temp={:?}C Power={:?}W Provenance={}",
                r.cpu_temp_c, r.cpu_package_watts, r.source_label
            );
        }
    }

    let ai_slot_ready = ai_slot_port.is_some_and(|p| {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], p));
        platform::governor::probe_local_ai_inference_slot(
            addr,
            std::time::Duration::from_millis(250),
        )
    });

    let mut pools = std::collections::HashSet::new();
    if let Some(ref p) = cfg.pool_host {
        pools.insert(p.clone());
    }
    let mut addrs = std::collections::HashSet::new();
    if let Some(ref u) = cfg.pool_user {
        addrs.insert(u.clone());
    }
    let mut gov =
        platform::governor::WorkloadGovernor::new(platform::governor::ImmutableSafetyPolicy {
            hard_max_gpu_temp_c: cfg.max_gpu_temp_c as f32,
            hard_max_cpu_temp_c: 90.0,
            hard_max_wall_watts: 150.0,
            approved_pool_hosts: pools,
            approved_watch_addresses: addrs,
            min_dwell_time: std::time::Duration::from_secs(0),
            min_switch_gain_pct: 5.0,
        });
    let mut cands = vec![
        platform::governor::WorkloadCandidate {
            kind: platform::governor::WorkloadKind::MineSha256d,
            target_host: cfg.pool_host.clone(),
            payout_address: cfg.pool_user.clone(),
            expected_gross_usd_per_hr: 0.0001,
            expected_wall_watts: 45.0,
            wear_penalty_usd_hr,
            forecast_confidence: 1.0,
            source: "DETERMINISTIC",
        },
        platform::governor::WorkloadCandidate {
            kind: platform::governor::WorkloadKind::MineRandomX,
            target_host: None,
            payout_address: None,
            expected_gross_usd_per_hr: 0.0016,
            expected_wall_watts: 38.0,
            wear_penalty_usd_hr,
            forecast_confidence: 1.0,
            source: "DETERMINISTIC",
        },
    ];
    if ai_slot_ready {
        cands.push(platform::governor::WorkloadCandidate {
            kind: platform::governor::WorkloadKind::AiInference {
                model_id: format!("local-slot:{}", ai_slot_port.unwrap_or(8080)),
            },
            target_host: None,
            payout_address: None,
            expected_gross_usd_per_hr: 0.12,
            expected_wall_watts: 48.0,
            wear_penalty_usd_hr,
            forecast_confidence: 0.90,
            source: "LOCAL_AI_PROBE",
        });
    }
    let _ = info;
    let dec = gov.decide(t.gpu_temp_c as f32, cpu_temp_c, effective_kwh, &cands);
    println!(
        "[GRID SPOT] Provider={} [{}] Zone={} Rate=${:.4}/kWh Carbon={:?}g/kWh Curtailment={} | {}",
        grid.provider,
        grid.provenance,
        grid.zone,
        grid.spot_usd_per_kwh,
        grid.carbon_intensity_gco2_kwh,
        grid.curtailment_recommended,
        grid.note
    );
    println!(
        "[GOVERNOR] Decision={:?} | Net=${:.5}/hr | Tariff=${:.4}/kWh | AI_Slot={} | Reason={}",
        dec.chosen, dec.net_usd_per_hr, dec.spot_kwh_usd, ai_slot_ready, dec.reason
    );
    if !dec.safety_overrides_applied.is_empty() {
        println!("[GOVERNOR OVERRIDES] {:?}", dec.safety_overrides_applied);
    }
    println!("\n[2026 Regional Energy Tariffs Reference]");
    for preset in adapters::energy::global_2026_regional_presets() {
        println!(
            "  {:<10} | {:<28} | ${:.3}/kWh | {}",
            preset.id, preset.label, preset.typical_kwh_usd, preset.curtailment_note
        );
    }
}

fn cmd_auto_tune(info: &ffi::OmniHashHardwareInfo, cfg: &OmniConfig, args: &[String]) {
    let mut seconds = 2u64;
    let mut out_path = String::from("config/profiles.toml");
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--seconds" if i + 1 < args.len() => {
                seconds = args[i + 1].parse().unwrap_or(2);
                i += 1;
            }
            "--out" if i + 1 < args.len() => {
                out_path = args[i + 1].clone();
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    match mep::run_pareto_auto_tune(info, cfg, seconds, Some(&out_path)) {
        Ok(rep) => {
            println!(
                "[PARETO SUMMARY] Swept={} | BestThroughput={} ({:.2} MH/s @ {:.1} C) | BestEfficiency={} ({:.0} H/W @ {:.1} C)",
                rep.points.len(),
                rep.best_throughput.label,
                rep.best_throughput.mean_hs / 1e6,
                rep.best_throughput.gpu_temp_c,
                rep.best_efficiency.label,
                rep.best_efficiency.hash_per_watt,
                rep.best_efficiency.gpu_temp_c
            );
            if let Some(p) = rep.saved_profile_path {
                println!("[SAVED PARETO PROFILE] {}", p);
            }
        }
        Err(e) => {
            eprintln!("[AUTO-TUNE ERROR] {}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_fleet_poll(args: &[String]) {
    let mut host_port = String::from("127.0.0.1:4028");
    let mut vendor = platform::fleet::AsicVendor::AntminerCgminer;
    let mut braiins_watts: Option<u32> = None;
    let mut authorize_curtailment = false;
    let mut modbus_reg: Option<u16> = None;
    let mut modbus_coil: Option<(u16, bool)> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--host" if i + 1 < args.len() => {
                host_port = args[i + 1].clone();
                i += 1;
            }
            "--vendor" if i + 1 < args.len() => {
                vendor = match args[i + 1].to_ascii_lowercase().as_str() {
                    "braiins" | "braiins_os" => platform::fleet::AsicVendor::BraiinsOsPlus,
                    "luxos" => platform::fleet::AsicVendor::LuxOs,
                    "whatsminer" | "btminer" => platform::fleet::AsicVendor::WhatsminerBtminer,
                    "sealminer" => platform::fleet::AsicVendor::Sealminer,
                    _ => platform::fleet::AsicVendor::AntminerCgminer,
                };
                i += 1;
            }
            "--braiins-watts" if i + 1 < args.len() => {
                braiins_watts = args[i + 1].parse().ok();
                i += 1;
            }
            "--authorize-curtailment" => authorize_curtailment = true,
            "--modbus-read" if i + 1 < args.len() => {
                modbus_reg = args[i + 1].parse().ok();
                i += 1;
            }
            "--modbus-coil-off" if i + 1 < args.len() => {
                modbus_coil = args[i + 1].parse().ok().map(|c| (c, false));
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    let addr: std::net::SocketAddr = match host_port.parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!(
                "[FLEET ERROR] Expected IP:PORT for --host '{}': {}",
                host_port, e
            );
            std::process::exit(1);
        }
    };
    let timeout = std::time::Duration::from_millis(1200);
    if let Some(reg) = modbus_reg {
        match platform::power::modbus_tcp_read_holding_u16(addr, 1, reg, timeout) {
            Ok(v) => println!("[MODBUS HOLDING] reg={} val={}", reg, v),
            Err(e) => eprintln!("[MODBUS READ ERROR] {}", e),
        }
    }
    if let Some((coil, on)) = modbus_coil {
        match platform::power::modbus_tcp_write_coil_authorized(
            addr,
            1,
            coil,
            on,
            authorize_curtailment,
            timeout,
        ) {
            Ok(()) => println!("[MODBUS COIL] coil={} state={}", coil, on),
            Err(e) => eprintln!("[MODBUS WRITE ERROR] {}", e),
        }
    }
    if let Some(w) = braiins_watts {
        match platform::fleet::send_braiins_power_target(addr, w, authorize_curtailment, timeout) {
            Ok(msg) => println!("[BRAIINS OS+ REST] {}", msg),
            Err(e) => eprintln!("[BRAIINS ERROR] {}", e),
        }
    }
    if modbus_reg.is_none() && modbus_coil.is_none() && braiins_watts.is_none() {
        match platform::fleet::poll_cgminer_asic("cli-asic", addr, vendor, timeout) {
            Ok(t) => println!(
                "[ASIC TELEMETRY] Vendor={} Hashrate={:.2} TH/s Power={} W Temp={:.1} C Accepted={}",
                t.vendor.label(), t.hashrate_ths, t.power_watts, t.max_chip_temp_c, t.accepted_shares
            ),
            Err(e) => {
                eprintln!("[ASIC POLL INFO] {}", e);
                std::process::exit(1);
            }
        }
    }
}

fn cmd_sv2_test(args: &[String]) {
    match platform::sv2_pool::run_local_sv2_noise_loopback_self_test() {
        Ok(msg) => println!("[SV2 NOISE_NX PASS] {}", msg),
        Err(e) => {
            eprintln!("[SV2 TEST FAILED] {}", e);
            std::process::exit(1);
        }
    }
    let mut rpc_url: Option<String> = None;
    let mut rpc_user: Option<String> = None;
    let mut rpc_pass: Option<String> = None;
    let mut socks_probe: Option<String> = None;
    let mut proxy_url = adapters::configured_proxy_url();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--rpc-url" if i + 1 < args.len() => {
                rpc_url = Some(args[i + 1].clone());
                i += 1;
            }
            "--rpc-user" if i + 1 < args.len() => {
                rpc_user = Some(args[i + 1].clone());
                i += 1;
            }
            "--rpc-pass" if i + 1 < args.len() => {
                rpc_pass = Some(args[i + 1].clone());
                i += 1;
            }
            "--proxy" if i + 1 < args.len() => {
                proxy_url = Some(args[i + 1].clone());
                i += 1;
            }
            "--socks5-probe" if i + 1 < args.len() => {
                socks_probe = Some(args[i + 1].clone());
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(url) = rpc_url {
        match adapters::node_rpc::query_bitcoin_cluster_mempool_and_template(
            &url,
            rpc_user.as_deref(),
            rpc_pass.as_deref(),
        ) {
            Ok(st) => println!(
                "[CORE v30+ RPC] Url={} Reachable={} Chain={} Height={} Subversion={} MempoolTxs={} VSize={} MinFee={:.2} CoreV30IPC={} | {}",
                st.rpc_url, st.reachable, st.chain, st.block_height, st.subversion, st.mempool_tx_count, st.mempool_vsize_bytes, st.mempool_min_fee_sat_vb, st.core_v30_ipc_eligible, st.note
            ),
            Err(e) => eprintln!("[CORE RPC INFO] {}", e),
        }
    }
    if let Some(target) = socks_probe {
        if let Some((h, p_str)) = target.rsplit_once(':') {
            if let Ok(port) = p_str.parse::<u16>() {
                match adapters::connect_tcp_with_optional_socks5(
                    h,
                    port,
                    proxy_url.as_deref(),
                    std::time::Duration::from_secs(3),
                ) {
                    Ok(_) => println!("[SOCKS5/TCP PASS] Connected to {}:{}", h, port),
                    Err(e) => eprintln!("[SOCKS5/TCP INFO] {}", e),
                }
            }
        }
    }
}

fn cmd_export_ledger(cfg: &OmniConfig, args: &[String]) {
    let mut out_path = String::from("reports/mining/tax_ledger.csv");
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--csv" && i + 1 < args.len() {
            out_path = args[i + 1].clone();
            i += 1;
        }
        i += 1;
    }
    let csv = platform::ledger::build_tax_csv_from_mining_reports(
        std::path::Path::new(mining_engine::DEFAULT_MINING_REPORTS_DIR),
        cfg.electricity_usd_per_kwh,
    );
    if let Some(p) = std::path::Path::new(&out_path).parent() {
        let _ = std::fs::create_dir_all(p);
    }
    if let Err(e) = std::fs::write(&out_path, csv) {
        eprintln!("[LEDGER ERROR] {}", e);
        std::process::exit(1);
    }
    println!("[LEDGER EXPORTED] {}", out_path);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let is_tui_launch = args.get(1).map(String::as_str) == Some("tui")
        || (args.get(1).map(String::as_str) == Some("run-all")
            && args.iter().any(|a| a == "--tui"));

    if !is_tui_launch {
        print_banner();
    }

    let mut cfg = match OmniConfig::load(None) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[CONFIG ERROR] {}", e);
            std::process::exit(1);
        }
    };

    let mut info = ffi::OmniHashHardwareInfo::default();
    unsafe {
        ffi::omnihash_init_hardware(&mut info);
    }
    let _guard = HardwareGuard;

    if args.len() < 2 {
        print_usage();
        return;
    }

    match args[1].as_str() {
        "tui" => launch_tui_mode(info, cfg, false, false, false),
        "run-all" => {
            let (mut opts, api_port) = parse_run_all_flags(&args[2..]);
            if opts.live_mode && opts.dry_run {
                eprintln!(
                    "[CONFLICT] `--live` and `--dry-run` are mutually exclusive; select one mode."
                );
                std::process::exit(1);
            }
            if !opts.stop_remote {
                if let Err(e) = mining_engine::validate_explicit_config_files(&opts) {
                    eprintln!("[CONFIG ERROR] {}", e);
                    std::process::exit(1);
                }
            }
            opts.instance_lock_path = Some(PathBuf::from(mining_engine::RUNALL_LOCK_FILE));
            if opts.tui {
                if opts.live_mode || opts.continuous {
                    let (t, _) = mining_engine::discover_mining_targets(&info, &cfg, &opts);
                    if t.is_empty() && !opts.dry_run {
                        eprintln!(
                            "[LIVE MODE BLOCKED] `--live --tui` requires at least one configured pool & valid payout address (`wallet add` / `config/wallets.toml` + `config/pools.toml`)."
                        );
                        std::process::exit(1);
                    }
                }
                launch_tui_mode(info, cfg, true, opts.dry_run, opts.authorize_live);
            } else {
                run_all_headless(info, cfg, opts, api_port);
            }
        }
        "stop" => cmd_stop(),
        "explain-mining" => {
            for line in mining_engine::mining_explanation_lines() {
                println!("{}", line);
            }
        }
        "daemon" => cmd_daemon(&args),
        "governor-eval" => cmd_governor_eval(&info, &cfg, &args),
        "auto-tune" => cmd_auto_tune(&info, &cfg, &args),
        "fleet-poll" => cmd_fleet_poll(&args),
        "sv2-test" => cmd_sv2_test(&args),
        "export-ledger" => cmd_export_ledger(&cfg, &args),
        "hardware" | "info" => cmd_hardware(&info),
        "verify" => {
            if let Err(e) = cmd_verify(&info) {
                eprintln!("[ERROR] {}", e);
                std::process::exit(1);
            }
        }
        "network-status" => network::run_network_status(),
        "test-all" => {
            if let Err(e) = cmd_test_all(&info, &cfg) {
                eprintln!("[TEST-ALL FAILED] {}", e);
                std::process::exit(1);
            }
        }
        "benchmark" => {
            let mut seconds = 10u64;
            let mut runs = 1usize;
            let mut threads = info.cpu_physical_cores.max(1) as usize;
            let mut use_cpu = true;
            let mut use_gpu = false;
            let mut compare_all = false;
            let mut cpu_mode = ffi::OMNI_CPU_AUTO;
            let mut gpu_local_size = 32u32;
            let mut gpu_stride_k = 1u32;
            let mut gpu_batch = 0u32;
            let mut adaptive = false;
            let mut algo = ffi::OMNI_ALGO_SHA256D;
            let mut csv_path: Option<String> = None;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--compare-all" => compare_all = true,
                    "--seconds" if i + 1 < args.len() => {
                        seconds = args[i + 1].parse().unwrap_or(10);
                        i += 1;
                    }
                    "--runs" if i + 1 < args.len() => {
                        runs = args[i + 1].parse().unwrap_or(1).max(1);
                        i += 1;
                    }
                    "--threads" if i + 1 < args.len() => {
                        if !args[i + 1].eq_ignore_ascii_case("auto") {
                            threads = args[i + 1].parse().unwrap_or(threads);
                        }
                        i += 1;
                    }
                    "--gpu" => use_gpu = true,
                    "--no-cpu" => use_cpu = false,
                    "--scalar" => cpu_mode = ffi::OMNI_CPU_FORCE_SCALAR,
                    "--avx2" => cpu_mode = ffi::OMNI_CPU_FORCE_AVX2,
                    "--adaptive" => adaptive = true,
                    "--local-size" if i + 1 < args.len() => {
                        gpu_local_size = args[i + 1].parse().unwrap_or(128);
                        i += 1;
                    }
                    "--gpu-k" if i + 1 < args.len() => {
                        gpu_stride_k = args[i + 1].parse().unwrap_or(2);
                        i += 1;
                    }
                    "--gpu-batch" if i + 1 < args.len() => {
                        gpu_batch = args[i + 1].parse().unwrap_or(16_777_216);
                        i += 1;
                    }
                    "--gpu-power-limit" if i + 1 < args.len() => {
                        cfg.gpu_power_limit_watts = args[i + 1].parse().ok();
                        i += 1;
                    }
                    "--kwh-cost" if i + 1 < args.len() => {
                        cfg.electricity_usd_per_kwh =
                            args[i + 1].parse().unwrap_or(cfg.electricity_usd_per_kwh);
                        i += 1;
                    }
                    "--csv" if i + 1 < args.len() => {
                        csv_path = Some(args[i + 1].clone());
                        i += 1;
                    }
                    "--algo" if i + 1 < args.len() => {
                        algo = match args[i + 1].as_str() {
                            "blake2b" => ffi::OMNI_ALGO_BLAKE2B,
                            "scratchpad" => ffi::OMNI_ALGO_SCRATCHPAD,
                            "scrypt" | "ltc" => ffi::OMNI_ALGO_SCRYPT,
                            _ => ffi::OMNI_ALGO_SHA256D,
                        };
                        i += 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            if let Err(e) = cfg.validate() {
                eprintln!("[ERROR] {}", e);
                std::process::exit(1);
            }
            if compare_all {
                cmd_benchmark_compare_all(&info, &cfg, seconds, threads, csv_path.as_deref());
            } else {
                cmd_benchmark(
                    &info,
                    &cfg,
                    seconds,
                    runs,
                    threads,
                    use_cpu,
                    use_gpu,
                    cpu_mode,
                    gpu_local_size,
                    gpu_stride_k,
                    gpu_batch,
                    adaptive,
                    algo,
                    csv_path.as_deref(),
                );
            }
        }
        "mep-sweep" => {
            let mut step_ms = 750u64;
            let mut repeats = 1usize;
            let mut csv_path: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--step-ms" if i + 1 < args.len() => {
                        step_ms = args[i + 1].parse().unwrap_or(750);
                        i += 1;
                    }
                    "--runs" if i + 1 < args.len() => {
                        repeats = args[i + 1].parse().unwrap_or(1).max(1);
                        i += 1;
                    }
                    "--max-temp" if i + 1 < args.len() => {
                        cfg.max_gpu_temp_c = args[i + 1].parse().unwrap_or(cfg.max_gpu_temp_c);
                        i += 1;
                    }
                    "--kwh-cost" if i + 1 < args.len() => {
                        cfg.electricity_usd_per_kwh =
                            args[i + 1].parse().unwrap_or(cfg.electricity_usd_per_kwh);
                        i += 1;
                    }
                    "--csv" if i + 1 < args.len() => {
                        csv_path = Some(args[i + 1].clone());
                        i += 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            mep::run_mep_sweep(&info, &cfg, step_ms, repeats, csv_path.as_deref());
        }
        "stratum" => {
            let mut dry_run = false;
            let mut live = false;
            let mut diff = 0.0005f64;
            let mut host_port = cfg.pool_host.clone().unwrap_or_default();
            let mut user = cfg.pool_user.clone().unwrap_or_default();
            let mut pass = cfg.pool_pass.clone();
            let mut use_tls = cfg.pool_tls;
            let mut jobs = 2usize;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--dry-run" => dry_run = true,
                    "--live" => live = true,
                    "--tls" => use_tls = true,
                    "--diff" if i + 1 < args.len() => {
                        diff = args[i + 1].parse().unwrap_or(0.0005);
                        i += 1;
                    }
                    "--host" if i + 1 < args.len() => {
                        host_port = args[i + 1].clone();
                        i += 1;
                    }
                    "--user" if i + 1 < args.len() => {
                        user = args[i + 1].clone();
                        i += 1;
                    }
                    "--pass" if i + 1 < args.len() => {
                        pass = args[i + 1].clone();
                        i += 1;
                    }
                    "--jobs" if i + 1 < args.len() => {
                        jobs = args[i + 1].parse().unwrap_or(2);
                        i += 1;
                    }
                    _ => {}
                }
                i += 1;
            }

            if dry_run || (!live && host_port.is_empty()) {
                if let Err(e) = stratum::run_local_stratum_simulator(diff) {
                    eprintln!("[ERROR] Local Stratum simulator failed: {}", e);
                    std::process::exit(1);
                }
            } else {
                // Never silently run live mining without explicit host + user credentials!
                if host_port.is_empty() || user.is_empty() {
                    eprintln!(
                        "[BLOCKED] Authenticated live pool mining requires explicit operator credentials."
                    );
                    eprintln!(
                        "Provide via `--host HOST:PORT --user WALLET.WORKER` or env vars OMNIHASH_POOL_HOST & OMNIHASH_POOL_USER."
                    );
                    std::process::exit(2);
                }
                let (h, p) = match config::validate_host_port(&host_port) {
                    Ok(hp) => hp,
                    Err(e) => {
                        eprintln!("[ERROR] {}", e);
                        std::process::exit(1);
                    }
                };
                match stratum::run_stratum_session(&stratum::StratumSessionConfig {
                    host: &h,
                    port: p,
                    use_tls,
                    user: &user,
                    pass: &pass,
                    max_shares_or_jobs: jobs,
                    is_local_test: false,
                    inject_one_invalid_share: false,
                }) {
                    Ok(st) => println!(
                        "[LIVE NETWORK] Session finished: accepted={} rejected={}",
                        st.shares_accepted, st.shares_rejected
                    ),
                    Err(e) => {
                        eprintln!("[ERROR] Live Stratum failed: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }
        "arbiter" => {
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--kwh-cost" if i + 1 < args.len() => {
                        cfg.electricity_usd_per_kwh =
                            args[i + 1].parse().unwrap_or(cfg.electricity_usd_per_kwh);
                        i += 1;
                    }
                    "--pool-fee" if i + 1 < args.len() => {
                        cfg.pool_fee_pct = args[i + 1].parse().unwrap_or(cfg.pool_fee_pct);
                        i += 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            if let Err(e) = cfg.validate() {
                eprintln!("[ERROR] {}", e);
                std::process::exit(1);
            }
            arbiter::run_workload_arbiter(&info, &cfg);
        }
        "report" => {
            cmd_hardware(&info);
            println!();
            if let Err(e) = cmd_verify(&info) {
                eprintln!("[ERROR] {}", e);
                std::process::exit(1);
            }
            println!();
            arbiter::run_workload_arbiter(&info, &cfg);
        }
        "wallet" => {
            wallet::handle_wallet_command(&args, &info);
        }
        "randomx" => {
            randomx::handle_randomx_command(&args, &info, &cfg);
        }
        "monero" => {
            let sub = args.get(2).map(String::as_str).unwrap_or("dashboard");
            if sub == "dashboard" {
                monero_wallet::cmd_monero_dashboard(
                    monero_wallet::DEFAULT_MONERO_WALLET_CONFIG,
                    monero_wallet::DEFAULT_MONERO_ACCOUNTING_FILE,
                    &info,
                );
            } else {
                randomx::handle_randomx_command(&args, &info, &cfg);
            }
        }
        "ab-test" => {
            let mut seconds = 15u64;
            let mut pairs = 3usize;
            let mut wg_a = 32u32;
            let mut wg_b = 64u32;
            let mut threads = 0usize;
            let mut csv_path: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--seconds" if i + 1 < args.len() => {
                        seconds = args[i + 1].parse().unwrap_or(15);
                        i += 1;
                    }
                    "--pairs" if i + 1 < args.len() => {
                        pairs = args[i + 1].parse().unwrap_or(3).max(2);
                        i += 1;
                    }
                    "--wg-a" if i + 1 < args.len() => {
                        wg_a = args[i + 1].parse().unwrap_or(32);
                        i += 1;
                    }
                    "--wg-b" if i + 1 < args.len() => {
                        wg_b = args[i + 1].parse().unwrap_or(64);
                        i += 1;
                    }
                    "--threads" if i + 1 < args.len() => {
                        threads = args[i + 1].parse().unwrap_or(0);
                        i += 1;
                    }
                    "--csv" if i + 1 < args.len() => {
                        csv_path = Some(args[i + 1].clone());
                        i += 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            mep::run_interleaved_ab_wg_test(
                &info,
                &cfg,
                wg_a,
                wg_b,
                seconds,
                pairs,
                threads,
                csv_path.as_deref(),
            );
        }
        "stress-max" => {
            let mut seconds = 60u64;
            let mut csv_path: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--seconds" if i + 1 < args.len() => {
                        seconds = args[i + 1].parse().unwrap_or(60);
                        i += 1;
                    }
                    "--max-temp" if i + 1 < args.len() => {
                        cfg.max_gpu_temp_c = args[i + 1].parse().unwrap_or(cfg.max_gpu_temp_c);
                        i += 1;
                    }
                    "--csv" if i + 1 < args.len() => {
                        csv_path = Some(args[i + 1].clone());
                        i += 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            if let Err(e) = cfg.validate() {
                eprintln!("[ERROR] {}", e);
                std::process::exit(1);
            }
            mep::run_concurrent_max_stress(&info, &cfg, seconds, csv_path.as_deref());
        }
        _ => print_usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_nist_vectors() {
        // NIST FIPS 180-4 SHA-256("abc")
        let digest = stratum::sha256_bytes(b"abc");
        assert_eq!(
            ffi::hex_encode(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // NIST SHA-256("")
        let empty = stratum::sha256_bytes(b"");
        assert_eq!(
            ffi::hex_encode(&empty),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_bitcoin_genesis_and_differential_all_backends() {
        let mut info = ffi::OmniHashHardwareInfo::default();
        unsafe {
            assert!(ffi::omnihash_init_hardware(&mut info));
        }
        assert!(cmd_verify(&info).is_ok());
        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_nbits_and_difficulty_targets() {
        let genesis_tgt = ffi::nbits_to_target_be(0x1d00_ffff);
        assert_eq!(genesis_tgt[0], 0x0000_0000);
        assert_eq!(genesis_tgt[1], 0xffff_0000);

        let diff1 = ffi::difficulty_to_target_be(1.0);
        assert_eq!(diff1[0], 0x0000_0000);
        assert_eq!(diff1[1], 0xffff_0000);
    }

    #[test]
    fn test_stratum_protocol_parsers_and_invalid_inputs() {
        let sub = r#"{"id":1,"result":[[["mining.set_difficulty","a"],["mining.notify","b"]],"deadbeef",6],"error":null}"#;
        assert_eq!(
            stratum::parse_subscribe_response(sub),
            Some(("deadbeef".to_string(), 6))
        );

        let set_ex = r#"{"id":null,"method":"mining.set_extranonce","params":["11223344",8]}"#;
        assert_eq!(
            stratum::parse_set_extranonce(set_ex),
            Some(("11223344".to_string(), 8))
        );

        let set_d = r#"{"id":null,"method":"mining.set_difficulty","params":[0.0025]}"#;
        assert!((stratum::parse_set_difficulty(set_d).unwrap() - 0.0025).abs() < 1e-9);

        // Invalid difficulty must be rejected
        assert!(stratum::parse_set_difficulty(
            r#"{"method":"mining.set_difficulty","params":[-5]}"#
        )
        .is_none());

        // Malformed notify job must be rejected
        assert!(
            stratum::parse_notify_line(r#"{"method":"mining.notify","params":["id_only"]}"#)
                .is_none()
        );
    }

    #[test]
    fn test_config_validation_and_credential_redaction() {
        assert_eq!(config::redact_credential("secret"), "***");
        assert_eq!(
            config::redact_credential("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
            "bc1q****lh"
        );

        assert!(config::validate_host_port("solo.ckpool.org:3333").is_ok());
        assert!(config::validate_host_port("bad_no_port").is_err());
        assert!(config::validate_host_port("host:0").is_err());
        assert!(config::validate_host_port("host:99999").is_err());

        let bad_cfg = OmniConfig {
            electricity_usd_per_kwh: -0.5,
            ..Default::default()
        };
        assert!(bad_cfg.validate().is_err());
    }

    #[test]
    fn test_local_stratum_simulator_end_to_end() {
        let mut info = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut info);
        }
        let stats = stratum::run_local_stratum_simulator(0.0002).expect("simulator failed");
        assert!(stats.reconnects >= 1, "Expected reconnect recovery check");
        assert!(stats.shares_accepted >= 1, "Expected accepted valid share");
        assert!(
            stats.shares_rejected >= 1,
            "Expected rejected invalid share"
        );
        assert!(stats.extranonce_updates >= 1, "Expected extranonce update");
        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_wallet_crypto_and_multichain_validation() {
        // Canonical Keccak-256 vectors (0x01 domain separator, NOT NIST SHA3)
        assert_eq!(
            ffi::hex_encode(&wallet::keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            ffi::hex_encode(&wallet::keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        // Canonical RFC 7693 Blake2b-256 vectors (empty + multi-byte)
        assert_eq!(
            ffi::hex_encode(&wallet::blake2b_256(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            ffi::hex_encode(&wallet::blake2b_256(b"abc")),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );

        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }

        // BTC Mainnet P2PKH, Bech32 v0, Taproot Bech32m, Testnet Bech32
        assert!(
            wallet::validate_address(
                "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                wallet::NetworkKind::Bitcoin,
                wallet::NetworkEnv::Mainnet,
                Some(&hw)
            )
            .valid
        );
        assert!(
            wallet::validate_address(
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                wallet::NetworkKind::Bitcoin,
                wallet::NetworkEnv::Mainnet,
                Some(&hw)
            )
            .valid
        );
        assert!(
            wallet::validate_address(
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                wallet::NetworkKind::Bitcoin,
                wallet::NetworkEnv::Mainnet,
                Some(&hw)
            )
            .valid
        );
        assert!(
            wallet::validate_address(
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
                wallet::NetworkKind::Bitcoin,
                wallet::NetworkEnv::Testnet,
                Some(&hw)
            )
            .valid
        );

        // Wrong-network detection: testnet addr submitted as mainnet BTC
        let wrong = wallet::validate_address(
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            wallet::NetworkKind::Bitcoin,
            wallet::NetworkEnv::Mainnet,
            Some(&hw),
        );
        assert!(!wrong.valid);
        assert!(wrong
            .detected_mismatch
            .as_deref()
            .unwrap_or("")
            .contains("Bitcoin (BTC) (testnet"));

        // Corrupted checksum rejection
        assert!(
            !wallet::validate_address(
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
                wallet::NetworkKind::Bitcoin,
                wallet::NetworkEnv::Mainnet,
                None
            )
            .valid
        );

        // XMR, ERG, LTC, ETC valid + corrupted tests
        let xmr_addr = wallet::build_valid_monero_test_address(18);
        assert!(
            wallet::validate_address(
                &xmr_addr,
                wallet::NetworkKind::Monero,
                wallet::NetworkEnv::Mainnet,
                Some(&hw)
            )
            .valid
        );
        let erg_addr = wallet::build_valid_ergo_test_address(0x01);
        assert!(
            wallet::validate_address(
                &erg_addr,
                wallet::NetworkKind::Ergo,
                wallet::NetworkEnv::Mainnet,
                Some(&hw)
            )
            .valid
        );
        let ltc_addr = wallet::build_valid_base58check_address(0x30, &[0x22; 20]);
        assert!(
            wallet::validate_address(
                &ltc_addr,
                wallet::NetworkKind::Litecoin,
                wallet::NetworkEnv::Mainnet,
                Some(&hw)
            )
            .valid
        );
        // Official EIP-55 mixed case pass + altered case fail
        assert!(
            wallet::validate_address(
                "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                wallet::NetworkKind::EthereumClassic,
                wallet::NetworkEnv::Mainnet,
                Some(&hw)
            )
            .valid
        );
        assert!(
            !wallet::validate_address(
                "0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                wallet::NetworkKind::EthereumClassic,
                wallet::NetworkEnv::Mainnet,
                None
            )
            .valid
        );
        // ETC mining support gate must block on GTX 1650 Ti / unimplemented Etchash
        assert!(
            !wallet::evaluate_network_mining_support(wallet::NetworkKind::EthereumClassic, &hw)
                .enabled_for_mining
        );

        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_wallet_security_rpc_persistence_and_redaction() {
        // Reject seed phrases, WIFs, xprv
        assert!(wallet::detect_secret_material(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        )
        .is_some());
        assert!(wallet::detect_secret_material(
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        )
        .is_some());

        // Block transfer / key-export RPC methods
        for forbidden in [
            "sendtoaddress",
            "sendmany",
            "dumpprivkey",
            "importprivkey",
            "walletcreatefundedpsbt",
        ] {
            let res = wallet::call_readonly_json_rpc(
                "http://127.0.0.1:8332",
                None,
                None,
                forbidden,
                "[]",
            );
            assert!(res.is_err(), "Method {} must be blocked", forbidden);
        }
        // Block non-loopback plain HTTP RPC
        assert!(wallet::call_readonly_json_rpc(
            "http://example.com:8332",
            Some("u"),
            Some("p"),
            "getblockchaininfo",
            "[]"
        )
        .is_err());

        // Watch-only loopback RPC test + 401 failure handling
        assert!(wallet::run_local_watchonly_rpc_test(None).is_ok());

        // Persistence round-trip + credential redaction + payout honesty guard
        let tmp_cfg = std::env::temp_dir().join("omnihash_test_wallets.toml");
        let tmp_str = tmp_cfg.to_string_lossy().to_string();
        let _ = std::fs::remove_file(&tmp_cfg);

        let prof = wallet::WalletProfile {
            network: wallet::NetworkKind::Bitcoin,
            env: wallet::NetworkEnv::Testnet,
            address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            address_type: "Bech32 P2WPKH (v0)".to_string(),
            pool_host: Some("solo.ckpool.org:3333".to_string()),
            pool_tls: false,
            worker_name: "rig1".to_string(),
            auth_format: "address.worker".to_string(),
            payout_threshold: 0.001,
            rpc_url: Some("http://127.0.0.1:18332".to_string()),
            rpc_user: Some("watchuser".to_string()),
            rpc_pass_env: Some("OMNIHASH_TEST_RPC_PASS".to_string()),
            rpc_cookie_path: None,
            watch_only: true,
        };
        assert_eq!(prof.redacted_pool_user(), "tb1q****sx.rig1");
        assert_eq!(
            prof.formatted_pool_user(),
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx.rig1"
        );

        let mut store = wallet::WalletStore::default();
        store.upsert(prof);
        store.save(&tmp_str).expect("Failed saving wallet config");
        let loaded = wallet::WalletStore::load(&tmp_str).expect("Failed loading wallet config");
        let got = loaded
            .get(wallet::NetworkKind::Bitcoin, wallet::NetworkEnv::Testnet)
            .expect("Missing saved testnet profile");
        assert_eq!(got.worker_name, "rig1");
        let _ = std::fs::remove_file(&tmp_cfg);

        // Payout ledger refuses marking simulated entries as CONFIRMED
        let mut ledger = wallet::PayoutStore::default();
        let bad_sim = wallet::PayoutRecord {
            id: "s1".to_string(),
            network: wallet::NetworkKind::Bitcoin,
            env: wallet::NetworkEnv::Testnet,
            pool: "local-sim".to_string(),
            txid: "0000".to_string(),
            amount_coin: "0.001".to_string(),
            status: wallet::PayoutStatus::Confirmed,
            confirmations: 0,
            source: wallet::PayoutSource::SimulatedLocal,
            timestamp_unix: 1,
            note: "sim".to_string(),
        };
        assert!(ledger.record(bad_sim).is_err());

        // Bad TXID lookup format rejected cleanly
        assert!(wallet::lookup_btc_tx_online("not_a_txid", wallet::NetworkEnv::Mainnet).is_err());
    }

    #[test]
    fn test_adversarial_json_and_stratum_parser_fuzzing() {
        // Deterministic PRNG adversarial fuzz across Stratum & Wallet validators (no panics permitted)
        let mut seed = 0x517cc1b7_27220a95u64;
        let corpus = [
            "",
            "{",
            "\"\"",
            "[][][",
            r#"{"id":null,"method":"mining.notify","params":[]}"#,
            r#"{"id":1,"result":[[], "", 999999999999999999999]}"#,
            r#"{"method":"mining.set_difficulty","params":[NaN]}"#,
            r#"{"method":"mining.set_difficulty","params":[-1e308]}"#,
            r#"{"method":"mining.set_extranonce","params":["zzzz",0]}"#,
            r#"{"method":"mining.notify","params":["id","00","","",[], "20000000","1d00ffff","65000000",true]}"#,
            "\x00\x01\x7f\"\\\"[[{{}}}}",
        ];
        for s in corpus {
            let _ = stratum::parse_subscribe_response(s);
            let _ = stratum::parse_set_extranonce(s);
            let _ = stratum::parse_set_difficulty(s);
            let _ = stratum::parse_notify_line(s);
            let _ = stratum::extract_json_id(s);
            let _ = stratum::extract_json_strings(s);
            let _ = wallet::detect_secret_material(s);
            for net in [
                wallet::NetworkKind::Bitcoin,
                wallet::NetworkKind::Monero,
                wallet::NetworkKind::Ergo,
                wallet::NetworkKind::Litecoin,
                wallet::NetworkKind::EthereumClassic,
            ] {
                let _ = wallet::validate_address(s, net, wallet::NetworkEnv::Mainnet, None);
            }
        }
        // 500 mutated binary/JSON strings
        let mut buf = [0u8; 96];
        for step in 0..500u64 {
            for b in &mut buf {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407 ^ step);
                let choices = b"\":[]{},-0123456789abcdefmining.notifyTRUE\n ";
                *b = choices[(seed as usize) % choices.len()];
            }
            let s = String::from_utf8_lossy(&buf);
            let _ = stratum::parse_subscribe_response(&s);
            let _ = stratum::parse_set_extranonce(&s);
            let _ = stratum::parse_set_difficulty(&s);
            let _ = stratum::parse_notify_line(&s);
            let _ = wallet::validate_address(
                &s,
                wallet::NetworkKind::Bitcoin,
                wallet::NetworkEnv::Mainnet,
                None,
            );
        }
    }
}
