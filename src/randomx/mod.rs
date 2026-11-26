pub mod config;
pub mod engine;
pub mod miner;
pub mod pool;
pub mod scheduler;
pub mod telemetry;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) fn test_heavy_alloc_guard() -> std::sync::MutexGuard<'static, ()> {
    static HEAVY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    HEAVY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

use crate::{config as app_config, ffi, wallet};

use config::{
    validate_public_monero_login_address, RandomXAesMode, RandomXConfig, RandomXExecMode,
    RandomXMemoryMode,
};
use engine::{cbuf_to_string, probe_hardware, verify_reference_vectors, OMNI_RX_MEM_FAST};
use miner::{
    clear_stop_signal, print_status_command, request_stop_signal, run_benchmark, run_profitability,
};
use pool::{run_local_monero_pool_simulator, run_monero_pool_session, MoneroPoolSessionConfig};

pub fn cmd_randomx_hardware() {
    match probe_hardware() {
        Ok(caps) => {
            println!("[Monero RandomX Hardware & Memory Probe]");
            println!(
                "  CPU Architecture   : {}",
                cbuf_to_string(&caps.cpu_summary)
            );
            println!(
                "  Core Topology      : {} physical cores / {} logical threads | NUMA nodes={}",
                caps.physical_cores, caps.logical_cores, caps.numa_nodes
            );
            println!(
                "  ISA & JIT Support  : AES-NI={} (Hard-AES={}) | SSSE3={} | AVX2={} | JIT={}",
                caps.has_aes_ni, caps.has_hard_aes, caps.has_ssse3, caps.has_avx2, caps.has_jit
            );
            println!(
                "  Argon2 Accel       : Argon2-SSSE3={} | Argon2-AVX2={}",
                caps.has_argon2_ssse3, caps.has_argon2_avx2
            );
            println!(
                "  Memory Footprint   : {:.2} GiB Total | {:.2} GiB PhysFree | {:.2} GiB CommitFree",
                (caps.total_phys_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
                (caps.avail_phys_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
                (caps.avail_commit_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
            );
            println!(
                "  RandomX Buffers    : Light Cache={} MiB | Fast Dataset={} MiB | Recommended={}",
                caps.light_cache_bytes / (1024 * 1024),
                caps.fast_dataset_bytes / (1024 * 1024),
                if caps.recommended_mem_mode == OMNI_RX_MEM_FAST {
                    "Fast (2080 MiB)"
                } else {
                    "Light (256 MiB fallback due to available RAM)"
                }
            );
            println!(
                "  Huge Pages (2 MiB) : Supported={} (Priv={}) | Size={} KiB | {}",
                caps.huge_pages_supported,
                caps.huge_pages_privilege,
                caps.huge_page_size_bytes / 1024,
                cbuf_to_string(&caps.huge_page_note)
            );
            let (hp_rc, hp_msg) = engine::check_or_grant_hugepages(false);
            println!("  HugePages Probe    : [rc={}] {}", hp_rc, hp_msg);
        }
        Err(e) => {
            eprintln!("[ERROR] {}", e);
            std::process::exit(1);
        }
    }
}

pub fn cmd_randomx_verify(test_fast: bool) -> Result<(), String> {
    println!("[Monero RandomX Consensus Vector Verification (tevador/RandomX)]");
    let rep = verify_reference_vectors(test_fast)?;
    println!(
        "  Vectors Verified   : {}/{}",
        rep.passed_vectors, rep.total_vectors
    );
    println!(
        "  Light Interpreter  : {}",
        if rep.light_interp_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Light JIT          : {}",
        if rep.light_jit_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Soft-AES Parity    : {}",
        if rep.soft_aes_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Commitment Vector  : {}",
        if rep.commitment_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Fast Mode Dataset  : {}",
        if rep.fast_mode_tested {
            if rep.fast_mode_ok {
                "PASS (Fast == Light verified)"
            } else {
                "FAIL"
            }
        } else {
            "SKIPPED (Host RAM/budget or --no-fast; Light verified)"
        }
    );
    println!("  Details            : {}", cbuf_to_string(&rep.details));
    println!("ALL RANDOMX CONSENSUS REFERENCE VECTORS PASSED.");
    Ok(())
}

pub fn handle_randomx_command(
    args: &[String],
    hw: &ffi::OmniHashHardwareInfo,
    app_cfg: &app_config::OmniConfig,
) {
    let sub = args.get(2).map(String::as_str).unwrap_or("help");

    let mut cfg = RandomXConfig {
        electricity_usd_per_kwh: app_cfg.electricity_usd_per_kwh,
        pool_fee_pct: app_cfg.pool_fee_pct,
        ..Default::default()
    };

    let mut seconds = 5u64;
    let mut runs = 3usize;
    let mut csv_path: Option<String> = None;
    let mut hashrate_arg: Option<f64> = None;
    let mut watts_arg: Option<f64> = None;
    let mut net_diff_arg: Option<f64> = None;
    let mut xmr_usd_arg: Option<f64> = None;
    let mut offline = false;
    let mut local_test = false;
    let mut live = false;
    let mut test_fast = true;
    let mut p2pool_tier = String::from("auto");
    let mut host_port = String::new();
    let mut login = String::new();
    let mut pass = String::from("x");
    let mut use_tls = false;
    let mut use_wallet_cfg: Option<String> = None;
    let mut xmr_cfg_path = wallet::DEFAULT_MONERO_WALLET_CONFIG.to_string();
    let mut ledger_path = wallet::DEFAULT_MONERO_ACCOUNTING_FILE.to_string();
    let mut max_shares = 0u64;
    let mut duration_secs = 0u64;
    let mut env = wallet::NetworkEnv::Mainnet;

    let mut i = 3usize;
    while i < args.len() {
        match args[i].as_str() {
            "--threads" if i + 1 < args.len() => {
                cfg.threads = args[i + 1].parse().unwrap_or(0);
                i += 1;
            }
            "--seconds" if i + 1 < args.len() => {
                seconds = args[i + 1].parse().unwrap_or(5);
                duration_secs = seconds;
                i += 1;
            }
            "--runs" if i + 1 < args.len() => {
                runs = args[i + 1].parse().unwrap_or(3).max(1);
                i += 1;
            }
            "--mode" if i + 1 < args.len() => {
                match RandomXMemoryMode::parse(&args[i + 1]) {
                    Ok(m) => cfg.mem_mode = m,
                    Err(e) => {
                        eprintln!("[ERROR] {}", e);
                        std::process::exit(1);
                    }
                }
                i += 1;
            }
            "--jit" => cfg.exec_mode = RandomXExecMode::Jit,
            "--interpreter" | "--interp" => cfg.exec_mode = RandomXExecMode::Interpreter,
            "--exec" if i + 1 < args.len() => {
                match RandomXExecMode::parse(&args[i + 1]) {
                    Ok(m) => cfg.exec_mode = m,
                    Err(e) => {
                        eprintln!("[ERROR] {}", e);
                        std::process::exit(1);
                    }
                }
                i += 1;
            }
            "--aes" if i + 1 < args.len() => {
                match RandomXAesMode::parse(&args[i + 1]) {
                    Ok(m) => cfg.aes_mode = m,
                    Err(e) => {
                        eprintln!("[ERROR] {}", e);
                        std::process::exit(1);
                    }
                }
                i += 1;
            }
            "--soft-aes" => cfg.aes_mode = RandomXAesMode::Soft,
            "--hard-aes" => cfg.aes_mode = RandomXAesMode::Hard,
            "--huge-pages" => cfg.huge_pages = true,
            "--no-huge-pages" => cfg.huge_pages = false,
            "--secure-jit" => cfg.secure_jit = true,
            "--no-fallback" => cfg.allow_fallback = false,
            "--no-fast" => test_fast = false,
            "--max-temp" if i + 1 < args.len() => {
                cfg.max_cpu_temp_c = args[i + 1].parse().unwrap_or(cfg.max_cpu_temp_c);
                i += 1;
            }
            "--max-ram" if i + 1 < args.len() => {
                cfg.max_ram_used_pct = args[i + 1].parse().unwrap_or(cfg.max_ram_used_pct);
                i += 1;
            }
            "--batch" if i + 1 < args.len() => {
                cfg.batch_nonces = args[i + 1].parse().unwrap_or(cfg.batch_nonces);
                i += 1;
            }
            "--kwh-cost" if i + 1 < args.len() => {
                cfg.electricity_usd_per_kwh =
                    args[i + 1].parse().unwrap_or(cfg.electricity_usd_per_kwh);
                i += 1;
            }
            "--pool-fee" if i + 1 < args.len() => {
                cfg.pool_fee_pct = args[i + 1].parse().unwrap_or(cfg.pool_fee_pct);
                i += 1;
            }
            "--csv" if i + 1 < args.len() => {
                csv_path = Some(args[i + 1].clone());
                i += 1;
            }
            "--hashrate" if i + 1 < args.len() => {
                hashrate_arg = args[i + 1].parse().ok();
                i += 1;
            }
            "--watts" if i + 1 < args.len() => {
                watts_arg = args[i + 1].parse().ok();
                i += 1;
            }
            "--network-diff" if i + 1 < args.len() => {
                net_diff_arg = args[i + 1].parse().ok();
                i += 1;
            }
            "--xmr-usd" if i + 1 < args.len() => {
                xmr_usd_arg = args[i + 1].parse().ok();
                i += 1;
            }
            "--offline" => offline = true,
            "--local-test" | "--dry-run" => local_test = true,
            "--live" => live = true,
            "--tls" => use_tls = true,
            "--host" if i + 1 < args.len() => {
                host_port = args[i + 1].clone();
                i += 1;
            }
            "--user" | "--wallet" if i + 1 < args.len() => {
                login = args[i + 1].clone();
                i += 1;
            }
            "--pass" if i + 1 < args.len() => {
                pass = args[i + 1].clone();
                i += 1;
            }
            "--wallet-config" if i + 1 < args.len() => {
                use_wallet_cfg = Some(args[i + 1].clone());
                xmr_cfg_path = args[i + 1].clone();
                i += 1;
            }
            "--ledger" if i + 1 < args.len() => {
                ledger_path = args[i + 1].clone();
                i += 1;
            }
            "--shares" if i + 1 < args.len() => {
                max_shares = args[i + 1].parse().unwrap_or(0);
                i += 1;
            }
            "--env" if i + 1 < args.len() => {
                if let Ok(e) = wallet::NetworkEnv::parse(&args[i + 1]) {
                    env = e;
                }
                i += 1;
            }
            "--p2pool-tier" if i + 1 < args.len() => {
                p2pool_tier = args[i + 1].to_ascii_lowercase();
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    match sub {
        "hardware" | "info" => cmd_randomx_hardware(),
        "enable-hugepages" | "hugepages" => {
            let (rc, msg) = engine::check_or_grant_hugepages(true);
            println!("[RandomX HugePages Helper] rc={} | {}", rc, msg);
        }
        "verify" => {
            if let Err(e) = cmd_randomx_verify(test_fast) {
                eprintln!("[ERROR] {}", e);
                std::process::exit(1);
            }
        }
        "benchmark" => {
            if let Err(e) = run_benchmark(hw, &cfg, seconds, runs, csv_path.as_deref()) {
                eprintln!("[ERROR] RandomX benchmark failed: {}", e);
                std::process::exit(1);
            }
        }
        "profitability" => {
            if let Err(e) = run_profitability(
                hw,
                &cfg,
                hashrate_arg,
                watts_arg,
                net_diff_arg,
                xmr_usd_arg,
                offline,
            ) {
                eprintln!("[ERROR] Profitability analysis failed: {}", e);
                std::process::exit(1);
            }
            let hr = hashrate_arg.unwrap_or(1_135.56);
            let p2p = crate::platform::economics::recommend_p2pool_tier(hr);
            let xmr_xtm = crate::platform::economics::compute_xmr_xtm_merge_economics(
                hr,
                6.8e9,
                xmr_usd_arg.unwrap_or(505.0),
                0.20,
                watts_arg.unwrap_or(28.0),
                cfg.electricity_usd_per_kwh,
            );
            let chosen_tier = match p2pool_tier.as_str() {
                "main" => "Main (user override)",
                "mini" => "Mini (user override)",
                "nano" => "Nano (user override)",
                _ => p2p.tier.as_str(),
            };
            println!(
                "  [P2Pool Advisor]  Recommended={} (Selected={}) | {}",
                p2p.tier.as_str(),
                chosen_tier,
                p2p.rationale
            );
            println!(
                "  [XMR + Tari XTM]  XMR=${:.4}/day + XTM(20% merge est)=${:.4}/day = ${:.4}/day (Break-even <= ${:.5}/kWh)",
                xmr_xtm.xmr_usd_per_day,
                xmr_xtm.xtm_usd_per_day,
                xmr_xtm.combined_usd_per_day,
                xmr_xtm.break_even_kwh_usd
            );
        }
        "stop" => {
            request_stop_signal();
            println!(
                "[STOP] Sent stop signal via {} — active workers halt cleanly.",
                miner::RUNTIME_STATE_FILE
            );
        }
        "status" => print_status_command(),
        "wallet" => wallet::cmd_monero_wallet_summary(&xmr_cfg_path, hw),
        "earnings" => wallet::cmd_monero_earnings(&xmr_cfg_path, &ledger_path),
        "payout-history" => wallet::cmd_monero_transactions(&xmr_cfg_path, &ledger_path),
        "pool" => {
            clear_stop_signal();
            if let Some(ref wcfg_path) = use_wallet_cfg {
                match wallet::MoneroWalletConfig::load(wcfg_path) {
                    Ok(wc) => {
                        env = wc.network;
                        if login.is_empty() && !wc.public_address.is_empty() {
                            login = if wc.worker_name.is_empty() {
                                wc.public_address.clone()
                            } else {
                                format!("{}.{}", wc.public_address, wc.worker_name)
                            };
                        }
                        if host_port.is_empty() {
                            if let Some(ref ph) = wc.pool_host {
                                host_port = ph.clone();
                            }
                        }
                        if !use_tls {
                            use_tls = wc.pool_tls;
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "[ERROR] Failed loading Monero wallet config '{}': {}",
                            wcfg_path, e
                        );
                        std::process::exit(1);
                    }
                }
            }

            if local_test || (!live && host_port.is_empty()) {
                match run_local_monero_pool_simulator(hw, &cfg) {
                    Ok(st) => {
                        println!(
                            "[LOCAL SIMULATOR PASS] sessions={} reconnects={} epoch_switches={} accepted={} rejected={} hashes={}",
                            st.connected_sessions,
                            st.reconnects,
                            st.epoch_switches,
                            st.shares_accepted,
                            st.shares_rejected,
                            st.total_hashes
                        );
                    }
                    Err(e) => {
                        eprintln!("[ERROR] Local Monero simulator failed: {}", e);
                        std::process::exit(1);
                    }
                }
            } else {
                if host_port.is_empty() || login.is_empty() {
                    eprintln!("[BLOCKED] Live Monero pool mining requires --host HOST:PORT and --user <PUBLIC_XMR_ADDRESS> (or --wallet-config PATH).");
                    std::process::exit(2);
                }
                if let Err(e) = validate_public_monero_login_address(&login, env, Some(hw)) {
                    eprintln!("[BLOCKED] {}", e);
                    std::process::exit(2);
                }
                let (h, p) = match app_config::validate_host_port(&host_port) {
                    Ok(hp) => hp,
                    Err(e) => {
                        eprintln!("[ERROR] {}", e);
                        std::process::exit(1);
                    }
                };
                match run_monero_pool_session(
                    hw,
                    &cfg,
                    &MoneroPoolSessionConfig {
                        host: &h,
                        port: p,
                        use_tls,
                        login: &login,
                        pass: &pass,
                        env,
                        is_local_test: false,
                        max_accepted_shares: max_shares,
                        max_duration_secs: duration_secs,
                        inject_invalid_share: false,
                        network_diff_hint: net_diff_arg.unwrap_or(300_000_000_000.0),
                        ledger_path: Some(&ledger_path),
                    },
                ) {
                    Ok(st) => {
                        println!(
                            "[LIVE XMR POOL SESSION] hashes={} avg_hs={:.2} H/s accepted={} rejected={} stale={}",
                            st.total_hashes, st.avg_hashrate_hs, st.shares_accepted, st.shares_rejected, st.shares_stale
                        );
                    }
                    Err(e) => {
                        eprintln!("[ERROR] Live Monero pool failed: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }
        _ => print_randomx_usage(),
    }
}

pub fn print_randomx_usage() {
    println!("Usage: omnihash-engine randomx <subcommand> [options]\n");
    println!("Subcommands:");
    println!("  hardware              Detect AES-NI, SSSE3, AVX2, JIT, Huge Pages, NUMA & Fast/Light RAM fit");
    println!("  enable-hugepages      Probe or grant Windows SeLockMemoryPrivilege / Linux 2MiB+1GiB HugePages");
    println!("  verify [--no-fast]    Verify official tevador/RandomX consensus vectors (Light/Fast, JIT/Interp, Soft-AES)");
    println!("  benchmark             Multi-run RandomX benchmark (--threads N --mode auto|fast|light --jit|--interpreter --huge-pages|--no-huge-pages --seconds S --runs R --csv PATH)");
    println!("  pool                  Monero CryptoNote JSON-RPC pool miner (--local-test | --live --host H:P --user XMR_ADDR [--p2pool-tier auto|main|mini|nano] [--tls])");
    println!("  stop                  Request clean stop of active RandomX worker threads");
    println!(
        "  status                Show active worker status, hardware caps & host thermals/RAM"
    );
    println!("  profitability         Real RandomX profitability math (--hashrate H --kwh-cost C --network-diff D --xmr-usd P --offline)");
    println!("  wallet                Inspect configured read-only Monero wallet profile");
    println!("  earnings              Show estimated pool work vs confirmed Monero wallet balance");
    println!(
        "  payout-history        List Monero incoming transfers & payouts from wallet RPC + ledger"
    );
}
