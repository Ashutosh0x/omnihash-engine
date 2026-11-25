use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ffi;

use super::config::RandomXConfig;
use super::engine::{
    cbuf_to_string, probe_hardware, RandomXContext, RandomXContextOptions, RandomXVm,
    OMNI_RX_AES_HARD, OMNI_RX_MEM_FAST,
};
use super::scheduler::{build_thread_plan, pin_worker_physical_first};
use super::telemetry::{build_summary_sample, evaluate_guardrails, sample_host_telemetry};

pub const RUNTIME_STATE_FILE: &str = "omnihash_xmr_runtime.state";

static GLOBAL_STOP_FLAG: AtomicU32 = AtomicU32::new(0);
static LIVE_ACTIVE: AtomicBool = AtomicBool::new(false);
static LIVE_HASHES: AtomicU64 = AtomicU64::new(0);
static LIVE_ACCEPTED: AtomicU64 = AtomicU64::new(0);
static LIVE_REJECTED: AtomicU64 = AtomicU64::new(0);

pub fn clear_stop_signal() {
    GLOBAL_STOP_FLAG.store(0, Ordering::Release);
    write_runtime_state("ACTIVE", false, 0.0, 0, 0, "idle");
}

pub fn request_stop_signal() {
    GLOBAL_STOP_FLAG.store(1, Ordering::Release);
    write_runtime_state("STOP_REQUESTED", true, 0.0, 0, 0, "stop_requested");
}

pub fn check_external_stop_requested() -> bool {
    if GLOBAL_STOP_FLAG.load(Ordering::Acquire) != 0 {
        return true;
    }
    if let Ok(contents) = fs::read_to_string(RUNTIME_STATE_FILE) {
        if contents.contains("stop_requested=true") {
            GLOBAL_STOP_FLAG.store(1, Ordering::Release);
            return true;
        }
    }
    false
}

pub fn update_live_counters(
    active: bool,
    mode: &str,
    hashrate_hs: f64,
    total_hashes: u64,
    accepted: u64,
    rejected: u64,
    pool_label: &str,
) {
    LIVE_ACTIVE.store(active, Ordering::Release);
    LIVE_HASHES.store(total_hashes, Ordering::Release);
    LIVE_ACCEPTED.store(accepted, Ordering::Release);
    LIVE_REJECTED.store(rejected, Ordering::Release);
    let stop_req = GLOBAL_STOP_FLAG.load(Ordering::Acquire) != 0;
    write_runtime_state(mode, stop_req, hashrate_hs, accepted, rejected, pool_label);
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_runtime_state(
    mode: &str,
    stop_requested: bool,
    hashrate_hs: f64,
    accepted: u64,
    rejected: u64,
    pool_label: &str,
) {
    let body = format!(
        "pid={}\nupdated_unix={}\nmode={}\nstop_requested={}\nhashrate_hs={:.2}\ntotal_hashes={}\naccepted_shares={}\nrejected_shares={}\npool={}\n",
        std::process::id(),
        unix_secs_now(),
        mode,
        stop_requested,
        hashrate_hs,
        LIVE_HASHES.load(Ordering::Relaxed),
        accepted,
        rejected,
        pool_label
    );
    let _ = fs::write(RUNTIME_STATE_FILE, body);
}

pub fn print_status_command() {
    println!("[RandomX Miner Runtime Status]");
    let hw_caps = probe_hardware();
    if let Ok(caps) = hw_caps {
        println!(
            "  CPU Capabilities   : {} ({}P / {}L) | AES-NI={} | AVX2={} | JIT={} | HugePages={}",
            cbuf_to_string(&caps.cpu_summary),
            caps.physical_cores,
            caps.logical_cores,
            caps.has_aes_ni,
            caps.has_avx2,
            caps.has_jit,
            caps.huge_pages_supported
        );
        println!(
            "  Memory Budget      : {:.2} GiB PhysFree / {:.2} GiB CommitFree | Fast Dataset ~{:.0} MiB | Recommended={}",
            (caps.avail_phys_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
            (caps.avail_commit_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
            (caps.fast_dataset_bytes as f64) / (1024.0 * 1024.0),
            if caps.recommended_mem_mode == OMNI_RX_MEM_FAST { "Fast" } else { "Light" }
        );
    }

    if let Ok(state) = fs::read_to_string(RUNTIME_STATE_FILE) {
        println!("  State File         : {}", RUNTIME_STATE_FILE);
        for line in state.lines() {
            if !line.trim().is_empty() {
                println!("    {}", line);
            }
        }
    } else {
        println!("  Session State      : IDLE (no active or recorded RandomX mining session)");
    }

    let snap = sample_host_telemetry();
    println!(
        "  Host Telemetry     : CPU Util {:.1}% | RAM Used {:.1}% | CPU Est Power {:.1} W ({}) | Temp={}",
        snap.cpu_util_pct,
        snap.ram_used_pct,
        snap.cpu_power_watts,
        ffi::cstr_from_ptr(&snap.cpu_power_source),
        if snap.cpu_temp_measured {
            format!("{:.1} C", snap.cpu_temp_c)
        } else {
            "N/A (OS sensor restricted)".to_string()
        }
    );
}

#[derive(Debug, Clone)]
pub struct BenchmarkSummary {
    pub runs: usize,
    pub seconds_per_run: u64,
    pub threads: usize,
    pub actual_mem_mode: String,
    pub actual_exec_mode: String,
    pub actual_aes_mode: String,
    pub large_pages_active: bool,
    pub allocated_mib: f64,
    pub cache_init_ms: f64,
    pub dataset_init_ms: f64,
    pub fallback_used: bool,
    pub fallback_reason: String,
    pub mean_hs: f64,
    pub stddev_hs: f64,
    pub min_hs: f64,
    pub max_hs: f64,
    pub median_hs: f64,
    pub run_rates: Vec<f64>,
    pub per_thread_hs: Vec<f64>,
    pub avg_cpu_watts: f64,
    pub power_source: String,
    pub hashes_per_watt: f64,
    pub ram_used_pct: f64,
}

fn compute_stats(vals: &[f64]) -> (f64, f64, f64, f64, f64) {
    if vals.is_empty() {
        return (0.0, 0.0, 0.0, 0.0, 0.0);
    }
    let n = vals.len() as f64;
    let mean = vals.iter().sum::<f64>() / n;
    let min_v = vals.iter().copied().fold(f64::INFINITY, f64::min);
    let max_v = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let mut sorted = vals.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = if sorted.len().is_multiple_of(2) {
        let mid = sorted.len() / 2;
        0.5 * (sorted[mid - 1] + sorted[mid])
    } else {
        sorted[sorted.len() / 2]
    };
    let stddev = if vals.len() > 1 {
        let var = vals.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / ((vals.len() - 1) as f64);
        var.sqrt()
    } else {
        0.0
    };
    (mean, stddev, min_v, max_v, median)
}

pub fn run_benchmark(
    hw: &ffi::OmniHashHardwareInfo,
    cfg: &RandomXConfig,
    seconds: u64,
    runs: usize,
    csv_path: Option<&str>,
) -> Result<BenchmarkSummary, String> {
    run_benchmark_with_quiet(hw, cfg, seconds, runs, csv_path, false)
}

pub fn run_benchmark_with_quiet(
    _hw: &ffi::OmniHashHardwareInfo,
    cfg: &RandomXConfig,
    seconds: u64,
    runs: usize,
    csv_path: Option<&str>,
    quiet: bool,
) -> Result<BenchmarkSummary, String> {
    cfg.validate()?;
    let caps = probe_hardware()?;
    let plan = build_thread_plan(cfg.threads, &caps);
    let runs_clamped = runs.max(1);
    let secs_clamped = seconds.max(1);

    if !quiet {
        println!("[RandomX Benchmark Setup]");
        println!(
            "  Host Topology      : {}P/{}L (req={}) | NUMA={} | Scratchpads={} MiB",
            plan.physical_cores,
            plan.logical_cores,
            plan.requested_threads,
            plan.numa_nodes,
            plan.scratchpad_total_mib
        );
        println!(
            "  Thread Plan        : {} worker(s) ({}P + {} SMT) | {}",
            plan.active_threads, plan.physical_workers, plan.smt_workers, plan.smt_contention_note
        );
        println!(
            "  Requested Config   : mem={} | exec={} | large_pages={} | allow_fallback={}",
            cfg.mem_mode.as_str(),
            cfg.exec_mode.as_str(),
            cfg.huge_pages,
            cfg.allow_fallback
        );
    }

    let init_threads = caps.physical_cores.max(1);
    let seed = b"omnihash-randomx-benchmark-epoch-2026";
    let ctx = RandomXContext::new(&RandomXContextOptions {
        key: seed,
        mem_mode: cfg.mem_mode,
        exec_mode: cfg.exec_mode,
        aes_mode: cfg.aes_mode,
        use_large_pages: cfg.huge_pages,
        use_secure_jit: cfg.secure_jit,
        allow_fallback: cfg.allow_fallback,
        init_threads,
    })?;

    let rep = &ctx.report;
    let allocated_mib = (rep.allocated_bytes as f64) / (1024.0 * 1024.0);
    let fb_reason = cbuf_to_string(&rep.fallback_reason);
    if !quiet {
        println!(
            "  Allocated Context  : {} | Exec={} | AES={} | LargePages={} | RAM={:.1} MiB",
            ctx.actual_mode_label(),
            ctx.actual_exec_label(),
            ctx.actual_aes_label(),
            rep.large_pages_active,
            allocated_mib
        );
        println!(
            "  Init Timing        : Cache={:.1} ms | Dataset={:.1} ms",
            rep.cache_init_ms, rep.dataset_init_ms
        );
        if rep.fallback_used {
            println!("  [FALLBACK NOTICE]  : {}", fb_reason);
        }
    }

    let mut run_rates = Vec::with_capacity(runs_clamped);
    let mut last_per_thread = vec![0.0; plan.active_threads];
    let mut all_snaps = Vec::new();
    clear_stop_signal();

    let mut blob = [0u8; 76];
    blob[0] = 16; // Block major version v16 (RandomX epoch)
    blob[1..39].copy_from_slice(b"omnihash-monero-benchmark-block-header");

    for run_idx in 0..runs_clamped {
        let stop = Arc::new(AtomicU32::new(0));
        let start_barrier = Arc::new(Barrier::new(plan.active_threads + 1));
        let worker_hashes: Vec<Arc<AtomicU64>> = (0..plan.active_threads)
            .map(|_| Arc::new(AtomicU64::new(0)))
            .collect();

        let mut handles = Vec::with_capacity(plan.active_threads);
        for (tid, worker_hash) in worker_hashes.iter().enumerate() {
            let ctx_c = Arc::clone(&ctx);
            let stop_c = Arc::clone(&stop);
            let bar_c = Arc::clone(&start_barrier);
            let cnt_c = Arc::clone(worker_hash);
            let batch = cfg.batch_nonces;
            let aes_mode = cfg.aes_mode;

            handles.push(thread::spawn(move || -> Result<(), String> {
                pin_worker_physical_first(tid);
                let mut vm = RandomXVm::create(ctx_c, aes_mode)?;
                // Brief warm-up before timed barrier (JIT compile / TLB priming)
                let _ = vm.hash_single(&blob)?;
                bar_c.wait();

                let mut nonce = (tid as u32).wrapping_mul(0x1000_0000);
                while stop_c.load(Ordering::Relaxed) == 0
                    && GLOBAL_STOP_FLAG.load(Ordering::Relaxed) == 0
                {
                    let res = vm.mine_batch(
                        &blob, 39, nonce, batch,
                        0, // benchmark only, zero target triggers no early exit
                        &stop_c,
                    )?;
                    cnt_c.fetch_add(res.hashes_completed, Ordering::Relaxed);
                    nonce = nonce.wrapping_add(batch);
                }
                Ok(())
            }));
        }

        start_barrier.wait();
        let t0 = Instant::now();
        let dur = Duration::from_secs(secs_clamped);
        let mut run_snaps = Vec::new();
        while t0.elapsed() < dur {
            if check_external_stop_requested() {
                break;
            }
            thread::sleep(Duration::from_millis(200));
            let s = sample_host_telemetry();
            if let Err(err) = evaluate_guardrails(&s, cfg) {
                stop.store(1, Ordering::Release);
                return Err(err);
            }
            run_snaps.push(s);
        }
        stop.store(1, Ordering::Release);

        for h in handles {
            match h.join() {
                Ok(res) => res?,
                Err(_) => return Err("RandomX worker thread panicked".to_string()),
            }
        }
        let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
        let mut total_h = 0u64;
        for (i, c) in worker_hashes.iter().enumerate() {
            let v = c.load(Ordering::Relaxed);
            total_h += v;
            last_per_thread[i] = (v as f64) / elapsed;
        }
        let hs = (total_h as f64) / elapsed;
        run_rates.push(hs);
        let snap_summary = build_summary_sample(total_h, elapsed, plan.active_threads, &run_snaps);
        if !quiet {
            println!(
                "  Run {}/{}: {:.2} H/s ({:.2} H/s/T, {} hashes in {:.2}s, CPU {:.1}% @ {} MHz, Temp {}, RAM {:.1}%, {:.2} H/W)",
                run_idx + 1,
                runs_clamped,
                snap_summary.hashrate_hs,
                snap_summary.per_thread_hs,
                snap_summary.total_hashes,
                snap_summary.elapsed_sec,
                snap_summary.cpu_util_pct,
                snap_summary.cpu_freq_mhz,
                if snap_summary.cpu_temp_measured {
                    format!("{:.1}C", snap_summary.cpu_temp_c)
                } else {
                    "N/A".to_string()
                },
                snap_summary.ram_used_pct,
                snap_summary.hashes_per_watt
            );
        }
        all_snaps.extend(run_snaps);
    }

    let (mean_hs, stddev_hs, min_hs, max_hs, median_hs) = compute_stats(&run_rates);
    let host_summary =
        build_summary_sample(mean_hs.round() as u64, 1.0, plan.active_threads, &all_snaps);

    let summary = BenchmarkSummary {
        runs: runs_clamped,
        seconds_per_run: secs_clamped,
        threads: plan.active_threads,
        actual_mem_mode: ctx.actual_mode_label().to_string(),
        actual_exec_mode: ctx.actual_exec_label().to_string(),
        actual_aes_mode: ctx.actual_aes_label().to_string(),
        large_pages_active: rep.large_pages_active,
        allocated_mib,
        cache_init_ms: rep.cache_init_ms,
        dataset_init_ms: rep.dataset_init_ms,
        fallback_used: rep.fallback_used,
        fallback_reason: fb_reason,
        mean_hs,
        stddev_hs,
        min_hs,
        max_hs,
        median_hs,
        run_rates,
        per_thread_hs: last_per_thread,
        avg_cpu_watts: host_summary.cpu_power_watts,
        power_source: host_summary.cpu_power_source,
        hashes_per_watt: if host_summary.cpu_power_watts > 0.1 {
            mean_hs / host_summary.cpu_power_watts
        } else {
            0.0
        },
        ram_used_pct: host_summary.ram_used_pct,
    };

    if !quiet {
        println!("\n[RandomX Benchmark Summary]");
        println!(
            "  Throughput (H/s)   : Mean={:.2} | Median={:.2} | StdDev={:.2} | Min={:.2} | Max={:.2}",
            summary.mean_hs, summary.median_hs, summary.stddev_hs, summary.min_hs, summary.max_hs
        );
        println!(
            "  Efficiency         : {:.2} H/W using CPU Est {:.1} W ({}) | RAM Used {:.1}%",
            summary.hashes_per_watt,
            summary.avg_cpu_watts,
            summary.power_source,
            summary.ram_used_pct
        );
        println!(
            "  Per-Thread (last)  : [{}] | Fallback={}{}",
            summary
                .per_thread_hs
                .iter()
                .map(|r| format!("{:.1}", r))
                .collect::<Vec<_>>()
                .join(", "),
            summary.fallback_used,
            if summary.fallback_used {
                format!(" ({})", summary.fallback_reason)
            } else {
                String::new()
            }
        );
        println!("  Runs Recorded      : {:?}", summary.run_rates);
    }

    if let Some(path) = csv_path {
        write_benchmark_csv(path, &summary)?;
        if !quiet {
            println!("  CSV Appended       : {}", path);
        }
    }
    write_runtime_state(
        "BENCHMARK_COMPLETE",
        false,
        summary.mean_hs,
        0,
        0,
        "local_benchmark",
    );
    Ok(summary)
}

fn write_benchmark_csv(path: &str, s: &BenchmarkSummary) -> Result<(), String> {
    let exists = std::path::Path::new(path).exists();
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Failed opening CSV '{}': {}", path, e))?;
    if !exists {
        writeln!(
            f,
            "threads,mem_mode,exec_mode,aes_mode,large_pages,allocated_mib,cache_init_ms,dataset_init_ms,runs,seconds,mean_hs,median_hs,stddev_hs,min_hs,max_hs,cpu_watts,power_source,hashes_per_watt"
        )
        .map_err(|e| format!("Failed writing CSV header: {}", e))?;
    }
    writeln!(
        f,
        "{},{},{},{},{},{:.1},{:.2},{:.2},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{},{:.2}",
        s.threads,
        s.actual_mem_mode,
        s.actual_exec_mode,
        s.actual_aes_mode,
        s.large_pages_active,
        s.allocated_mib,
        s.cache_init_ms,
        s.dataset_init_ms,
        s.runs,
        s.seconds_per_run,
        s.mean_hs,
        s.median_hs,
        s.stddev_hs,
        s.min_hs,
        s.max_hs,
        s.avg_cpu_watts,
        s.power_source,
        s.hashes_per_watt
    )
    .map_err(|e| format!("Failed writing CSV row: {}", e))?;
    Ok(())
}

pub fn run_profitability(
    hw: &ffi::OmniHashHardwareInfo,
    cfg: &RandomXConfig,
    measured_hs: Option<f64>,
    watts_override: Option<f64>,
    network_diff_override: Option<f64>,
    xmr_usd_override: Option<f64>,
    offline: bool,
) -> Result<(), String> {
    cfg.validate()?;
    let (hashrate_hs, measured_loaded_watts) = if let Some(h) = measured_hs {
        (h.max(0.0), None)
    } else {
        println!("No --hashrate supplied; running quick 3-second RandomX self-benchmark...");
        let mut quick_cfg = cfg.clone();
        if quick_cfg.threads == 0 {
            quick_cfg.threads = hw.cpu_physical_cores.max(1) as usize;
        }
        let s = run_benchmark(hw, &quick_cfg, 3, 1, None)?;
        (s.mean_hs, Some(s.avg_cpu_watts))
    };

    // Query public read-only feeds only when permitted & no manual override
    let mut diff_source = "OPERATOR_OVERRIDE";
    let mut network_diff = network_diff_override.unwrap_or(0.0);
    let mut xmr_price = xmr_usd_override.unwrap_or(0.0);
    let mut price_source = "OPERATOR_OVERRIDE";
    let mut reward_xmr = 0.6_f64; // Tail emission baseline (0.6 XMR / block since June 2022)

    if !offline && network_diff <= 0.0 {
        if let Ok(resp) = ffi::https_get_string("xmrchain.net", 443, "/api/networkinfo") {
            if let Some(d) = extract_json_f64_after(&resp, "\"difficulty\":") {
                if d > 1.0 {
                    network_diff = d;
                    diff_source = "LIVE_HTTPS (xmrchain.net)";
                }
            }
            if let Some(br) = extract_json_f64_after(&resp, "\"block_reward\":") {
                if br > 1e6 {
                    reward_xmr = br / 1e12;
                }
            }
        }
    }

    if !offline && xmr_price <= 0.0 {
        if let Ok(resp) = ffi::https_get_string(
            "api.coingecko.com",
            443,
            "/api/v3/simple/price?ids=monero&vs_currencies=usd",
        ) {
            if let Some(p) = extract_json_f64_after(&resp, "\"usd\":") {
                if p > 0.0 {
                    xmr_price = p;
                    price_source = "LIVE_HTTPS (coingecko)";
                }
            }
        }
    }

    let snap = sample_host_telemetry();
    let (cpu_watts, power_src) = if let Some(w) = watts_override {
        (w.max(1.0), "OPERATOR_OVERRIDE".to_string())
    } else if let Some(w) = measured_loaded_watts {
        (w.max(1.0), ffi::cstr_from_ptr(&snap.cpu_power_source))
    } else {
        (
            snap.cpu_power_watts.max(15.0),
            ffi::cstr_from_ptr(&snap.cpu_power_source),
        )
    };
    let kwh_day = (cpu_watts / 1000.0) * 24.0;
    let power_cost_usd_day = kwh_day * cfg.electricity_usd_per_kwh;

    println!("\n[Monero RandomX Profitability Analysis (Zero Fabrication)]");
    println!("  Measured Hashrate  : {:.2} H/s", hashrate_hs);
    println!(
        "  CPU Power Draw     : {:.2} W ({}) -> {:.3} kWh/day @ ${:.3}/kWh = ${:.4}/day",
        cpu_watts, power_src, kwh_day, cfg.electricity_usd_per_kwh, power_cost_usd_day
    );
    println!(
        "  Tail Block Reward  : {:.4} XMR / ~120s (720 blocks/day)",
        reward_xmr
    );

    if network_diff > 0.0 {
        // Monero network hashrate ~= difficulty / 120s target block time
        let net_hs = network_diff / 120.0;
        let share = hashrate_hs / net_hs;
        let daily_gross_xmr = share * 720.0 * reward_xmr;
        let daily_net_xmr = daily_gross_xmr * (1.0 - cfg.pool_fee_pct / 100.0);
        println!(
            "  Network Difficulty : {:.3e} (~{:.3} GH/s) [{}]",
            network_diff,
            net_hs / 1e9,
            diff_source
        );
        println!(
            "  Daily Yield (Est.) : {:.8} XMR/day gross | {:.8} XMR/day net ({:.2}% pool fee)",
            daily_gross_xmr, daily_net_xmr, cfg.pool_fee_pct
        );
        if xmr_price > 0.0 {
            let gross_usd = daily_net_xmr * xmr_price;
            let net_usd = gross_usd - power_cost_usd_day;
            let break_even_kwh = if kwh_day > 0.0 {
                gross_usd / kwh_day
            } else {
                0.0
            };
            println!(
                "  XMR Spot Price     : ${:.2} [{}]",
                xmr_price, price_source
            );
            println!(
                "  Daily USD Net      : ${:.4} revenue - ${:.4} elec = ${:.4}/day",
                gross_usd, power_cost_usd_day, net_usd
            );
            println!(
                "  Break-Even Elec    : ${:.5}/kWh ({})",
                break_even_kwh,
                if net_usd >= 0.0 {
                    "POSITIVE AT SPECIFIED RATE"
                } else {
                    "UNPROFITABLE ON PAID GRID POWER"
                }
            );
        } else {
            println!("  XMR Spot Price     : UNAVAILABLE (offline or pass --xmr-usd PRICE)");
        }
    } else {
        println!(
            "  Network Difficulty : UNAVAILABLE (offline or pass --network-diff DIFF for yield math)"
        );
    }

    // Verify AES-HARD vs AES-SOFT indicator from hardware caps
    if let Ok(caps) = probe_hardware() {
        let aes_note = if caps.has_hard_aes {
            "Hardware AES-NI active"
        } else {
            "Soft-AES fallback active"
        };
        println!(
            "  Hardware Context   : {} | {}",
            aes_note,
            cbuf_to_string(&caps.huge_page_note)
        );
        let _ = OMNI_RX_AES_HARD;
    }

    Ok(())
}

fn extract_json_f64_after(haystack: &str, needle: &str) -> Option<f64> {
    let idx = haystack.find(needle)?;
    let rest = haystack[idx + needle.len()..].trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == 'e' || c == 'E'))
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}
