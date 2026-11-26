use crate::config::OmniConfig;
use crate::ffi::{
    self, OmniHashHardwareInfo, OMNI_ALGO_BLAKE2B, OMNI_ALGO_SCRATCHPAD, OMNI_ALGO_SCRYPT,
    OMNI_ALGO_SHA256D, OMNI_CPU_AUTO, OMNI_CPU_FORCE_AVX2, OMNI_CPU_FORCE_SCALAR,
    OMNI_CPU_FORCE_SHANI, OMNI_WORK_FAST_BENCH, OMNI_WORK_GPU_YIELD, OMNI_WORK_SKIP_LAST_HASH,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Barrier,
};
use std::thread;
use std::time::{Duration, Instant};

#[repr(align(64))]
struct PaddedCounter(AtomicU64);

#[derive(Debug, Clone)]
pub struct BenchSample {
    pub label: String,
    pub backend: String,
    pub threads: usize,
    pub gpu_enabled: bool,
    pub gpu_local_size: u32,
    pub gpu_stride_k: u32,
    pub elapsed_s: f64,
    pub cpu_hashrate_hs: f64,
    pub gpu_hashrate_hs: f64,
    pub hashrate_hs: f64,
    pub cpu_watts: f64,
    pub gpu_watts: f64,
    pub total_watts: f64,
    pub energy_kj: f64,
    pub power_provenance: String,
    pub gpu_temp_start_c: f64,
    pub gpu_temp_end_c: f64,
    pub gpu_clock_start_mhz: u32,
    pub gpu_clock_end_mhz: u32,
    pub cpu_freq_mhz: u32,
    pub thermal_throttled: bool,
    pub cpu_hj: f64,
    pub gpu_hj: f64,
    pub hashes_per_joule: f64,
    pub joules_per_terahash: f64,
    pub daily_kwh: f64,
    pub daily_cost_usd: f64,
}

#[derive(Debug, Clone)]
pub struct StatSummary {
    pub mean_hs: f64,
    pub median_hs: f64,
    pub stddev_hs: f64,
    pub min_hs: f64,
    pub max_hs: f64,
    pub mean_cpu_hs: f64,
    pub mean_gpu_hs: f64,
    pub mean_cpu_watts: f64,
    pub mean_gpu_watts: f64,
    pub mean_watts: f64,
    pub mean_cpu_hj: f64,
    pub mean_gpu_hj: f64,
    pub mean_hj: f64,
    pub mean_jth: f64,
    pub mean_energy_kj: f64,
}

pub fn summarize_samples(samples: &[BenchSample]) -> StatSummary {
    let mut rates: Vec<f64> = samples.iter().map(|s| s.hashrate_hs).collect();
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = rates.len().max(1);
    let nf = n as f64;
    let min_hs = *rates.first().unwrap_or(&0.0);
    let max_hs = *rates.last().unwrap_or(&0.0);
    let median_hs = if n % 2 == 1 {
        rates[n / 2]
    } else if n >= 2 {
        0.5 * (rates[n / 2 - 1] + rates[n / 2])
    } else {
        0.0
    };
    let mean_hs = rates.iter().sum::<f64>() / nf;
    let var = if n > 1 {
        rates
            .iter()
            .map(|r| {
                let d = r - mean_hs;
                d * d
            })
            .sum::<f64>()
            / ((n - 1) as f64)
    } else {
        0.0
    };
    let stddev_hs = var.sqrt();

    let mean_cpu_hs = samples.iter().map(|s| s.cpu_hashrate_hs).sum::<f64>() / nf;
    let mean_gpu_hs = samples.iter().map(|s| s.gpu_hashrate_hs).sum::<f64>() / nf;
    let mean_cpu_watts = samples.iter().map(|s| s.cpu_watts).sum::<f64>() / nf;
    let mean_gpu_watts = samples.iter().map(|s| s.gpu_watts).sum::<f64>() / nf;
    let mean_watts = samples.iter().map(|s| s.total_watts).sum::<f64>() / nf;
    let mean_energy_kj = samples.iter().map(|s| s.energy_kj).sum::<f64>() / nf;

    let mean_cpu_hj = if mean_cpu_watts > 0.0 {
        mean_cpu_hs / mean_cpu_watts
    } else {
        0.0
    };
    let mean_gpu_hj = if mean_gpu_watts > 0.0 {
        mean_gpu_hs / mean_gpu_watts
    } else {
        0.0
    };
    let mean_hj = if mean_watts > 0.0 {
        mean_hs / mean_watts
    } else {
        0.0
    };
    let mean_jth = if mean_hj > 0.0 { 1e12 / mean_hj } else { 0.0 };

    StatSummary {
        mean_hs,
        median_hs,
        stddev_hs,
        min_hs,
        max_hs,
        mean_cpu_hs,
        mean_gpu_hs,
        mean_cpu_watts,
        mean_gpu_watts,
        mean_watts,
        mean_cpu_hj,
        mean_gpu_hj,
        mean_hj,
        mean_jth,
        mean_energy_kj,
    }
}

pub fn append_csv_row(csv_path: &str, run_idx: usize, s: &BenchSample) -> Result<(), String> {
    if let Some(parent) = std::path::Path::new(csv_path).parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let write_header = !std::path::Path::new(csv_path).exists();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(csv_path)
        .map_err(|e| e.to_string())?;
    if write_header {
        writeln!(
            file,
            "run,label,backend,threads,gpu_enabled,gpu_local_size,gpu_stride_k,elapsed_s,cpu_hashrate_mhs,gpu_hashrate_mhs,hashrate_hs,hashrate_mhs,cpu_watts,gpu_watts,total_watts,energy_kj,power_provenance,gpu_temp_start_c,gpu_temp_end_c,gpu_clock_start_mhz,gpu_clock_end_mhz,cpu_freq_mhz,thermal_throttled,cpu_hj,gpu_hj,hashes_per_joule,joules_per_terahash,daily_kwh,daily_cost_usd"
        )
        .map_err(|e| e.to_string())?;
    }
    writeln!(
        file,
        "{},{},{},{},{},{},{},{:.3},{:.4},{:.4},{:.2},{:.4},{:.2},{:.2},{:.2},{:.4},{},{:.1},{:.1},{},{},{},{},{:.4e},{:.4e},{:.4e},{:.2},{:.4},{:.6}",
        run_idx,
        s.label,
        s.backend,
        s.threads,
        s.gpu_enabled,
        s.gpu_local_size,
        s.gpu_stride_k,
        s.elapsed_s,
        s.cpu_hashrate_hs / 1e6,
        s.gpu_hashrate_hs / 1e6,
        s.hashrate_hs,
        s.hashrate_hs / 1e6,
        s.cpu_watts,
        s.gpu_watts,
        s.total_watts,
        s.energy_kj,
        s.power_provenance,
        s.gpu_temp_start_c,
        s.gpu_temp_end_c,
        s.gpu_clock_start_mhz,
        s.gpu_clock_end_mhz,
        s.cpu_freq_mhz,
        s.thermal_throttled,
        s.cpu_hj,
        s.gpu_hj,
        s.hashes_per_joule,
        s.joules_per_terahash,
        s.daily_kwh,
        s.daily_cost_usd
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_timed_workload_opts(
    label: &str,
    algo: u32,
    cpu_mode: u32,
    threads: usize,
    use_gpu: bool,
    gpu_local_size: u32,
    gpu_stride_k: u32,
    gpu_batch_nonces: u32,
    duration_ms: u64,
    warmup_ms: u64,
    max_gpu_temp: f64,
    kwh_cost: f64,
    adaptive_thermal: bool,
    print_epochs: bool,
) -> BenchSample {
    let genesis = ffi::genesis_block_header80();
    let cpu_batch = match algo {
        OMNI_ALGO_SCRATCHPAD => 4_096u32,
        OMNI_ALGO_SCRYPT => 512u32,
        _ => {
            if cpu_mode == OMNI_CPU_FORCE_SCALAR {
                500_000u32
            } else {
                2_000_000u32
            }
        }
    };
    let g_batch = if gpu_batch_nonces > 0 {
        gpu_batch_nonces
    } else if algo == OMNI_ALGO_SCRYPT {
        4_096u32
    } else if algo == OMNI_ALGO_BLAKE2B {
        4_194_304u32
    } else {
        33_554_432u32
    };

    // phase: 0 = warm-up, 1 = barrier transition to measure, 2 = stop
    let phase = Arc::new(AtomicUsize::new(if warmup_ms > 0 { 0 } else { 1 }));
    let throttle_cpu_duty = Arc::new(AtomicBool::new(false));
    let total_workers = threads + if use_gpu { 1 } else { 0 };
    let measure_barrier = Arc::new(Barrier::new(total_workers + 1));

    let cpu_slots: Arc<Vec<PaddedCounter>> = Arc::new(
        (0..threads)
            .map(|_| PaddedCounter(AtomicU64::new(0)))
            .collect(),
    );
    let gpu_slot = Arc::new(PaddedCounter(AtomicU64::new(0)));
    let backend_name = Arc::new(std::sync::Mutex::new(String::new()));

    let mut handles = Vec::with_capacity(total_workers);
    for tid in 0..threads {
        let phase_c = Arc::clone(&phase);
        let thr_c = Arc::clone(&throttle_cpu_duty);
        let bar_c = Arc::clone(&measure_barrier);
        let slots_c = Arc::clone(&cpu_slots);
        let bname_c = Arc::clone(&backend_name);

        let mut work = ffi::build_work_from_header80(
            algo,
            cpu_mode,
            &genesis,
            (tid as u32).wrapping_mul(100_000_000),
            cpu_batch,
            [0; 8],
        );
        work.flags = OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH;

        handles.push(thread::spawn(move || {
            unsafe {
                ffi::omnihash_pin_current_thread(tid as u32);
            }
            let mut res = ffi::OmniHashResult::default();
            let mut set_name = false;

            while phase_c.load(Ordering::Acquire) == 0 {
                unsafe {
                    if algo == OMNI_ALGO_SCRYPT {
                        ffi::omnihash_execute_cpu_scrypt_batch(
                            genesis.as_ptr(),
                            work.start_nonce,
                            work.max_nonces,
                            work.target_be.as_ptr(),
                            work.flags,
                            &mut res,
                        );
                    } else {
                        ffi::omnihash_execute_cpu_batch(&work, &mut res);
                    }
                }
                work.start_nonce = work.start_nonce.wrapping_add(work.max_nonces);
            }

            // Barrier guarantees all workers enter timed window at exact t0 simultaneously
            bar_c.wait();

            while phase_c.load(Ordering::Acquire) == 1 {
                if thr_c.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(20));
                }
                unsafe {
                    if algo == OMNI_ALGO_SCRYPT {
                        ffi::omnihash_execute_cpu_scrypt_batch(
                            genesis.as_ptr(),
                            work.start_nonce,
                            work.max_nonces,
                            work.target_be.as_ptr(),
                            work.flags,
                            &mut res,
                        );
                    } else {
                        ffi::omnihash_execute_cpu_batch(&work, &mut res);
                    }
                }
                if res.ok {
                    slots_c[tid]
                        .0
                        .fetch_add(res.hashes_completed, Ordering::Relaxed);
                    if !set_name {
                        let mut guard = bname_c.lock().unwrap();
                        if guard.is_empty() {
                            *guard = ffi::cstr_from_ptr(&res.backend_used);
                        }
                        set_name = true;
                    }
                }
                work.start_nonce = work.start_nonce.wrapping_add(work.max_nonces);
            }
        }));
    }

    if use_gpu {
        let phase_c = Arc::clone(&phase);
        let bar_c = Arc::clone(&measure_barrier);
        let gh_c = Arc::clone(&gpu_slot);
        let bname_c = Arc::clone(&backend_name);

        let mut work = ffi::build_work_from_header80(
            algo,
            OMNI_CPU_AUTO,
            &genesis,
            2_000_000_000,
            g_batch,
            [0; 8],
        );
        work.flags = OMNI_WORK_FAST_BENCH
            | OMNI_WORK_SKIP_LAST_HASH
            | if threads > 0 { OMNI_WORK_GPU_YIELD } else { 0 };
        work.gpu_local_size = gpu_local_size;
        work.gpu_stride_k = gpu_stride_k;

        handles.push(thread::spawn(move || {
            if threads > 0 {
                // Keep OpenCL feeder thread on trailing SMT sibling so physical workers avoid contention
                unsafe {
                    ffi::omnihash_pin_current_thread(11);
                }
            }
            let mut res = ffi::OmniHashResult::default();
            let mut set_name = false;

            while phase_c.load(Ordering::Acquire) == 0 {
                let ok = unsafe {
                    if algo == OMNI_ALGO_SCRYPT {
                        ffi::omnihash_execute_gpu_scrypt_batch(
                            genesis.as_ptr(),
                            work.start_nonce,
                            work.max_nonces,
                            work.target_be.as_ptr(),
                            work.gpu_local_size,
                            work.flags,
                            &mut res,
                        )
                    } else {
                        ffi::omnihash_execute_gpu_batch(&work, &mut res)
                    }
                };
                if !ok {
                    eprintln!("[GPU ERROR] {}", ffi::cstr_from_ptr(&res.error_message));
                    break;
                }
                work.start_nonce = work.start_nonce.wrapping_add(work.max_nonces);
            }

            bar_c.wait();

            while phase_c.load(Ordering::Acquire) == 1 {
                let ok = unsafe {
                    if algo == OMNI_ALGO_SCRYPT {
                        ffi::omnihash_execute_gpu_scrypt_batch(
                            genesis.as_ptr(),
                            work.start_nonce,
                            work.max_nonces,
                            work.target_be.as_ptr(),
                            work.gpu_local_size,
                            work.flags,
                            &mut res,
                        )
                    } else {
                        ffi::omnihash_execute_gpu_batch(&work, &mut res)
                    }
                };
                if !ok {
                    eprintln!("[GPU ERROR] {}", ffi::cstr_from_ptr(&res.error_message));
                    break;
                }
                gh_c.0.fetch_add(res.hashes_completed, Ordering::Relaxed);
                if !set_name {
                    let mut guard = bname_c.lock().unwrap();
                    if guard.is_empty() {
                        *guard = ffi::cstr_from_ptr(&res.backend_used);
                    } else if !guard.contains("GPU") {
                        *guard = format!("{} + {}", *guard, ffi::cstr_from_ptr(&res.backend_used));
                    }
                    set_name = true;
                }
                work.start_nonce = work.start_nonce.wrapping_add(work.max_nonces);
            }
        }));
    }

    if warmup_ms > 0 {
        thread::sleep(Duration::from_millis(warmup_ms));
        phase.store(1, Ordering::Release);
    }

    // Wait until every worker exits warm-up cleanly, then start monotonic timer
    measure_barrier.wait();

    let mut snap_start = ffi::OmniHashTelemetrySnapshot::default();
    unsafe {
        ffi::omnihash_get_telemetry(&mut snap_start);
    }
    let t0 = Instant::now();

    let mut cpu_w_samples = Vec::new();
    let mut gpu_w_samples = Vec::new();
    let mut cpu_freq_samples = Vec::new();
    let mut min_gpu_clock = u32::MAX;
    let mut max_gpu_clock = 0u32;
    let mut prev_ch = 0u64;
    let mut prev_gh = 0u64;
    let mut prev_sample_time = t0;

    if print_epochs {
        println!("----------------------------------------------------------------------------------------------------");
        println!(
            "{:<8} | {:>11} | {:>11} | {:>10} | {:>10} | {:>6} | {:>12} | {:>11}",
            "Epoch",
            "CPU Rate",
            "GPU Rate",
            "CPU Est W",
            "GPU Brd W",
            "GPU C",
            "Efficiency",
            "Energy/TH"
        );
        println!("----------------------------------------------------------------------------------------------------");
    }

    let poll_ms = if print_epochs { 1000u64 } else { 250u64 };
    let total_dur = Duration::from_millis(duration_ms);
    let mut epoch = 0u64;

    while t0.elapsed() < total_dur {
        let rem = total_dur.saturating_sub(t0.elapsed());
        let slp = rem.min(Duration::from_millis(poll_ms));
        if slp.is_zero() {
            break;
        }
        thread::sleep(slp);

        let mut snap = ffi::OmniHashTelemetrySnapshot::default();
        unsafe {
            ffi::omnihash_get_telemetry(&mut snap);
        }
        if threads > 0 && !snap.cpu_energy_measured {
            cpu_w_samples.push(snap.cpu_power_watts);
        }
        if use_gpu && snap.gpu_telemetry_live {
            gpu_w_samples.push(snap.gpu_power_watts);
            if snap.gpu_core_clock_mhz > 0 {
                min_gpu_clock = min_gpu_clock.min(snap.gpu_core_clock_mhz);
                max_gpu_clock = max_gpu_clock.max(snap.gpu_core_clock_mhz);
            }
            if adaptive_thermal {
                throttle_cpu_duty.store(snap.gpu_temp_c >= (max_gpu_temp - 2.0), Ordering::Relaxed);
            }
            if snap.gpu_temp_c >= max_gpu_temp {
                thread::sleep(Duration::from_millis(250));
            }
        }
        if snap.cpu_freq_mhz > 0 {
            cpu_freq_samples.push(snap.cpu_freq_mhz);
        }

        if print_epochs {
            epoch += 1;
            let now_tick = Instant::now();
            let dt = now_tick
                .duration_since(prev_sample_time)
                .as_secs_f64()
                .max(1e-3);
            prev_sample_time = now_tick;

            let ch: u64 = cpu_slots.iter().map(|s| s.0.load(Ordering::Relaxed)).sum();
            let gh: u64 = gpu_slot.0.load(Ordering::Relaxed);
            let d_ch = ch.saturating_sub(prev_ch) as f64;
            let d_gh = gh.saturating_sub(prev_gh) as f64;
            prev_ch = ch;
            prev_gh = gh;

            let cw = if threads > 0 {
                snap.cpu_power_watts
            } else {
                0.0
            };
            let gw = if use_gpu { snap.gpu_power_watts } else { 0.0 };
            let tot_w = cw + gw;
            let tot_h = (d_ch + d_gh) / dt;
            let hj = if tot_w > 0.0 { tot_h / tot_w } else { 0.0 };
            let jth = if hj > 0.0 { 1e12 / hj } else { 0.0 };
            let cpu_rate_str = if algo == OMNI_ALGO_SCRATCHPAD || algo == OMNI_ALGO_SCRYPT {
                format!("{:>7.2} kH/s", (d_ch / dt) / 1e3)
            } else {
                format!("{:>7.2} MH/s", (d_ch / dt) / 1e6)
            };
            let gpu_rate_str = if algo == OMNI_ALGO_SCRYPT {
                format!("{:>7.2} kH/s", (d_gh / dt) / 1e3)
            } else {
                format!("{:>7.2} MH/s", (d_gh / dt) / 1e6)
            };
            println!(
                "{:02}       | {} | {} | {:>7.1} W  | {:>7.1} W  | {:>5.1} | {:>8.2e} H/J | {:>8.0} J/TH",
                epoch,
                cpu_rate_str,
                gpu_rate_str,
                cw,
                gw,
                snap.gpu_temp_c,
                hj,
                jth
            );
        }
    }

    // Signal stop and WAIT for all workers (including GPU clFinish) BEFORE stopping monotonic timer!
    // This guarantees 100% of counted hashes occurred inside [t0, t_joined].
    phase.store(2, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    let elapsed_s = t0.elapsed().as_secs_f64().max(1e-6);

    let mut snap_end = ffi::OmniHashTelemetrySnapshot::default();
    unsafe {
        ffi::omnihash_get_telemetry(&mut snap_end);
    }

    let tot_c: f64 = cpu_slots
        .iter()
        .map(|s| s.0.load(Ordering::Relaxed))
        .sum::<u64>() as f64;
    let tot_g: f64 = gpu_slot.0.load(Ordering::Relaxed) as f64;
    let cpu_hashrate_hs = tot_c / elapsed_s;
    let gpu_hashrate_hs = tot_g / elapsed_s;
    let hashrate_hs = cpu_hashrate_hs + gpu_hashrate_hs;

    let cpu_watts = if threads == 0 {
        0.0
    } else if snap_start.cpu_energy_measured
        && snap_end.cpu_energy_measured
        && snap_end.cpu_energy_uj > snap_start.cpu_energy_uj
    {
        ((snap_end.cpu_energy_uj - snap_start.cpu_energy_uj) as f64) / 1e6 / elapsed_s
    } else if !cpu_w_samples.is_empty() {
        cpu_w_samples.iter().sum::<f64>() / (cpu_w_samples.len() as f64)
    } else {
        snap_end.cpu_power_watts
    };

    let gpu_watts = if !use_gpu {
        0.0
    } else if !gpu_w_samples.is_empty() {
        gpu_w_samples.iter().sum::<f64>() / (gpu_w_samples.len() as f64)
    } else {
        snap_end.gpu_power_watts
    };

    let total_watts = cpu_watts + gpu_watts;
    let energy_kj = (total_watts * elapsed_s) / 1000.0;
    let cpu_hj = if cpu_watts > 0.0 {
        cpu_hashrate_hs / cpu_watts
    } else {
        0.0
    };
    let gpu_hj = if gpu_watts > 0.0 {
        gpu_hashrate_hs / gpu_watts
    } else {
        0.0
    };
    let hj = if total_watts > 0.0 {
        hashrate_hs / total_watts
    } else {
        0.0
    };
    let jth = if hj > 0.0 { 1e12 / hj } else { 0.0 };
    let daily_kwh = (total_watts / 1000.0) * 24.0;
    let daily_cost_usd = daily_kwh * kwh_cost;

    let prov = match (threads > 0, use_gpu) {
        (true, true) => format!(
            "{}+{}",
            ffi::cstr_from_ptr(&snap_end.cpu_power_source),
            ffi::cstr_from_ptr(&snap_end.gpu_power_source)
        ),
        (true, false) => ffi::cstr_from_ptr(&snap_end.cpu_power_source),
        (false, true) => ffi::cstr_from_ptr(&snap_end.gpu_power_source),
        _ => "NONE".to_string(),
    };

    let avg_cpu_freq = if !cpu_freq_samples.is_empty() {
        (cpu_freq_samples.iter().map(|&f| f as u64).sum::<u64>() / cpu_freq_samples.len() as u64)
            as u32
    } else {
        snap_end.cpu_freq_mhz
    };

    let throttled = use_gpu
        && snap_end.gpu_telemetry_live
        && ((snap_end.gpu_temp_c >= max_gpu_temp)
            || (max_gpu_clock > 0 && min_gpu_clock + 200 < max_gpu_clock));

    let bname = backend_name.lock().unwrap().clone();
    BenchSample {
        label: label.to_string(),
        backend: if bname.is_empty() {
            "Idle".to_string()
        } else {
            bname
        },
        threads,
        gpu_enabled: use_gpu,
        gpu_local_size: if use_gpu {
            if gpu_local_size > 0 {
                gpu_local_size
            } else {
                128
            }
        } else {
            0
        },
        gpu_stride_k: if use_gpu {
            if gpu_stride_k > 0 {
                gpu_stride_k
            } else {
                2
            }
        } else {
            0
        },
        elapsed_s,
        cpu_hashrate_hs,
        gpu_hashrate_hs,
        hashrate_hs,
        cpu_watts,
        gpu_watts,
        total_watts,
        energy_kj,
        power_provenance: prov,
        gpu_temp_start_c: snap_start.gpu_temp_c,
        gpu_temp_end_c: snap_end.gpu_temp_c,
        gpu_clock_start_mhz: snap_start.gpu_core_clock_mhz,
        gpu_clock_end_mhz: snap_end.gpu_core_clock_mhz,
        cpu_freq_mhz: avg_cpu_freq,
        thermal_throttled: throttled,
        cpu_hj,
        gpu_hj,
        hashes_per_joule: hj,
        joules_per_terahash: jth,
        daily_kwh,
        daily_cost_usd,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_timed_workload(
    label: &str,
    algo: u32,
    cpu_mode: u32,
    threads: usize,
    use_gpu: bool,
    duration_ms: u64,
    warmup_ms: u64,
    max_gpu_temp: f64,
    kwh_cost: f64,
    print_epochs: bool,
) -> BenchSample {
    run_timed_workload_opts(
        label,
        algo,
        cpu_mode,
        threads,
        use_gpu,
        64,
        1,
        33_554_432,
        duration_ms,
        warmup_ms,
        max_gpu_temp,
        kwh_cost,
        false,
        print_epochs,
    )
}

#[derive(Debug, Clone)]
pub struct GovernorRecommendation {
    pub profile: &'static str,
    pub cpu_threads: usize,
    pub gpu_enabled: bool,
    pub gpu_local_size: u32,
    pub gpu_stride_k: u32,
    pub mean_mhs: f64,
    pub mean_watts: f64,
    pub mean_hj: f64,
    pub temp_end_c: f64,
}

pub fn run_mep_sweep(
    info: &OmniHashHardwareInfo,
    cfg: &OmniConfig,
    step_ms: u64,
    repeats: usize,
    csv_path: Option<&str>,
) {
    println!("==========================================================================================");
    println!("       OmniHash v0.3.0 Adaptive MEP Governor & OpenCL / CPU Scaling Optimizer             ");
    println!("==========================================================================================");
    println!(
        "CPU: {} ({} physical / {} logical threads, physical-core-first pinning)",
        ffi::cstr_to_string(&info.cpu_brand),
        info.cpu_physical_cores,
        info.cpu_logical_cores
    );
    if info.has_nvml {
        println!(
            "GPU: {} | Tariff: ${:.4}/kWh | Thermal Limit <= {:.1} C | Repeats: {}",
            ffi::cstr_to_string(&info.gpu_name),
            cfg.electricity_usd_per_kwh,
            cfg.max_gpu_temp_c,
            repeats
        );
    }

    let max_threads = info.cpu_logical_cores.max(1) as usize;
    let thread_counts: Vec<usize> = [1, 2, 4, 6, 8, 10, 12]
        .iter()
        .copied()
        .filter(|&t| t <= max_threads)
        .collect();

    println!(
        "\n[1] CPU SHA-NI Thread Scaling Sweep (Physical Cores First, Mean/Median over {} run(s)):",
        repeats
    );
    println!("------------------------------------------------------------------------------------------");
    println!(
        "{:<7} | {:>11} | {:>11} | {:>9} | {:>12} | {:>11} | {:>11}",
        "Threads", "Mean Rate", "Median Rate", "Est W", "Efficiency", "Energy/TH", "USD/day"
    );
    println!("------------------------------------------------------------------------------------------");

    let mut best_cpu_hj = 0.0f64;
    let mut best_cpu_threads = 1usize;

    for &tc in &thread_counts {
        let mut runs = Vec::with_capacity(repeats);
        for r in 1..=repeats {
            let s = run_timed_workload_opts(
                &format!("v030_mep_cpu_shani_{}t", tc),
                OMNI_ALGO_SHA256D,
                OMNI_CPU_AUTO,
                tc,
                false,
                0,
                0,
                0,
                step_ms,
                300,
                cfg.max_gpu_temp_c,
                cfg.electricity_usd_per_kwh,
                false,
                false,
            );
            if let Some(p) = csv_path {
                let _ = append_csv_row(p, r, &s);
            }
            runs.push(s);
        }
        let st = summarize_samples(&runs);
        let daily_cost = (st.mean_watts / 1000.0) * 24.0 * cfg.electricity_usd_per_kwh;
        println!(
            "{:<7} | {:>7.2} MH/s | {:>7.2} MH/s | {:>6.1} W  | {:>8.2e} H/J | {:>8.0} J/TH | ${:>8.4}",
            tc,
            st.mean_hs / 1e6,
            st.median_hs / 1e6,
            st.mean_watts,
            st.mean_hj,
            st.mean_jth,
            daily_cost
        );
        if st.mean_hj > best_cpu_hj {
            best_cpu_hj = st.mean_hj;
            best_cpu_threads = tc;
        }
    }
    println!(
        ">>> Empirical CPU SHA-NI MEP: {} thread(s) @ {:.2e} H/J ({:.0} J/TH)\n",
        best_cpu_threads,
        best_cpu_hj,
        if best_cpu_hj > 0.0 {
            1e12 / best_cpu_hj
        } else {
            0.0
        }
    );

    println!(
        "[2] CPU ISA Comparison at {} threads (Scalar vs AVX2 8-Way vs SHA-NI x2 ILP):",
        best_cpu_threads
    );
    for &(mode, label) in &[
        (OMNI_CPU_FORCE_SCALAR, "v030_cpu_scalar"),
        (OMNI_CPU_FORCE_AVX2, "v030_cpu_avx2"),
        (OMNI_CPU_FORCE_SHANI, "v030_cpu_shani"),
    ] {
        let s = run_timed_workload_opts(
            label,
            OMNI_ALGO_SHA256D,
            mode,
            best_cpu_threads,
            false,
            0,
            0,
            0,
            step_ms,
            250,
            cfg.max_gpu_temp_c,
            cfg.electricity_usd_per_kwh,
            false,
            false,
        );
        if let Some(p) = csv_path {
            let _ = append_csv_row(p, 1, &s);
        }
        println!(
            "  {:<18} : {:>7.2} MH/s @ {:>5.1} W ({:.2e} H/J, {})",
            s.backend,
            s.hashrate_hs / 1e6,
            s.total_watts,
            s.hashes_per_joule,
            s.power_provenance
        );
    }

    let mut best_wg = 32u32;
    let mut best_k = 1u32;
    let mut best_gpu_only: Option<BenchSample> = None;

    if info.has_opencl_gpu {
        let mut dev_max_wg = 0u32;
        let mut pref_mult = 0u32;
        let mut kern_wg = 0u32;
        let mut max_clk = 0u32;
        unsafe {
            ffi::omnihash_query_gpu_kernel_caps(
                &mut dev_max_wg,
                &mut pref_mult,
                &mut kern_wg,
                &mut max_clk,
            );
        }
        println!(
            "\n[3] OpenCL Device Auto-Discovery & Work-Group / K-Stride Sweep (MaxWG={}, KernWG={}, PrefMult={}, MaxClk={} MHz):",
            dev_max_wg, kern_wg, pref_mult, max_clk
        );

        let mut best_gpu_score = 0.0f64;
        for &wg in &[32u32, 64, 128, 256, 512] {
            if kern_wg > 0 && wg > kern_wg {
                continue;
            }
            for &k in &[1u32, 2, 4] {
                let mut runs = Vec::with_capacity(repeats);
                for r in 1..=repeats {
                    let s = run_timed_workload_opts(
                        &format!("v030_gpu_wg{}_k{}", wg, k),
                        OMNI_ALGO_SHA256D,
                        OMNI_CPU_AUTO,
                        0,
                        true,
                        wg,
                        k,
                        16_777_216,
                        step_ms.max(1200),
                        400,
                        cfg.max_gpu_temp_c,
                        cfg.electricity_usd_per_kwh,
                        false,
                        false,
                    );
                    if let Some(p) = csv_path {
                        let _ = append_csv_row(p, r, &s);
                    }
                    runs.push(s);
                }
                let st = summarize_samples(&runs);
                let last = runs.last().unwrap().clone();
                println!(
                    "  WG={:<3} K={} | Mean {:>7.2} MH/s | Med {:>7.2} MH/s | Std {:.2} | {:>5.1} W | {:.1} C | {:.2e} H/J",
                    wg,
                    k,
                    st.mean_hs / 1e6,
                    st.median_hs / 1e6,
                    st.stddev_hs / 1e6,
                    st.mean_watts,
                    last.gpu_temp_end_c,
                    st.mean_hj
                );
                if st.mean_hs > best_gpu_score {
                    best_gpu_score = st.mean_hs;
                    best_wg = wg;
                    best_k = k;
                    best_gpu_only = Some(last);
                }
            }
        }
        println!(
            ">>> Auto-Selected GPU Config: local_work_size={}, stride_k={} ({:.2} MH/s)",
            best_wg,
            best_k,
            best_gpu_score / 1e6
        );
    }

    // [4] Combined CPU+GPU Scheduler Sweep (4, 6, 8, 10 CPU threads)
    let mut recs: Vec<GovernorRecommendation> = Vec::new();
    if let Some(ref gpu_base) = best_gpu_only {
        recs.push(GovernorRecommendation {
            profile: "EFFICIENCY",
            cpu_threads: 0,
            gpu_enabled: true,
            gpu_local_size: best_wg,
            gpu_stride_k: best_k,
            mean_mhs: gpu_base.hashrate_hs / 1e6,
            mean_watts: gpu_base.total_watts,
            mean_hj: gpu_base.hashes_per_joule,
            temp_end_c: gpu_base.gpu_temp_end_c,
        });
    }

    if info.has_opencl_gpu {
        println!(
            "\n[4] Combined CPU + GPU Concurrent Sweep (Optimal WG={}, K={}):",
            best_wg, best_k
        );
        let mut best_comb_mhs = 0.0f64;
        let mut best_perf_rec: Option<GovernorRecommendation> = None;
        let mut best_bal_score = 0.0f64;
        let mut best_bal_rec: Option<GovernorRecommendation> = None;

        for &tc in &[4usize, 5, 6, 8, 10] {
            if tc > max_threads {
                continue;
            }
            let mut runs = Vec::with_capacity(repeats);
            for r in 1..=repeats {
                let s = run_timed_workload_opts(
                    &format!("v030_comb_{}t_gpu", tc),
                    OMNI_ALGO_SHA256D,
                    OMNI_CPU_AUTO,
                    tc,
                    true,
                    best_wg,
                    best_k,
                    33_554_432,
                    step_ms.max(1500),
                    500,
                    cfg.max_gpu_temp_c,
                    cfg.electricity_usd_per_kwh,
                    true,
                    false,
                );
                if let Some(p) = csv_path {
                    let _ = append_csv_row(p, r, &s);
                }
                runs.push(s);
            }
            let st = summarize_samples(&runs);
            let last = runs.last().unwrap();
            println!(
                "  CPU {:>2}T + GPU | CPU {:>6.2} + GPU {:>6.2} = Total {:>7.2} MH/s | {:>5.1} W | {:.1} C | {:.2e} H/J",
                tc,
                st.mean_cpu_hs / 1e6,
                st.mean_gpu_hs / 1e6,
                st.mean_hs / 1e6,
                st.mean_watts,
                last.gpu_temp_end_c,
                st.mean_hj
            );

            let mhs = st.mean_hs / 1e6;
            if mhs > best_comb_mhs && !last.thermal_throttled {
                best_comb_mhs = mhs;
                best_perf_rec = Some(GovernorRecommendation {
                    profile: "PERFORMANCE",
                    cpu_threads: tc,
                    gpu_enabled: true,
                    gpu_local_size: best_wg,
                    gpu_stride_k: best_k,
                    mean_mhs: mhs,
                    mean_watts: st.mean_watts,
                    mean_hj: st.mean_hj,
                    temp_end_c: last.gpu_temp_end_c,
                });
            }
            // Balanced score prioritizes throughput weighted by efficiency under thermal safety
            let bal_score = mhs * st.mean_hj.sqrt();
            if bal_score > best_bal_score {
                best_bal_score = bal_score;
                best_bal_rec = Some(GovernorRecommendation {
                    profile: "BALANCED",
                    cpu_threads: tc,
                    gpu_enabled: true,
                    gpu_local_size: best_wg,
                    gpu_stride_k: best_k,
                    mean_mhs: mhs,
                    mean_watts: st.mean_watts,
                    mean_hj: st.mean_hj,
                    temp_end_c: last.gpu_temp_end_c,
                });
            }
        }
        if let Some(b) = best_bal_rec {
            recs.push(b);
        }
        if let Some(p) = best_perf_rec {
            recs.push(p);
        }
    }

    println!("\n=== Empirical Automatic MEP Governor Profiles ===");
    println!(
        "{:<12} | {:<6} | {:<4} | {:<4} | {:>10} | {:>8} | {:>12} | {:>7}",
        "Profile", "CPU T", "GPU", "WG/K", "Hashrate", "Power", "Efficiency", "GPU C"
    );
    println!("------------------------------------------------------------------------------------------");
    for rec in &recs {
        println!(
            "{:<12} | {:<6} | {:<4} | {}/{:<2} | {:>7.2} MH | {:>5.1} W | {:>8.2e} H/J | {:>5.1} C",
            rec.profile,
            rec.cpu_threads,
            rec.gpu_enabled,
            rec.gpu_local_size,
            rec.gpu_stride_k,
            rec.mean_mhs,
            rec.mean_watts,
            rec.mean_hj,
            rec.temp_end_c
        );
    }
    println!("==========================================================================================");
}

/// Interleaved A/B/A/B/A/B comparison between two OpenCL work-group sizes (`wg_a` vs `wg_b`)
/// under identical duration & warmup to eliminate thermal-drift bias, reporting paired 95% CI.
#[allow(clippy::too_many_arguments)]
pub fn run_interleaved_ab_wg_test(
    info: &OmniHashHardwareInfo,
    cfg: &OmniConfig,
    wg_a: u32,
    wg_b: u32,
    seconds: u64,
    pairs: usize,
    threads: usize,
    csv_path: Option<&str>,
) {
    if !info.has_opencl_gpu {
        println!("[AB-TEST] No OpenCL GPU detected.");
        return;
    }
    let n = pairs.max(2);
    println!("==========================================================================================");
    println!(
        "   OmniHash Interleaved A/B/A/B GPU Work-Group Experiment (WG={} vs WG={}, {} pairs x {}s)  ",
        wg_a, wg_b, n, seconds
    );
    println!("==========================================================================================");

    let mut samples_a = Vec::with_capacity(n);
    let mut samples_b = Vec::with_capacity(n);

    for p in 1..=n {
        for &(tag, wg) in &[("A", wg_a), ("B", wg_b)] {
            let label = format!("ab_{}_wg{}_pair{}", tag, wg, p);
            let s = run_timed_workload_opts(
                &label,
                OMNI_ALGO_SHA256D,
                OMNI_CPU_AUTO,
                threads,
                true,
                wg,
                1,
                33_554_432,
                seconds * 1000,
                1500,
                cfg.max_gpu_temp_c,
                cfg.electricity_usd_per_kwh,
                false,
                false,
            );
            if let Some(cp) = csv_path {
                let _ = append_csv_row(cp, p, &s);
            }
            println!(
                "  Pair {}/{} [{} | WG={:<3}] : GPU {:>7.2} MH/s | CPU {:>6.2} MH/s | {:>5.2} W | {:.1}->{:.1} C | {:.2e} H/J",
                p,
                n,
                tag,
                wg,
                s.gpu_hashrate_hs / 1e6,
                s.cpu_hashrate_hs / 1e6,
                s.total_watts,
                s.gpu_temp_start_c,
                s.gpu_temp_end_c,
                s.hashes_per_joule
            );
            if wg == wg_a {
                samples_a.push(s);
            } else {
                samples_b.push(s);
            }
        }
    }

    let st_a = summarize_samples(&samples_a);
    let st_b = summarize_samples(&samples_b);
    let diffs: Vec<f64> = samples_a
        .iter()
        .zip(samples_b.iter())
        .map(|(a, b)| (a.gpu_hashrate_hs - b.gpu_hashrate_hs) / 1e6)
        .collect();
    let mean_diff = diffs.iter().sum::<f64>() / (n as f64);
    let var_diff = if n > 1 {
        diffs
            .iter()
            .map(|&d| (d - mean_diff) * (d - mean_diff))
            .sum::<f64>()
            / ((n - 1) as f64)
    } else {
        0.0
    };
    let se_diff = (var_diff / (n as f64)).sqrt();
    let t_crit = match n {
        2 => 12.706,
        3 => 4.303,
        4 => 3.182,
        5 => 2.776,
        6 => 2.571,
        _ => 2.262,
    };
    let ci95 = t_crit * se_diff;
    let pct_delta = if st_b.mean_gpu_hs > 0.0 {
        ((st_a.mean_gpu_hs - st_b.mean_gpu_hs) / st_b.mean_gpu_hs) * 100.0
    } else {
        0.0
    };

    println!("\n=== Interleaved Paired Statistical Verdict ===");
    println!(
        "  WG={:<3} Mean : {:.2} MH/s (Std {:.2}) @ {:.2} W | {:.3e} H/J",
        wg_a,
        st_a.mean_gpu_hs / 1e6,
        st_a.stddev_hs / 1e6,
        st_a.mean_watts,
        st_a.mean_hj
    );
    println!(
        "  WG={:<3} Mean : {:.2} MH/s (Std {:.2}) @ {:.2} W | {:.3e} H/J",
        wg_b,
        st_b.mean_gpu_hs / 1e6,
        st_b.stddev_hs / 1e6,
        st_b.mean_watts,
        st_b.mean_hj
    );
    println!(
        "  Paired Delta (WG{} - WG{}) : {:+.2} MH/s ({:+.2}%) | 95% CI: [{:+.2}, {:+.2}] MH/s",
        wg_a,
        wg_b,
        mean_diff,
        pct_delta,
        mean_diff - ci95,
        mean_diff + ci95
    );
    println!("==========================================================================================");
}

/// Runs ALL heterogeneous compute + memory-hard engines concurrently across CPU & GPU at max potential:
/// - Stream 1 (GPU OpenCL WG=32): Bitcoin SHA-256d
/// - Stream 2 (CPU 4T Physical):  Bitcoin SHA-256d (SHA-NI x2)
/// - Stream 3 (CPU 4T):           Litecoin Scrypt (N=1024, r=1, p=1)
/// - Stream 4 (CPU 4T):           2 MiB L3 Scratchpad (RandomX-Class Cache/DRAM Stress, NOT Monero RandomX) + Blake2b
pub fn run_concurrent_max_stress(
    info: &OmniHashHardwareInfo,
    cfg: &OmniConfig,
    seconds: u64,
    csv_path: Option<&str>,
) {
    let logical = info.cpu_logical_cores.max(2) as usize;
    let btc_cpu_t = (logical / 3).max(1);
    let ltc_cpu_t = (logical / 3).max(1);
    let mem_cpu_t = logical.saturating_sub(btc_cpu_t + ltc_cpu_t).max(1);
    let use_gpu = info.has_opencl_gpu;
    let total_workers = btc_cpu_t + ltc_cpu_t + mem_cpu_t + if use_gpu { 1 } else { 0 };

    println!("==========================================================================================================");
    println!("  OmniHash v0.3.1 Full-System Multi-Algorithm Concurrent Stress Test (Max Hardware Potential Check)      ");
    println!("==========================================================================================================");
    println!(
        "  CPU Topology     : {} ({}P / {}L) | Tariff ${:.4}/kWh | Thermal Limit {:.1} C",
        ffi::cstr_to_string(&info.cpu_brand),
        info.cpu_physical_cores,
        info.cpu_logical_cores,
        cfg.electricity_usd_per_kwh,
        cfg.max_gpu_temp_c
    );
    println!(
        "  Stream 1 (GPU)   : Bitcoin SHA-256d (OpenCL W16, WG=32, 32M batch) [Enabled={}]",
        use_gpu
    );
    println!(
        "  Stream 2 (CPU {}) : Bitcoin SHA-256d (x86 SHA-NI x2, Real Verified PoW)",
        btc_cpu_t
    );
    println!(
        "  Stream 3 (CPU {}) : Litecoin Scrypt-1024-1-1 (RFC 7914 Verified PoW)",
        ltc_cpu_t
    );
    println!(
        "  Stream 4 (CPU {}) : 2 MiB L3 Scratchpad + Blake2b (RandomX-Class Cache/DRAM Stress; NOT Monero Consensus RandomX)",
        mem_cpu_t
    );
    println!("==========================================================================================================");

    let genesis = ffi::genesis_block_header80();
    let phase = Arc::new(AtomicUsize::new(0));
    let thermal_backoff = Arc::new(AtomicBool::new(false));
    let thermal_pause = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(total_workers + 1));

    let gpu_sha_cnt = Arc::new(PaddedCounter(AtomicU64::new(0)));
    let cpu_sha_cnt = Arc::new(PaddedCounter(AtomicU64::new(0)));
    let cpu_ltc_cnt = Arc::new(PaddedCounter(AtomicU64::new(0)));
    let cpu_mem_cnt = Arc::new(PaddedCounter(AtomicU64::new(0)));

    let mut handles = Vec::with_capacity(total_workers);

    // Spawn BTC CPU SHA-NI workers
    for tid in 0..btc_cpu_t {
        let ph = Arc::clone(&phase);
        let bk = Arc::clone(&thermal_backoff);
        let ps = Arc::clone(&thermal_pause);
        let bar = Arc::clone(&barrier);
        let cnt = Arc::clone(&cpu_sha_cnt);
        let mut work = ffi::build_work_from_header80(
            OMNI_ALGO_SHA256D,
            OMNI_CPU_AUTO,
            &genesis,
            (tid as u32).wrapping_mul(50_000_000),
            2_000_000,
            [0; 8],
        );
        work.flags = OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH;
        handles.push(thread::spawn(move || {
            unsafe { ffi::omnihash_pin_current_thread(tid as u32) };
            let mut res = ffi::OmniHashResult::default();
            while ph.load(Ordering::Acquire) == 0 {
                unsafe { ffi::omnihash_execute_cpu_batch(&work, &mut res) };
                work.start_nonce = work.start_nonce.wrapping_add(work.max_nonces);
            }
            bar.wait();
            while ph.load(Ordering::Acquire) == 1 {
                if ps.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(200));
                    continue;
                }
                if bk.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(15));
                }
                unsafe { ffi::omnihash_execute_cpu_batch(&work, &mut res) };
                if res.ok {
                    cnt.0.fetch_add(res.hashes_completed, Ordering::Relaxed);
                }
                work.start_nonce = work.start_nonce.wrapping_add(work.max_nonces);
            }
        }));
    }

    // Spawn LTC CPU Scrypt workers
    for idx in 0..ltc_cpu_t {
        let tid = btc_cpu_t + idx;
        let ph = Arc::clone(&phase);
        let bk = Arc::clone(&thermal_backoff);
        let ps = Arc::clone(&thermal_pause);
        let bar = Arc::clone(&barrier);
        let cnt = Arc::clone(&cpu_ltc_cnt);
        let mut start_nonce = (tid as u32).wrapping_mul(10_000_000);
        let target = [0u32; 8];
        handles.push(thread::spawn(move || {
            unsafe { ffi::omnihash_pin_current_thread(tid as u32) };
            let mut res = ffi::OmniHashResult::default();
            while ph.load(Ordering::Acquire) == 0 {
                unsafe {
                    ffi::omnihash_execute_cpu_scrypt_batch(
                        genesis.as_ptr(),
                        start_nonce,
                        256,
                        target.as_ptr(),
                        OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH,
                        &mut res,
                    );
                }
                start_nonce = start_nonce.wrapping_add(256);
            }
            bar.wait();
            while ph.load(Ordering::Acquire) == 1 {
                if ps.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(200));
                    continue;
                }
                if bk.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(15));
                }
                unsafe {
                    ffi::omnihash_execute_cpu_scrypt_batch(
                        genesis.as_ptr(),
                        start_nonce,
                        512,
                        target.as_ptr(),
                        OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH,
                        &mut res,
                    );
                }
                if res.ok {
                    cnt.0.fetch_add(res.hashes_completed, Ordering::Relaxed);
                }
                start_nonce = start_nonce.wrapping_add(512);
            }
        }));
    }

    // Spawn 2 MiB L3 Memory-Hard Scratchpad + Blake2b workers
    for idx in 0..mem_cpu_t {
        let tid = btc_cpu_t + ltc_cpu_t + idx;
        let ph = Arc::clone(&phase);
        let bk = Arc::clone(&thermal_backoff);
        let ps = Arc::clone(&thermal_pause);
        let bar = Arc::clone(&barrier);
        let cnt = Arc::clone(&cpu_mem_cnt);
        let mut work_mem = ffi::build_work_from_header80(
            OMNI_ALGO_SCRATCHPAD,
            OMNI_CPU_AUTO,
            &genesis,
            (tid as u32).wrapping_mul(1_000_000),
            2048,
            [0; 8],
        );
        work_mem.flags = OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH;
        let mut work_b2 = ffi::build_work_from_header80(
            OMNI_ALGO_BLAKE2B,
            OMNI_CPU_AUTO,
            &genesis,
            (tid as u32).wrapping_mul(1_000_000),
            50_000,
            [0; 8],
        );
        work_b2.flags = OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH;
        handles.push(thread::spawn(move || {
            unsafe { ffi::omnihash_pin_current_thread(tid as u32) };
            let mut res = ffi::OmniHashResult::default();
            while ph.load(Ordering::Acquire) == 0 {
                unsafe { ffi::omnihash_execute_cpu_batch(&work_mem, &mut res) };
                work_mem.start_nonce = work_mem.start_nonce.wrapping_add(work_mem.max_nonces);
            }
            bar.wait();
            while ph.load(Ordering::Acquire) == 1 {
                if ps.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(200));
                    continue;
                }
                if bk.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(15));
                }
                unsafe { ffi::omnihash_execute_cpu_batch(&work_mem, &mut res) };
                if res.ok {
                    cnt.0.fetch_add(res.hashes_completed, Ordering::Relaxed);
                }
                work_mem.start_nonce = work_mem.start_nonce.wrapping_add(work_mem.max_nonces);
                unsafe { ffi::omnihash_execute_cpu_batch(&work_b2, &mut res) };
                work_b2.start_nonce = work_b2.start_nonce.wrapping_add(work_b2.max_nonces);
            }
        }));
    }

    // Spawn GPU OpenCL BTC SHA-256d WG=32 worker
    if use_gpu {
        let ph = Arc::clone(&phase);
        let ps = Arc::clone(&thermal_pause);
        let bar = Arc::clone(&barrier);
        let cnt = Arc::clone(&gpu_sha_cnt);
        let mut work = ffi::build_work_from_header80(
            OMNI_ALGO_SHA256D,
            OMNI_CPU_AUTO,
            &genesis,
            3_000_000_000,
            33_554_432,
            [0; 8],
        );
        work.flags = OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH | OMNI_WORK_GPU_YIELD;
        work.gpu_local_size = 32;
        work.gpu_stride_k = 1;
        handles.push(thread::spawn(move || {
            unsafe { ffi::omnihash_pin_current_thread(11) };
            let mut res = ffi::OmniHashResult::default();
            while ph.load(Ordering::Acquire) == 0 {
                let ok = unsafe { ffi::omnihash_execute_gpu_batch(&work, &mut res) };
                if !ok {
                    eprintln!(
                        "[GPU STRESS ERROR] {}",
                        ffi::cstr_from_ptr(&res.error_message)
                    );
                    break;
                }
                work.start_nonce = work.start_nonce.wrapping_add(work.max_nonces);
            }
            bar.wait();
            while ph.load(Ordering::Acquire) == 1 {
                if ps.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(250));
                    continue;
                }
                let ok = unsafe { ffi::omnihash_execute_gpu_batch(&work, &mut res) };
                if !ok {
                    eprintln!(
                        "[GPU STRESS ERROR] {}",
                        ffi::cstr_from_ptr(&res.error_message)
                    );
                    break;
                }
                cnt.0.fetch_add(res.hashes_completed, Ordering::Relaxed);
                work.start_nonce = work.start_nonce.wrapping_add(work.max_nonces);
            }
        }));
    }

    // Warm-up 1.5s then simultaneous barrier start
    thread::sleep(Duration::from_millis(1500));
    phase.store(1, Ordering::Release);
    barrier.wait();

    let mut snap0 = ffi::OmniHashTelemetrySnapshot::default();
    unsafe { ffi::omnihash_get_telemetry(&mut snap0) };
    let t0 = Instant::now();
    let dur = Duration::from_secs(seconds.max(5));

    println!("----------------------------------------------------------------------------------------------------------");
    println!(
        "{:<6} | {:>10} | {:>9} | {:>10} | {:>10} | {:>7} | {:>7} | {:>6} | {:>8} | {:>6}",
        "Sec",
        "GPU BTC",
        "CPU BTC",
        "LTC Scrypt",
        "L3 MemHard",
        "CPU W*",
        "GPU W",
        "GPU C",
        "GPU Clk",
        "RAM %"
    );
    println!("----------------------------------------------------------------------------------------------------------");

    let mut prev_g = 0u64;
    let mut prev_c = 0u64;
    let mut prev_l = 0u64;
    let mut prev_m = 0u64;
    let mut prev_t = t0;
    let mut peak_temp = snap0.gpu_temp_c;
    let mut min_gpu_clk = u32::MAX;
    let mut max_gpu_clk = 0u32;
    let mut max_total_w = 0.0f64;
    let mut backoff_events = 0u32;
    let mut pause_events = 0u32;
    let mut cpu_w_acc = 0.0f64;
    let mut gpu_w_acc = 0.0f64;
    let mut ticks = 0u32;

    if let Some(p) = csv_path {
        if let Some(parent) = std::path::Path::new(p).parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(p)
        {
            let _ = writeln!(
                f,
                "sec,gpu_btc_mhs,cpu_btc_mhs,ltc_scrypt_khs,l3_memhard_khs,cpu_est_w,gpu_nvml_w,gpu_temp_c,gpu_clk_mhz,cpu_util_pct,ram_used_pct,thermal_backoff"
            );
        }
    }

    let mut sec = 0u64;
    while t0.elapsed() < dur {
        let rem = dur.saturating_sub(t0.elapsed());
        thread::sleep(rem.min(Duration::from_secs(1)));
        sec += 1;

        let now = Instant::now();
        let dt = now.duration_since(prev_t).as_secs_f64().max(1e-3);
        prev_t = now;

        let mut snap = ffi::OmniHashTelemetrySnapshot::default();
        unsafe { ffi::omnihash_get_telemetry(&mut snap) };

        let g = gpu_sha_cnt.0.load(Ordering::Relaxed);
        let c = cpu_sha_cnt.0.load(Ordering::Relaxed);
        let l = cpu_ltc_cnt.0.load(Ordering::Relaxed);
        let m = cpu_mem_cnt.0.load(Ordering::Relaxed);

        let g_mhs = (g.saturating_sub(prev_g) as f64) / dt / 1e6;
        let c_mhs = (c.saturating_sub(prev_c) as f64) / dt / 1e6;
        let l_khs = (l.saturating_sub(prev_l) as f64) / dt / 1e3;
        let m_khs = (m.saturating_sub(prev_m) as f64) / dt / 1e3;
        prev_g = g;
        prev_c = c;
        prev_l = l;
        prev_m = m;

        if snap.gpu_telemetry_live {
            peak_temp = peak_temp.max(snap.gpu_temp_c);
            if snap.gpu_core_clock_mhz > 0 {
                min_gpu_clk = min_gpu_clk.min(snap.gpu_core_clock_mhz);
                max_gpu_clk = max_gpu_clk.max(snap.gpu_core_clock_mhz);
            }
            let over_soft = snap.gpu_temp_c >= (cfg.max_gpu_temp_c - 2.0);
            let over_hard = snap.gpu_temp_c >= cfg.max_gpu_temp_c;
            thermal_backoff.store(over_soft, Ordering::Relaxed);
            thermal_pause.store(over_hard, Ordering::Relaxed);
            if over_soft {
                backoff_events += 1;
            }
            if over_hard {
                pause_events += 1;
            }
        }
        let tot_w = snap.cpu_power_watts + snap.gpu_power_watts;
        max_total_w = max_total_w.max(tot_w);
        cpu_w_acc += snap.cpu_power_watts;
        gpu_w_acc += snap.gpu_power_watts;
        ticks += 1;

        println!(
            "{:<6} | {:>7.2} MH | {:>6.2} MH | {:>7.2} kH | {:>7.2} kH | {:>6.1}W | {:>6.1}W | {:>5.1} | {:>5}MHz | {:>5.1}%",
            sec,
            g_mhs,
            c_mhs,
            l_khs,
            m_khs,
            snap.cpu_power_watts,
            snap.gpu_power_watts,
            snap.gpu_temp_c,
            snap.gpu_core_clock_mhz,
            snap.ram_used_pct
        );

        if let Some(p) = csv_path {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
                let _ = writeln!(
                    f,
                    "{},{:.4},{:.4},{:.4},{:.4},{:.2},{:.2},{:.1},{},{:.1},{:.1},{}",
                    sec,
                    g_mhs,
                    c_mhs,
                    l_khs,
                    m_khs,
                    snap.cpu_power_watts,
                    snap.gpu_power_watts,
                    snap.gpu_temp_c,
                    snap.gpu_core_clock_mhz,
                    snap.cpu_util_pct,
                    snap.ram_used_pct,
                    thermal_backoff.load(Ordering::Relaxed)
                );
            }
        }
    }

    phase.store(2, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    let elapsed_s = t0.elapsed().as_secs_f64().max(1e-6);
    let mut snap_end = ffi::OmniHashTelemetrySnapshot::default();
    unsafe { ffi::omnihash_get_telemetry(&mut snap_end) };

    let g_tot = gpu_sha_cnt.0.load(Ordering::Relaxed) as f64;
    let c_tot = cpu_sha_cnt.0.load(Ordering::Relaxed) as f64;
    let l_tot = cpu_ltc_cnt.0.load(Ordering::Relaxed) as f64;
    let m_tot = cpu_mem_cnt.0.load(Ordering::Relaxed) as f64;

    println!(
        "\n=== Full-System Multi-Algorithm Stress Verdict ({:.2}s Elapsed) ===",
        elapsed_s
    );
    println!(
        "  1. Bitcoin SHA-256d (GPU OpenCL WG=32) : {:.2} MH/s",
        (g_tot / elapsed_s) / 1e6
    );
    println!(
        "  2. Bitcoin SHA-256d (CPU SHA-NI {}T)   : {:.2} MH/s",
        btc_cpu_t,
        (c_tot / elapsed_s) / 1e6
    );
    println!(
        "  3. Litecoin Scrypt-1024-1-1 (CPU {}T)  : {:.2} kH/s (RFC 7914 Consensus PoW)",
        ltc_cpu_t,
        (l_tot / elapsed_s) / 1e3
    );
    println!(
        "  4. L3 Scratchpad 2MiB+Blake2b (CPU {}T): {:.2} kH/s (RandomX-Class Mem Stress, NOT Monero Consensus)",
        mem_cpu_t,
        (m_tot / elapsed_s) / 1e3
    );
    let mean_cw = if ticks > 0 {
        cpu_w_acc / (ticks as f64)
    } else {
        0.0
    };
    let mean_gw = if ticks > 0 {
        gpu_w_acc / (ticks as f64)
    } else {
        0.0
    };
    println!(
        "  Monitored Power  : Mean CPU {:.1} W (OS_TDP_ESTIMATE) + Mean GPU {:.1} W (NVML_SENSOR) = {:.1} W (Peak {:.1} W) != Total Wall Power",
        mean_cw, mean_gw, mean_cw + mean_gw, max_total_w
    );
    println!(
        "  GPU Thermals/Clk : Peak {:.1} C | End {:.1} C | Core Clock Range {}–{} MHz | SoftBackoff={} | HardPause={}",
        peak_temp,
        snap_end.gpu_temp_c,
        if min_gpu_clk == u32::MAX { 0 } else { min_gpu_clk },
        max_gpu_clk,
        backoff_events,
        pause_events
    );
    println!("==========================================================================================================");
}

/// Compute OpenCL/CUDA nonce batch size targeting ~15–20 ms kernel launches so UI/display compositor
/// frames remain jitter-free while preserving near-peak GPU throughput (`P12`).
pub fn auto_gpu_batch_for_target_ms(observed_hs: f64, algo: u32, target_ms: f64) -> u32 {
    let ms = target_ms.clamp(15.0, 20.0);
    let raw = ((observed_hs.max(1_000.0) * ms) / 1000.0).round() as u64;
    let aligned = ((raw / 1024).max(1)) * 1024;
    match algo {
        OMNI_ALGO_SCRYPT => (aligned as u32).clamp(1_024, 65_536),
        OMNI_ALGO_BLAKE2B => (aligned as u32).clamp(65_536, 16_777_216),
        _ => (aligned as u32).clamp(65_536, 33_554_432),
    }
}

#[derive(Debug, Clone)]
pub struct ParetoTunePoint {
    pub label: String,
    pub cpu_threads: usize,
    pub gpu_enabled: bool,
    pub gpu_wg_size: u32,
    pub gpu_batch_nonces: u32,
    pub mean_hs: f64,
    pub mean_watts: f64,
    pub hash_per_watt: f64,
    pub gpu_temp_c: f64,
}

#[derive(Debug, Clone)]
pub struct ParetoTuneReport {
    pub best_throughput: ParetoTunePoint,
    pub best_efficiency: ParetoTunePoint,
    pub points: Vec<ParetoTunePoint>,
    pub saved_profile_path: Option<String>,
}

/// Sweep physical/SMT thread counts and GPU work-group sizes, auto-calibrating 15–20 ms batches
/// to identify the Pareto-optimal throughput (`H/s`) & energy-efficiency (`H/W`) profiles (`P12`).
pub fn run_pareto_auto_tune(
    info: &OmniHashHardwareInfo,
    cfg: &OmniConfig,
    seconds_per_point: u64,
    out_profile_path: Option<&str>,
) -> Result<ParetoTuneReport, String> {
    let step_ms = seconds_per_point.clamp(1, 10) * 1000;
    let phys = info.cpu_physical_cores.max(1) as usize;
    let logi = info.cpu_logical_cores.max(phys as u32) as usize;
    let mut thread_candidates = vec![1usize, phys / 2, phys, logi];
    thread_candidates.retain(|&t| t >= 1 && t <= logi);
    thread_candidates.sort_unstable();
    thread_candidates.dedup();

    let mut points = Vec::new();
    println!(
        "\n[PARETO AUTO-TUNER v0.6.0] Sweeping CPU SHA-NI threads {:?}{} ({}s/point)...",
        thread_candidates,
        if info.has_opencl_gpu {
            " + OpenCL GPU WG sizes [32, 64, 128]"
        } else {
            ""
        },
        seconds_per_point.clamp(1, 10)
    );

    for &tc in &thread_candidates {
        let s = run_timed_workload_opts(
            &format!("pareto_cpu_{}t", tc),
            OMNI_ALGO_SHA256D,
            OMNI_CPU_AUTO,
            tc,
            false,
            32,
            1,
            0,
            step_ms,
            250,
            cfg.max_gpu_temp_c,
            cfg.electricity_usd_per_kwh,
            true,
            false,
        );
        let h_w = if s.total_watts > 0.1 {
            s.hashrate_hs / s.total_watts
        } else {
            0.0
        };
        println!(
            "  CPU {:>2}T          | {:>8.2} MH/s | {:>5.1} W | {:>10.0} H/W | GPU {:.1} C",
            tc,
            s.hashrate_hs / 1e6,
            s.total_watts,
            h_w,
            s.gpu_temp_end_c
        );
        points.push(ParetoTunePoint {
            label: format!("cpu-{}t", tc),
            cpu_threads: tc,
            gpu_enabled: false,
            gpu_wg_size: 0,
            gpu_batch_nonces: 0,
            mean_hs: s.hashrate_hs,
            mean_watts: s.total_watts,
            hash_per_watt: h_w,
            gpu_temp_c: s.gpu_temp_end_c,
        });
    }

    if info.has_opencl_gpu {
        let mut calibrated_batch = 8_388_608u32;
        for &wg in &[32u32, 64, 128] {
            let s = run_timed_workload_opts(
                &format!("pareto_gpu_wg{}", wg),
                OMNI_ALGO_SHA256D,
                OMNI_CPU_AUTO,
                0,
                true,
                wg,
                1,
                calibrated_batch,
                step_ms,
                250,
                cfg.max_gpu_temp_c,
                cfg.electricity_usd_per_kwh,
                true,
                false,
            );
            calibrated_batch = auto_gpu_batch_for_target_ms(s.hashrate_hs, OMNI_ALGO_SHA256D, 18.0);
            let h_w = if s.total_watts > 0.1 {
                s.hashrate_hs / s.total_watts
            } else {
                0.0
            };
            println!(
                "  GPU OpenCL WG={:<3} | {:>8.2} MH/s | {:>5.1} W | {:>10.0} H/W | batch={} | {:.1} C",
                wg,
                s.hashrate_hs / 1e6,
                s.total_watts,
                h_w,
                calibrated_batch,
                s.gpu_temp_end_c
            );
            points.push(ParetoTunePoint {
                label: format!("gpu-opencl-wg{wg}"),
                cpu_threads: 0,
                gpu_enabled: true,
                gpu_wg_size: wg,
                gpu_batch_nonces: calibrated_batch,
                mean_hs: s.hashrate_hs,
                mean_watts: s.total_watts,
                hash_per_watt: h_w,
                gpu_temp_c: s.gpu_temp_end_c,
            });
        }
    }

    let best_throughput = points
        .iter()
        .max_by(|a, b| a.mean_hs.total_cmp(&b.mean_hs))
        .cloned()
        .ok_or_else(|| "Pareto auto-tuner produced no points".to_string())?;
    let best_efficiency = points
        .iter()
        .max_by(|a, b| a.hash_per_watt.total_cmp(&b.hash_per_watt))
        .cloned()
        .unwrap_or_else(|| best_throughput.clone());

    println!(
        "[PARETO OPTIMAL] Max Throughput: {} ({:.2} MH/s @ {:.1} W) | Max Efficiency: {} ({:.0} H/W)",
        best_throughput.label,
        best_throughput.mean_hs / 1e6,
        best_throughput.mean_watts,
        best_efficiency.label,
        best_efficiency.hash_per_watt
    );

    let mut saved_profile_path = None;
    if let Some(path) = out_profile_path {
        if let Some(parent) = std::path::Path::new(path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let body = format!(
            "# Auto-generated by omnihash-engine v0.6.0 Pareto Auto-Tuner\n\
[pareto.max_throughput]\nlabel = \"{}\"\ncpu_threads = {}\ngpu_enabled = {}\ngpu_wg_size = {}\ngpu_batch_nonces = {}\nmean_hs = {:.2}\nmean_watts = {:.2}\nhash_per_watt = {:.2}\n\n\
[pareto.max_efficiency]\nlabel = \"{}\"\ncpu_threads = {}\ngpu_enabled = {}\ngpu_wg_size = {}\ngpu_batch_nonces = {}\nmean_hs = {:.2}\nmean_watts = {:.2}\nhash_per_watt = {:.2}\n",
            best_throughput.label,
            best_throughput.cpu_threads,
            best_throughput.gpu_enabled,
            best_throughput.gpu_wg_size,
            best_throughput.gpu_batch_nonces,
            best_throughput.mean_hs,
            best_throughput.mean_watts,
            best_throughput.hash_per_watt,
            best_efficiency.label,
            best_efficiency.cpu_threads,
            best_efficiency.gpu_enabled,
            best_efficiency.gpu_wg_size,
            best_efficiency.gpu_batch_nonces,
            best_efficiency.mean_hs,
            best_efficiency.mean_watts,
            best_efficiency.hash_per_watt,
        );
        std::fs::write(path, body)
            .map_err(|e| format!("Failed saving Pareto profile '{}': {}", path, e))?;
        saved_profile_path = Some(path.to_string());
    }

    Ok(ParetoTuneReport {
        best_throughput,
        best_efficiency,
        points,
        saved_profile_path,
    })
}
