use crate::ffi;

use super::config::RandomXConfig;

#[derive(Debug, Clone)]
pub struct RandomXTelemetrySample {
    pub hashrate_hs: f64,
    pub per_thread_hs: f64,
    pub total_hashes: u64,
    pub elapsed_sec: f64,
    pub cpu_power_watts: f64,
    pub cpu_power_source: String,
    pub cpu_temp_c: f64,
    pub cpu_temp_measured: bool,
    pub cpu_util_pct: f64,
    pub cpu_freq_mhz: u32,
    pub ram_used_pct: f64,
    pub hashes_per_watt: f64,
}

pub fn sample_host_telemetry() -> ffi::OmniHashTelemetrySnapshot {
    let mut snap = ffi::OmniHashTelemetrySnapshot::default();
    unsafe {
        ffi::omnihash_get_telemetry(&mut snap);
    }
    snap
}

pub fn evaluate_guardrails(
    snap: &ffi::OmniHashTelemetrySnapshot,
    cfg: &RandomXConfig,
) -> Result<Option<String>, String> {
    if snap.cpu_temp_measured && snap.cpu_temp_c >= cfg.max_cpu_temp_c {
        return Err(format!(
            "THERMAL EMERGENCY STOP: CPU temperature {:.1} C reached/exceeded limit {:.1} C",
            snap.cpu_temp_c, cfg.max_cpu_temp_c
        ));
    }
    if snap.ram_used_pct >= cfg.max_ram_used_pct {
        return Err(format!(
            "MEMORY GUARD STOP: System RAM usage {:.1}% exceeded safety ceiling {:.1}%",
            snap.ram_used_pct, cfg.max_ram_used_pct
        ));
    }
    if snap.cpu_temp_measured && snap.cpu_temp_c >= (cfg.max_cpu_temp_c - 5.0) {
        return Ok(Some(format!(
            "THERMAL WARNING: CPU temp {:.1} C approaching cap {:.1} C",
            snap.cpu_temp_c, cfg.max_cpu_temp_c
        )));
    }
    Ok(None)
}

pub fn build_summary_sample(
    total_hashes: u64,
    elapsed_sec: f64,
    threads: usize,
    snaps: &[ffi::OmniHashTelemetrySnapshot],
) -> RandomXTelemetrySample {
    let dt = elapsed_sec.max(1e-6);
    let hashrate_hs = (total_hashes as f64) / dt;
    let per_thread_hs = hashrate_hs / (threads.max(1) as f64);

    let (
        cpu_power_watts,
        cpu_power_source,
        cpu_temp_c,
        cpu_temp_measured,
        cpu_util_pct,
        cpu_freq_mhz,
        ram_used_pct,
    ) = if snaps.is_empty() {
        let s = sample_host_telemetry();
        (
            s.cpu_power_watts,
            ffi::cstr_from_ptr(&s.cpu_power_source),
            s.cpu_temp_c,
            s.cpu_temp_measured,
            s.cpu_util_pct,
            s.cpu_freq_mhz,
            s.ram_used_pct,
        )
    } else {
        let n = snaps.len() as f64;
        let avg_w = snaps.iter().map(|s| s.cpu_power_watts).sum::<f64>() / n;
        let avg_u = snaps.iter().map(|s| s.cpu_util_pct).sum::<f64>() / n;
        let avg_ram = snaps.iter().map(|s| s.ram_used_pct).sum::<f64>() / n;
        let avg_freq =
            (snaps.iter().map(|s| s.cpu_freq_mhz as u64).sum::<u64>() / snaps.len() as u64) as u32;
        let measured_temps: Vec<f64> = snaps
            .iter()
            .filter(|s| s.cpu_temp_measured)
            .map(|s| s.cpu_temp_c)
            .collect();
        let (t_c, t_m) = if measured_temps.is_empty() {
            (0.0, false)
        } else {
            (
                measured_temps.iter().sum::<f64>() / measured_temps.len() as f64,
                true,
            )
        };
        (
            avg_w,
            ffi::cstr_from_ptr(&snaps[0].cpu_power_source),
            t_c,
            t_m,
            avg_u,
            avg_freq,
            avg_ram,
        )
    };

    let hashes_per_watt = if cpu_power_watts > 0.1 {
        hashrate_hs / cpu_power_watts
    } else {
        0.0
    };

    RandomXTelemetrySample {
        hashrate_hs,
        per_thread_hs,
        total_hashes,
        elapsed_sec: dt,
        cpu_power_watts,
        cpu_power_source,
        cpu_temp_c,
        cpu_temp_measured,
        cpu_util_pct,
        cpu_freq_mhz,
        ram_used_pct,
        hashes_per_watt,
    }
}
