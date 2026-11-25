#![cfg_attr(not(feature = "tui"), allow(dead_code))]

use std::fs;
use std::path::Path;

use crate::adapters::{unix_now, CoinId};
use crate::orchestrator::EngineSnapshot;

#[derive(Debug, Clone)]
pub struct BenchmarkCsvRow {
    pub label: String,
    pub threads: String,
    pub mode: String,
    pub mean_rate: String,
    pub power_w: String,
    pub efficiency: String,
    pub source_file: String,
}

pub fn load_historical_benchmarks() -> Vec<BenchmarkCsvRow> {
    let mut rows = Vec::new();
    let rx_path = "reports/RANDOMX_BENCHMARK_RESULTS.csv";
    if let Ok(text) = fs::read_to_string(rx_path) {
        for (idx, line) in text.lines().enumerate() {
            if idx == 0 || line.trim().is_empty() {
                continue;
            }
            let c: Vec<&str> = line.split(',').collect();
            if c.len() >= 18 {
                rows.push(BenchmarkCsvRow {
                    label: "XMR RandomX".to_string(),
                    threads: format!("{}T", c[0]),
                    mode: format!("{} {} ({})", c[1], c[2], c[3]),
                    mean_rate: format!("{} H/s", c[10]),
                    power_w: format!("{} W ({})", c[15], c[16]),
                    efficiency: format!("{} H/W", c[17]),
                    source_file: rx_path.to_string(),
                });
            }
        }
    }

    let btc_path = "reports/V031_EXPERIMENTS.csv";
    if let Ok(text) = fs::read_to_string(btc_path) {
        for (idx, line) in text.lines().enumerate() {
            if idx == 0 || line.trim().is_empty() {
                continue;
            }
            let c: Vec<&str> = line.split(',').collect();
            if c.len() >= 7 {
                rows.push(BenchmarkCsvRow {
                    label: c[0].to_string(),
                    threads: c[1].to_string(),
                    mode: c[2].to_string(),
                    mean_rate: format!("{} MH/s", c[3]),
                    power_w: format!("{} W", c[4]),
                    efficiency: format!("{} H/J", c[5]),
                    source_file: btc_path.to_string(),
                });
            }
        }
    }
    rows
}

pub fn list_existing_reports() -> Vec<(String, u64)> {
    let mut files = Vec::new();
    if let Ok(rd) = fs::read_dir("reports") {
        for ent in rd.flatten() {
            if let Ok(meta) = ent.metadata() {
                if meta.is_file() {
                    files.push((ent.file_name().to_string_lossy().into_owned(), meta.len()));
                }
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Generates reproducible timestamped JSON, CSV, and Markdown runtime reports under `reports/`.
pub fn export_snapshot_bundle(snap: &EngineSnapshot) -> Result<Vec<String>, String> {
    export_snapshot_bundle_to(snap, Path::new("reports"))
}

pub fn export_snapshot_bundle_to(snap: &EngineSnapshot, dir: &Path) -> Result<Vec<String>, String> {
    let ts = unix_now();
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| format!("Failed creating reports dir: {}", e))?;
    }

    let json_path = dir
        .join(format!("TUI_SNAPSHOT_{}.json", ts))
        .to_string_lossy()
        .into_owned();
    let csv_path = dir
        .join(format!("TUI_BENCHMARK_SNAPSHOT_{}.csv", ts))
        .to_string_lossy()
        .into_owned();
    let md_path = dir
        .join(format!("TUI_EXECUTION_REPORT_{}.md", ts))
        .to_string_lossy()
        .into_owned();

    // 1. JSON Report
    let mut j = String::new();
    j.push_str("{\n");
    j.push_str(&format!("  \"generated_unix\": {},\n", ts));
    j.push_str(&format!(
        "  \"cpu_brand\": \"{}\",\n",
        escape_json(&snap.cpu_brand)
    ));
    j.push_str(&format!(
        "  \"cpu_cores_physical\": {},\n",
        snap.cpu_physical
    ));
    j.push_str(&format!("  \"cpu_cores_logical\": {},\n", snap.cpu_logical));
    j.push_str(&format!("  \"cpu_util_pct\": {:.2},\n", snap.cpu_util_pct));
    j.push_str(&format!("  \"cpu_freq_mhz\": {},\n", snap.cpu_freq_mhz));
    j.push_str(&format!(
        "  \"cpu_power_watts\": {:.2},\n  \"cpu_power_source\": \"{}\",\n",
        snap.cpu_watts,
        escape_json(&snap.cpu_power_source)
    ));
    j.push_str(&format!(
        "  \"gpu_name\": \"{}\",\n",
        escape_json(&snap.gpu_name)
    ));
    j.push_str(&format!(
        "  \"gpu_power_watts\": {:.2},\n  \"gpu_power_source\": \"{}\",\n",
        snap.gpu_watts,
        escape_json(&snap.gpu_power_source)
    ));
    j.push_str(&format!("  \"gpu_temp_c\": {:.1},\n", snap.gpu_temp_c));
    j.push_str(&format!(
        "  \"gpu_throttle\": \"{}\",\n",
        escape_json(&snap.gpu_throttle_label)
    ));
    j.push_str(&format!("  \"ram_used_pct\": {:.2},\n", snap.ram_used_pct));

    j.push_str("  \"markets\": [\n");
    let coins = CoinId::all();
    for (idx, c) in coins.iter().enumerate() {
        let q = snap.markets.get(c);
        let net = snap.networks.get(c);
        let usd = q.and_then(|x| x.usd).unwrap_or(0.0);
        let inr = q.and_then(|x| x.inr).unwrap_or(0.0);
        let src = q.map(|x| x.source.as_str()).unwrap_or("UNAVAILABLE");
        let fresh = q.map(|x| x.freshness.label()).unwrap_or("UNAVAILABLE");
        let h = net.and_then(|n| n.height).unwrap_or(0);
        let comma = if idx + 1 < coins.len() { "," } else { "" };
        j.push_str(&format!(
            "    {{\"coin\":\"{}\",\"usd\":{:.4},\"inr\":{:.2},\"height\":{},\"freshness\":\"{}\",\"source\":\"{}\"}}{}\n",
            c.ticker(),
            usd,
            inr,
            h,
            fresh,
            escape_json(src),
            comma
        ));
    }
    j.push_str("  ],\n");

    j.push_str("  \"verification_checks\": [\n");
    for (idx, v) in snap.verifications.iter().enumerate() {
        let comma = if idx + 1 < snap.verifications.len() {
            ","
        } else {
            ""
        };
        j.push_str(&format!(
            "    {{\"name\":\"{}\",\"status\":\"{}\",\"duration_ms\":{},\"detail\":\"{}\"}}{}\n",
            escape_json(&v.name),
            v.status.label(),
            v.duration_ms,
            escape_json(&v.detail),
            comma
        ));
    }
    j.push_str("  ]\n}\n");
    fs::write(&json_path, j).map_err(|e| format!("Write JSON failed: {}", e))?;

    // 2. CSV Market & Network Snapshot
    let mut csv = String::from(
        "timestamp_unix,coin,algo,freshness,source,usd,inr,chg_24h_pct,height,difficulty,network_hashrate_hs,local_measured_rate,power_watts,efficiency\n",
    );
    for c in coins {
        let q = snap.markets.get(&c);
        let n = snap.networks.get(&c);
        let (local_r, pwr, eff) = match c {
            CoinId::Btc => (
                format!("{:.2} MH/s", snap.btc_measured_mhs),
                format!("{:.2}", snap.gpu_watts),
                format!(
                    "{:.2e} H/J",
                    (snap.btc_measured_mhs * 1e6) / snap.gpu_watts.max(1.0)
                ),
            ),
            CoinId::Xmr => (
                format!("{:.2} H/s", snap.xmr_measured_hs),
                format!("{:.2}", snap.cpu_watts),
                format!("{:.2} H/W", snap.xmr_measured_hs / snap.cpu_watts.max(1.0)),
            ),
            CoinId::Ltc => (
                format!("{:.2} kH/s", snap.ltc_measured_khs),
                format!("{:.2}", snap.gpu_watts),
                "543 H/J GPU baseline".to_string(),
            ),
            _ => ("N/A".to_string(), "0.00".to_string(), "N/A".to_string()),
        };
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            ts,
            c.ticker(),
            c.algo_label(),
            q.map(|x| x.freshness.label()).unwrap_or("UNAVAILABLE"),
            q.map(|x| x.source.as_str()).unwrap_or("UNAVAILABLE"),
            q.and_then(|x| x.usd)
                .map(|v| format!("{:.4}", v))
                .unwrap_or_else(|| "NA".into()),
            q.and_then(|x| x.inr)
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "NA".into()),
            q.and_then(|x| x.chg_24h)
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "NA".into()),
            n.and_then(|x| x.height)
                .map(|v| v.to_string())
                .unwrap_or_else(|| "NA".into()),
            n.and_then(|x| x.difficulty)
                .map(|v| format!("{:.4e}", v))
                .unwrap_or_else(|| "NA".into()),
            n.and_then(|x| x.network_hashrate_hs)
                .map(|v| format!("{:.4e}", v))
                .unwrap_or_else(|| "NA".into()),
            local_r,
            pwr,
            eff
        ));
    }
    fs::write(&csv_path, csv).map_err(|e| format!("Write CSV failed: {}", e))?;

    // 3. Markdown Engineering Report
    let mut md = String::new();
    md.push_str(&format!(
        "# OmniHash-Engine TUI Execution Report ({})\n\n",
        ts
    ));
    md.push_str(&format!(
        "- **CPU:** {} ({}P / {}L) | Util: `{:.1}%` @ `{}` MHz | Power: `{:.2} W` (`{}`)\n",
        snap.cpu_brand,
        snap.cpu_physical,
        snap.cpu_logical,
        snap.cpu_util_pct,
        snap.cpu_freq_mhz,
        snap.cpu_watts,
        snap.cpu_power_source
    ));
    md.push_str(&format!(
        "- **GPU:** {} | Util: `{}%` | Temp: `{:.1} C` | Power: `{:.2} W` (`{}`) | Throttle: `{}`\n",
        snap.gpu_name,
        snap.gpu_util_pct,
        snap.gpu_temp_c,
        snap.gpu_watts,
        snap.gpu_power_source,
        snap.gpu_throttle_label
    ));
    md.push_str(&format!(
        "- **RAM:** `{:.2} GiB` used / `{:.2} GiB` total (`{:.1}%`)\n\n",
        (snap.ram_total_bytes.saturating_sub(snap.ram_avail_bytes)) as f64
            / (1024.0 * 1024.0 * 1024.0),
        snap.ram_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        snap.ram_used_pct
    ));
    md.push_str("## Cryptographic & Security Checks\n\n| Check | Status | Duration (ms) | Detail |\n| :--- | :---: | :---: | :--- |\n");
    for v in &snap.verifications {
        md.push_str(&format!(
            "| {} | `{}` | {} | {} |\n",
            v.name,
            v.status.label(),
            v.duration_ms,
            v.detail
        ));
    }
    md.push_str("\n## Execution History\n\n");
    for ev in snap.exec_history.iter().rev().take(20) {
        md.push_str(&format!(
            "- [{}] `{}` ({}) — {}\n",
            ev.timestamp_unix, ev.task, ev.status, ev.detail
        ));
    }
    fs::write(&md_path, md).map_err(|e| format!("Write Markdown failed: {}", e))?;

    Ok(vec![json_path, csv_path, md_path])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OmniConfig;
    use crate::ffi;

    #[test]
    fn test_report_export_and_detailed_telemetry_abi() {
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            assert!(ffi::omnihash_init_hardware(&mut hw));
        }
        let mut det = ffi::OmniHashDetailedTelemetry::default();
        unsafe {
            assert!(ffi::omnihash_get_detailed_telemetry(
                &mut det,
                ffi::OMNIHASH_TELEMETRY_ABI_VERSION
            ));
        }
        assert!(det.core_count >= 1);

        let snap = EngineSnapshot::initial(&hw, &OmniConfig::default());
        let tmp_root = std::env::temp_dir().join("omnihash_tui_report_test");
        let _ = fs::remove_dir_all(&tmp_root);
        let files = export_snapshot_bundle_to(&snap, &tmp_root).expect("export failed");

        assert_eq!(files.len(), 3);
        for f in &files {
            let txt = fs::read_to_string(f).expect("read exported report");
            assert!(!txt.is_empty());
        }
        let _ = fs::remove_dir_all(&tmp_root);
        unsafe {
            ffi::omnihash_cleanup();
        }
    }
}
