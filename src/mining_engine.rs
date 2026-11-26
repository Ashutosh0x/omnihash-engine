use std::fs::{self, OpenOptions};
use std::io::Write;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::adapters::blockchain::NetworkMetrics;
use crate::adapters::json::{parse_json, JsonValue};
use crate::adapters::node_rpc::{collect_wallet_rpc_overview_with_config, WalletRpcOverview};
use crate::adapters::CoinId;
use crate::config::{self, OmniConfig};
use crate::randomx::pool::{
    run_monero_pool_session_with_control, spawn_continuous_monero_sim_server, MoneroLiveState,
    MoneroPoolSessionConfig, MoneroSessionControl,
};
use crate::stratum::{
    run_stratum_live_miner, sha256_bytes, spawn_continuous_stratum_sim_server, StratumAlgorithm,
    StratumLiveRunConfig, StratumLiveState,
};
use crate::{ffi, monero_wallet, randomx, wallet};

pub const RUNALL_STOP_FILE: &str = "omnihash_runall.stop";
pub const RUNALL_LOCK_FILE: &str = "omnihash_runall.lock";
pub const UNIFIED_POOL_CONFIG_PATH: &str = "config/pools.toml";
pub const DEFAULT_MINING_REPORTS_DIR: &str = "reports/mining";

static PROCESS_STOP_SIGNAL: AtomicBool = AtomicBool::new(false);

pub fn register_os_ctrl_handler() -> bool {
    unsafe { ffi::omnihash_register_ctrl_handler() }
}

pub fn request_global_stop_all(write_file: bool) {
    PROCESS_STOP_SIGNAL.store(true, Ordering::Release);
    randomx::miner::request_stop_signal();
    if write_file {
        let _ = fs::write(
            RUNALL_STOP_FILE,
            format!("stop_requested=true\nunix={}\n", unix_now()),
        );
    }
}

pub fn clear_global_stop_all() {
    PROCESS_STOP_SIGNAL.store(false, Ordering::Release);
    randomx::miner::clear_stop_signal();
    unsafe {
        ffi::omnihash_clear_ctrl_c_requested();
        ffi::omnihash_register_ctrl_handler();
    }
    let _ = fs::remove_file(RUNALL_STOP_FILE);
}

pub fn check_global_stop_requested() -> bool {
    if PROCESS_STOP_SIGNAL.load(Ordering::Acquire) {
        return true;
    }
    if unsafe { ffi::omnihash_ctrl_c_requested() } {
        PROCESS_STOP_SIGNAL.store(true, Ordering::Release);
        randomx::miner::request_stop_signal();
        return true;
    }
    if Path::new(RUNALL_STOP_FILE).exists() {
        PROCESS_STOP_SIGNAL.store(true, Ordering::Release);
        return true;
    }
    false
}

/// Exclusive process lockfile preventing duplicate concurrent `run-all` mining processes.
pub struct MiningInstanceLockGuard {
    path: PathBuf,
}

impl MiningInstanceLockGuard {
    pub fn acquire(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        for attempt in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut f) => {
                    let payload = format!(
                        "pid={}\nstarted_unix={}\nversion=0.6.0\n",
                        std::process::id(),
                        unix_now()
                    );
                    f.write_all(payload.as_bytes()).map_err(|e| {
                        format!("Failed writing lockfile '{}': {}", path.display(), e)
                    })?;
                    return Ok(Self {
                        path: path.to_path_buf(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let content = fs::read_to_string(path).unwrap_or_default();
                    let existing_pid = content
                        .lines()
                        .find_map(|l| l.strip_prefix("pid="))
                        .and_then(|v| v.trim().parse::<u32>().ok())
                        .unwrap_or(0);
                    let pid_alive =
                        existing_pid != 0 && unsafe { ffi::omnihash_is_pid_alive(existing_pid) };
                    if pid_alive {
                        return Err(format!(
                            "SINGLE-INSTANCE GUARD: OmniHash miner is already running (PID={}, lock='{}').\nRun `omnihash-engine stop` first or remove stale lock after terminating PID {}.",
                            existing_pid,
                            path.display(),
                            existing_pid
                        ));
                    }
                    // Stale lock from terminated process — reclaim on first attempt
                    if attempt == 0 {
                        let _ = fs::remove_file(path);
                        continue;
                    }
                    return Err(format!(
                        "Failed acquiring single-instance lock '{}': {}",
                        path.display(),
                        e
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "Failed creating single-instance lock '{}': {}",
                        path.display(),
                        e
                    ));
                }
            }
        }
        Err(format!(
            "Failed acquiring single-instance lock '{}'",
            path.display()
        ))
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for MiningInstanceLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Computes SHA-256 of the running `omnihash-engine` binary and verifies no third-party miner
/// child executables (xmrig/cgminer/t-rex/etc.) are bundled alongside it.
pub fn verify_runtime_binary_integrity() -> Result<String, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Binary integrity check failed resolving current_exe: {}", e))?;
    let bytes = fs::read(&exe).map_err(|e| {
        format!(
            "Binary integrity check failed reading '{}': {}",
            exe.display(),
            e
        )
    })?;
    if bytes.is_empty() {
        return Err("Binary integrity check failed: executable is empty".to_string());
    }
    let digest = sha256_bytes(&bytes);
    let hex = ffi::hex_encode(&digest);
    if let Some(dir) = exe.parent() {
        let forbidden = [
            "xmrig",
            "cgminer",
            "bfgminer",
            "t-rex",
            "lolminer",
            "nbminer",
            "phoenixminer",
            "gminer",
        ];
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if forbidden.iter().any(|f| name.contains(f)) {
                    return Err(format!(
                        "SECURITY AUDIT BLOCK: Unverified third-party miner binary '{}' found in '{}'",
                        name,
                        dir.display()
                    ));
                }
            }
        }
    }
    Ok(hex)
}

#[derive(Debug, Clone, Default)]
pub struct UnifiedPoolEntry {
    pub pool_host: Option<String>,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub use_tls: Option<bool>,
    pub backup_pools: Vec<String>,
    pub threads: Option<usize>,
    pub fee_pct: Option<f64>,
    pub min_payout: Option<f64>,
}

#[derive(Debug, Clone, Default)]
pub struct UnifiedPoolConfig {
    pub btc: Option<UnifiedPoolEntry>,
    pub xmr: Option<UnifiedPoolEntry>,
    pub ltc: Option<UnifiedPoolEntry>,
}

pub fn load_unified_pool_config(path: &Path) -> Result<UnifiedPoolConfig, String> {
    if !path.exists() {
        return Ok(UnifiedPoolConfig::default());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading pool config '{}': {}", path.display(), e))?;
    let mut out = UnifiedPoolConfig::default();
    let mut section: Option<String> = None;

    for (line_no, raw_line) in raw.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let s = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = Some(s);
            continue;
        }
        let (k, v_raw) = line.split_once('=').ok_or_else(|| {
            format!(
                "Malformed pool config '{}' line {}",
                path.display(),
                line_no + 1
            )
        })?;
        let key = k.trim();
        let val = v_raw.trim().trim_matches('"').trim_matches('\'');

        if matches!(
            key,
            "private_key"
                | "seed"
                | "mnemonic"
                | "spend_key"
                | "private_spend_key"
                | "wif"
                | "xprv"
        ) || (!val.is_empty() && wallet::detect_secret_material(val).is_some())
        {
            return Err(format!(
                "SECURITY BLOCK: Secret key / seed material rejected in pool config '{}' line {}",
                path.display(),
                line_no + 1
            ));
        }

        let target_slot: Option<&mut Option<UnifiedPoolEntry>> = match section.as_deref() {
            Some("btc") | Some("bitcoin") | Some("pool.btc") | Some("pool.bitcoin") => {
                Some(&mut out.btc)
            }
            Some("xmr") | Some("monero") | Some("pool.xmr") | Some("pool.monero") => {
                Some(&mut out.xmr)
            }
            Some("ltc") | Some("litecoin") | Some("pool.ltc") | Some("pool.litecoin") => {
                Some(&mut out.ltc)
            }
            Some(_) => None,
            None => None,
        };

        let Some(slot) = target_slot else {
            continue;
        };
        let entry = slot.get_or_insert_with(UnifiedPoolEntry::default);
        match key {
            "pool" | "pool_host" | "host" => {
                if !val.is_empty() {
                    let _ = config::validate_host_port(val)?;
                    entry.pool_host = Some(val.to_string());
                }
            }
            "backup_pool" | "backup" => {
                if !val.is_empty() {
                    let _ = config::validate_host_port(val)?;
                    entry.backup_pools.push(val.to_string());
                }
            }
            "backup_pools" => {
                for item in val
                    .trim_matches('[')
                    .trim_matches(']')
                    .split(',')
                    .map(|x| x.trim().trim_matches('"').trim_matches('\''))
                    .filter(|x| !x.is_empty())
                {
                    let _ = config::validate_host_port(item)?;
                    entry.backup_pools.push(item.to_string());
                }
            }
            "user" | "pool_user" | "worker" | "address" => {
                if !val.is_empty() {
                    entry.user = Some(val.to_string());
                }
            }
            "pass" | "pool_pass" => {
                if !val.is_empty() {
                    entry.pass = Some(val.to_string());
                }
            }
            "tls" | "pool_tls" => {
                entry.use_tls = Some(matches!(
                    val.to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes"
                ));
            }
            "threads" => {
                if !val.eq_ignore_ascii_case("auto") && !val.is_empty() {
                    entry.threads = val.parse::<usize>().ok().filter(|&n| n > 0);
                }
            }
            "fee_pct" | "pool_fee_pct" => {
                entry.fee_pct = val.parse::<f64>().ok();
            }
            "min_payout" | "payout_threshold" => {
                entry.min_payout = val.parse::<f64>().ok();
            }
            _ => {}
        }
    }

    Ok(out)
}

pub fn validate_explicit_config_files(opts: &RunAllOptions) -> Result<(), String> {
    if let Some(ref wp) = opts.wallet_config_path {
        if !wp.exists() {
            return Err(format!(
                "Configured `--wallet-config` file does not exist: '{}'",
                wp.display()
            ));
        }
        let s = wp.to_string_lossy();
        let _ = wallet::WalletStore::load(&s)?;
    }
    if let Some(ref pp) = opts.pool_config_path {
        if !pp.exists() {
            return Err(format!(
                "Configured `--pool-config` file does not exist: '{}'",
                pp.display()
            ));
        }
        let _ = load_unified_pool_config(pp)?;
    }
    Ok(())
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MiningDeviceMode {
    CpuPlusGpu,
    CpuOnly,
    GpuOnly,
    NoMining,
}

impl MiningDeviceMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::CpuPlusGpu => "CPU + GPU",
            Self::CpuOnly => "CPU ONLY",
            Self::GpuOnly => "GPU ONLY",
            Self::NoMining => "NO MINING (MONITORING ONLY)",
        }
    }

    pub fn allow_cpu(self) -> bool {
        matches!(self, Self::CpuPlusGpu | Self::CpuOnly)
    }

    pub fn allow_gpu(self) -> bool {
        matches!(self, Self::CpuPlusGpu | Self::GpuOnly)
    }
}

#[derive(Debug, Clone)]
pub struct PoolEndpointOverride {
    pub host_port: String,
    pub user: String,
    pub pass: String,
    pub use_tls: bool,
}

#[derive(Debug, Clone)]
pub struct RunAllOptions {
    pub tui: bool,
    pub dry_run: bool,
    pub live_mode: bool,
    pub continuous: bool,
    pub device_mode: MiningDeviceMode,
    pub authorize_live: bool,
    pub explain_mining: bool,
    pub stop_remote: bool,
    pub keep_monitoring_if_unconfigured: bool,
    pub max_seconds: Option<u64>,
    pub max_gpu_temp_c: Option<f64>,
    pub max_cpu_temp_c: Option<f64>,
    pub max_ram_pct: Option<f64>,
    pub cpu_threads_override: Option<usize>,
    pub cpu_affinity_offset: usize,
    /// `None` = auto (`hw.has_opencl_gpu`), `Some(true)` = force GPU requested, `Some(false)` = disable GPU.
    pub gpu_mode_override: Option<bool>,
    pub wallet_config_path: Option<PathBuf>,
    pub pool_config_path: Option<PathBuf>,
    pub monitor_interval_secs: u64,
    pub instance_lock_path: Option<PathBuf>,
    pub btc_override: Option<PoolEndpointOverride>,
    pub xmr_override: Option<PoolEndpointOverride>,
    pub ltc_override: Option<PoolEndpointOverride>,
    pub backup_btc_pool: Option<String>,
    pub backup_xmr_pool: Option<String>,
    pub backup_ltc_pool: Option<String>,
    pub reports_dir: PathBuf,
}

impl Default for RunAllOptions {
    fn default() -> Self {
        Self {
            tui: false,
            dry_run: false,
            live_mode: false,
            continuous: false,
            device_mode: MiningDeviceMode::CpuPlusGpu,
            authorize_live: false,
            explain_mining: false,
            stop_remote: false,
            keep_monitoring_if_unconfigured: false,
            max_seconds: None,
            max_gpu_temp_c: None,
            max_cpu_temp_c: None,
            max_ram_pct: None,
            cpu_threads_override: None,
            cpu_affinity_offset: 0,
            gpu_mode_override: None,
            wallet_config_path: None,
            pool_config_path: None,
            monitor_interval_secs: 10,
            instance_lock_path: None,
            btc_override: None,
            xmr_override: None,
            ltc_override: None,
            backup_btc_pool: None,
            backup_xmr_pool: None,
            backup_ltc_pool: None,
            reports_dir: PathBuf::from(DEFAULT_MINING_REPORTS_DIR),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerEligibilityStatus {
    Eligible,
    Running,
    Connecting,
    NotConfigured,
    PoolUnreachable(String),
    DisabledByMode,
    MonitoringOnlyPos,
    Unsupported(String),
    Stopped,
    Failed(String),
}

impl WorkerEligibilityStatus {
    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Eligible => "ELIGIBLE",
            Self::Running => "RUNNING",
            Self::Connecting => "CONNECTING",
            Self::NotConfigured => "NOT CONFIGURED",
            Self::PoolUnreachable(_) => "UNREACHABLE",
            Self::DisabledByMode => "DISABLED (MODE)",
            Self::MonitoringOnlyPos => "MONITORING ONLY",
            Self::Unsupported(_) => "UNSUPPORTED",
            Self::Stopped => "STOPPED",
            Self::Failed(_) => "ERROR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConfiguredPoolTarget {
    pub coin: CoinId,
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub raw_user: String,
    pub masked_user: String,
    pub pass: String,
    pub use_cpu: bool,
    pub use_gpu: bool,
    pub cpu_threads: usize,
    pub backup_pools: Vec<(String, u16, bool)>,
    pub pool_fee_pct: f64,
    pub min_payout_hint: f64,
    pub preflight_ok: bool,
    pub preflight_latency_ms: Option<u64>,
    pub preflight_note: String,
    pub is_simulated: bool,
}

#[derive(Debug, Clone)]
pub struct WorkerLiveTelemetry {
    pub coin: CoinId,
    pub algorithm_name: String,
    pub status: WorkerEligibilityStatus,
    pub is_simulated: bool,
    pub worker_label: String,
    pub pool_endpoint: String,
    pub protocol: String,
    pub connected: bool,
    pub latency_ms: Option<u64>,
    pub current_job_id: String,
    pub job_received_unix: u64,
    pub nonce_range: String,
    pub pool_difficulty: f64,
    pub hashes_computed: u64,
    /// Rolling local mining hashrate computed strictly from active worker hashes.
    /// NEVER populated from calibration benchmarks.
    pub local_live_hashrate_hs: f64,
    pub session_avg_hashrate_hs: f64,
    pub peak_live_hashrate_hs: f64,
    /// Reported separately from Pool API if supported (None => N/A).
    pub pool_reported_hashrate_hs: Option<f64>,
    pub shares_found: u64,
    pub shares_submitted: u64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub shares_stale: u64,
    pub reconnects: u32,
    pub failover_count: u32,
    pub restart_count: u32,
    pub last_error: Option<String>,
    pub last_accepted_unix: Option<u64>,
    /// Unconfirmed estimate attributed from solved difficulty shares vs network diff.
    pub est_gross_coins: f64,
    pub est_net_coins: f64,
    pub pool_fee_pct: f64,
    pub min_payout_threshold: f64,
    /// Independently verified balance from local daemon/wallet RPC or HTTPS explorer (None => N/A).
    pub confirmed_wallet_balance: Option<String>,
    pub unconfirmed_wallet_balance: Option<String>,
    pub confirmed_tx_count: usize,
    pub verified_txs: Vec<String>,
    pub masked_payout_address: String,
    pub status_reason: String,
    pub provenance_note: String,
}

impl WorkerLiveTelemetry {
    pub fn empty(coin: CoinId) -> Self {
        let (algo, status, reason) = match coin {
            CoinId::Btc => (
                "SHA-256d",
                WorkerEligibilityStatus::NotConfigured,
                "No configured BTC pool & payout address".to_string(),
            ),
            CoinId::Xmr => (
                "RandomX v1",
                WorkerEligibilityStatus::NotConfigured,
                "No configured XMR pool & public address".to_string(),
            ),
            CoinId::Ltc => (
                "Scrypt-1024-1-1",
                WorkerEligibilityStatus::NotConfigured,
                "No configured LTC pool & payout address".to_string(),
            ),
            CoinId::Eth => (
                "Proof-of-Stake (The Merge)",
                WorkerEligibilityStatus::MonitoringOnlyPos,
                "Ethereum retired PoW Sept 2022 — PoS Beacon monitoring only".to_string(),
            ),
            CoinId::Etc => (
                "Etchash (4 GiB DAG Blocked)",
                WorkerEligibilityStatus::Unsupported(
                    "No validated Etchash worker + >4 GiB VRAM DAG exceeded".to_string(),
                ),
                "Unsupported: Ethash/Etchash kernel absent & DAG > 4 GiB GTX 1650 Ti VRAM"
                    .to_string(),
            ),
            CoinId::Erg => (
                "Autolykos2 (Unimplemented)",
                WorkerEligibilityStatus::Unsupported(
                    "No verified Autolykos2 implementation exists".to_string(),
                ),
                "Unsupported: Autolykos2 solver not implemented".to_string(),
            ),
        };
        Self {
            coin,
            algorithm_name: algo.to_string(),
            status,
            is_simulated: false,
            worker_label: "—".to_string(),
            pool_endpoint: "N/A".to_string(),
            protocol: match coin {
                CoinId::Xmr => "CryptoNote JSON-RPC 2.0",
                CoinId::Eth => "PoS Beacon REST",
                CoinId::Btc | CoinId::Ltc => "Stratum V1",
                _ => "N/A",
            }
            .to_string(),
            connected: false,
            latency_ms: None,
            current_job_id: "N/A".to_string(),
            job_received_unix: 0,
            nonce_range: "N/A".to_string(),
            pool_difficulty: 0.0,
            hashes_computed: 0,
            local_live_hashrate_hs: 0.0,
            session_avg_hashrate_hs: 0.0,
            peak_live_hashrate_hs: 0.0,
            pool_reported_hashrate_hs: None,
            shares_found: 0,
            shares_submitted: 0,
            shares_accepted: 0,
            shares_rejected: 0,
            shares_stale: 0,
            reconnects: 0,
            failover_count: 0,
            restart_count: 0,
            last_error: None,
            last_accepted_unix: None,
            est_gross_coins: 0.0,
            est_net_coins: 0.0,
            pool_fee_pct: 1.0,
            min_payout_threshold: 0.0,
            confirmed_wallet_balance: None,
            unconfirmed_wallet_balance: None,
            confirmed_tx_count: 0,
            verified_txs: Vec::new(),
            masked_payout_address: "<not configured>".to_string(),
            status_reason: reason,
            provenance_note: "NOT_MINING".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MiningEventEntry {
    #[allow(dead_code)]
    pub timestamp_unix: u64,
    pub time_hms: String,
    pub tag: String,
    pub message: String,
}

pub struct LiveMiningLaunchCtx {
    pub benchmarks: (f64, f64, f64),
    pub net_metrics: std::collections::HashMap<CoinId, NetworkMetrics>,
    pub wallet_ov: WalletRpcOverview,
    pub authorized: bool,
}

#[derive(Debug, Clone)]
pub struct MiningSessionHistoryRow {
    pub session_id: String,
    pub started_unix: u64,
    pub runtime_secs: u64,
    pub is_simulated: bool,
    pub mode: String,
    pub total_hashes: u64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub report_path: String,
}

#[derive(Debug, Clone)]
pub struct LiveMiningSnapshot {
    pub session_id: String,
    pub session_status: String,
    pub started_unix: u64,
    pub started_hms: String,
    pub ended_unix: Option<u64>,
    pub runtime_secs: u64,
    pub mining_mode: MiningDeviceMode,
    pub is_simulated: bool,
    pub operating_mode_label: String,
    pub authorized: bool,
    pub active_session_running: bool,
    /// Separate Stage 4 short calibration baselines (NEVER reported as live mining).
    pub benchmark_btc_hs: f64,
    pub benchmark_xmr_hs: f64,
    pub benchmark_ltc_hs: f64,
    /// Aggregate live mining metrics across running workers only.
    pub live_cpu_hashrate_hs: f64,
    pub live_gpu_hashrate_hs: f64,
    pub workers: Vec<WorkerLiveTelemetry>,
    pub events: Vec<MiningEventEntry>,
    pub history: Vec<MiningSessionHistoryRow>,
    pub last_report_path: Option<String>,
    pub telemetry_samples: u64,
    pub gpu_watts_sum: f64,
    pub gpu_temp_peak_c: f64,
    pub cpu_watts_sum: f64,
    pub initial_rss_bytes: u64,
    pub latest_rss_bytes: u64,
    pub peak_rss_bytes: u64,
    pub memory_guard_triggered: bool,
    pub memory_guard_reason: Option<String>,
    pub binary_sha256: String,
    pub restarts_total: u32,
    pub last_wallet_sync_unix: u64,
    pub audited_endpoints: Vec<String>,
}

impl Default for LiveMiningSnapshot {
    fn default() -> Self {
        let now = unix_now();
        Self {
            session_id: format!("omh-{}", now),
            session_status: "IDLE".to_string(),
            started_unix: now,
            started_hms: format_hms(now),
            ended_unix: None,
            runtime_secs: 0,
            mining_mode: MiningDeviceMode::CpuPlusGpu,
            is_simulated: false,
            operating_mode_label: "IDLE".to_string(),
            authorized: false,
            active_session_running: false,
            benchmark_btc_hs: 0.0,
            benchmark_xmr_hs: 0.0,
            benchmark_ltc_hs: 0.0,
            live_cpu_hashrate_hs: 0.0,
            live_gpu_hashrate_hs: 0.0,
            workers: CoinId::all()
                .into_iter()
                .map(WorkerLiveTelemetry::empty)
                .collect(),
            events: Vec::new(),
            history: load_session_history(Path::new(DEFAULT_MINING_REPORTS_DIR)),
            last_report_path: None,
            telemetry_samples: 0,
            gpu_watts_sum: 0.0,
            gpu_temp_peak_c: 0.0,
            cpu_watts_sum: 0.0,
            initial_rss_bytes: 0,
            latest_rss_bytes: 0,
            peak_rss_bytes: 0,
            memory_guard_triggered: false,
            memory_guard_reason: None,
            binary_sha256: String::new(),
            restarts_total: 0,
            last_wallet_sync_unix: 0,
            audited_endpoints: Vec::new(),
        }
    }
}

pub fn format_hms(unix: u64) -> String {
    let secs_of_day = unix % 86_400;
    let h = secs_of_day / 3600;
    let m = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;
    format!("{:02}:{:02}:{:02} UTC", h, m, s)
}

pub fn format_duration_hms(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

pub fn validate_configured_target(
    coin: CoinId,
    endpoint: &PoolEndpointOverride,
    hw: &ffi::OmniHashHardwareInfo,
    pool_fee_pct: f64,
    min_payout_hint: f64,
    mode: MiningDeviceMode,
) -> Result<ConfiguredPoolTarget, String> {
    let host_port = endpoint.host_port.as_str();
    let user = endpoint.user.as_str();
    let pass = endpoint.pass.as_str();
    let use_tls = endpoint.use_tls;
    if host_port.trim().is_empty() || user.trim().is_empty() {
        return Err("Missing pool host or user identity".to_string());
    }
    if wallet::detect_secret_material(user).is_some()
        || wallet::detect_secret_material(pass).is_some()
        || crate::platform::guard::scan_for_prohibited_secret(user).is_err()
        || crate::platform::guard::scan_for_prohibited_secret(pass).is_err()
    {
        return Err(
            "SECURITY BLOCK: Refusing secret key / seed phrase / WIF / xprv in mining config"
                .to_string(),
        );
    }
    let (host, port) = config::validate_host_port(host_port)?;

    let raw_addr = user.split(['.', '+']).next().unwrap_or(user).trim();

    match coin {
        CoinId::Btc => {
            let v_main = wallet::validate_address(
                raw_addr,
                wallet::NetworkKind::Bitcoin,
                wallet::NetworkEnv::Mainnet,
                Some(hw),
            );
            let v_test = wallet::validate_address(
                raw_addr,
                wallet::NetworkKind::Bitcoin,
                wallet::NetworkEnv::Testnet,
                Some(hw),
            );
            if !v_main.valid && !v_test.valid {
                return Err(format!(
                    "Invalid BTC payout address: {}",
                    v_main
                        .error
                        .or(v_test.error)
                        .unwrap_or_else(|| "Checksum/prefix mismatch".to_string())
                ));
            }
        }
        CoinId::Ltc => {
            let v_main = wallet::validate_address(
                raw_addr,
                wallet::NetworkKind::Litecoin,
                wallet::NetworkEnv::Mainnet,
                Some(hw),
            );
            let v_test = wallet::validate_address(
                raw_addr,
                wallet::NetworkKind::Litecoin,
                wallet::NetworkEnv::Testnet,
                Some(hw),
            );
            if !v_main.valid && !v_test.valid {
                return Err(format!(
                    "Invalid LTC payout address: {}",
                    v_main
                        .error
                        .or(v_test.error)
                        .unwrap_or_else(|| "Checksum/prefix mismatch".to_string())
                ));
            }
        }
        CoinId::Xmr => {
            randomx::config::validate_public_monero_login_address(
                user,
                wallet::NetworkEnv::Mainnet,
                Some(hw),
            )
            .or_else(|_| {
                randomx::config::validate_public_monero_login_address(
                    user,
                    wallet::NetworkEnv::Stagenet,
                    Some(hw),
                )
            })
            .or_else(|_| {
                randomx::config::validate_public_monero_login_address(
                    user,
                    wallet::NetworkEnv::Testnet,
                    Some(hw),
                )
            })?;
        }
        CoinId::Eth => {
            return Err("Ethereum is Proof-of-Stake (Monitoring Only)".to_string());
        }
        CoinId::Etc | CoinId::Erg => {
            return Err(format!(
                "{} PoW worker unsupported/blocked on current build",
                coin.ticker()
            ));
        }
    }

    let (use_cpu, use_gpu, cpu_threads) = match coin {
        CoinId::Xmr => (
            mode.allow_cpu(),
            false,
            hw.cpu_physical_cores.max(1) as usize,
        ),
        CoinId::Btc | CoinId::Ltc => (
            mode.allow_cpu(),
            mode.allow_gpu() && hw.has_opencl_gpu,
            (hw.cpu_physical_cores.max(2) / 2).max(1) as usize,
        ),
        _ => (false, false, 0),
    };

    Ok(ConfiguredPoolTarget {
        coin,
        host,
        port,
        use_tls,
        raw_user: user.to_string(),
        masked_user: config::redact_credential(user),
        pass: pass.to_string(),
        use_cpu,
        use_gpu,
        cpu_threads,
        backup_pools: Vec::new(),
        pool_fee_pct,
        min_payout_hint,
        preflight_ok: false,
        preflight_latency_ms: None,
        preflight_note: "Pending connectivity probe".to_string(),
        is_simulated: false,
    })
}

/// Discovers and validates all explicitly configured mining targets without EVER inventing pools or addresses.
pub fn discover_mining_targets(
    hw: &ffi::OmniHashHardwareInfo,
    app_cfg: &OmniConfig,
    opts: &RunAllOptions,
) -> (Vec<ConfiguredPoolTarget>, Vec<WorkerLiveTelemetry>) {
    let mut workers: Vec<WorkerLiveTelemetry> = CoinId::all()
        .into_iter()
        .map(WorkerLiveTelemetry::empty)
        .collect();

    let effective_gpu_allowed = match opts.gpu_mode_override {
        Some(false) => false,
        Some(true) => opts.device_mode.allow_gpu() && hw.has_opencl_gpu,
        None => opts.device_mode.allow_gpu() && hw.has_opencl_gpu,
    };

    if opts.dry_run {
        // Explicit `--dry-run`: create isolated simulator descriptors cleanly tagged `is_simulated = true`
        let btc_threads = if let Some(t) = opts.cpu_threads_override {
            t.clamp(1, hw.cpu_logical_cores.max(1) as usize)
        } else if effective_gpu_allowed {
            1
        } else {
            2.min(hw.cpu_physical_cores.max(1) as usize)
        };
        let btc_tgt = ConfiguredPoolTarget {
            coin: CoinId::Btc,
            host: "127.0.0.1".to_string(),
            port: 0,
            use_tls: false,
            raw_user: "dry_run_btc.worker1".to_string(),
            masked_user: "dry_****r1".to_string(),
            pass: "x".to_string(),
            use_cpu: opts.device_mode.allow_cpu(),
            use_gpu: effective_gpu_allowed,
            cpu_threads: btc_threads,
            backup_pools: Vec::new(),
            pool_fee_pct: app_cfg.pool_fee_pct,
            min_payout_hint: 0.0005,
            preflight_ok: true,
            preflight_latency_ms: Some(1),
            preflight_note: "SIMULATED_LOCAL loopback Stratum V1 simulator".to_string(),
            is_simulated: true,
        };
        let mut targets = Vec::new();
        if btc_tgt.use_cpu || btc_tgt.use_gpu {
            if let Some(w) = workers.iter_mut().find(|w| w.coin == CoinId::Btc) {
                w.status = WorkerEligibilityStatus::Eligible;
                w.is_simulated = true;
                w.pool_endpoint = "127.0.0.1 (LOCAL DRY-RUN SIM)".to_string();
                w.masked_payout_address = btc_tgt.masked_user.clone();
                w.status_reason =
                    "Isolated local BTC Stratum simulator ready (--dry-run)".to_string();
                w.provenance_note = "SIMULATED_LOCAL".to_string();
            }
            targets.push(btc_tgt);
        } else if opts.gpu_mode_override == Some(true) && !hw.has_opencl_gpu {
            if let Some(w) = workers.iter_mut().find(|w| w.coin == CoinId::Btc) {
                w.status = WorkerEligibilityStatus::Failed(
                    "--gpu on requested, but no OpenCL GPU detected".to_string(),
                );
                w.status_reason = w.status.short_label().to_string();
            }
        }
        if opts.device_mode.allow_cpu() {
            let sim_xmr = wallet::build_valid_monero_test_address(18);
            let xmr_tgt = ConfiguredPoolTarget {
                coin: CoinId::Xmr,
                host: "127.0.0.1".to_string(),
                port: 0,
                use_tls: false,
                raw_user: format!("{}.dry_rx", sim_xmr),
                masked_user: format!("{}.dry_rx", config::redact_credential(&sim_xmr)),
                pass: "x".to_string(),
                use_cpu: true,
                use_gpu: false,
                cpu_threads: opts
                    .cpu_threads_override
                    .map(|t| t.clamp(1, hw.cpu_logical_cores.max(1) as usize))
                    .unwrap_or_else(|| 2.min(hw.cpu_physical_cores.max(1) as usize)),
                backup_pools: Vec::new(),
                pool_fee_pct: app_cfg.pool_fee_pct,
                min_payout_hint: 0.01,
                preflight_ok: true,
                preflight_latency_ms: Some(1),
                preflight_note: "SIMULATED_LOCAL loopback CryptoNote simulator".to_string(),
                is_simulated: true,
            };
            if let Some(w) = workers.iter_mut().find(|w| w.coin == CoinId::Xmr) {
                w.status = WorkerEligibilityStatus::Eligible;
                w.is_simulated = true;
                w.pool_endpoint = "127.0.0.1 (LOCAL DRY-RUN SIM)".to_string();
                w.masked_payout_address = xmr_tgt.masked_user.clone();
                w.status_reason =
                    "Isolated local XMR RandomX simulator ready (--dry-run)".to_string();
                w.provenance_note = "SIMULATED_LOCAL".to_string();
            }
            targets.push(xmr_tgt);

            let ltc_tgt = ConfiguredPoolTarget {
                coin: CoinId::Ltc,
                host: "127.0.0.1".to_string(),
                port: 0,
                use_tls: false,
                raw_user: "dry_run_ltc.worker1".to_string(),
                masked_user: "dry_****c1".to_string(),
                pass: "x".to_string(),
                use_cpu: true,
                use_gpu: false,
                cpu_threads: 1,
                backup_pools: Vec::new(),
                pool_fee_pct: app_cfg.pool_fee_pct,
                min_payout_hint: 0.001,
                preflight_ok: true,
                preflight_latency_ms: Some(1),
                preflight_note: "SIMULATED_LOCAL loopback Scrypt Stratum V1 simulator".to_string(),
                is_simulated: true,
            };
            if let Some(w) = workers.iter_mut().find(|w| w.coin == CoinId::Ltc) {
                w.status = WorkerEligibilityStatus::Eligible;
                w.is_simulated = true;
                w.pool_endpoint = "127.0.0.1 (LOCAL DRY-RUN SIM)".to_string();
                w.masked_payout_address = ltc_tgt.masked_user.clone();
                w.status_reason =
                    "Isolated local LTC Scrypt simulator ready (--dry-run)".to_string();
                w.provenance_note = "SIMULATED_LOCAL".to_string();
            }
            targets.push(ltc_tgt);
        } else {
            if let Some(w) = workers.iter_mut().find(|w| w.coin == CoinId::Xmr) {
                w.status = WorkerEligibilityStatus::DisabledByMode;
                w.status_reason = "Disabled by --gpu-only mode".to_string();
            }
            if let Some(w) = workers.iter_mut().find(|w| w.coin == CoinId::Ltc) {
                w.status = WorkerEligibilityStatus::DisabledByMode;
                w.status_reason = "Disabled by --gpu-only mode".to_string();
            }
        }
        return (targets, workers);
    }

    let wallet_path = opts
        .wallet_config_path
        .as_deref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| {
            if Path::new(wallet::UNIFIED_WALLET_CONFIG_PATH).exists() {
                wallet::UNIFIED_WALLET_CONFIG_PATH.to_string()
            } else {
                wallet::DEFAULT_WALLET_CONFIG_PATH.to_string()
            }
        });
    let wallet_store = if opts.wallet_config_path.is_some()
        && !opts.wallet_config_path.as_ref().unwrap().exists()
    {
        None
    } else {
        wallet::WalletStore::load(&wallet_path).ok()
    };

    let pool_cfg_path = opts
        .pool_config_path
        .clone()
        .unwrap_or_else(|| PathBuf::from(UNIFIED_POOL_CONFIG_PATH));
    let unified_pools = load_unified_pool_config(&pool_cfg_path).unwrap_or_default();

    let xmr_cfg = if Path::new(monero_wallet::DEFAULT_MONERO_WALLET_CONFIG).exists() {
        monero_wallet::MoneroWalletConfig::load(monero_wallet::DEFAULT_MONERO_WALLET_CONFIG).ok()
    } else {
        None
    };

    let mut candidate_targets: Vec<ConfiguredPoolTarget> = Vec::new();

    // Check BTC, XMR, LTC: explicit CLI override -> --pool-config / config/pools.toml + --wallet-config / config/wallets.toml -> omnihash_wallets.toml -> omnihash.toml
    let mut try_coin = |coin: CoinId, ov: Option<&PoolEndpointOverride>| {
        let idx = workers.iter().position(|w| w.coin == coin).unwrap();
        let pool_entry: Option<&UnifiedPoolEntry> = match coin {
            CoinId::Btc => unified_pools.btc.as_ref(),
            CoinId::Xmr => unified_pools.xmr.as_ref(),
            CoinId::Ltc => unified_pools.ltc.as_ref(),
            _ => None,
        };
        let mut hp_user_tls_fee: Option<(String, String, String, bool, f64)> = ov.map(|o| {
            (
                o.host_port.clone(),
                o.user.clone(),
                o.pass.clone(),
                o.use_tls,
                0.0,
            )
        });
        if hp_user_tls_fee.is_none() {
            match coin {
                CoinId::Btc => {
                    let wp = wallet_store.as_ref().and_then(|st| {
                        st.get(wallet::NetworkKind::Bitcoin, wallet::NetworkEnv::Mainnet)
                            .or_else(|| {
                                st.get(wallet::NetworkKind::Bitcoin, wallet::NetworkEnv::Testnet)
                            })
                    });
                    let ph = pool_entry
                        .and_then(|e| e.pool_host.as_ref())
                        .or_else(|| wp.and_then(|p| p.pool_host.as_ref()));
                    let usr = pool_entry
                        .and_then(|e| e.user.clone())
                        .or_else(|| wp.map(|p| p.formatted_pool_user()));
                    if let (Some(ph), Some(usr)) = (ph, usr) {
                        let pass = pool_entry
                            .and_then(|e| e.pass.clone())
                            .unwrap_or_else(|| app_cfg.pool_pass.clone());
                        let tls = pool_entry
                            .and_then(|e| e.use_tls)
                            .or_else(|| wp.map(|p| p.pool_tls))
                            .unwrap_or(false);
                        let min_pay = pool_entry
                            .and_then(|e| e.min_payout)
                            .or_else(|| wp.map(|p| p.payout_threshold))
                            .unwrap_or(0.0);
                        hp_user_tls_fee = Some((ph.clone(), usr, pass, tls, min_pay));
                    }
                }
                CoinId::Ltc => {
                    let wp = wallet_store.as_ref().and_then(|st| {
                        st.get(wallet::NetworkKind::Litecoin, wallet::NetworkEnv::Mainnet)
                            .or_else(|| {
                                st.get(wallet::NetworkKind::Litecoin, wallet::NetworkEnv::Testnet)
                            })
                    });
                    let ph = pool_entry
                        .and_then(|e| e.pool_host.as_ref())
                        .or_else(|| wp.and_then(|p| p.pool_host.as_ref()));
                    let usr = pool_entry
                        .and_then(|e| e.user.clone())
                        .or_else(|| wp.map(|p| p.formatted_pool_user()));
                    if let (Some(ph), Some(usr)) = (ph, usr) {
                        let pass = pool_entry
                            .and_then(|e| e.pass.clone())
                            .unwrap_or_else(|| app_cfg.pool_pass.clone());
                        let tls = pool_entry
                            .and_then(|e| e.use_tls)
                            .or_else(|| wp.map(|p| p.pool_tls))
                            .unwrap_or(false);
                        let min_pay = pool_entry
                            .and_then(|e| e.min_payout)
                            .or_else(|| wp.map(|p| p.payout_threshold))
                            .unwrap_or(0.0);
                        hp_user_tls_fee = Some((ph.clone(), usr, pass, tls, min_pay));
                    }
                }
                CoinId::Xmr => {
                    let wp = wallet_store.as_ref().and_then(|st| {
                        st.get(wallet::NetworkKind::Monero, wallet::NetworkEnv::Mainnet)
                            .or_else(|| {
                                st.get(wallet::NetworkKind::Monero, wallet::NetworkEnv::Stagenet)
                            })
                            .or_else(|| {
                                st.get(wallet::NetworkKind::Monero, wallet::NetworkEnv::Testnet)
                            })
                    });
                    let ph = pool_entry
                        .and_then(|e| e.pool_host.as_ref())
                        .or_else(|| xmr_cfg.as_ref().and_then(|xc| xc.pool_host.as_ref()))
                        .or_else(|| wp.and_then(|p| p.pool_host.as_ref()));
                    let usr = pool_entry
                        .and_then(|e| e.user.clone())
                        .or_else(|| {
                            xmr_cfg.as_ref().map(|xc| {
                                if xc.worker_name.is_empty() {
                                    xc.public_address.clone()
                                } else {
                                    format!("{}.{}", xc.public_address, xc.worker_name)
                                }
                            })
                        })
                        .or_else(|| wp.map(|p| p.formatted_pool_user()));
                    if let (Some(ph), Some(usr)) = (ph, usr) {
                        let pass = pool_entry
                            .and_then(|e| e.pass.clone())
                            .unwrap_or_else(|| "x".to_string());
                        let tls = pool_entry
                            .and_then(|e| e.use_tls)
                            .or_else(|| xmr_cfg.as_ref().map(|xc| xc.pool_tls))
                            .or_else(|| wp.map(|p| p.pool_tls))
                            .unwrap_or(false);
                        let min_pay = pool_entry
                            .and_then(|e| e.min_payout)
                            .or_else(|| wp.map(|p| p.payout_threshold))
                            .unwrap_or(0.01);
                        hp_user_tls_fee = Some((ph.clone(), usr, pass, tls, min_pay));
                    }
                }
                _ => {}
            }
        }
        // Fallback to top-level `omnihash.toml` / `OMNIHASH_POOL_*` if address matches that coin
        if hp_user_tls_fee.is_none() {
            if let (Some(ref ph), Some(ref pu)) = (&app_cfg.pool_host, &app_cfg.pool_user) {
                let ov = PoolEndpointOverride {
                    host_port: ph.clone(),
                    user: pu.clone(),
                    pass: app_cfg.pool_pass.clone(),
                    use_tls: app_cfg.pool_tls,
                };
                if validate_configured_target(
                    coin,
                    &ov,
                    hw,
                    app_cfg.pool_fee_pct,
                    0.0,
                    opts.device_mode,
                )
                .is_ok()
                {
                    hp_user_tls_fee = Some((
                        ph.clone(),
                        pu.clone(),
                        app_cfg.pool_pass.clone(),
                        app_cfg.pool_tls,
                        0.0,
                    ));
                }
            }
        }

        if let Some((hp, user, pass, tls, min_pay)) = hp_user_tls_fee {
            let ep = PoolEndpointOverride {
                host_port: hp,
                user,
                pass,
                use_tls: tls,
            };
            let coin_fee = pool_entry
                .and_then(|e| e.fee_pct)
                .unwrap_or(app_cfg.pool_fee_pct);
            match validate_configured_target(coin, &ep, hw, coin_fee, min_pay, opts.device_mode) {
                Ok(mut tgt) => {
                    if !effective_gpu_allowed {
                        tgt.use_gpu = false;
                    }
                    if let Some(t) = opts.cpu_threads_override {
                        tgt.cpu_threads = t.clamp(1, hw.cpu_logical_cores.max(1) as usize);
                    } else if let Some(pt) = pool_entry.and_then(|e| e.threads) {
                        tgt.cpu_threads = pt.clamp(1, hw.cpu_logical_cores.max(1) as usize);
                    }
                    if let Some(pe) = pool_entry {
                        for bhp in &pe.backup_pools {
                            if let Ok((bh, bp)) = config::validate_host_port(bhp) {
                                tgt.backup_pools.push((bh, bp, ep.use_tls));
                            }
                        }
                    }
                    let backup_opt = match coin {
                        CoinId::Btc => opts.backup_btc_pool.as_deref(),
                        CoinId::Xmr => opts.backup_xmr_pool.as_deref(),
                        CoinId::Ltc => opts.backup_ltc_pool.as_deref(),
                        _ => None,
                    };
                    if let Some(bhp) = backup_opt {
                        if let Ok((bh, bp)) = config::validate_host_port(bhp) {
                            tgt.backup_pools.push((bh, bp, ep.use_tls));
                        }
                    }
                    if !tgt.use_cpu && !tgt.use_gpu {
                        workers[idx].status =
                            if opts.gpu_mode_override == Some(true) && !hw.has_opencl_gpu {
                                WorkerEligibilityStatus::Failed(
                                    "--gpu on requested, but no OpenCL GPU detected".to_string(),
                                )
                            } else {
                                WorkerEligibilityStatus::DisabledByMode
                            };
                        workers[idx].status_reason =
                            format!("Configured, but disabled by {}", opts.device_mode.label());
                        workers[idx].masked_payout_address = tgt.masked_user;
                    } else {
                        // Preflight TCP/TLS connectivity probe
                        let t0 = Instant::now();
                        match probe_pool_tcp_tls(&tgt.host, tgt.port, tgt.use_tls) {
                            Ok(ms) => {
                                tgt.preflight_ok = true;
                                tgt.preflight_latency_ms = Some(ms);
                                tgt.preflight_note = format!("Connected in {} ms", ms);
                                workers[idx].status = WorkerEligibilityStatus::Eligible;
                                workers[idx].pool_endpoint =
                                    format!("{}:{} (TLS={})", tgt.host, tgt.port, tgt.use_tls);
                                workers[idx].latency_ms = Some(ms);
                                workers[idx].masked_payout_address = tgt.masked_user.clone();
                                workers[idx].min_payout_threshold = tgt.min_payout_hint;
                                workers[idx].pool_fee_pct = tgt.pool_fee_pct;
                                workers[idx].status_reason = format!(
                                    "Validated & pool reachable ({} ms)",
                                    t0.elapsed().as_millis()
                                );
                                workers[idx].provenance_note = "LIVE_POOL_ELIGIBLE".to_string();
                                candidate_targets.push(tgt);
                            }
                            Err(err) => {
                                workers[idx].status =
                                    WorkerEligibilityStatus::PoolUnreachable(err.clone());
                                workers[idx].pool_endpoint =
                                    format!("{}:{} (TLS={})", tgt.host, tgt.port, tgt.use_tls);
                                workers[idx].masked_payout_address = tgt.masked_user;
                                workers[idx].status_reason = format!("Pool unreachable: {}", err);
                            }
                        }
                    }
                }
                Err(e) => {
                    workers[idx].status = WorkerEligibilityStatus::Failed(e.clone());
                    workers[idx].status_reason = e;
                }
            }
        } else if opts.device_mode == MiningDeviceMode::NoMining {
            workers[idx].status = WorkerEligibilityStatus::DisabledByMode;
            workers[idx].status_reason = "Skipped (--no-mining active)".to_string();
        }
    };

    if opts.device_mode != MiningDeviceMode::NoMining {
        try_coin(CoinId::Btc, opts.btc_override.as_ref());
        try_coin(CoinId::Xmr, opts.xmr_override.as_ref());
        try_coin(CoinId::Ltc, opts.ltc_override.as_ref());
    } else {
        for w in &mut workers {
            if matches!(w.coin, CoinId::Btc | CoinId::Xmr | CoinId::Ltc) {
                w.status = WorkerEligibilityStatus::DisabledByMode;
                w.status_reason = "Disabled (--no-mining requested)".to_string();
            }
        }
    }

    // Policy lock on single-GPU contention: if both BTC and LTC are live and GPU is enabled for both,
    // BTC takes GPU+CPU or GPU, and LTC runs CPU RFC 7914 so kernels never stall waiting for GPU lock.
    let btc_gpu = candidate_targets
        .iter()
        .any(|t| t.coin == CoinId::Btc && t.use_gpu);
    if btc_gpu {
        for t in &mut candidate_targets {
            if t.coin == CoinId::Ltc && t.use_gpu && t.use_cpu {
                t.use_gpu = false;
            }
        }
    }

    (candidate_targets, workers)
}

fn probe_pool_tcp_tls(host: &str, port: u16, use_tls: bool) -> Result<u64, String> {
    use std::net::{TcpStream, ToSocketAddrs};
    let t0 = Instant::now();
    if use_tls {
        let c_host = std::ffi::CString::new(host).map_err(|e| e.to_string())?;
        let mut err = 0i32;
        let mut buf = [0i8; 160];
        let h = unsafe {
            ffi::omnihash_tls_connect(c_host.as_ptr(), port, &mut err, buf.as_mut_ptr(), 160)
        };
        if h.is_null() {
            return Err(format!("{} ({})", ffi::cstr_from_ptr(&buf), err));
        }
        unsafe {
            ffi::omnihash_tls_close(h);
        }
        Ok(t0.elapsed().as_millis() as u64)
    } else {
        let addr_str = format!("{}:{}", host, port);
        let addrs: Vec<_> = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("DNS failed: {}", e))?
            .collect();
        let first = addrs.first().ok_or_else(|| "No DNS records".to_string())?;
        TcpStream::connect_timeout(first, Duration::from_secs(4))
            .map_err(|e| format!("TCP connect failed: {}", e))?;
        Ok(t0.elapsed().as_millis() as u64)
    }
}

pub struct LiveMiningSupervisor {
    stop_flag: Arc<AtomicBool>,
    pub snapshot: Arc<Mutex<LiveMiningSnapshot>>,
    handles: Vec<thread::JoinHandle<()>>,
    monitor_handle: Option<thread::JoinHandle<()>>,
    lock_guard: Option<MiningInstanceLockGuard>,
}

#[derive(Clone, Default)]
struct WorkerRestartTracker {
    restarts: Arc<AtomicU32>,
    last_error: Arc<Mutex<Option<String>>>,
}

impl WorkerRestartTracker {
    fn record_failure(&self, err_msg: String) -> u32 {
        let count = self.restarts.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(err_msg);
        }
        count
    }

    fn count(&self) -> u32 {
        self.restarts.load(Ordering::Acquire)
    }

    fn latest_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }
}

type SupervisorEventQueue = Arc<Mutex<Vec<(u64, String, String)>>>;

fn push_supervisor_event(q: &SupervisorEventQueue, tag: &str, msg: String) {
    if let Ok(mut g) = q.lock() {
        g.push((unix_now(), tag.to_string(), msg));
        if g.len() > 128 {
            let extra = g.len() - 128;
            g.drain(..extra);
        }
    }
}

fn supervise_loop<F>(
    coin_label: &str,
    stop_flag: &Arc<AtomicBool>,
    max_dur_secs: u64,
    tracker: &WorkerRestartTracker,
    sup_events: &SupervisorEventQueue,
    mut run_once: F,
) where
    F: FnMut(u64) -> Result<(), String>,
{
    let session_start = Instant::now();
    let mut backoff_ms = 1_000u64;
    loop {
        if stop_flag.load(Ordering::Acquire) || check_global_stop_requested() {
            break;
        }
        let rem = if max_dur_secs > 0 {
            let el = session_start.elapsed().as_secs();
            if el >= max_dur_secs {
                break;
            }
            max_dur_secs - el
        } else {
            0
        };

        let attempt_start = Instant::now();
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| run_once(rem)));
        let err_opt = match outcome {
            Ok(Ok(())) => {
                if stop_flag.load(Ordering::Acquire)
                    || check_global_stop_requested()
                    || (max_dur_secs > 0 && session_start.elapsed().as_secs() >= max_dur_secs)
                {
                    break;
                }
                Some(format!("{} worker exited unexpectedly", coin_label))
            }
            Ok(Err(e)) => {
                if stop_flag.load(Ordering::Acquire) || check_global_stop_requested() {
                    break;
                }
                Some(e)
            }
            Err(_) => Some(format!(
                "{} worker panic caught by autonomous supervisor",
                coin_label
            )),
        };

        if let Some(err) = err_opt {
            // Reset backoff if previous run sustained healthy work for >= 60s
            if attempt_start.elapsed() >= Duration::from_secs(60) {
                backoff_ms = 1_000;
            }
            let cnt = tracker.record_failure(err.clone());
            push_supervisor_event(
                sup_events,
                "SUPERVISOR",
                format!(
                    "{} worker error (restart #{}, backoff {} ms): {}",
                    coin_label, cnt, backoff_ms, err
                ),
            );
            let wake_at = Instant::now() + Duration::from_millis(backoff_ms);
            while Instant::now() < wake_at
                && !stop_flag.load(Ordering::Acquire)
                && !check_global_stop_requested()
            {
                thread::sleep(Duration::from_millis(100));
            }
            backoff_ms = (backoff_ms * 2).min(30_000);
        }
    }
}

impl LiveMiningSupervisor {
    pub fn start(
        hw: &ffi::OmniHashHardwareInfo,
        app_cfg: &OmniConfig,
        opts: &RunAllOptions,
        targets: Vec<ConfiguredPoolTarget>,
        initial_workers: Vec<WorkerLiveTelemetry>,
        ctx: LiveMiningLaunchCtx,
    ) -> Result<Self, String> {
        let LiveMiningLaunchCtx {
            benchmarks,
            net_metrics,
            wallet_ov,
            authorized,
        } = ctx;
        let _ = register_os_ctrl_handler();
        let lock_guard = if let Some(ref lp) = opts.instance_lock_path {
            Some(MiningInstanceLockGuard::acquire(lp)?)
        } else {
            None
        };
        let keep_awake_ok = if opts.continuous {
            unsafe { ffi::omnihash_set_execution_state(true) }
        } else {
            false
        };
        let binary_sha256 = verify_runtime_binary_integrity()?;

        let started = unix_now();
        let session_id = format!("omh-{}-{}", started, std::process::id());
        let stop_flag = Arc::new(AtomicBool::new(false));
        let gpu_mutex = Arc::new(Mutex::new(()));

        // Enforce pre-launch Memory Budget Guard to prevent unsafe worker startup under low RAM
        let max_ram = opts.max_ram_pct.unwrap_or(90.0).clamp(5.0, 98.0);
        let mut init_det = ffi::OmniHashDetailedTelemetry::default();
        unsafe {
            ffi::omnihash_get_detailed_telemetry(
                &mut init_det,
                ffi::OMNIHASH_TELEMETRY_ABI_VERSION,
            );
        }
        if !targets.is_empty()
            && ((init_det.ram_used_pct >= max_ram)
                || (init_det.ram_avail_bytes > 0 && init_det.ram_avail_bytes < 512 * 1024 * 1024))
        {
            return Err(format!(
                "MEMORY BUDGET GUARD: Refusing unsafe worker startup (RAM {:.1}% >= {:.1}% ceiling, avail={} MiB)",
                init_det.ram_used_pct,
                max_ram,
                init_det.ram_avail_bytes / (1024 * 1024)
            ));
        }

        let operating_mode_label = if opts.dry_run {
            "DRY-RUN (SIMULATED_LOCAL)".to_string()
        } else if opts.continuous {
            "LIVE (CONTINUOUS)".to_string()
        } else {
            "LIVE".to_string()
        };

        let mut audited_endpoints: Vec<String> = targets
            .iter()
            .map(|t| {
                format!(
                    "{} -> {}:{} (TLS={}, sim={})",
                    t.coin.ticker(),
                    t.host,
                    t.port,
                    t.use_tls,
                    t.is_simulated
                )
            })
            .collect();
        for bp in &wallet_ov.btc_profiles {
            if bp.rpc_url != "<none>" {
                audited_endpoints.push(format!(
                    "{} RPC -> {}",
                    bp.network.to_ascii_uppercase(),
                    bp.rpc_url
                ));
            }
        }
        if let Some(ref xu) = wallet_ov.xmr_rpc_url {
            audited_endpoints.push(format!("XMR RPC -> {}", xu));
        }

        let mut init_workers = initial_workers;
        sync_wallet_confirmations(&mut init_workers, &wallet_ov);

        let snap = Arc::new(Mutex::new(LiveMiningSnapshot {
            session_id: session_id.clone(),
            session_status: if targets.is_empty() {
                "READY (NO CONFIGURED LIVE POOLS)".to_string()
            } else if opts.dry_run {
                "MINING (DRY-RUN SIMULATOR)".to_string()
            } else if opts.continuous {
                "MINING (CONTINUOUS)".to_string()
            } else {
                "MINING".to_string()
            },
            started_unix: started,
            started_hms: format_hms(started),
            ended_unix: None,
            runtime_secs: 0,
            mining_mode: opts.device_mode,
            is_simulated: opts.dry_run,
            operating_mode_label: operating_mode_label.clone(),
            authorized,
            active_session_running: !targets.is_empty(),
            benchmark_btc_hs: benchmarks.0,
            benchmark_xmr_hs: benchmarks.1,
            benchmark_ltc_hs: benchmarks.2,
            live_cpu_hashrate_hs: 0.0,
            live_gpu_hashrate_hs: 0.0,
            workers: init_workers,
            events: vec![MiningEventEntry {
                timestamp_unix: started,
                time_hms: format_hms(started),
                tag: "INFO".to_string(),
                message: format!(
                    "Session {} initialized [{}] | BinarySHA={}.. | Mode={} | KeepAwake={} | Workers={} | RSS={:.1} MiB | RAM={:.1}% (Max={:.1}%)",
                    session_id,
                    operating_mode_label,
                    &binary_sha256[..12.min(binary_sha256.len())],
                    opts.device_mode.label(),
                    keep_awake_ok,
                    targets.len(),
                    (init_det.process_rss_bytes as f64) / (1024.0 * 1024.0),
                    init_det.ram_used_pct,
                    max_ram
                ),
            }],
            history: load_session_history(&opts.reports_dir),
            last_report_path: None,
            telemetry_samples: 0,
            gpu_watts_sum: 0.0,
            gpu_temp_peak_c: 0.0,
            cpu_watts_sum: 0.0,
            initial_rss_bytes: init_det.process_rss_bytes,
            latest_rss_bytes: init_det.process_rss_bytes,
            peak_rss_bytes: init_det.process_rss_bytes,
            memory_guard_triggered: false,
            memory_guard_reason: None,
            binary_sha256,
            restarts_total: 0,
            last_wallet_sync_unix: wallet_ov.updated_unix,
            audited_endpoints,
        }));

        let btc_state: Arc<Mutex<StratumLiveState>> =
            Arc::new(Mutex::new(StratumLiveState::default()));
        let ltc_state: Arc<Mutex<StratumLiveState>> =
            Arc::new(Mutex::new(StratumLiveState::default()));
        let xmr_state: Arc<Mutex<MoneroLiveState>> =
            Arc::new(Mutex::new(MoneroLiveState::default()));

        let btc_tracker = WorkerRestartTracker::default();
        let ltc_tracker = WorkerRestartTracker::default();
        let xmr_tracker = WorkerRestartTracker::default();
        let sup_events: Arc<Mutex<Vec<(u64, String, String)>>> = Arc::new(Mutex::new(Vec::new()));

        let max_gpu_temp = opts.max_gpu_temp_c.unwrap_or(app_cfg.max_gpu_temp_c);
        let max_cpu_temp = opts.max_cpu_temp_c.unwrap_or(90.0);
        let max_dur = opts.max_seconds.unwrap_or(0);
        let aff_offset = opts.cpu_affinity_offset;
        let active_workers = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for mut tgt in targets {
            if tgt.is_simulated {
                match tgt.coin {
                    CoinId::Btc => {
                        let sim_diff = if tgt.use_gpu { 0.04 } else { 0.0005 };
                        let (sim_port, srv_h) = spawn_continuous_stratum_sim_server(
                            StratumAlgorithm::BitcoinSha256d,
                            sim_diff,
                            Arc::clone(&stop_flag),
                        )?;
                        tgt.port = sim_port;
                        handles.push(srv_h);
                    }
                    CoinId::Xmr => {
                        let (sim_port, srv_h) =
                            spawn_continuous_monero_sim_server(Arc::clone(&stop_flag))?;
                        tgt.port = sim_port;
                        handles.push(srv_h);
                    }
                    CoinId::Ltc => {
                        let (sim_port, srv_h) = spawn_continuous_stratum_sim_server(
                            StratumAlgorithm::LitecoinScrypt,
                            0.0005,
                            Arc::clone(&stop_flag),
                        )?;
                        tgt.port = sim_port;
                        handles.push(srv_h);
                    }
                    _ => {}
                }
            }

            match tgt.coin {
                CoinId::Btc | CoinId::Ltc => {
                    let algo = if tgt.coin == CoinId::Btc {
                        StratumAlgorithm::BitcoinSha256d
                    } else {
                        StratumAlgorithm::LitecoinScrypt
                    };
                    let st_arc = if tgt.coin == CoinId::Btc {
                        Arc::clone(&btc_state)
                    } else {
                        Arc::clone(&ltc_state)
                    };
                    let tracker = if tgt.coin == CoinId::Btc {
                        btc_tracker.clone()
                    } else {
                        ltc_tracker.clone()
                    };
                    let ev_q = Arc::clone(&sup_events);
                    let net_diff = net_metrics
                        .get(&tgt.coin)
                        .and_then(|n| n.difficulty)
                        .unwrap_or(0.0);
                    let rew_hint = match tgt.coin {
                        CoinId::Btc => 3.125,
                        CoinId::Ltc => 6.25,
                        _ => 0.0,
                    };
                    let sf_worker = Arc::clone(&stop_flag);
                    let mut run_cfg = StratumLiveRunConfig {
                        algo,
                        host: tgt.host.clone(),
                        port: tgt.port,
                        use_tls: tgt.use_tls,
                        user: tgt.raw_user.clone(),
                        pass: tgt.pass.clone(),
                        use_cpu: tgt.use_cpu,
                        use_gpu: tgt.use_gpu,
                        cpu_threads: tgt.cpu_threads,
                        cpu_affinity_offset: aff_offset,
                        backup_pools: tgt.backup_pools.clone(),
                        max_job_age_secs: 300,
                        retry_base_ms: 500,
                        retry_max_ms: 15_000,
                        is_simulated: tgt.is_simulated,
                        max_duration_secs: max_dur,
                        max_gpu_temp_c: max_gpu_temp,
                        network_diff_hint: net_diff,
                        block_reward_hint: rew_hint,
                        stop_flag: Arc::clone(&stop_flag),
                        state: st_arc,
                        gpu_mutex: Arc::clone(&gpu_mutex),
                    };
                    let coin_lbl = tgt.coin.ticker().to_string();
                    active_workers.fetch_add(1, Ordering::Relaxed);
                    let aw = Arc::clone(&active_workers);
                    handles.push(thread::spawn(move || {
                        supervise_loop(&coin_lbl, &sf_worker, max_dur, &tracker, &ev_q, |rem| {
                            run_cfg.max_duration_secs = rem;
                            run_stratum_live_miner(&run_cfg).map(|_| ())
                        });
                        aw.fetch_sub(1, Ordering::Release);
                    }));
                }
                CoinId::Xmr => {
                    let hw_copy = *hw;
                    let sf = Arc::clone(&stop_flag);
                    let xst = Arc::clone(&xmr_state);
                    let tracker = xmr_tracker.clone();
                    let ev_q = Arc::clone(&sup_events);
                    let net_diff = net_metrics
                        .get(&CoinId::Xmr)
                        .and_then(|n| n.difficulty)
                        .unwrap_or(750_000_000_000.0);
                    let xmr_backups = tgt.backup_pools.clone();
                    active_workers.fetch_add(1, Ordering::Relaxed);
                    let aw = Arc::clone(&active_workers);
                    handles.push(thread::spawn(move || {
                        let rx_cfg = randomx::config::RandomXConfig {
                            threads: tgt.cpu_threads,
                            mem_mode: if tgt.is_simulated {
                                randomx::config::RandomXMemoryMode::Light
                            } else {
                                randomx::config::RandomXMemoryMode::Auto
                            },
                            max_cpu_temp_c: max_cpu_temp,
                            max_ram_used_pct: max_ram,
                            batch_nonces: if tgt.is_simulated { 16 } else { 64 },
                            cpu_affinity_offset: aff_offset,
                            ..Default::default()
                        };
                        supervise_loop("XMR", &sf, max_dur, &tracker, &ev_q, |rem| {
                            let sess_cfg = MoneroPoolSessionConfig {
                                host: &tgt.host,
                                port: tgt.port,
                                use_tls: tgt.use_tls,
                                login: &tgt.raw_user,
                                pass: &tgt.pass,
                                env: wallet::NetworkEnv::Mainnet,
                                is_local_test: tgt.is_simulated,
                                max_accepted_shares: 0,
                                max_duration_secs: rem,
                                inject_invalid_share: false,
                                network_diff_hint: net_diff,
                                ledger_path: None,
                            };
                            let ctrl = MoneroSessionControl {
                                stop_flag: Arc::clone(&sf),
                                state: Arc::clone(&xst),
                                quiet_console: true,
                                max_cpu_temp_c: max_cpu_temp,
                                cpu_affinity_offset: aff_offset,
                                backup_pools: xmr_backups.clone(),
                                max_job_age_secs: 300,
                                retry_base_ms: 500,
                                retry_max_ms: 15_000,
                            };
                            run_monero_pool_session_with_control(
                                &hw_copy,
                                &rx_cfg,
                                &sess_cfg,
                                Some(ctrl),
                            )
                            .map(|_| ())
                        });
                        aw.fetch_sub(1, Ordering::Release);
                    }));
                }
                _ => {}
            }
        }

        // Background telemetry + worker state aggregator + periodic wallet reconciliation + session persistence
        let snap_agg = Arc::clone(&snap);
        let sf_agg = Arc::clone(&stop_flag);
        let aw_agg = Arc::clone(&active_workers);
        let btc_s = Arc::clone(&btc_state);
        let ltc_s = Arc::clone(&ltc_state);
        let xmr_s = Arc::clone(&xmr_state);
        let rep_dir = opts.reports_dir.clone();
        let fee_pct = app_cfg.pool_fee_pct;
        let sim_flag = opts.dry_run;
        let cont_flag = opts.continuous;
        let mon_secs = opts.monitor_interval_secs.max(1);
        let wallet_cfg_poll = opts.wallet_config_path.clone();
        let has_wallet_cfg = wallet_cfg_poll.is_some()
            || Path::new(wallet::UNIFIED_WALLET_CONFIG_PATH).exists()
            || Path::new(wallet::DEFAULT_WALLET_CONFIG_PATH).exists()
            || Path::new(monero_wallet::DEFAULT_MONERO_WALLET_CONFIG).exists();
        let (wallet_tx, wallet_rx) = mpsc::channel::<WalletRpcOverview>();
        let wallet_poll_inflight = Arc::new(AtomicBool::new(false));
        let wallet_poll_interval = if mon_secs <= 5 {
            Duration::from_secs(mon_secs)
        } else {
            Duration::from_secs((mon_secs * 3).min(60))
        };
        let report_interval = Duration::from_secs(mon_secs.max(5));
        let monitor_handle = thread::spawn(move || {
            let t_start = Instant::now();
            let mut last_tel = Instant::now() - Duration::from_secs(5);
            let mut last_report_save = Instant::now();
            let mut last_wallet_poll = Instant::now();
            let mut rss_baseline_60s = init_det.process_rss_bytes;
            let mut leak_warned = false;
            let mut btc_ev_idx = 0usize;
            let mut ltc_ev_idx = 0usize;
            let mut xmr_ev_idx = 0usize;
            let mut sup_ev_idx = 0usize;

            let apply_stratum_slot = |snap_g: &mut LiveMiningSnapshot,
                                      coin: CoinId,
                                      st: &StratumLiveState,
                                      ev_idx: &mut usize,
                                      cpu_sum: &mut f64,
                                      gpu_sum: &mut f64| {
                if let Some(w) = snap_g.workers.iter_mut().find(|w| w.coin == coin) {
                    if !st.status.is_empty() {
                        w.status = map_stratum_status(&st.status);
                        w.connected = st.connected;
                        w.worker_label = st.worker_label.clone();
                        w.pool_endpoint = st.pool_endpoint.clone();
                        w.latency_ms = st.latency_ms;
                        w.current_job_id = if st.current_job_id.is_empty() {
                            "N/A".to_string()
                        } else {
                            st.current_job_id.clone()
                        };
                        w.job_received_unix = st.job_received_unix;
                        w.nonce_range = if st.nonce_range.is_empty() {
                            "N/A".to_string()
                        } else {
                            st.nonce_range.clone()
                        };
                        w.pool_difficulty = st.pool_difficulty;
                        w.hashes_computed = st.hashes_computed;
                        w.local_live_hashrate_hs = st.live_hashrate_hs;
                        w.session_avg_hashrate_hs = st.avg_hashrate_hs;
                        w.peak_live_hashrate_hs = st.peak_hashrate_hs;
                        w.pool_reported_hashrate_hs = st.pool_reported_hashrate_hs;
                        w.shares_found = st.shares_found;
                        w.shares_submitted = st.shares_submitted;
                        w.shares_accepted = st.shares_accepted;
                        w.shares_rejected = st.shares_rejected;
                        w.shares_stale = st.shares_stale;
                        w.reconnects = st.reconnects;
                        w.failover_count = st.failover_count;
                        w.last_accepted_unix = st.last_accepted_unix;
                        w.est_gross_coins = st.estimated_coin_reward;
                        w.est_net_coins =
                            st.estimated_coin_reward * (1.0 - fee_pct / 100.0).max(0.0);
                        *cpu_sum += st.cpu_live_hashrate_hs;
                        *gpu_sum += st.gpu_live_hashrate_hs;
                    }
                }
                if st.events.len() > *ev_idx {
                    for (ts, tag, msg) in &st.events[*ev_idx..] {
                        push_snap_event(snap_g, *ts, tag, msg.clone());
                    }
                    *ev_idx = st.events.len();
                }
            };

            let mut sync_from_workers =
                |snap_agg: &Arc<Mutex<LiveMiningSnapshot>>,
                 btc_s: &Arc<Mutex<StratumLiveState>>,
                 ltc_s: &Arc<Mutex<StratumLiveState>>,
                 xmr_s: &Arc<Mutex<MoneroLiveState>>,
                 btc_ev_idx: &mut usize,
                 ltc_ev_idx: &mut usize,
                 xmr_ev_idx: &mut usize,
                 tel_event: Option<(f64, f64, f64, f64, f64, u64)>| {
                    let bs = btc_s.lock().ok().map(|g| g.clone());
                    let ls = ltc_s.lock().ok().map(|g| g.clone());
                    let xs = xmr_s.lock().ok().map(|g| g.clone());

                    if let Ok(mut g) = snap_agg.lock() {
                        g.runtime_secs = t_start.elapsed().as_secs();
                        let mut cpu_live_sum = 0.0;
                        let mut gpu_live_sum = 0.0;

                        if let Some(ref b) = bs {
                            apply_stratum_slot(
                                &mut g,
                                CoinId::Btc,
                                b,
                                btc_ev_idx,
                                &mut cpu_live_sum,
                                &mut gpu_live_sum,
                            );
                        }
                        if let Some(ref l) = ls {
                            apply_stratum_slot(
                                &mut g,
                                CoinId::Ltc,
                                l,
                                ltc_ev_idx,
                                &mut cpu_live_sum,
                                &mut gpu_live_sum,
                            );
                        }

                        if let Some(ref x) = xs {
                            if let Some(w) = g.workers.iter_mut().find(|w| w.coin == CoinId::Xmr) {
                                if !x.status.is_empty() {
                                    w.status = map_stratum_status(&x.status);
                                    w.connected = x.connected;
                                    w.worker_label =
                                        format!("{} [{}]", x.worker_label, x.actual_mode);
                                    w.pool_endpoint = x.pool_endpoint.clone();
                                    w.latency_ms = x.latency_ms;
                                    w.current_job_id = if x.current_job_id.is_empty() {
                                        "N/A".to_string()
                                    } else {
                                        x.current_job_id.clone()
                                    };
                                    w.job_received_unix = x.job_received_unix;
                                    w.nonce_range = if x.nonce_range.is_empty() {
                                        "N/A".to_string()
                                    } else {
                                        x.nonce_range.clone()
                                    };
                                    w.pool_difficulty = x.pool_difficulty as f64;
                                    w.hashes_computed = x.hashes_computed;
                                    w.local_live_hashrate_hs = x.live_hashrate_hs;
                                    w.session_avg_hashrate_hs = x.avg_hashrate_hs;
                                    w.peak_live_hashrate_hs = x.peak_hashrate_hs;
                                    w.pool_reported_hashrate_hs = x.pool_reported_hashrate_hs;
                                    w.shares_found = x.shares_found;
                                    w.shares_submitted = x.shares_submitted;
                                    w.shares_accepted = x.shares_accepted;
                                    w.shares_rejected = x.shares_rejected;
                                    w.shares_stale = x.shares_stale;
                                    w.reconnects = x.reconnects;
                                    w.failover_count = x.failover_count;
                                    w.last_accepted_unix = x.last_accepted_unix;
                                    w.est_gross_coins = x.estimated_xmr_reward;
                                    w.est_net_coins =
                                        x.estimated_xmr_reward * (1.0 - fee_pct / 100.0).max(0.0);
                                    cpu_live_sum += x.live_hashrate_hs;
                                }
                            }
                            if x.events.len() > *xmr_ev_idx {
                                for (ts, tag, msg) in &x.events[*xmr_ev_idx..] {
                                    push_snap_event(&mut g, *ts, tag, msg.clone());
                                }
                                *xmr_ev_idx = x.events.len();
                            }
                        }

                        // Sync autonomous restart counters and drain supervisor events
                        let rt_secs = g.runtime_secs;
                        let mut tot_restarts = 0u32;
                        for (coin, tr) in [
                            (CoinId::Btc, &btc_tracker),
                            (CoinId::Ltc, &ltc_tracker),
                            (CoinId::Xmr, &xmr_tracker),
                        ] {
                            let rc = tr.count();
                            tot_restarts = tot_restarts.saturating_add(rc);
                            if let Some(w) = g.workers.iter_mut().find(|w| w.coin == coin) {
                                w.restart_count = rc;
                                w.last_error = tr.latest_error();
                                if rc > 0 && rt_secs > 0 {
                                    w.session_avg_hashrate_hs =
                                        (w.hashes_computed as f64) / (rt_secs as f64);
                                }
                            }
                        }
                        g.restarts_total = tot_restarts;
                        if let Ok(se) = sup_events.lock() {
                            if se.len() > sup_ev_idx {
                                for (ts, tag, msg) in &se[sup_ev_idx..] {
                                    push_snap_event(&mut g, *ts, tag, msg.clone());
                                }
                                sup_ev_idx = se.len();
                            }
                        }
                        while let Ok(wov) = wallet_rx.try_recv() {
                            let prev: Vec<(CoinId, Option<String>, usize)> = g
                                .workers
                                .iter()
                                .map(|w| {
                                    (
                                        w.coin,
                                        w.confirmed_wallet_balance.clone(),
                                        w.confirmed_tx_count,
                                    )
                                })
                                .collect();
                            sync_wallet_confirmations(&mut g.workers, &wov);
                            g.last_wallet_sync_unix = unix_now();
                            let mut changed = Vec::new();
                            for (coin, obal, otx) in prev {
                                if let Some(w) = g.workers.iter().find(|w| w.coin == coin) {
                                    if w.confirmed_wallet_balance != obal
                                        || w.confirmed_tx_count != otx
                                    {
                                        changed.push(format!(
                                            "{}:{} (txs={})",
                                            coin.ticker(),
                                            w.confirmed_wallet_balance.as_deref().unwrap_or("N/A"),
                                            w.confirmed_tx_count
                                        ));
                                    }
                                }
                            }
                            if !changed.is_empty() {
                                push_snap_event(
                                    &mut g,
                                    unix_now(),
                                    "WALLET",
                                    format!(
                                        "Wallet reconciliation updated -> {}",
                                        changed.join(" | ")
                                    ),
                                );
                            }
                        }

                        g.live_cpu_hashrate_hs = cpu_live_sum;
                        g.live_gpu_hashrate_hs = gpu_live_sum;

                        if let Some((cu, cw, gt, gw, ram_pct, rss_bytes)) = tel_event {
                            g.telemetry_samples += 1;
                            g.cpu_watts_sum += cw;
                            g.gpu_watts_sum += gw;
                            if gt > g.gpu_temp_peak_c {
                                g.gpu_temp_peak_c = gt;
                            }
                            if rss_bytes > 0 {
                                g.latest_rss_bytes = rss_bytes;
                                if rss_bytes > g.peak_rss_bytes {
                                    g.peak_rss_bytes = rss_bytes;
                                }
                            }
                            if g.telemetry_samples % 15 == 1 {
                                push_snap_event(
                                    &mut g,
                                    unix_now(),
                                    "TELEMETRY",
                                    format!(
                                        "CPU {:.1}% ({:.1}W est) | GPU {:.1}C {:.1}W (NVML) | RAM {:.1}% | RSS {:.1} MiB",
                                        cu,
                                        cw,
                                        gt,
                                        gw,
                                        ram_pct,
                                        (rss_bytes as f64) / (1024.0 * 1024.0)
                                    ),
                                );
                            }
                        }
                        g.session_status = if g.active_session_running {
                            if sim_flag {
                                "MINING (DRY-RUN SIMULATOR)".to_string()
                            } else if cont_flag {
                                "MINING (LIVE CONTINUOUS)".to_string()
                            } else {
                                "MINING (LIVE)".to_string()
                            }
                        } else {
                            "STOPPED".to_string()
                        };
                    }
                };

            while !sf_agg.load(Ordering::Acquire) {
                if check_global_stop_requested() {
                    sf_agg.store(true, Ordering::Release);
                    break;
                }
                if aw_agg.load(Ordering::Acquire) == 0 && t_start.elapsed().as_millis() > 400 {
                    sf_agg.store(true, Ordering::Release);
                    break;
                }
                if max_dur > 0 && t_start.elapsed().as_secs() >= max_dur {
                    sf_agg.store(true, Ordering::Release);
                    break;
                }

                // Sample basic + NVML + RSS/RAM telemetry every ~1s with safety & memory leak checks
                let mut tel_event: Option<(f64, f64, f64, f64, f64, u64)> = None;
                if last_tel.elapsed() >= Duration::from_secs(1) {
                    let mut basic = ffi::OmniHashTelemetrySnapshot::default();
                    let mut det = ffi::OmniHashDetailedTelemetry::default();
                    unsafe {
                        ffi::omnihash_get_telemetry(&mut basic);
                        ffi::omnihash_get_detailed_telemetry(
                            &mut det,
                            ffi::OMNIHASH_TELEMETRY_ABI_VERSION,
                        );
                    }
                    let rt_s = t_start.elapsed().as_secs();
                    if rt_s <= 60 && det.process_rss_bytes > 0 {
                        rss_baseline_60s = rss_baseline_60s.max(det.process_rss_bytes);
                    }
                    if !leak_warned
                        && rt_s > 60
                        && rss_baseline_60s > 0
                        && det.process_rss_bytes > rss_baseline_60s + 512 * 1024 * 1024
                    {
                        leak_warned = true;
                        if let Ok(mut g) = snap_agg.lock() {
                            push_snap_event(
                                &mut g,
                                unix_now(),
                                "WARN",
                                format!(
                                    "Memory growth alert: RSS {:.1} MiB (+{:.1} MiB above 60s baseline)",
                                    (det.process_rss_bytes as f64) / (1024.0 * 1024.0),
                                    ((det.process_rss_bytes - rss_baseline_60s) as f64) / (1024.0 * 1024.0)
                                ),
                            );
                        }
                    }
                    if max_ram > 0.0 && basic.ram_used_pct >= max_ram {
                        let reason = format!(
                            "Memory budget ceiling triggered: RAM {:.1}% >= {:.1}% — controlled shutdown",
                            basic.ram_used_pct, max_ram
                        );
                        if let Ok(mut g) = snap_agg.lock() {
                            g.memory_guard_triggered = true;
                            g.memory_guard_reason = Some(reason.clone());
                            push_snap_event(&mut g, unix_now(), "WARN", reason);
                        }
                        sf_agg.store(true, Ordering::Release);
                    }
                    if max_cpu_temp > 0.0
                        && basic.cpu_temp_measured
                        && basic.cpu_temp_c >= max_cpu_temp
                    {
                        if let Ok(mut g) = snap_agg.lock() {
                            push_snap_event(
                                &mut g,
                                unix_now(),
                                "WARN",
                                format!(
                                    "CPU thermal shutdown: {:.1} C >= {:.1} C",
                                    basic.cpu_temp_c, max_cpu_temp
                                ),
                            );
                        }
                        sf_agg.store(true, Ordering::Release);
                    }
                    if max_gpu_temp > 0.0
                        && basic.gpu_telemetry_live
                        && basic.gpu_temp_c >= max_gpu_temp
                    {
                        if let Ok(mut g) = snap_agg.lock() {
                            push_snap_event(
                                &mut g,
                                unix_now(),
                                "WARN",
                                format!(
                                    "GPU thermal shutdown: {:.1} C >= {:.1} C",
                                    basic.gpu_temp_c, max_gpu_temp
                                ),
                            );
                        }
                        sf_agg.store(true, Ordering::Release);
                    }
                    tel_event = Some((
                        basic.cpu_util_pct,
                        basic.cpu_power_watts,
                        basic.gpu_temp_c,
                        basic.gpu_power_watts,
                        basic.ram_used_pct,
                        det.process_rss_bytes,
                    ));
                    last_tel = Instant::now();
                }

                sync_from_workers(
                    &snap_agg,
                    &btc_s,
                    &ltc_s,
                    &xmr_s,
                    &mut btc_ev_idx,
                    &mut ltc_ev_idx,
                    &mut xmr_ev_idx,
                    tel_event,
                );

                if has_wallet_cfg
                    && last_wallet_poll.elapsed() >= wallet_poll_interval
                    && !wallet_poll_inflight.swap(true, Ordering::AcqRel)
                {
                    let wtx = wallet_tx.clone();
                    let wcfg_opt = wallet_cfg_poll.clone();
                    let inflight = Arc::clone(&wallet_poll_inflight);
                    let sf_w = Arc::clone(&sf_agg);
                    thread::spawn(move || {
                        if !sf_w.load(Ordering::Acquire) {
                            let ov = collect_wallet_rpc_overview_with_config(
                                !sim_flag,
                                wcfg_opt.as_deref(),
                            );
                            let _ = wtx.send(ov);
                        }
                        inflight.store(false, Ordering::Release);
                    });
                    last_wallet_poll = Instant::now();
                }

                if last_report_save.elapsed() >= report_interval {
                    if let Ok(sc) = snap_agg.lock().map(|g| g.clone()) {
                        let _ = persist_mining_session_files(&sc, &rep_dir, false);
                    }
                    last_report_save = Instant::now();
                }

                thread::sleep(Duration::from_millis(200));
            }

            // Ensure workers receive stop signal and have up to 1.5s to flush final counters/STOP logs
            sf_agg.store(true, Ordering::Release);
            let flush_deadline = Instant::now() + Duration::from_millis(1500);
            while aw_agg.load(Ordering::Acquire) > 0 && Instant::now() < flush_deadline {
                thread::sleep(Duration::from_millis(25));
            }
            sync_from_workers(
                &snap_agg,
                &btc_s,
                &ltc_s,
                &xmr_s,
                &mut btc_ev_idx,
                &mut ltc_ev_idx,
                &mut xmr_ev_idx,
                None,
            );

            if let Ok(mut g) = snap_agg.lock() {
                g.active_session_running = false;
                g.ended_unix = Some(unix_now());
                g.session_status = "STOPPED".to_string();
                for w in &mut g.workers {
                    if matches!(
                        w.status,
                        WorkerEligibilityStatus::Running | WorkerEligibilityStatus::Connecting
                    ) {
                        w.status = WorkerEligibilityStatus::Stopped;
                        w.connected = false;
                    }
                }
                push_snap_event(
                    &mut g,
                    unix_now(),
                    "STOP",
                    "All mining workers halted; final session report persisted.".to_string(),
                );
            }
            if let Ok(sc) = snap_agg.lock().map(|g| g.clone()) {
                if let Ok(p) = persist_mining_session_files(&sc, &rep_dir, true) {
                    if let Ok(mut g) = snap_agg.lock() {
                        g.last_report_path = Some(p);
                        g.history = load_session_history(&rep_dir);
                    }
                }
            }
        });

        Ok(Self {
            stop_flag,
            snapshot: snap,
            handles,
            monitor_handle: Some(monitor_handle),
            lock_guard,
        })
    }

    pub fn stop_gracefully(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
        if let Some(m) = self.monitor_handle.take() {
            let _ = m.join();
        }
        let _ = unsafe { ffi::omnihash_set_execution_state(false) };
        self.lock_guard.take();
    }

    pub fn is_finished(&self) -> bool {
        self.stop_flag.load(Ordering::Acquire)
    }

    pub fn get_snapshot(&self) -> LiveMiningSnapshot {
        self.snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }
}

impl Drop for LiveMiningSupervisor {
    fn drop(&mut self) {
        self.stop_gracefully();
    }
}

pub fn sync_wallet_confirmations(workers: &mut [WorkerLiveTelemetry], wov: &WalletRpcOverview) {
    for w in workers.iter_mut() {
        match w.coin {
            CoinId::Xmr => {
                w.confirmed_wallet_balance = wov.xmr_confirmed_balance.clone();
                w.confirmed_tx_count = wov.xmr_transfers.len();
                if w.masked_payout_address == "<not configured>" && wov.xmr_wallet_configured {
                    w.masked_payout_address = wov.xmr_public_address_redacted.clone();
                }
            }
            CoinId::Btc | CoinId::Ltc => {
                let net_code = w.coin.ticker().to_ascii_lowercase();
                if let Some(p) = wov
                    .btc_profiles
                    .iter()
                    .find(|p| p.network.eq_ignore_ascii_case(&net_code))
                {
                    if w.masked_payout_address == "<not configured>" {
                        w.masked_payout_address = p.redacted_addr.clone();
                    }
                    if let Some(ref bal) = p.verified_balance {
                        w.confirmed_wallet_balance = Some(bal.clone());
                    } else if p.sync_height.is_some() {
                        w.confirmed_wallet_balance =
                            Some(format!("RPC Connected (tip {:?})", p.sync_height));
                    }
                    w.unconfirmed_wallet_balance = p.unconfirmed_balance.clone();
                    if p.verified_tx_count > 0 {
                        w.confirmed_tx_count = p.verified_tx_count;
                    }
                    w.verified_txs = p.verified_txs.clone();
                }
            }
            _ => {}
        }
    }
}

fn map_stratum_status(s: &str) -> WorkerEligibilityStatus {
    match s {
        "RUNNING" => WorkerEligibilityStatus::Running,
        "CONNECTING" => WorkerEligibilityStatus::Connecting,
        "RECONNECTING" => WorkerEligibilityStatus::PoolUnreachable("Reconnecting".to_string()),
        "STOPPED" => WorkerEligibilityStatus::Stopped,
        _ => WorkerEligibilityStatus::Eligible,
    }
}

fn push_snap_event(g: &mut LiveMiningSnapshot, ts: u64, tag: &str, msg: String) {
    g.events.push(MiningEventEntry {
        timestamp_unix: ts,
        time_hms: format_hms(ts),
        tag: tag.to_string(),
        message: msg,
    });
    if g.events.len() > 250 {
        let extra = g.events.len() - 250;
        g.events.drain(..extra);
    }
}

/// Persists non-custodial session JSON, event stream log, and `daily_summary.json` under `dir`.
pub fn persist_mining_session_files(
    snap: &LiveMiningSnapshot,
    dir: &Path,
    update_daily_summary: bool,
) -> Result<String, String> {
    fs::create_dir_all(dir).map_err(|e| format!("Failed creating {:?}: {}", dir, e))?;

    let json_path = dir.join(format!("session_{}.json", snap.session_id));
    let log_path = dir.join(format!("session_{}.log", snap.session_id));

    let samples = snap.telemetry_samples.max(1) as f64;
    let avg_gpu_w = snap.gpu_watts_sum / samples;
    let avg_cpu_w = snap.cpu_watts_sum / samples;
    let total_energy_kwh = ((avg_gpu_w + avg_cpu_w) * (snap.runtime_secs as f64 / 3600.0)) / 1000.0;

    let mut worker_json = Vec::new();
    for w in &snap.workers {
        worker_json.push(format!(
            concat!(
                "    {{\n",
                "      \"coin\": \"{}\",\n",
                "      \"algorithm\": \"{}\",\n",
                "      \"status\": \"{}\",\n",
                "      \"is_simulated\": {},\n",
                "      \"worker\": \"{}\",\n",
                "      \"pool\": \"{}\",\n",
                "      \"protocol\": \"{}\",\n",
                "      \"payout_address_masked\": \"{}\",\n",
                "      \"hashes_computed\": {},\n",
                "      \"live_hashrate_hs\": {:.2},\n",
                "      \"session_avg_hashrate_hs\": {:.2},\n",
                "      \"peak_live_hashrate_hs\": {:.2},\n",
                "      \"pool_reported_hashrate_hs\": {},\n",
                "      \"shares_found\": {},\n",
                "      \"shares_submitted\": {},\n",
                "      \"shares_accepted\": {},\n",
                "      \"shares_rejected\": {},\n",
                "      \"shares_stale\": {},\n",
                "      \"reconnects\": {},\n",
                "      \"failover_count\": {},\n",
                "      \"restarts\": {},\n",
                "      \"estimated_net_coins_unconfirmed\": {:.12},\n",
                "      \"confirmed_wallet_balance\": {},\n",
                "      \"confirmed_tx_count\": {},\n",
                "      \"provenance\": \"{}\"\n",
                "    }}"
            ),
            w.coin.ticker(),
            json_escape(&w.algorithm_name),
            w.status.short_label(),
            w.is_simulated,
            json_escape(&w.worker_label),
            json_escape(&w.pool_endpoint),
            json_escape(&w.protocol),
            json_escape(&w.masked_payout_address),
            w.hashes_computed,
            w.local_live_hashrate_hs,
            w.session_avg_hashrate_hs,
            w.peak_live_hashrate_hs,
            w.pool_reported_hashrate_hs
                .map(|v| format!("{:.2}", v))
                .unwrap_or_else(|| "null".to_string()),
            w.shares_found,
            w.shares_submitted,
            w.shares_accepted,
            w.shares_rejected,
            w.shares_stale,
            w.reconnects,
            w.failover_count,
            w.restart_count,
            w.est_net_coins,
            w.confirmed_wallet_balance
                .as_ref()
                .map(|s| format!("\"{}\"", json_escape(s)))
                .unwrap_or_else(|| "null".to_string()),
            w.confirmed_tx_count,
            json_escape(&w.provenance_note),
        ));
    }

    let endpoints_json: Vec<String> = snap
        .audited_endpoints
        .iter()
        .map(|s| format!("    \"{}\"", json_escape(s)))
        .collect();

    let body = format!(
        concat!(
            "{{\n",
            "  \"session_id\": \"{}\",\n",
            "  \"status\": \"{}\",\n",
            "  \"operating_mode\": \"{}\",\n",
            "  \"binary_sha256\": \"{}\",\n",
            "  \"audited_endpoints\": [\n",
            "{}\n",
            "  ],\n",
            "  \"started_unix\": {},\n",
            "  \"ended_unix\": {},\n",
            "  \"runtime_secs\": {},\n",
            "  \"mining_mode\": \"{}\",\n",
            "  \"is_simulated\": {},\n",
            "  \"authorized\": {},\n",
            "  \"restarts_total\": {},\n",
            "  \"last_wallet_sync_unix\": {},\n",
            "  \"calibration_benchmarks_separate\": {{\n",
            "    \"btc_benchmark_hs\": {:.2},\n",
            "    \"xmr_benchmark_hs\": {:.2},\n",
            "    \"ltc_benchmark_hs\": {:.2}\n",
            "  }},\n",
            "  \"telemetry\": {{\n",
            "    \"avg_gpu_watts_nvml\": {:.2},\n",
            "    \"peak_gpu_temp_c_nvml\": {:.1},\n",
            "    \"avg_cpu_watts_os_tdp_estimate\": {:.2},\n",
            "    \"estimated_energy_kwh\": {:.6},\n",
            "    \"initial_process_rss_mb\": {:.2},\n",
            "    \"latest_process_rss_mb\": {:.2},\n",
            "    \"peak_process_rss_mb\": {:.2},\n",
            "    \"memory_guard_triggered\": {}\n",
            "  }},\n",
            "  \"workers\": [\n",
            "{}\n",
            "  ]\n",
            "}}\n"
        ),
        json_escape(&snap.session_id),
        json_escape(&snap.session_status),
        json_escape(&snap.operating_mode_label),
        json_escape(&snap.binary_sha256),
        endpoints_json.join(",\n"),
        snap.started_unix,
        snap.ended_unix
            .map(|u| u.to_string())
            .unwrap_or_else(|| "null".to_string()),
        snap.runtime_secs,
        snap.mining_mode.label(),
        snap.is_simulated,
        snap.authorized,
        snap.restarts_total,
        snap.last_wallet_sync_unix,
        snap.benchmark_btc_hs,
        snap.benchmark_xmr_hs,
        snap.benchmark_ltc_hs,
        avg_gpu_w,
        snap.gpu_temp_peak_c,
        avg_cpu_w,
        total_energy_kwh,
        (snap.initial_rss_bytes as f64) / (1024.0 * 1024.0),
        (snap.latest_rss_bytes as f64) / (1024.0 * 1024.0),
        (snap.peak_rss_bytes as f64) / (1024.0 * 1024.0),
        snap.memory_guard_triggered,
        worker_json.join(",\n"),
    );
    fs::write(&json_path, body).map_err(|e| format!("Failed writing {:?}: {}", json_path, e))?;

    let mut log_text = String::new();
    for ev in &snap.events {
        log_text.push_str(&format!("[{}] [{}] {}\n", ev.time_hms, ev.tag, ev.message));
    }
    fs::write(&log_path, log_text).map_err(|e| format!("Failed writing {:?}: {}", log_path, e))?;

    if update_daily_summary {
        let daily_path = dir.join("daily_summary.json");
        let total_h: u64 = snap.workers.iter().map(|w| w.hashes_computed).sum();
        let total_acc: u64 = snap.workers.iter().map(|w| w.shares_accepted).sum();
        let total_rej: u64 = snap.workers.iter().map(|w| w.shares_rejected).sum();

        let mut existing_entries = String::new();
        if let Ok(prev) = fs::read_to_string(&daily_path) {
            if let Ok(JsonValue::Object(pairs)) = parse_json(&prev) {
                if let Some((_, JsonValue::Array(arr))) =
                    pairs.into_iter().find(|(k, _)| k == "sessions")
                {
                    let mut rows = Vec::new();
                    for item in arr {
                        let sid = item
                            .get("session_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if sid == snap.session_id || sid.is_empty() {
                            continue;
                        }
                        rows.push(format!(
                            "    {{\"session_id\":\"{}\",\"started_unix\":{},\"runtime_secs\":{},\"is_simulated\":{},\"mode\":\"{}\",\"total_hashes\":{},\"shares_accepted\":{},\"shares_rejected\":{}}}",
                            json_escape(sid),
                            item.get("started_unix").and_then(|v| v.as_u64()).unwrap_or(0),
                            item.get("runtime_secs").and_then(|v| v.as_u64()).unwrap_or(0),
                            item.get("is_simulated").and_then(|v| v.as_bool()).unwrap_or(false),
                            json_escape(item.get("mode").and_then(|v| v.as_str()).unwrap_or("UNKNOWN")),
                            item.get("total_hashes").and_then(|v| v.as_u64()).unwrap_or(0),
                            item.get("shares_accepted").and_then(|v| v.as_u64()).unwrap_or(0),
                            item.get("shares_rejected").and_then(|v| v.as_u64()).unwrap_or(0),
                        ));
                    }
                    rows.push(format!(
                        "    {{\"session_id\":\"{}\",\"started_unix\":{},\"runtime_secs\":{},\"is_simulated\":{},\"mode\":\"{}\",\"total_hashes\":{},\"shares_accepted\":{},\"shares_rejected\":{}}}",
                        json_escape(&snap.session_id),
                        snap.started_unix,
                        snap.runtime_secs,
                        snap.is_simulated,
                        snap.mining_mode.label(),
                        total_h,
                        total_acc,
                        total_rej
                    ));
                    existing_entries = rows.join(",\n");
                }
            }
        }
        if existing_entries.is_empty() {
            existing_entries = format!(
                "    {{\"session_id\":\"{}\",\"started_unix\":{},\"runtime_secs\":{},\"is_simulated\":{},\"mode\":\"{}\",\"total_hashes\":{},\"shares_accepted\":{},\"shares_rejected\":{}}}",
                json_escape(&snap.session_id),
                snap.started_unix,
                snap.runtime_secs,
                snap.is_simulated,
                snap.mining_mode.label(),
                total_h,
                total_acc,
                total_rej
            );
        }
        let summary_json = format!(
            "{{\n  \"updated_unix\": {},\n  \"sessions\": [\n{}\n  ]\n}}\n",
            unix_now(),
            existing_entries
        );
        let _ = fs::write(&daily_path, summary_json);
    }

    Ok(json_path.to_string_lossy().to_string())
}

pub fn load_session_history(dir: &Path) -> Vec<MiningSessionHistoryRow> {
    let mut rows = Vec::new();
    let daily_path = dir.join("daily_summary.json");
    if let Ok(raw) = fs::read_to_string(&daily_path) {
        if let Ok(jv) = parse_json(&raw) {
            if let Some(JsonValue::Array(arr)) = jv.get("sessions") {
                for item in arr {
                    let sid = item
                        .get("session_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    rows.push(MiningSessionHistoryRow {
                        report_path: dir
                            .join(format!("session_{}.json", sid))
                            .to_string_lossy()
                            .to_string(),
                        session_id: sid,
                        started_unix: item
                            .get("started_unix")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        runtime_secs: item
                            .get("runtime_secs")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        is_simulated: item
                            .get("is_simulated")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        mode: item
                            .get("mode")
                            .and_then(|v| v.as_str())
                            .unwrap_or("—")
                            .to_string(),
                        total_hashes: item
                            .get("total_hashes")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        shares_accepted: item
                            .get("shares_accepted")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        shares_rejected: item
                            .get("shares_rejected")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                    });
                }
            }
        }
    }
    rows.reverse();
    rows
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
        .replace('\r', "")
}

/// Generates a structured, accurate walkthrough of how each supported algorithm constructs
/// work, executes candidate hashes, checks share targets vs blocks, and verifies pool ACKs.
pub fn mining_explanation_lines() -> Vec<String> {
    vec![
        "=== HOW OMNIHASH LIVE MINING WORKS (MEASURE -> MINE -> SUBMIT -> VERIFY -> ACCOUNT) ===".to_string(),
        "".to_string(),
        "[CORE DISTINCTION: POOL SHARE != BLOCK DISCOVERY]".to_string(),
        "  A pool assigns a SHARE difficulty orders of magnitude easier than the full network".to_string(),
        "  difficulty. Submitting an ACCEPTED share proves your hardware performed valid PoW work".to_string(),
        "  and earns proportional credit inside the pool (PPS/PPLNS). Only rarely, when a hash".to_string(),
        "  also satisfies the much lower network block target, does a block reward enter the coin".to_string(),
        "  protocol. Estimated earnings NEVER become spendable until confirmed on-chain in a wallet.".to_string(),
        "".to_string(),
        "[1. BITCOIN (SHA-256d) — OpenCL W16 GPU & SHA-NI x2 / AVX2 CPU]".to_string(),
        "  1) Pool Job       : Stratum V1 server sends `mining.set_difficulty` and `mining.notify`".to_string(),
        "  2) Job Data       : job_id, prevhash, coinb1, coinb2, merkle branches, version, nbits, ntime".to_string(),
        "  3) Header Build   : Worker increments extranonce2, double-SHA256 hashes coinbase, walks".to_string(),
        "                      merkle branches to build the 80-byte block header + Pass-1 midstate.".to_string(),
        "  4) Candidate Hash : GPU (`OpenCL W16`) / CPU (`SHA-NI x2`) computes SHA256(SHA256(header80)).".to_string(),
        "  5) Nonce Search   : Iterates 32-bit `nonce` (offset 76..80); increments extranonce2 on wrap.".to_string(),
        "  6) Target Compare : Compares 256-bit digest against big-endian pool share target (`target_be`).".to_string(),
        "  7) Share Submit   : Sends `mining.submit([worker, job_id, en2, ntime, nonce_be])` over TCP/TLS.".to_string(),
        "  8) Pool Ack       : Pool recomputes header & share hash, returning `result: true` (ACCEPTED).".to_string(),
        "  9) Accounting     : Credits share difficulty toward pool round; verified separately via RPC.".to_string(),
        "".to_string(),
        "[2. MONERO (RandomX v1) — tevador/RandomX C++20 JIT + Physical-Core Pinned CPU]".to_string(),
        "  1) Pool Job       : CryptoNote JSON-RPC 2.0 `login` / async `job` notifications.".to_string(),
        "  2) Job Data       : 76-byte+ `blob` template, `job_id`, compact LE `target`, `seed_hash`, height.".to_string(),
        "  3) Input Build    : RandomX initializes 2,080 MiB Fast Dataset (or 256 MiB Light Cache) keyed".to_string(),
        "                      by `seed_hash`; worker injects 32-bit LE `nonce` at blob bytes [39..43).".to_string(),
        "  4) VM Execution   : Physical-first pinned threads run Argon2 + Superscalar + x86_64 JIT RandomX.".to_string(),
        "  5) Nonce Search   : Each worker thread owns a disjoint non-overlapping 32-bit nonce slice.".to_string(),
        "  6) Target Compare : Checks top 64-bit little-endian limb of 32-byte digest < `target64`.".to_string(),
        "  7) Share Submit   : Calls JSON-RPC `submit` with `job_id`, LE `nonce` hex, and 32B `result` hex.".to_string(),
        "  8) Pool Ack       : Increments ACCEPTED / REJECTED / STALE strictly from server JSON response.".to_string(),
        "  9) Accounting     : Estimated XMR share remains distinct from watch-only wallet RPC `get_balance`.".to_string(),
        "".to_string(),
        "[3. LITECOIN (Scrypt-1024-1-1) & NON-MINED NETWORKS]".to_string(),
        "  - LTC Scrypt      : Uses Stratum V1 80-byte headers + RFC 7914 PBKDF2/Salsa20/8 ROMix (`diff1 = 2^16`).".to_string(),
        "  - Ethereum (ETH)  : Proof-of-Stake Beacon Chain only (The Merge Sept 2022 -> ZERO PoW mining).".to_string(),
        "  - ETC & ERG       : Blocked/Unsupported (ETC DAG > 4 GiB GTX 1650 Ti VRAM; ERG Autolykos2 absent).".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_mining_config_validation_refuses_secrets_and_unconfigured_defaults() {
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }
        let app_cfg = OmniConfig::default();

        // Must reject secret material (WIF / 64-hex / seed) in pool payout identity
        let bad_ep = PoolEndpointOverride {
            host_port: "127.0.0.1:3333".to_string(),
            user: "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ".to_string(),
            pass: "x".to_string(),
            use_tls: false,
        };
        assert!(validate_configured_target(
            CoinId::Btc,
            &bad_ep,
            &hw,
            1.0,
            0.0,
            MiningDeviceMode::CpuPlusGpu
        )
        .is_err());

        // Must never invent pools or mark ETH/ETC/ERG as mineable when unconfigured
        let opts = RunAllOptions {
            device_mode: MiningDeviceMode::NoMining,
            ..Default::default()
        };
        let (targets, workers) = discover_mining_targets(&hw, &app_cfg, &opts);
        assert!(targets.is_empty());
        assert_eq!(
            workers
                .iter()
                .find(|w| w.coin == CoinId::Eth)
                .unwrap()
                .status,
            WorkerEligibilityStatus::MonitoringOnlyPos
        );
        assert!(matches!(
            workers
                .iter()
                .find(|w| w.coin == CoinId::Etc)
                .unwrap()
                .status,
            WorkerEligibilityStatus::Unsupported(_)
        ));
        assert!(matches!(
            workers
                .iter()
                .find(|w| w.coin == CoinId::Erg)
                .unwrap()
                .status,
            WorkerEligibilityStatus::Unsupported(_)
        ));
        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_dry_run_live_mining_supervisor_end_to_end_and_persistence() {
        let _guard = randomx::test_heavy_alloc_guard();
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }
        let app_cfg = OmniConfig::default();
        let tmp_rep = std::env::temp_dir().join("omnihash_v051_unit_mining_rep");
        let _ = fs::remove_dir_all(&tmp_rep);

        let opts = RunAllOptions {
            dry_run: true,
            device_mode: MiningDeviceMode::CpuOnly,
            max_seconds: Some(3),
            max_ram_pct: Some(95.0),
            reports_dir: tmp_rep.clone(),
            ..Default::default()
        };
        let (targets, workers) = discover_mining_targets(&hw, &app_cfg, &opts);
        assert!(
            !targets.is_empty(),
            "Dry-run should provide isolated loopback simulator targets"
        );

        let mut sup = LiveMiningSupervisor::start(
            &hw,
            &app_cfg,
            &opts,
            targets,
            workers,
            LiveMiningLaunchCtx {
                benchmarks: (999_000_000.0, 5_555.0, 0.0),
                net_metrics: HashMap::new(),
                wallet_ov: WalletRpcOverview::default(),
                authorized: false,
            },
        )
        .expect("Failed starting dry-run supervisor");

        let deadline = Instant::now() + Duration::from_secs(8);
        while !sup.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(100));
        }
        sup.stop_gracefully();
        let snap = sup.get_snapshot();

        // Separate calibration benchmarks MUST stay untouched and distinct from live work
        assert!((snap.benchmark_btc_hs - 999_000_000.0).abs() < 1e-3);
        assert!((snap.benchmark_xmr_hs - 5_555.0).abs() < 1e-3);
        assert!(snap.is_simulated);
        assert!(!snap.authorized);

        let btc = snap.workers.iter().find(|w| w.coin == CoinId::Btc).unwrap();
        let ev_dbg: Vec<String> = snap
            .events
            .iter()
            .map(|e| format!("[{}] {}", e.tag, e.message))
            .collect();
        assert!(
            btc.hashes_computed > 0,
            "Expected real CPU BTC hashes computed during dry-run (worker={:?}, events={:?})",
            btc,
            ev_dbg
        );
        assert!(
            btc.shares_accepted >= 1,
            "Expected >=1 pool-verified share on BTC simulator"
        );
        assert_ne!(btc.current_job_id, "N/A");
        assert!(btc.confirmed_wallet_balance.is_none());

        assert!(
            snap.last_report_path
                .as_deref()
                .map(|p| Path::new(p).exists())
                .unwrap_or(false),
            "Expected session_<id>.json persisted"
        );
        assert!(tmp_rep.join("daily_summary.json").exists());
        assert!(!load_session_history(&tmp_rep).is_empty());

        let _ = fs::remove_dir_all(&tmp_rep);
        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_v052_acceptance_ltc_scrypt_stratum_failover_and_protocol() {
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }
        // Obtain a guaranteed-closed localhost port for primary endpoint failure test
        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let (live_port, srv_h) = spawn_continuous_stratum_sim_server(
            StratumAlgorithm::LitecoinScrypt,
            0.0002,
            Arc::clone(&stop_flag),
        )
        .expect("Failed spawning LTC Scrypt Stratum simulator");

        let state = Arc::new(Mutex::new(StratumLiveState::default()));
        let gpu_mtx = Arc::new(Mutex::new(()));
        let cfg = StratumLiveRunConfig {
            algo: StratumAlgorithm::LitecoinScrypt,
            host: "127.0.0.1".to_string(),
            port: dead_port,
            use_tls: false,
            user: "ltc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh.rig1".to_string(),
            pass: "x".to_string(),
            use_cpu: true,
            use_gpu: false,
            cpu_threads: 2,
            cpu_affinity_offset: 0,
            backup_pools: vec![("127.0.0.1".to_string(), live_port, false)],
            max_job_age_secs: 300,
            retry_base_ms: 100,
            retry_max_ms: 300,
            is_simulated: true,
            max_duration_secs: 4,
            max_gpu_temp_c: 85.0,
            network_diff_hint: 30_000_000.0,
            block_reward_hint: 6.25,
            stop_flag: Arc::clone(&stop_flag),
            state: Arc::clone(&state),
            gpu_mutex: gpu_mtx,
        };

        let stats = run_stratum_live_miner(&cfg).expect("LTC Scrypt Stratum session failed");
        stop_flag.store(true, Ordering::Release);
        let _ = srv_h.join();

        let st = state.lock().unwrap().clone();
        assert!(
            st.failover_count >= 1,
            "Expected primary->backup failover rotation (events={:?})",
            st.events
        );
        assert!(stats.reconnects >= 1);
        assert!(
            stats.shares_accepted >= 1,
            "Expected >=1 verified LTC Scrypt Stratum accepted share (st={:?})",
            st
        );
        assert_eq!(stats.shares_rejected, 0);
        assert!(st.hashes_computed > 0);
        assert!(st.avg_hashrate_hs > 0.0);

        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_v052_acceptance_xmr_cryptonote_rejected_zero_earnings_and_dedup() {
        let _guard = randomx::test_heavy_alloc_guard();
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (port, srv_h) = spawn_continuous_monero_sim_server(Arc::clone(&stop_flag))
            .expect("Failed spawning Monero simulator");

        let rx_cfg = randomx::config::RandomXConfig {
            threads: 2,
            mem_mode: randomx::config::RandomXMemoryMode::Light,
            batch_nonces: 16,
            max_ram_used_pct: 99.0,
            ..Default::default()
        };
        let state = Arc::new(Mutex::new(MoneroLiveState::default()));
        let ctrl = MoneroSessionControl {
            stop_flag: Arc::clone(&stop_flag),
            state: Arc::clone(&state),
            quiet_console: true,
            max_cpu_temp_c: 95.0,
            cpu_affinity_offset: 0,
            backup_pools: Vec::new(),
            max_job_age_secs: 300,
            retry_base_ms: 100,
            retry_max_ms: 300,
        };
        let net_diff = 750_000_000_000.0;
        let sim_xmr = wallet::build_valid_monero_test_address(18);
        let sess_cfg = MoneroPoolSessionConfig {
            host: "127.0.0.1",
            port,
            use_tls: false,
            login: &sim_xmr,
            pass: "x",
            env: wallet::NetworkEnv::Mainnet,
            is_local_test: true,
            max_accepted_shares: 2,
            max_duration_secs: 15,
            inject_invalid_share: true,
            network_diff_hint: net_diff,
            ledger_path: None,
        };

        let stats = run_monero_pool_session_with_control(&hw, &rx_cfg, &sess_cfg, Some(ctrl))
            .expect("Monero CryptoNote session failed");
        stop_flag.store(true, Ordering::Release);
        let _ = srv_h.join();

        assert!(
            stats.shares_accepted >= 1,
            "Expected >=1 accepted XMR share"
        );
        assert!(
            stats.shares_rejected >= 1,
            "Expected >=1 rejected invalid share"
        );
        // Estimate MUST match accepted count ONLY (rejected share adds 0.0000000000)
        let per_share = (128.0 / net_diff) * 0.6;
        let expected_est = (stats.shares_accepted as f64) * per_share;
        assert!(
            (stats.estimated_xmr_reward - expected_est).abs() < 1e-12,
            "Rejected share must never credit XMR earnings (got={}, expected={})",
            stats.estimated_xmr_reward,
            expected_est
        );

        let st = state.lock().unwrap().clone();
        assert!(st.hashes_computed > 0);
        assert!(st.avg_hashrate_hs > 0.0);

        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_v052_acceptance_memory_budget_guard_and_readonly_btc_rpc_reconciliation() {
        use std::io::{Read, Write};
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }

        // 1. Mock local read-only Bitcoin Core RPC server returning balance + verified TXIDs
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_port = listener.local_addr().unwrap().port();
        let rpc_srv = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("getwalletinfo") {
                        "{\"result\":{\"balance\":0.04250000,\"unconfirmed_balance\":0.00150000,\"txcount\":2},\"error\":null}"
                    } else if req.contains("listtransactions") {
                        "{\"result\":[{\"txid\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"amount\":0.025,\"confirmations\":12},{\"txid\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"amount\":0.0175,\"confirmations\":6}],\"error\":null}"
                    } else {
                        "{\"result\":{\"blocks\":977566},\"error\":null}"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let url = format!("http://127.0.0.1:{}/", rpc_port);
        // Spend RPC permanently blocked
        assert!(wallet::call_readonly_json_rpc(&url, None, None, "sendtoaddress", "[]").is_err());

        let info_j = wallet::call_readonly_json_rpc(&url, None, None, "getwalletinfo", "[]")
            .expect("getwalletinfo should pass readonly RPC allowlist");
        let w_jv = parse_json(&info_j).unwrap();
        let bal = w_jv
            .get("result")
            .and_then(|r| r.get("balance"))
            .and_then(|v| v.as_f64())
            .unwrap();
        let unconf = w_jv
            .get("result")
            .and_then(|r| r.get("unconfirmed_balance"))
            .and_then(|v| v.as_f64())
            .unwrap();
        let txc = w_jv
            .get("result")
            .and_then(|r| r.get("txcount"))
            .and_then(|v| v.as_u64())
            .unwrap() as usize;
        assert!((bal - 0.0425).abs() < 1e-8);
        assert_eq!(txc, 2);

        let tx_j = wallet::call_readonly_json_rpc(&url, None, None, "listtransactions", "[]")
            .expect("listtransactions should pass");
        let _ = wallet::call_readonly_json_rpc(&url, None, None, "getblockchaininfo", "[]");
        let _ = rpc_srv.join();

        let tx_jv = parse_json(&tx_j).unwrap();
        let mut parsed_txs = Vec::new();
        if let Some(JsonValue::Array(items)) = tx_jv.get("result") {
            for it in items {
                let id = it.get("txid").and_then(|x| x.as_str()).unwrap();
                let confs = it.get("confirmations").and_then(|x| x.as_u64()).unwrap();
                parsed_txs.push(format!("{}.. ({} confs)", &id[..10], confs));
            }
        }
        assert_eq!(parsed_txs.len(), 2);

        let mut wov = WalletRpcOverview::default();
        wov.btc_profiles
            .push(crate::adapters::node_rpc::WalletProfileView {
                network: "btc".to_string(),
                env: "mainnet".to_string(),
                redacted_addr: "bc1q****lh".to_string(),
                address_type: "bech32".to_string(),
                pool_host: "127.0.0.1:3333".to_string(),
                rpc_url: url,
                rpc_status: "READONLY_CONNECTED".to_string(),
                sync_height: Some(977566),
                verified_balance: Some(format!("{:.8} BTC", bal)),
                unconfirmed_balance: Some(format!("{:.8} BTC", unconf)),
                verified_tx_count: txc,
                verified_txs: parsed_txs,
            });
        let mut workers = vec![WorkerLiveTelemetry::empty(CoinId::Btc)];
        sync_wallet_confirmations(&mut workers, &wov);
        assert_eq!(
            workers[0].confirmed_wallet_balance.as_deref(),
            Some("0.04250000 BTC")
        );
        assert_eq!(
            workers[0].unconfirmed_wallet_balance.as_deref(),
            Some("0.00150000 BTC")
        );
        assert_eq!(workers[0].confirmed_tx_count, 2);
        assert_eq!(workers[0].verified_txs.len(), 2);

        // 2. Verify Memory Budget Guard automatically refuses unsafe worker startup when host RAM > ceiling
        let mut det = ffi::OmniHashDetailedTelemetry::default();
        unsafe {
            ffi::omnihash_get_detailed_telemetry(&mut det, ffi::OMNIHASH_TELEMETRY_ABI_VERSION);
        }
        let app_cfg = OmniConfig::default();
        let strict_opts = RunAllOptions {
            dry_run: true,
            device_mode: MiningDeviceMode::CpuOnly,
            max_ram_pct: Some((det.ram_used_pct - 5.0).max(5.0)),
            ..Default::default()
        };
        let (targets, dw) = discover_mining_targets(&hw, &app_cfg, &strict_opts);
        let guard_res = LiveMiningSupervisor::start(
            &hw,
            &app_cfg,
            &strict_opts,
            targets,
            dw,
            LiveMiningLaunchCtx {
                benchmarks: (0.0, 0.0, 0.0),
                net_metrics: HashMap::new(),
                wallet_ov: WalletRpcOverview::default(),
                authorized: false,
            },
        );
        assert!(
            guard_res
                .as_ref()
                .err()
                .map(|e| e.contains("MEMORY BUDGET GUARD"))
                .unwrap_or(false),
            "Expected MEMORY BUDGET GUARD refusal when host RAM {:.1}% exceeds strict ceiling",
            det.ram_used_pct
        );

        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_v053_single_instance_lock_prevents_duplicates_and_reclaims_stale() {
        let dir = std::env::temp_dir().join("omnihash_v053_lock_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lock_path = dir.join(RUNALL_LOCK_FILE);

        // 1. Acquire active lock (PID = current live process)
        let guard = MiningInstanceLockGuard::acquire(&lock_path)
            .expect("Expected clean acquisition of free lockfile");
        assert!(lock_path.exists());

        // 2. Duplicate acquisition while live PID holds lock MUST fail
        let dup = MiningInstanceLockGuard::acquire(&lock_path);
        assert!(
            dup.as_ref()
                .err()
                .map(|e| e.contains("SINGLE-INSTANCE GUARD"))
                .unwrap_or(false),
            "Expected duplicate lock rejection"
        );
        drop(guard);
        assert!(!lock_path.exists(), "Drop must release lockfile");

        // 3. Stale lock containing an unused dead PID (e.g., 99999999) MUST be reclaimed cleanly
        fs::write(&lock_path, "pid=99999999\nstarted_unix=1\n").unwrap();
        let reclaimed = MiningInstanceLockGuard::acquire(&lock_path)
            .expect("Expected stale lockfile from dead PID to be reclaimed");
        assert!(reclaimed.path().exists());
        drop(reclaimed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_v053_unified_wallet_and_pool_config_security() {
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }
        let dir = std::env::temp_dir().join("omnihash_v053_cfg_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let wallet_path = dir.join("wallets.toml");
        let pool_path = dir.join("pools.toml");

        fs::write(
            &wallet_path,
            concat!(
                "[btc]\n",
                "address = \"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\"\n",
                "worker = \"rig_alpha\"\n",
                "payout_threshold = 0.002\n\n",
                "[ltc]\n",
                "address = \"ltc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh\"\n",
                "worker = \"rig_alpha\"\n",
                "payout_threshold = 0.05\n",
            ),
        )
        .unwrap();

        // Spawn local TCP listener so preflight TCP check succeeds genuinely
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let backup_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bport = backup_listener.local_addr().unwrap().port();

        fs::write(
            &pool_path,
            format!(
                concat!(
                    "[btc]\n",
                    "pool = \"127.0.0.1:{}\"\n",
                    "backup_pool = \"127.0.0.1:{}\"\n",
                    "pass = \"x\"\n",
                    "tls = false\n",
                    "threads = 2\n",
                    "fee_pct = 0.75\n\n",
                    "[ltc]\n",
                    "pool = \"127.0.0.1:{}\"\n",
                    "fee_pct = 1.5\n",
                ),
                port, bport, port
            ),
        )
        .unwrap();

        let app_cfg = OmniConfig::default();
        let opts = RunAllOptions {
            wallet_config_path: Some(wallet_path.clone()),
            pool_config_path: Some(pool_path.clone()),
            gpu_mode_override: Some(false),
            ..Default::default()
        };
        validate_explicit_config_files(&opts).expect("Valid unified configs should validate");
        let (targets, _workers) = discover_mining_targets(&hw, &app_cfg, &opts);
        let btc_t = targets
            .iter()
            .find(|t| t.coin == CoinId::Btc)
            .expect("Expected BTC target resolved from unified wallet+pool config");
        assert_eq!(btc_t.cpu_threads, 2);
        assert!(!btc_t.use_gpu, "--gpu off must disable GPU cleanly");
        assert_eq!(btc_t.backup_pools.len(), 1);
        assert!((btc_t.pool_fee_pct - 0.75).abs() < 1e-6);
        assert!((btc_t.min_payout_hint - 0.002).abs() < 1e-6);

        // Secret material in either wallet or pool config MUST be refused
        let bad_pool = dir.join("bad_pools.toml");
        fs::write(
            &bad_pool,
            "[btc]\nprivate_key = \"5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ\"\n",
        )
        .unwrap();
        let bad_opts = RunAllOptions {
            pool_config_path: Some(bad_pool),
            ..Default::default()
        };
        assert!(validate_explicit_config_files(&bad_opts).is_err());

        drop(listener);
        drop(backup_listener);
        let _ = fs::remove_dir_all(&dir);
        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_v053_autonomous_worker_restart_without_disturbing_healthy() {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let tracker = WorkerRestartTracker::default();
        let ev_q: Arc<Mutex<Vec<(u64, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let attempts = Arc::new(AtomicUsize::new(0));
        let healthy_ticks = Arc::new(AtomicUsize::new(0));

        // Healthy sibling worker runs independently throughout
        let sf_h = Arc::clone(&stop_flag);
        let ht_h = Arc::clone(&healthy_ticks);
        let healthy_handle = thread::spawn(move || {
            while !sf_h.load(Ordering::Acquire) {
                ht_h.fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(25));
            }
        });

        let sf_w = Arc::clone(&stop_flag);
        let att_w = Arc::clone(&attempts);
        let tr_w = tracker.clone();
        let eq_w = Arc::clone(&ev_q);
        let worker_handle = thread::spawn(move || {
            supervise_loop("BTC", &sf_w, 6, &tr_w, &eq_w, |_rem| {
                let n = att_w.fetch_add(1, Ordering::AcqRel) + 1;
                if n == 1 {
                    return Err("simulated transient socket drop".to_string());
                }
                if n == 2 {
                    panic!("simulated unexpected panic");
                }
                // 3rd attempt recovers and sustains until stopped
                while !sf_w.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(25));
                }
                Ok(())
            });
        });

        let deadline = Instant::now() + Duration::from_secs(7);
        while attempts.load(Ordering::Acquire) < 3 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(attempts.load(Ordering::Acquire), 3);
        assert_eq!(tracker.count(), 2);
        assert!(
            healthy_ticks.load(Ordering::Acquire) >= 40,
            "Healthy sibling worker must continue undisturbed during restarts"
        );
        stop_flag.store(true, Ordering::Release);
        let _ = worker_handle.join();
        let _ = healthy_handle.join();
        let evs = ev_q.lock().unwrap();
        assert!(evs.iter().any(|(_, tag, _)| tag == "SUPERVISOR"));
    }

    #[test]
    fn test_v053_periodic_wallet_rpc_interruption_and_reconciliation() {
        let _guard = randomx::test_heavy_alloc_guard();
        use std::io::{Read as _, Write as _};
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }
        let dir = std::env::temp_dir().join("omnihash_v053_wallet_reconcile");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rep_dir = dir.join("reports");
        fs::create_dir_all(&rep_dir).unwrap();

        // Loopback HTTP JSON-RPC server: fails initial calls (RPC outage), then serves live confirmed balance & TXs
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let rpc_stop = Arc::new(AtomicBool::new(false));
        let rpc_online = Arc::new(AtomicBool::new(false));
        let rpc_s = Arc::clone(&rpc_stop);
        let rpc_on = Arc::clone(&rpc_online);
        let rpc_h = thread::spawn(move || {
            while !rpc_s.load(Ordering::Acquire) {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if !rpc_on.load(Ordering::Acquire) {
                        let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    } else {
                        let json_body = if req.contains("getblockchaininfo") {
                            r#"{"result":{"blocks":980123},"error":null}"#
                        } else if req.contains("getwalletinfo") {
                            r#"{"result":{"balance":0.12500000,"unconfirmed_balance":0.00250000,"txcount":3},"error":null}"#
                        } else if req.contains("listtransactions") {
                            r#"{"result":[{"txid":"deadbeef11223344556677889900aabbccddeeff","amount":0.12500000,"confirmations":6}],"error":null}"#
                        } else {
                            r#"{"result":null,"error":"unsupported"}"#
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            json_body.len(),
                            json_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                } else {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        });

        let wallet_path = dir.join("wallets.toml");
        fs::write(
            &wallet_path,
            format!(
                concat!(
                    "[btc]\n",
                    "address = \"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\"\n",
                    "rpc_url = \"http://127.0.0.1:{}\"\n"
                ),
                rpc_port
            ),
        )
        .unwrap();

        let app_cfg = OmniConfig::default();
        let opts = RunAllOptions {
            dry_run: true,
            device_mode: MiningDeviceMode::CpuOnly,
            cpu_threads_override: Some(1),
            max_seconds: Some(6),
            max_ram_pct: Some(95.0),
            monitor_interval_secs: 1,
            wallet_config_path: Some(wallet_path.clone()),
            reports_dir: rep_dir.clone(),
            ..Default::default()
        };
        let (mut targets, workers) = discover_mining_targets(&hw, &app_cfg, &opts);
        targets.retain(|t| t.coin == CoinId::Btc);
        let init_ov = collect_wallet_rpc_overview_with_config(false, Some(&wallet_path));
        assert!(
            init_ov.btc_profiles[0].verified_balance.is_none(),
            "Initial poll while RPC returns 503 must have no verified balance"
        );

        let mut sup = LiveMiningSupervisor::start(
            &hw,
            &app_cfg,
            &opts,
            targets,
            workers,
            LiveMiningLaunchCtx {
                benchmarks: (0.0, 0.0, 0.0),
                net_metrics: HashMap::new(),
                wallet_ov: init_ov,
                authorized: false,
            },
        )
        .expect("Supervisor should start cleanly even when wallet RPC is temporarily offline");

        thread::sleep(Duration::from_millis(1200));
        // Bring wallet RPC online mid-mining!
        rpc_online.store(true, Ordering::Release);

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut reconciled = false;
        while Instant::now() < deadline && !sup.is_finished() {
            let snap = sup.get_snapshot();
            if let Some(btc) = snap.workers.iter().find(|w| w.coin == CoinId::Btc) {
                if btc.confirmed_wallet_balance.as_deref() == Some("0.12500000 BTC")
                    && btc.confirmed_tx_count == 3
                {
                    reconciled = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(150));
        }
        sup.stop_gracefully();
        rpc_stop.store(true, Ordering::Release);
        let _ = rpc_h.join();

        assert!(
            reconciled,
            "Expected periodic monitor loop to recover and reconcile confirmed wallet balance & TXs live after RPC came back"
        );
        let _ = fs::remove_dir_all(&dir);
        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_v053_sustained_multi_coin_stability_and_clean_stop() {
        let _guard = randomx::test_heavy_alloc_guard();
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }
        let dir = std::env::temp_dir().join("omnihash_v053_sustained_12s");
        let _ = fs::remove_dir_all(&dir);
        let rep_dir = dir.join("reports");
        fs::create_dir_all(&rep_dir).unwrap();

        let app_cfg = OmniConfig::default();
        let opts = RunAllOptions {
            dry_run: true,
            continuous: true,
            device_mode: MiningDeviceMode::CpuOnly,
            cpu_threads_override: Some(1),
            gpu_mode_override: Some(false),
            max_seconds: Some(12),
            max_ram_pct: Some(95.0),
            monitor_interval_secs: 4,
            reports_dir: rep_dir.clone(),
            ..Default::default()
        };
        let (targets, workers) = discover_mining_targets(&hw, &app_cfg, &opts);
        assert!(targets.iter().all(|t| !t.use_gpu));

        let t0 = Instant::now();
        let mut sup = LiveMiningSupervisor::start(
            &hw,
            &app_cfg,
            &opts,
            targets,
            workers,
            LiveMiningLaunchCtx {
                benchmarks: (0.0, 0.0, 0.0),
                net_metrics: HashMap::new(),
                wallet_ov: WalletRpcOverview::default(),
                authorized: false,
            },
        )
        .expect("Sustained 12s supervisor must start");

        let deadline = Instant::now() + Duration::from_secs(18);
        while !sup.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(200));
        }
        sup.stop_gracefully();
        let elapsed_s = t0.elapsed().as_secs_f64();
        let snap = sup.get_snapshot();

        assert!(
            elapsed_s >= 11.0,
            "Sustained stability run finished too early: {:.2}s",
            elapsed_s
        );
        assert!(snap.runtime_secs >= 11);
        assert_eq!(snap.binary_sha256.len(), 64);
        assert!(!snap.active_session_running);
        for coin in [CoinId::Btc, CoinId::Xmr, CoinId::Ltc] {
            let w = snap.workers.iter().find(|w| w.coin == coin).unwrap();
            assert!(
                w.hashes_computed > 0,
                "Expected non-zero hashes during 12s stability run for {:?}",
                coin
            );
        }
        assert!(rep_dir.join("daily_summary.json").exists());
        let json_path = snap.last_report_path.as_deref().unwrap();
        let report_body = fs::read_to_string(json_path).unwrap();
        assert!(report_body.contains("\"binary_sha256\""));
        assert!(report_body.contains("\"restarts_total\""));

        let _ = fs::remove_dir_all(&dir);
        unsafe {
            ffi::omnihash_cleanup();
        }
    }
}
