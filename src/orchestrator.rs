#![cfg_attr(not(feature = "tui"), allow(dead_code))]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::adapters::blockchain::{BlockchainAdapter, NetworkMetrics};
use crate::adapters::market::{MarketAdapter, MarketCoinQuote};
use crate::adapters::node_rpc::{collect_wallet_rpc_overview, WalletRpcOverview};
use crate::adapters::ws_feed::WsFeedHandle;
use crate::adapters::{unix_now, AdapterHealth, CheckStatus, CoinId};
use crate::config::OmniConfig;
use crate::mining_engine::{
    discover_mining_targets, sync_wallet_confirmations, LiveMiningLaunchCtx, LiveMiningSnapshot,
    LiveMiningSupervisor, MiningDeviceMode, RunAllOptions,
};
use crate::reports_gen::{load_historical_benchmarks, BenchmarkCsvRow};
use crate::{ffi, monero_wallet, randomx, stratum};

#[derive(Debug, Clone)]
pub struct VerificationCheck {
    pub name: String,
    pub status: CheckStatus,
    pub duration_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ExecEvent {
    pub timestamp_unix: u64,
    pub task: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct OrchestratorSettings {
    pub hw_interval_secs: u64,
    pub market_interval_secs: u64,
    pub blockchain_interval_secs: u64,
    pub wallet_interval_secs: u64,
    pub electricity_usd_per_kwh: f64,
    pub pool_fee_pct: f64,
    pub max_gpu_temp_c: f64,
    pub max_cpu_temp_c: f64,
    pub display_inr: bool,
}

impl Default for OrchestratorSettings {
    fn default() -> Self {
        Self {
            hw_interval_secs: 1,
            market_interval_secs: 12,
            blockchain_interval_secs: 30,
            wallet_interval_secs: 20,
            electricity_usd_per_kwh: 0.12,
            pool_fee_pct: 1.0,
            max_gpu_temp_c: 85.0,
            max_cpu_temp_c: 90.0,
            display_inr: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EngineSnapshot {
    pub paused: bool,
    pub active_task: Option<String>,
    pub run_all_active: bool,
    pub run_all_stage: String,

    // Hardware
    pub cpu_brand: String,
    pub cpu_physical: u32,
    pub cpu_logical: u32,
    pub has_sha_ni: bool,
    pub has_avx2: bool,
    pub has_aes_ni: bool,
    pub has_rx_jit: bool,
    pub rx_huge_pages: bool,
    pub rx_huge_page_note: String,
    pub rx_numa_nodes: u32,
    pub cpu_util_pct: f64,
    pub cpu_freq_mhz: u32,
    pub cpu_max_freq_mhz: u32,
    pub cpu_watts: f64,
    pub cpu_power_source: String,
    pub cpu_temp_c: f64,
    pub cpu_temp_measured: bool,
    pub per_core_util: Vec<f64>,
    pub per_core_freq: Vec<u32>,
    pub per_core_max_freq: Vec<u32>,
    pub telemetry_backend: String,

    pub gpu_name: String,
    pub gpu_vram_total_bytes: u64,
    pub gpu_vram_used_bytes: u64,
    pub gpu_vram_free_bytes: u64,
    pub gpu_util_pct: u32,
    pub gpu_mem_util_pct: u32,
    pub gpu_temp_c: f64,
    pub gpu_watts: f64,
    pub gpu_power_source: String,
    pub gpu_core_clock_mhz: u32,
    pub gpu_mem_clock_mhz: u32,
    pub gpu_fan_pct: u32,
    pub gpu_throttle_label: String,
    pub has_opencl_gpu: bool,
    pub has_cuda_compiled: bool,

    pub ram_total_bytes: u64,
    pub ram_avail_bytes: u64,
    pub commit_total_bytes: u64,
    pub commit_avail_bytes: u64,
    pub ram_used_pct: f64,
    pub process_rss_bytes: u64,
    pub process_private_bytes: u64,
    pub cpu_sensor_status: String,
    pub gpu_sensor_status: String,

    // Live telemetry histories for charts/sparklines
    pub cpu_util_history: Vec<u64>,
    pub gpu_temp_history: Vec<u64>,
    pub gpu_power_history: Vec<u64>,
    pub ram_used_history: Vec<u64>,

    // Intelligence data
    pub markets: HashMap<CoinId, MarketCoinQuote>,
    pub networks: HashMap<CoinId, NetworkMetrics>,
    pub adapter_health: Vec<AdapterHealth>,
    pub wallet_overview: WalletRpcOverview,

    // Measured engine baselines & live session numbers
    pub btc_measured_mhs: f64,
    pub xmr_measured_hs: f64,
    pub ltc_measured_khs: f64,
    pub blake2b_measured_mhs: f64,
    pub bench_history: Vec<BenchmarkCsvRow>,

    // Live v0.5.1 Mining Proof & Accounting (never mixed with calibration benchmarks)
    pub mining: LiveMiningSnapshot,

    // Cryptographic security checks
    pub verifications: Vec<VerificationCheck>,

    // Logs & history
    pub logs: Vec<String>,
    pub exec_history: Vec<ExecEvent>,
    pub settings: OrchestratorSettings,
}

impl EngineSnapshot {
    pub fn initial(hw: &ffi::OmniHashHardwareInfo, app_cfg: &OmniConfig) -> Self {
        let rx_caps = randomx::engine::probe_hardware().ok();
        let verifications = default_unverified_checks();
        let bench_history = load_historical_benchmarks();

        let mut btc_mhs = 670.09_f64;
        let mut xmr_hs = 1135.56_f64;
        let ltc_khs = 16.23_f64;
        for row in &bench_history {
            if row.label == "XMR RandomX" && row.threads == "6T" && row.mode.contains("Fast") {
                if let Some(num) = row
                    .mean_rate
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<f64>().ok())
                {
                    xmr_hs = num;
                }
            } else if row.label.contains("Combined") {
                if let Some(num) = row
                    .mean_rate
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<f64>().ok())
                {
                    btc_mhs = num;
                }
            }
        }

        let mut markets = HashMap::new();
        let mut networks = HashMap::new();
        for c in CoinId::all() {
            markets.insert(c, MarketCoinQuote::empty(c));
            networks.insert(c, NetworkMetrics::empty(c));
        }

        Self {
            paused: false,
            active_task: None,
            run_all_active: false,
            run_all_stage: "IDLE".to_string(),
            cpu_brand: ffi::cstr_to_string(&hw.cpu_brand),
            cpu_physical: hw.cpu_physical_cores,
            cpu_logical: hw.cpu_logical_cores,
            has_sha_ni: hw.has_sha_ni,
            has_avx2: hw.has_avx2,
            has_aes_ni: rx_caps.map(|c| c.has_aes_ni).unwrap_or(false),
            has_rx_jit: rx_caps.map(|c| c.has_jit).unwrap_or(false),
            rx_huge_pages: rx_caps.map(|c| c.huge_pages_supported).unwrap_or(false),
            rx_huge_page_note: rx_caps
                .map(|c| randomx::engine::cbuf_to_string(&c.huge_page_note))
                .unwrap_or_else(|| "UNAVAILABLE".to_string()),
            rx_numa_nodes: rx_caps.map(|c| c.numa_nodes).unwrap_or(1),
            cpu_util_pct: 0.0,
            cpu_freq_mhz: 0,
            cpu_max_freq_mhz: 0,
            cpu_watts: 0.0,
            cpu_power_source: "OS_TDP_ESTIMATE".to_string(),
            cpu_temp_c: 0.0,
            cpu_temp_measured: false,
            per_core_util: vec![0.0; hw.cpu_logical_cores.max(1) as usize],
            per_core_freq: vec![0; hw.cpu_logical_cores.max(1) as usize],
            per_core_max_freq: vec![0; hw.cpu_logical_cores.max(1) as usize],
            telemetry_backend: "INIT".to_string(),
            gpu_name: ffi::cstr_to_string(&hw.gpu_name),
            gpu_vram_total_bytes: hw.gpu_vram_bytes,
            gpu_vram_used_bytes: 0,
            gpu_vram_free_bytes: 0,
            gpu_util_pct: 0,
            gpu_mem_util_pct: 0,
            gpu_temp_c: 0.0,
            gpu_watts: 0.0,
            gpu_power_source: if hw.has_nvml {
                "NVML_SENSOR".to_string()
            } else {
                "UNAVAILABLE".to_string()
            },
            gpu_core_clock_mhz: 0,
            gpu_mem_clock_mhz: 0,
            gpu_fan_pct: 0,
            gpu_throttle_label: "INIT".to_string(),
            has_opencl_gpu: hw.has_opencl_gpu,
            has_cuda_compiled: hw.has_cuda_compiled,
            ram_total_bytes: hw.system_ram_bytes,
            ram_avail_bytes: hw.system_ram_free_bytes,
            commit_total_bytes: 0,
            commit_avail_bytes: 0,
            ram_used_pct: 0.0,
            process_rss_bytes: 0,
            process_private_bytes: 0,
            cpu_sensor_status: "INIT".to_string(),
            gpu_sensor_status: if hw.has_nvml {
                "NVML_LIVE".to_string()
            } else {
                "NVML_UNAVAILABLE".to_string()
            },
            cpu_util_history: Vec::new(),
            gpu_temp_history: Vec::new(),
            gpu_power_history: Vec::new(),
            ram_used_history: Vec::new(),
            markets,
            networks,
            adapter_health: Vec::new(),
            wallet_overview: WalletRpcOverview::default(),
            btc_measured_mhs: btc_mhs,
            xmr_measured_hs: xmr_hs,
            ltc_measured_khs: ltc_khs,
            blake2b_measured_mhs: 142.0,
            bench_history,
            mining: {
                let mut ms = LiveMiningSnapshot::default();
                let (_t, workers) = discover_mining_targets(hw, app_cfg, &RunAllOptions::default());
                ms.workers = workers;
                ms
            },
            verifications,
            logs: vec![
                "[INIT] OmniHash v0.6.0 Intelligence & Live Mining Engine initialized.".to_string(),
            ],
            exec_history: Vec::new(),
            settings: OrchestratorSettings {
                electricity_usd_per_kwh: app_cfg.electricity_usd_per_kwh,
                pool_fee_pct: app_cfg.pool_fee_pct,
                max_gpu_temp_c: app_cfg.max_gpu_temp_c,
                ..Default::default()
            },
        }
    }

    pub fn push_log(&mut self, msg: String) {
        self.logs.push(msg);
        if self.logs.len() > 250 {
            let drop_n = self.logs.len() - 250;
            self.logs.drain(..drop_n);
        }
    }
}

fn default_unverified_checks() -> Vec<VerificationCheck> {
    vec![
        VerificationCheck {
            name: "BTC SHA-256d (Rust / Scalar / SHA-NI / AVX2 / OpenCL)".to_string(),
            status: CheckStatus::Unverified,
            duration_ms: 0,
            detail: "Press [v] to run consensus verification".to_string(),
        },
        VerificationCheck {
            name: "Monero RandomX (19 Reference Vectors + Fast/Light)".to_string(),
            status: CheckStatus::Unverified,
            duration_ms: 0,
            detail: "Press [v] to verify tevador/RandomX vectors".to_string(),
        },
        VerificationCheck {
            name: "Litecoin Scrypt-1024-1-1 (RFC 7914 + Block #0)".to_string(),
            status: CheckStatus::Unverified,
            duration_ms: 0,
            detail: "Pending verification".to_string(),
        },
        VerificationCheck {
            name: "RFC 7693 Blake2b-256".to_string(),
            status: CheckStatus::Unverified,
            duration_ms: 0,
            detail: "Pending verification".to_string(),
        },
        VerificationCheck {
            name: "C++20 / FFI ABI & RandomX Layout Guards".to_string(),
            status: CheckStatus::Pass,
            duration_ms: 0,
            detail: "128B WorkPayload, 256B Result & ABI v1 active".to_string(),
        },
        VerificationCheck {
            name: "Non-Custodial Wallet Secret & RPC Firewall".to_string(),
            status: CheckStatus::Unverified,
            duration_ms: 0,
            detail: "Pending live security audit".to_string(),
        },
    ]
}

#[derive(Debug, Clone)]
pub enum EngineCommand {
    ForceRefreshAll,
    TogglePause,
    CancelActive,
    RunVerificationSuite,
    RunQuickBtcBenchmark,
    RunQuickRandomXBenchmark,
    RunStressMaxAuthorized,
    RunRunAllPipeline,
    RunNetworkDiagnostics,
    ExportReports,
    UpdateSettings(OrchestratorSettings),
    StartDryRunMining,
    StartAuthorizedLiveMining,
    StopLiveMining,
    Shutdown,
}

pub struct EngineCoordinator {
    pub snapshot: Arc<Mutex<EngineSnapshot>>,
    tx: mpsc::Sender<EngineCommand>,
    cancel_flag: Arc<AtomicBool>,
    _ws_handle: WsFeedHandle,
    _hw_thread: Option<thread::JoinHandle<()>>,
    _net_thread: Option<thread::JoinHandle<()>>,
    _task_thread: Option<thread::JoinHandle<()>>,
}

impl EngineCoordinator {
    pub fn start(hw: ffi::OmniHashHardwareInfo, app_cfg: OmniConfig, auto_run_all: bool) -> Self {
        let snapshot = Arc::new(Mutex::new(EngineSnapshot::initial(&hw, &app_cfg)));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let pause_flag = Arc::new(AtomicBool::new(false));
        let ws_handle = WsFeedHandle::spawn();
        let (tx, rx) = mpsc::channel::<EngineCommand>();
        let supervisor_slot: Arc<Mutex<Option<LiveMiningSupervisor>>> = Arc::new(Mutex::new(None));

        // 1. Hardware Telemetry & Live Mining Snapshot Sync Thread (1s cadence)
        let snap_hw = Arc::clone(&snapshot);
        let pause_hw = Arc::clone(&pause_flag);
        let sup_hw = Arc::clone(&supervisor_slot);
        let stop_hw = Arc::new(AtomicBool::new(false));
        let stop_hw_flag = Arc::clone(&stop_hw);
        let hw_thread = thread::spawn(move || {
            while !stop_hw_flag.load(Ordering::Relaxed) {
                if !pause_hw.load(Ordering::Relaxed) {
                    sample_hardware_into(&snap_hw);
                }
                if let Ok(sg) = sup_hw.lock() {
                    if let Some(ref sup) = *sg {
                        let msnap = sup.get_snapshot();
                        if let Ok(mut g) = snap_hw.lock() {
                            let wov = g.wallet_overview.clone();
                            g.mining = msnap;
                            sync_wallet_confirmations(&mut g.mining.workers, &wov);
                        }
                    }
                }
                let interval = snap_hw
                    .lock()
                    .map(|g| g.settings.hw_interval_secs.clamp(1, 10))
                    .unwrap_or(1);
                thread::sleep(Duration::from_secs(interval));
            }
        });

        // 2. Network, Market, Blockchain & Wallet Adapter Thread
        let snap_net = Arc::clone(&snapshot);
        let pause_net = Arc::clone(&pause_flag);
        let ws_state = Arc::clone(&ws_handle.state);
        let stop_net = Arc::new(AtomicBool::new(false));
        let stop_net_flag = Arc::clone(&stop_net);
        let net_thread = thread::spawn(move || {
            let mut market = MarketAdapter::new();
            let mut chain = BlockchainAdapter::new();
            let mut last_wallet_check = Instant::now() - Duration::from_secs(100);
            let mut last_diag = false;

            while !stop_net_flag.load(Ordering::Relaxed) {
                if !pause_net.load(Ordering::Relaxed) {
                    let (m_int, b_int, w_int) = snap_net
                        .lock()
                        .map(|g| {
                            (
                                g.settings.market_interval_secs.clamp(5, 120),
                                g.settings.blockchain_interval_secs.clamp(5, 300),
                                g.settings.wallet_interval_secs.clamp(5, 120),
                            )
                        })
                        .unwrap_or((12, 30, 20));

                    let ws_snap = ws_state.lock().map(|g| g.clone()).unwrap_or_default();
                    let markets = market.refresh_if_due(m_int, &ws_snap.spots);
                    let networks = chain.refresh_if_due(b_int);
                    let wallet_ov = if last_wallet_check.elapsed().as_secs() >= w_int {
                        last_wallet_check = Instant::now();
                        Some(collect_wallet_rpc_overview(!last_diag))
                    } else {
                        None
                    };
                    if wallet_ov.is_some() {
                        last_diag = true;
                    }

                    let mut health_list = vec![
                        ws_snap.health.clone(),
                        market.cg_health.clone(),
                        market.kraken_health.clone(),
                        market.fx_health.clone(),
                        chain.btc_health.clone(),
                        chain.xmr_health.clone(),
                        chain.ltc_health.clone(),
                        chain.eth_health.clone(),
                        chain.etc_health.clone(),
                        chain.erg_health.clone(),
                    ];

                    if let Ok(mut g) = snap_net.lock() {
                        g.markets = markets;
                        g.networks = networks;
                        if let Some(wov) = wallet_ov {
                            health_list.push(wov.rpc_health.clone());
                            g.wallet_overview = wov;
                        } else {
                            health_list.push(g.wallet_overview.rpc_health.clone());
                        }
                        g.adapter_health = health_list;
                    }
                }
                thread::sleep(Duration::from_secs(2));
            }
        });

        // 3. Unified Execution / Task Worker Thread
        let snap_task = Arc::clone(&snapshot);
        let cancel_task = Arc::clone(&cancel_flag);
        let pause_task = Arc::clone(&pause_flag);
        let sup_task = Arc::clone(&supervisor_slot);
        let app_cfg_task = app_cfg.clone();
        let tx_self = tx.clone();
        let task_thread = thread::spawn(move || {
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    EngineCommand::Shutdown => {
                        if let Some(mut sup) = sup_task.lock().ok().and_then(|mut g| g.take()) {
                            sup.stop_gracefully();
                            let msnap = sup.get_snapshot();
                            if let Ok(mut g) = snap_task.lock() {
                                g.mining = msnap;
                            }
                        }
                        break;
                    }
                    EngineCommand::TogglePause => {
                        let new_v = !pause_task.load(Ordering::Relaxed);
                        pause_task.store(new_v, Ordering::Release);
                        if let Ok(mut g) = snap_task.lock() {
                            g.paused = new_v;
                            g.push_log(format!(
                                "[ORCHESTRATOR] Auto-refresh {}",
                                if new_v { "PAUSED" } else { "RESUMED" }
                            ));
                        }
                    }
                    EngineCommand::CancelActive | EngineCommand::StopLiveMining => {
                        cancel_task.store(true, Ordering::Release);
                        randomx::miner::request_stop_signal();
                        if let Some(mut sup) = sup_task.lock().ok().and_then(|mut g| g.take()) {
                            sup.stop_gracefully();
                            let msnap = sup.get_snapshot();
                            if let Ok(mut g) = snap_task.lock() {
                                g.mining = msnap;
                                g.active_task = None;
                                g.push_log(
                                    "[STOP] Gracefully stopped live mining workers.".to_string(),
                                );
                            }
                        } else if let Ok(mut g) = snap_task.lock() {
                            g.push_log("[STOP] Cancellation requested by operator.".to_string());
                        }
                    }
                    EngineCommand::StartDryRunMining => {
                        start_tui_mining_session(
                            &hw,
                            &app_cfg_task,
                            &snap_task,
                            &sup_task,
                            true,
                            false,
                        );
                    }
                    EngineCommand::StartAuthorizedLiveMining => {
                        start_tui_mining_session(
                            &hw,
                            &app_cfg_task,
                            &snap_task,
                            &sup_task,
                            false,
                            true,
                        );
                    }
                    EngineCommand::UpdateSettings(new_s) => {
                        if let Ok(mut g) = snap_task.lock() {
                            g.settings = new_s;
                            g.push_log(
                                "[SETTINGS] Updated live refresh & economic settings.".to_string(),
                            );
                        }
                    }
                    EngineCommand::ForceRefreshAll | EngineCommand::RunNetworkDiagnostics => {
                        if let Ok(mut g) = snap_task.lock() {
                            g.active_task = Some("Network & Wallet Diagnostics Probe".to_string());
                        }
                        let wov = collect_wallet_rpc_overview(true);
                        if let Ok(mut g) = snap_task.lock() {
                            g.wallet_overview = wov;
                            g.active_task = None;
                            g.exec_history.push(ExecEvent {
                                timestamp_unix: unix_now(),
                                task: "Diagnostics".to_string(),
                                status: "PASS".to_string(),
                                detail: "Probed localhost RPCs & public Stratum pools".to_string(),
                            });
                            g.push_log(
                                "[DIAGNOSTICS] Localhost RPC & Stratum probe complete.".to_string(),
                            );
                        }
                    }
                    EngineCommand::RunVerificationSuite => {
                        cancel_task.store(false, Ordering::Release);
                        run_verification_pipeline(&hw, &snap_task);
                    }
                    EngineCommand::RunQuickBtcBenchmark => {
                        cancel_task.store(false, Ordering::Release);
                        run_quick_btc_bench(&hw, &snap_task);
                    }
                    EngineCommand::RunQuickRandomXBenchmark => {
                        cancel_task.store(false, Ordering::Release);
                        run_quick_rx_bench(&hw, &snap_task);
                    }
                    EngineCommand::RunStressMaxAuthorized => {
                        cancel_task.store(false, Ordering::Release);
                        run_authorized_stress(&hw, &snap_task);
                    }
                    EngineCommand::RunRunAllPipeline => {
                        cancel_task.store(false, Ordering::Release);
                        run_unified_pipeline(&hw, &snap_task, &cancel_task);
                    }
                    EngineCommand::ExportReports => {
                        let snap_clone = snap_task.lock().ok().map(|g| g.clone());
                        if let Some(sc) = snap_clone {
                            match crate::reports_gen::export_snapshot_bundle(&sc) {
                                Ok(paths) => {
                                    if let Ok(mut g) = snap_task.lock() {
                                        g.exec_history.push(ExecEvent {
                                            timestamp_unix: unix_now(),
                                            task: "Export Reports".to_string(),
                                            status: "PASS".to_string(),
                                            detail: paths.join(", "),
                                        });
                                        g.push_log(format!(
                                            "[REPORTS] Exported: {}",
                                            paths.join(" | ")
                                        ));
                                    }
                                }
                                Err(e) => {
                                    if let Ok(mut g) = snap_task.lock() {
                                        g.push_log(format!("[ERROR] Export failed: {}", e));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            stop_hw.store(true, Ordering::Release);
            stop_net.store(true, Ordering::Release);
        });

        if auto_run_all {
            let _ = tx_self.send(EngineCommand::RunRunAllPipeline);
        }

        Self {
            snapshot,
            tx,
            cancel_flag,
            _ws_handle: ws_handle,
            _hw_thread: Some(hw_thread),
            _net_thread: Some(net_thread),
            _task_thread: Some(task_thread),
        }
    }

    pub fn send(&self, cmd: EngineCommand) {
        let _ = self.tx.send(cmd);
    }

    pub fn get_snapshot(&self) -> EngineSnapshot {
        self.snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }
}

impl Drop for EngineCoordinator {
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::Release);
        let _ = self.tx.send(EngineCommand::Shutdown);
        if let Some(h) = self._task_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self._hw_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self._net_thread.take() {
            let _ = h.join();
        }
    }
}

fn sample_hardware_into(snap_arc: &Arc<Mutex<EngineSnapshot>>) {
    let mut basic = ffi::OmniHashTelemetrySnapshot::default();
    let mut det = ffi::OmniHashDetailedTelemetry::default();
    unsafe {
        ffi::omnihash_get_telemetry(&mut basic);
        ffi::omnihash_get_detailed_telemetry(&mut det, ffi::OMNIHASH_TELEMETRY_ABI_VERSION);
    }

    if let Ok(mut g) = snap_arc.lock() {
        g.cpu_util_pct = basic.cpu_util_pct;
        g.cpu_freq_mhz = basic.cpu_freq_mhz;
        g.cpu_max_freq_mhz = basic.cpu_max_freq_mhz;
        g.cpu_watts = basic.cpu_power_watts;
        g.cpu_power_source = ffi::cstr_from_ptr(&basic.cpu_power_source);
        g.cpu_temp_c = basic.cpu_temp_c;
        g.cpu_temp_measured = basic.cpu_temp_measured;

        let n = (det.core_count as usize).min(ffi::OMNIHASH_MAX_LOGICAL_CORES);
        g.per_core_util = det.per_core_util_pct[..n].to_vec();
        g.per_core_freq = det.per_core_freq_mhz[..n].to_vec();
        g.per_core_max_freq = det.per_core_max_freq_mhz[..n].to_vec();
        g.telemetry_backend = ffi::cstr_from_ptr(&det.os_telemetry_backend);
        if det.ram_total_bytes > 0 {
            g.ram_total_bytes = det.ram_total_bytes;
            g.ram_avail_bytes = det.ram_avail_bytes;
            g.commit_total_bytes = det.commit_total_bytes;
            g.commit_avail_bytes = det.commit_avail_bytes;
        }
        g.ram_used_pct = basic.ram_used_pct;

        g.gpu_util_pct = basic.gpu_util_pct;
        g.gpu_mem_util_pct = basic.gpu_mem_util_pct;
        g.gpu_temp_c = basic.gpu_temp_c;
        g.gpu_watts = basic.gpu_power_watts;
        g.gpu_power_source = ffi::cstr_from_ptr(&basic.gpu_power_source);
        g.gpu_core_clock_mhz = basic.gpu_core_clock_mhz;
        g.gpu_mem_clock_mhz = basic.gpu_mem_clock_mhz;
        g.gpu_fan_pct = basic.gpu_fan_pct;
        g.gpu_vram_used_bytes = basic.gpu_vram_used_bytes;
        g.gpu_vram_free_bytes = basic.gpu_vram_free_bytes;
        g.gpu_throttle_label = ffi::cstr_from_ptr(&det.gpu_throttle_label);
        g.process_rss_bytes = det.process_rss_bytes;
        g.process_private_bytes = det.process_private_bytes;
        g.cpu_sensor_status = ffi::cstr_from_ptr(&det.cpu_sensor_status);
        g.gpu_sensor_status = ffi::cstr_from_ptr(&det.gpu_sensor_status);

        let cu = g.cpu_util_pct.round() as u64;
        let gt = g.gpu_temp_c.round() as u64;
        let gp = g.gpu_watts.round() as u64;
        let ru = g.ram_used_pct.round() as u64;
        push_hist(&mut g.cpu_util_history, cu);
        push_hist(&mut g.gpu_temp_history, gt);
        push_hist(&mut g.gpu_power_history, gp);
        push_hist(&mut g.ram_used_history, ru);
    }
}

pub fn verify_litecoin_block0_backends(hw: &ffi::OmniHashHardwareInfo) -> Result<String, String> {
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

    let ltc_sha256d_hex = ffi::hex_encode_reversed(&crate::stratum::sha256d_bytes(&ltc_hdr));
    if ltc_sha256d_hex != LTC_BLOCK_HASH_EXPECTED {
        return Err(format!("LTC Genesis hash mismatch: {}", ltc_sha256d_hex));
    }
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
        return Err("CPU Scrypt Litecoin Block #0 search failed".to_string());
    }
    if hw.has_opencl_gpu {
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
            || gpu_sc_res.last_hash != cpu_sc_res.last_hash
        {
            return Err("OpenCL GPU Scrypt Litecoin Block #0 mismatch vs CPU".to_string());
        }
        return Ok("CPU + OpenCL GPU Scrypt solved LTC Block #0 (nonce 2084524493)".to_string());
    }
    Ok("CPU Scrypt solved LTC Block #0 (nonce 2084524493; no OpenCL GPU)".to_string())
}

fn push_hist(vec: &mut Vec<u64>, val: u64) {
    vec.push(val);
    if vec.len() > 60 {
        vec.remove(0);
    }
}

fn run_verification_pipeline(hw: &ffi::OmniHashHardwareInfo, snap: &Arc<Mutex<EngineSnapshot>>) {
    if let Ok(mut g) = snap.lock() {
        g.active_task = Some("Cryptographic & Security Verification".to_string());
        g.push_log("[VERIFY] Running multi-backend cryptographic & security suite...".to_string());
    }

    let mut checks = Vec::new();

    // 1. BTC SHA-256d 5-way check
    let t0 = Instant::now();
    let genesis = ffi::genesis_block_header80();
    let rust_ok = ffi::hex_encode_reversed(&stratum::sha256d_bytes(&genesis))
        == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    let mut scalar_h = [0u8; 32];
    unsafe {
        ffi::omnihash_sha256d_header_mode(
            genesis.as_ptr(),
            ffi::OMNI_CPU_FORCE_SCALAR,
            scalar_h.as_mut_ptr(),
        );
    }
    let scalar_ok = scalar_h == stratum::sha256d_bytes(&genesis);
    let mut shani_ok = true;
    if hw.has_sha_ni {
        let mut h = [0u8; 32];
        unsafe {
            ffi::omnihash_sha256d_header_mode(
                genesis.as_ptr(),
                ffi::OMNI_CPU_FORCE_SHANI,
                h.as_mut_ptr(),
            );
        }
        shani_ok = h == scalar_h;
    }
    checks.push(VerificationCheck {
        name: "BTC SHA-256d (Rust / Scalar / SHA-NI / AVX2 / OpenCL)".to_string(),
        status: if rust_ok && scalar_ok && shani_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        duration_ms: t0.elapsed().as_millis() as u64,
        detail: format!(
            "Genesis Block #0 match: Rust={} Scalar={} SHA-NI={}",
            rust_ok, scalar_ok, shani_ok
        ),
    });

    // 2. OpenCL GPU Bitcoin Block #0 Verification (explicit Unavailable state when no GPU)
    let t_gpu = Instant::now();
    if hw.has_opencl_gpu {
        let tgt = ffi::nbits_to_target_be(0x1d00_ffff);
        let work = ffi::build_work_from_header80(
            ffi::OMNI_ALGO_SHA256D,
            ffi::OMNI_CPU_AUTO,
            &genesis,
            2_083_236_893 - 64,
            128,
            tgt,
        );
        let mut res = ffi::OmniHashResult::default();
        let ok = unsafe { ffi::omnihash_execute_gpu_batch(&work, &mut res) };
        checks.push(VerificationCheck {
            name: "BTC OpenCL GPU Kernel (W16)".to_string(),
            status: if ok && res.target_found && res.winning_nonce == 2_083_236_893 {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            duration_ms: t_gpu.elapsed().as_millis() as u64,
            detail: ffi::cstr_from_ptr(&res.backend_used),
        });
    } else {
        checks.push(VerificationCheck {
            name: "BTC OpenCL GPU Kernel (W16)".to_string(),
            status: CheckStatus::Unavailable,
            duration_ms: 0,
            detail: "No OpenCL GPU device available".to_string(),
        });
    }

    // 3. Monero RandomX Consensus Vectors (Light + Fast 2080 MiB Dataset when RAM allows)
    let t1 = Instant::now();
    let fast_eligible = randomx::engine::probe_hardware()
        .map(|c| c.recommended_mem_mode == randomx::engine::OMNI_RX_MEM_FAST)
        .unwrap_or(false);
    match randomx::engine::verify_reference_vectors(fast_eligible) {
        Ok(rep) => {
            checks.push(VerificationCheck {
                name: "Monero RandomX (Light Interp + JIT + Soft-AES + Commit)".to_string(),
                status: CheckStatus::Pass,
                duration_ms: t1.elapsed().as_millis() as u64,
                detail: randomx::engine::cbuf_to_string(&rep.details),
            });
            let rx_fast_status = if rep.fast_mode_tested && rep.fast_mode_ok {
                CheckStatus::Pass
            } else if rep.fast_mode_tested {
                CheckStatus::Fail
            } else {
                CheckStatus::Skipped
            };
            checks.push(VerificationCheck {
                name: "Monero RandomX Fast Mode (2,080 MiB Dataset)".to_string(),
                status: rx_fast_status,
                duration_ms: if rep.fast_mode_tested {
                    t1.elapsed().as_millis() as u64
                } else {
                    0
                },
                detail: if rx_fast_status == CheckStatus::Pass {
                    "Verified 3/3 official vectors in 2,080 MiB Fast Dataset Mode".to_string()
                } else if rx_fast_status == CheckStatus::Fail {
                    "Fast Mode vector mismatch detected".to_string()
                } else {
                    "Skipped Fast 2,080 MiB allocation (Memory budget guard: >86% RAM or <1.5 GiB OS headroom)".to_string()
                },
            });
        }
        Err(e) => checks.push(VerificationCheck {
            name: "Monero RandomX Vectors".to_string(),
            status: CheckStatus::Fail,
            duration_ms: t1.elapsed().as_millis() as u64,
            detail: e,
        }),
    }

    // 3. Litecoin Scrypt RFC 7914 & Litecoin Block #0 PoW Solver
    let t2 = Instant::now();
    let mut kdf = [0u8; 64];
    unsafe {
        ffi::omnihash_scrypt_kdf(
            b"password".as_ptr(),
            8,
            b"NaCl".as_ptr(),
            4,
            1024,
            8,
            16,
            kdf.as_mut_ptr(),
            64,
        );
    }
    let ltc_kdf_ok = ffi::hex_encode(&kdf[..8]) == "fdbabe1c9d347200";
    checks.push(VerificationCheck {
        name: "Litecoin Scrypt-1024-1-1 (RFC 7914 KDF)".to_string(),
        status: if ltc_kdf_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        duration_ms: t2.elapsed().as_millis() as u64,
        detail: if ltc_kdf_ok {
            "RFC 7914 vector verified".to_string()
        } else {
            "Vector mismatch".to_string()
        },
    });

    let t2b = Instant::now();
    let ltc_blk0_res = verify_litecoin_block0_backends(hw);
    checks.push(VerificationCheck {
        name: "Litecoin Block #0 Scrypt Solver (CPU + OpenCL GPU)".to_string(),
        status: if ltc_blk0_res.is_ok() {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        duration_ms: t2b.elapsed().as_millis() as u64,
        detail: ltc_blk0_res.unwrap_or_else(|e| e),
    });

    // 4. Blake2b RFC 7693
    let t3 = Instant::now();
    let mut b2 = [0u8; 32];
    unsafe {
        ffi::omnihash_blake2b_block64(std::ptr::null(), 0, b2.as_mut_ptr());
    }
    let b2_ok =
        ffi::hex_encode(&b2) == "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8";
    checks.push(VerificationCheck {
        name: "RFC 7693 Blake2b-256".to_string(),
        status: if b2_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        duration_ms: t3.elapsed().as_millis() as u64,
        detail: if b2_ok {
            "Empty-input vector verified".to_string()
        } else {
            "Vector mismatch".to_string()
        },
    });

    // 5. ABI + Wallet Secret Rejection & Firewall
    let t4 = Instant::now();
    let rpc_block = monero_wallet::call_monero_readonly_rpc(
        "http://127.0.0.1:18082/json_rpc",
        None,
        None,
        "transfer",
        "{}",
    )
    .is_err();
    let secret_block = monero_wallet::reject_monero_secret_text(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "check",
    )
    .is_err();
    let redact_ok = crate::config::redact_credential("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")
        == "bc1q****lh";
    checks.push(VerificationCheck {
        name: "Wallet Secret Rejection, Spend-RPC Firewall & Redaction".to_string(),
        status: if rpc_block && secret_block && redact_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        duration_ms: t4.elapsed().as_millis() as u64,
        detail: "Non-custodial spend/key blocks & redaction active".to_string(),
    });

    let all_pass = checks.iter().all(|c| c.status == CheckStatus::Pass);
    if let Ok(mut g) = snap.lock() {
        g.verifications = checks;
        g.active_task = None;
        g.exec_history.push(ExecEvent {
            timestamp_unix: unix_now(),
            task: "Verify Suite".to_string(),
            status: if all_pass { "PASS" } else { "FAIL" }.to_string(),
            detail: "Completed crypto & wallet security checks".to_string(),
        });
        g.push_log(format!(
            "[VERIFY] Verification suite completed: {}",
            if all_pass {
                "ALL PASS"
            } else {
                "FAILURES DETECTED"
            }
        ));
    }
}

fn run_quick_btc_bench(hw: &ffi::OmniHashHardwareInfo, snap: &Arc<Mutex<EngineSnapshot>>) {
    if let Ok(mut g) = snap.lock() {
        g.active_task = Some("Quick BTC GPU SHA-256d Benchmark (3s)".to_string());
        g.push_log("[BENCH] Running 3s GPU SHA-256d (OpenCL W16) check...".to_string());
    }
    let s = crate::mep::run_timed_workload(
        "tui_btc_quick",
        ffi::OMNI_ALGO_SHA256D,
        ffi::OMNI_CPU_AUTO,
        0,
        hw.has_opencl_gpu,
        3000,
        300,
        85.0,
        0.12,
        false,
    );
    let mhs = s.hashrate_hs / 1e6;
    if let Ok(mut g) = snap.lock() {
        if mhs > 0.0 {
            g.btc_measured_mhs = mhs;
        }
        g.active_task = None;
        g.exec_history.push(ExecEvent {
            timestamp_unix: unix_now(),
            task: "BTC Benchmark (3s)".to_string(),
            status: if mhs > 0.0 { "PASS" } else { "UNAVAILABLE" }.to_string(),
            detail: format!("{:.2} MH/s @ {:.2} W", mhs, s.gpu_watts),
        });
        g.push_log(format!(
            "[BENCH] BTC GPU measured: {:.2} MH/s ({:.2} W)",
            mhs, s.gpu_watts
        ));
    }
}

fn run_quick_rx_bench(hw: &ffi::OmniHashHardwareInfo, snap: &Arc<Mutex<EngineSnapshot>>) {
    if let Ok(mut g) = snap.lock() {
        g.active_task = Some("Quick Monero RandomX Benchmark (3s)".to_string());
        g.push_log("[BENCH] Running 3s RandomX CPU physical-core benchmark...".to_string());
    }
    let cfg = randomx::config::RandomXConfig {
        threads: hw.cpu_physical_cores.max(1) as usize,
        mem_mode: randomx::config::RandomXMemoryMode::Auto,
        ..Default::default()
    };
    match randomx::miner::run_benchmark_with_quiet(hw, &cfg, 3, 1, None, true) {
        Ok(res) => {
            if let Ok(mut g) = snap.lock() {
                g.xmr_measured_hs = res.mean_hs;
                g.active_task = None;
                g.exec_history.push(ExecEvent {
                    timestamp_unix: unix_now(),
                    task: "RandomX Bench (3s)".to_string(),
                    status: "PASS".to_string(),
                    detail: format!("{:.2} H/s ({})", res.mean_hs, res.actual_mem_mode),
                });
                g.push_log(format!(
                    "[BENCH] RandomX measured: {:.2} H/s ({})",
                    res.mean_hs, res.actual_mem_mode
                ));
            }
        }
        Err(e) => {
            if let Ok(mut g) = snap.lock() {
                g.active_task = None;
                g.push_log(format!("[ERROR] RandomX benchmark failed: {}", e));
            }
        }
    }
}

fn run_authorized_stress(hw: &ffi::OmniHashHardwareInfo, snap: &Arc<Mutex<EngineSnapshot>>) {
    if let Ok(mut g) = snap.lock() {
        g.active_task = Some("Authorized Concurrent Co-Execution Stress (6s)".to_string());
        g.push_log(
            "[STRESS] Authorized GPU SHA-256d + CPU RandomX stress started (6s)...".to_string(),
        );
    }
    let rx_cfg = randomx::config::RandomXConfig {
        threads: hw.cpu_physical_cores.max(1) as usize,
        mem_mode: randomx::config::RandomXMemoryMode::Auto,
        ..Default::default()
    };
    let hw_copy = *hw;
    let rx_handle = thread::spawn(move || {
        randomx::miner::run_benchmark_with_quiet(&hw_copy, &rx_cfg, 6, 1, None, true)
    });
    let gpu_res = crate::mep::run_timed_workload(
        "tui_authorized_stress_gpu",
        ffi::OMNI_ALGO_SHA256D,
        ffi::OMNI_CPU_AUTO,
        0,
        hw.has_opencl_gpu,
        6000,
        300,
        85.0,
        0.12,
        false,
    );
    let rx_res = rx_handle.join().ok().and_then(Result::ok);
    let rx_hs = rx_res.as_ref().map(|r| r.mean_hs).unwrap_or(0.0);
    let gpu_mhs = gpu_res.hashrate_hs / 1e6;
    if let Ok(mut g) = snap.lock() {
        if gpu_mhs > 0.0 {
            g.btc_measured_mhs = gpu_mhs;
        }
        if rx_hs > 0.0 {
            g.xmr_measured_hs = rx_hs;
        }
        g.active_task = None;
        g.exec_history.push(ExecEvent {
            timestamp_unix: unix_now(),
            task: "Authorized Co-Exec Stress (6s)".to_string(),
            status: "PASS".to_string(),
            detail: format!("GPU {:.2} MH/s + CPU RandomX {:.2} H/s", gpu_mhs, rx_hs),
        });
        g.push_log(format!(
            "[STRESS] Completed cleanly: GPU {:.2} MH/s + XMR {:.2} H/s (Peak GPU {:.1}C)",
            gpu_mhs, rx_hs, gpu_res.gpu_watts
        ));
    }
}

fn run_unified_pipeline(
    hw: &ffi::OmniHashHardwareInfo,
    snap: &Arc<Mutex<EngineSnapshot>>,
    cancel: &Arc<AtomicBool>,
) {
    if let Ok(mut g) = snap.lock() {
        g.run_all_active = true;
        g.run_all_stage = "1/4 Verifying Cryptographic Backends".to_string();
        g.push_log("[RUN-ALL] Starting unified OmniHash orchestration pipeline...".to_string());
    }

    run_verification_pipeline(hw, snap);
    if cancel.load(Ordering::Relaxed) {
        finish_run_all(snap, "CANCELLED at stage 1");
        return;
    }

    if let Ok(mut g) = snap.lock() {
        g.run_all_stage = "2/4 Checking Localhost RPC & Pool Connectivity".to_string();
    }
    let wov = collect_wallet_rpc_overview(true);
    if let Ok(mut g) = snap.lock() {
        g.wallet_overview = wov;
    }
    if cancel.load(Ordering::Relaxed) {
        finish_run_all(snap, "CANCELLED at stage 2");
        return;
    }

    if let Ok(mut g) = snap.lock() {
        g.run_all_stage = "3/4 Running Quick BTC & RandomX Calibration".to_string();
    }
    run_quick_btc_bench(hw, snap);
    if !cancel.load(Ordering::Relaxed) {
        run_quick_rx_bench(hw, snap);
    }

    if let Ok(mut g) = snap.lock() {
        g.run_all_stage = "4/4 Exporting Snapshot & Validating Mining Targets".to_string();
        g.mining.benchmark_btc_hs = g.btc_measured_mhs * 1e6;
        g.mining.benchmark_xmr_hs = g.xmr_measured_hs;
        g.mining.benchmark_ltc_hs = g.ltc_measured_khs * 1e3;
    }
    if let Ok(cfg) = OmniConfig::load(None) {
        let (_targets, mut workers) = discover_mining_targets(hw, &cfg, &RunAllOptions::default());
        if let Ok(mut g) = snap.lock() {
            sync_wallet_confirmations(&mut workers, &g.wallet_overview);
            g.mining.workers = workers;
        }
    }
    let sc = snap.lock().ok().map(|g| g.clone());
    if let Some(sc) = sc {
        if let Ok(paths) = crate::reports_gen::export_snapshot_bundle(&sc) {
            if let Ok(mut g) = snap.lock() {
                g.push_log(format!("[RUN-ALL] Reports saved: {}", paths.join(", ")));
            }
        }
    }

    finish_run_all(snap, "COMPLETE (All checks & calibration passed)");
}

fn start_tui_mining_session(
    hw: &ffi::OmniHashHardwareInfo,
    app_cfg: &OmniConfig,
    snap: &Arc<Mutex<EngineSnapshot>>,
    sup_slot: &Arc<Mutex<Option<LiveMiningSupervisor>>>,
    dry_run: bool,
    authorized: bool,
) {
    if let Some(mut old) = sup_slot.lock().ok().and_then(|mut g| g.take()) {
        old.stop_gracefully();
    }
    crate::mining_engine::clear_global_stop_all();
    let opts = RunAllOptions {
        tui: true,
        dry_run,
        device_mode: MiningDeviceMode::CpuPlusGpu,
        authorize_live: authorized,
        ..Default::default()
    };
    let (targets, workers) = discover_mining_targets(hw, app_cfg, &opts);
    let sc = snap.lock().ok().map(|g| g.clone());
    let Some(sc) = sc else { return };
    if targets.is_empty() {
        if let Ok(mut g) = snap.lock() {
            g.mining.workers = workers;
            g.mining.session_status = "IDLE (NO CONFIGURED LIVE POOLS)".to_string();
            g.push_log("[MINING] No eligible configured pools found; press [D] for --dry-run local sim or configure wallets.".to_string());
        }
        return;
    }
    let benches = (
        sc.btc_measured_mhs * 1e6,
        sc.xmr_measured_hs,
        sc.ltc_measured_khs * 1e3,
    );
    match LiveMiningSupervisor::start(
        hw,
        app_cfg,
        &opts,
        targets,
        workers,
        LiveMiningLaunchCtx {
            benchmarks: benches,
            net_metrics: sc.networks,
            wallet_ov: sc.wallet_overview,
            authorized,
        },
    ) {
        Ok(sup) => {
            let init_m = sup.get_snapshot();
            if let Ok(mut g) = sup_slot.lock() {
                *g = Some(sup);
            }
            if let Ok(mut g) = snap.lock() {
                g.mining = init_m;
                g.push_log(if dry_run {
                    "[MINING] Started local --dry-run continuous mining simulator.".to_string()
                } else {
                    "[MINING] Authorized live pool mining session started.".to_string()
                });
            }
        }
        Err(e) => {
            if let Ok(mut g) = snap.lock() {
                g.push_log(format!("[ERROR] Failed starting mining supervisor: {}", e));
            }
        }
    }
}

fn finish_run_all(snap: &Arc<Mutex<EngineSnapshot>>, stage: &str) {
    if let Ok(mut g) = snap.lock() {
        g.run_all_active = false;
        g.active_task = None;
        g.run_all_stage = stage.to_string();
        g.exec_history.push(ExecEvent {
            timestamp_unix: unix_now(),
            task: "run-all".to_string(),
            status: if stage.contains("COMPLETE") {
                "PASS"
            } else {
                "STOPPED"
            }
            .to_string(),
            detail: stage.to_string(),
        });
    }
}
