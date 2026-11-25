use std::io::{self, Write};
use std::time::{Duration, Instant};

use crate::adapters::CoinId;
use crate::mining_engine::{
    format_duration_hms, mining_explanation_lines, unix_now, LiveMiningSnapshot,
    LiveMiningSupervisor, WorkerEligibilityStatus, WorkerLiveTelemetry,
};
use crate::orchestrator::EngineSnapshot;

#[cfg_attr(not(feature = "tui"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadlessPane {
    Operations,    // Default full Live Mining Operations overview
    ExplainMining, // F1
    Hardware,      // F2
    PoolAndShares, // F3
    Earnings,      // F4
    EventLog,      // F5
    History,       // F6
}

pub fn fmt_hs_auto(hs: f64) -> String {
    if !hs.is_finite() || hs <= 0.0 {
        return "0.00 H/s".to_string();
    }
    if hs >= 1e18 {
        format!("{:.2} EH/s", hs / 1e18)
    } else if hs >= 1e15 {
        format!("{:.2} PH/s", hs / 1e15)
    } else if hs >= 1e12 {
        format!("{:.2} TH/s", hs / 1e12)
    } else if hs >= 1e9 {
        format!("{:.2} GH/s", hs / 1e9)
    } else if hs >= 1e6 {
        format!("{:.2} MH/s", hs / 1e6)
    } else if hs >= 1e3 {
        format!("{:.2} kH/s", hs / 1e3)
    } else {
        format!("{:.2} H/s", hs)
    }
}

pub fn render_headless_dashboard_string(
    msnap: &LiveMiningSnapshot,
    sys: &EngineSnapshot,
    pane: HeadlessPane,
) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("====================================================================\n");
    out.push_str("                 OMNIHASH ENGINE v0.5.3\n");
    out.push_str("                 LIVE MINING OPERATIONS\n");
    out.push_str("====================================================================\n\n");

    match pane {
        HeadlessPane::ExplainMining => {
            for line in mining_explanation_lines() {
                out.push_str(&line);
                out.push('\n');
            }
            out.push_str("\nControls: [F1] Explain [F2] Hardware [F3] Pool/Shares [F4] Earnings [F5] Log [F6] History [O] Overview [S] Stop [Q] Quit\n");
            return out;
        }
        HeadlessPane::EventLog => {
            out.push_str(&format!(
                "SESSION {} | STATUS: {} | RUNTIME: {}\n\n",
                msnap.session_id,
                msnap.session_status,
                format_duration_hms(msnap.runtime_secs)
            ));
            out.push_str("LIVE MINING EVENT LOG (REAL EVENTS ONLY)\n");
            for ev in msnap
                .events
                .iter()
                .rev()
                .take(24)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                out.push_str(&format!(
                    "  [{}] [{}] {}\n",
                    ev.time_hms, ev.tag, ev.message
                ));
            }
            out.push_str("\nControls: [O] Overview [F1] Explain [F2] HW [F3] Pool [F4] Earnings [F6] History [S] Stop [Q] Quit\n");
            return out;
        }
        HeadlessPane::History => {
            out.push_str(&format!(
                "SESSION HISTORY (reports/mining/daily_summary.json — {} sessions)\n\n",
                msnap.history.len()
            ));
            if msnap.history.is_empty() {
                out.push_str("  No persisted mining sessions yet.\n");
            } else {
                for row in msnap.history.iter().take(12) {
                    out.push_str(&format!(
                        "  {} | {} | {} | Runtime={} | Hashes={} | Acc/Rej={}/{} | {}\n",
                        row.session_id,
                        if row.is_simulated {
                            "SIM_LOCAL"
                        } else {
                            "LIVE_POOL"
                        },
                        row.mode,
                        format_duration_hms(row.runtime_secs),
                        row.total_hashes,
                        row.shares_accepted,
                        row.shares_rejected,
                        row.report_path
                    ));
                }
            }
            out.push_str("\nControls: [O] Overview [F1] Explain [F2] HW [F3] Pool [F4] Earnings [F5] Log [S] Stop [Q] Quit\n");
            return out;
        }
        _ => {}
    }

    out.push_str("SESSION\n");
    out.push_str(&format!(
        "  Status              : {}\n",
        msnap.session_status
    ));
    out.push_str(&format!("  Session ID          : {}\n", msnap.session_id));
    out.push_str(&format!("  Started             : {}\n", msnap.started_hms));
    out.push_str(&format!(
        "  Runtime             : {}\n",
        format_duration_hms(msnap.runtime_secs)
    ));
    out.push_str(&format!(
        "  Mining Mode         : {} ({})\n\n",
        msnap.mining_mode.label(),
        if msnap.is_simulated {
            "LOCAL DRY-RUN SIMULATOR"
        } else if msnap.authorized {
            "AUTHORIZED LIVE POOL"
        } else {
            "READ-ONLY / UNCONFIGURED"
        }
    ));

    out.push_str("ACTIVE WORKERS\n");
    for w in &msnap.workers {
        let name = match w.coin {
            CoinId::Btc => "Bitcoin SHA-256d",
            CoinId::Xmr => "Monero RandomX",
            CoinId::Ltc => "Litecoin Scrypt",
            CoinId::Eth => "Ethereum PoS",
            CoinId::Etc => "ETC Ethash",
            CoinId::Erg => "Ergo Autolykos",
        };
        out.push_str(&format!(
            "  {:<19} : {} ({})\n",
            name,
            w.status.short_label(),
            w.status_reason
        ));
    }

    out.push_str("\nHARDWARE & FOUR-METRIC HASHRATE SEPARATION\n");
    let cpu_temp_str = if sys.cpu_temp_measured {
        format!("{:.1} C", sys.cpu_temp_c)
    } else {
        "N/A (OS restricted)".to_string()
    };
    out.push_str(&format!("  CPU                 : {}\n", sys.cpu_brand));
    out.push_str(&format!(
        "  CPU Utilization     : {:.1}% @ {} MHz ({} cores via {})\n",
        sys.cpu_util_pct,
        sys.cpu_freq_mhz,
        sys.per_core_util.len(),
        sys.telemetry_backend
    ));
    out.push_str(&format!("  CPU Temperature     : {}\n", cpu_temp_str));
    out.push_str(&format!(
        "  CPU Power           : {:.2} W ({})\n",
        sys.cpu_watts, sys.cpu_power_source
    ));
    out.push_str(&format!(
        "  CPU Live Mining     : {} (Calibration Baseline: XMR {})\n",
        if msnap.live_cpu_hashrate_hs > 0.0 {
            fmt_hs_auto(msnap.live_cpu_hashrate_hs)
        } else {
            "N/A (not mining on CPU)".to_string()
        },
        fmt_hs_auto(msnap.benchmark_xmr_hs)
    ));
    out.push_str(&format!("\n  GPU                 : {}\n", sys.gpu_name));
    out.push_str(&format!(
        "  GPU Utilization     : {}% | Core {} MHz | Mem {} MHz | Throttle: {}\n",
        sys.gpu_util_pct, sys.gpu_core_clock_mhz, sys.gpu_mem_clock_mhz, sys.gpu_throttle_label
    ));
    out.push_str(&format!(
        "  GPU Temperature     : {:.1} C\n",
        sys.gpu_temp_c
    ));
    out.push_str(&format!(
        "  GPU Power           : {:.2} W ({})\n",
        sys.gpu_watts, sys.gpu_power_source
    ));
    out.push_str(&format!(
        "  GPU Live Mining     : {} (Calibration Baseline: BTC {})\n",
        if msnap.live_gpu_hashrate_hs > 0.0 {
            fmt_hs_auto(msnap.live_gpu_hashrate_hs)
        } else {
            "N/A (not mining on GPU)".to_string()
        },
        fmt_hs_auto(msnap.benchmark_btc_hs)
    ));
    out.push_str(&format!(
        "  System RAM          : {:.1}% used | Process RSS: {:.1} MiB (start {:.1} / peak {:.1})\n",
        sys.ram_used_pct,
        (msnap.latest_rss_bytes.max(sys.process_rss_bytes) as f64) / (1024.0 * 1024.0),
        (msnap.initial_rss_bytes as f64) / (1024.0 * 1024.0),
        (msnap.peak_rss_bytes.max(sys.process_rss_bytes) as f64) / (1024.0 * 1024.0)
    ));
    out.push_str(&format!(
        "  Sensors             : CPU=[{}] | GPU=[{}]\n",
        sys.cpu_sensor_status, sys.gpu_sensor_status
    ));

    if matches!(
        pane,
        HeadlessPane::Operations | HeadlessPane::PoolAndShares | HeadlessPane::Earnings
    ) {
        let active_workers: Vec<&WorkerLiveTelemetry> = msnap
            .workers
            .iter()
            .filter(|w| {
                matches!(
                    w.status,
                    WorkerEligibilityStatus::Running
                        | WorkerEligibilityStatus::Connecting
                        | WorkerEligibilityStatus::Stopped
                ) && (w.hashes_computed > 0 || w.connected)
            })
            .collect();

        if active_workers.is_empty() {
            out.push_str("\nMINING WORK & POOL CONNECTION\n");
            out.push_str("  No active configured pool workers running.\n");
            out.push_str("  Configure `wallet add` / `wallet monero connect` or run `--dry-run` for local simulator proof.\n");
        } else {
            let now = unix_now();
            for w in active_workers {
                let job_age = if w.job_received_unix > 0 {
                    format!("{}s ago", now.saturating_sub(w.job_received_unix))
                } else {
                    "N/A".to_string()
                };
                let net_hr = sys
                    .networks
                    .get(&w.coin)
                    .and_then(|n| n.network_hashrate_hs)
                    .map(fmt_hs_auto)
                    .unwrap_or_else(|| "N/A".to_string());
                let net_diff = sys
                    .networks
                    .get(&w.coin)
                    .and_then(|n| n.difficulty)
                    .map(|d| format!("{:.3e}", d))
                    .unwrap_or_else(|| "N/A".to_string());
                let blk_h = sys
                    .networks
                    .get(&w.coin)
                    .and_then(|n| n.height)
                    .map(|h| h.to_string())
                    .unwrap_or_else(|| "N/A".to_string());

                out.push_str(&format!(
                    "\nMINING WORK [{} — {}]\n",
                    w.coin.ticker(),
                    if w.is_simulated {
                        "SIMULATED_LOCAL"
                    } else {
                        "LIVE_POOL"
                    }
                ));
                out.push_str(&format!("  Algorithm           : {}\n", w.algorithm_name));
                out.push_str(&format!("  Worker              : {}\n", w.worker_label));
                out.push_str(&format!("  Current Job ID      : {}\n", w.current_job_id));
                out.push_str(&format!("  Job Received        : {}\n", job_age));
                out.push_str(&format!("  Nonce Range         : {}\n", w.nonce_range));
                out.push_str(&format!("  Hashes Computed     : {}\n", w.hashes_computed));
                out.push_str(&format!(
                    "  Local Live Rate     : {} (Avg: {} | Peak: {})\n",
                    fmt_hs_auto(w.local_live_hashrate_hs),
                    fmt_hs_auto(w.session_avg_hashrate_hs),
                    fmt_hs_auto(w.peak_live_hashrate_hs)
                ));
                out.push_str(&format!(
                    "  Pool Reported Rate  : {} | Global Network: {} (Height {}, Diff {})\n",
                    w.pool_reported_hashrate_hs
                        .map(fmt_hs_auto)
                        .unwrap_or_else(|| "N/A".to_string()),
                    net_hr,
                    blk_h,
                    net_diff
                ));
                out.push_str(&format!(
                    "  Shares Found/Submit : {} found / {} submitted\n",
                    w.shares_found, w.shares_submitted
                ));
                out.push_str(&format!(
                    "  Shares Pool Replies : {} accepted | {} rejected | {} stale (Reconnects: {} | Restarts: {})\n",
                    w.shares_accepted,
                    w.shares_rejected,
                    w.shares_stale,
                    w.reconnects,
                    w.restart_count
                ));

                out.push_str("POOL CONNECTION & EARNINGS\n");
                out.push_str(&format!("  Pool                : {}\n", w.pool_endpoint));
                out.push_str(&format!(
                    "  Protocol / State    : {} | {}\n",
                    w.protocol,
                    if w.connected {
                        "CONNECTED"
                    } else {
                        "DISCONNECTED"
                    }
                ));
                out.push_str(&format!(
                    "  Latency / Diff      : {} | {:.4}\n",
                    w.latency_ms
                        .map(|ms| format!("{} ms", ms))
                        .unwrap_or_else(|| "N/A".to_string()),
                    w.pool_difficulty
                ));
                out.push_str(&format!(
                    "  Last Accepted Share : {}\n",
                    w.last_accepted_unix
                        .map(|u| format!("{}s ago", now.saturating_sub(u)))
                        .unwrap_or_else(|| "None yet".to_string())
                ));
                out.push_str(&format!(
                    "  Est. Gross / Fee    : {:.10} {} ({:.1}% fee, UNCONFIRMED POOL WORK)\n",
                    w.est_gross_coins,
                    w.coin.ticker(),
                    w.pool_fee_pct
                ));
                out.push_str(&format!(
                    "  Est. Net (Unconf.)  : {:.10} {} (Note: pool share != block discovery)\n",
                    w.est_net_coins,
                    w.coin.ticker()
                ));
                out.push_str(&format!(
                    "  Confirmed Wallet Bal: {} (Verified TXs: {} | Addr: {})\n",
                    w.confirmed_wallet_balance
                        .as_deref()
                        .unwrap_or("N/A (No read-only wallet RPC connected)"),
                    w.confirmed_tx_count,
                    w.masked_payout_address
                ));
                if !w.verified_txs.is_empty() {
                    out.push_str(&format!(
                        "  Recent TX Proofs    : {}\n",
                        w.verified_txs.join(" | ")
                    ));
                }
            }
        }
    }

    if !msnap.events.is_empty() {
        out.push_str("\nRECENT LIVE EVENTS\n");
        for ev in msnap
            .events
            .iter()
            .rev()
            .take(6)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            out.push_str(&format!(
                "  [{}] [{}] {}\n",
                ev.time_hms, ev.tag, ev.message
            ));
        }
    }

    out.push_str("\n====================================================================\n");
    out.push_str(&format!(
        "                 {}\n",
        if msnap.active_session_running {
            "LIVE MINING ACTIVE | [F1] Explain [F2-F6] Panes [S] Stop [Q] Quit"
        } else {
            "SESSION COMPLETE / MONITORING READY"
        }
    ));
    out.push_str("====================================================================\n");
    out
}

/// Drives the live updating console dashboard loop during active headless mining until
/// the operator requests graceful stop (`S`, `Q`, Ctrl+C, `--stop`) or timer expires.
#[allow(dead_code)]
pub fn run_headless_live_monitor_loop(
    supervisor: &mut LiveMiningSupervisor,
    get_sys: &dyn Fn() -> EngineSnapshot,
    interactive_tty: bool,
) {
    run_headless_live_monitor_loop_interval(supervisor, get_sys, interactive_tty, 1);
}

/// Drives the live updating console dashboard loop during active headless mining until
/// the operator requests graceful stop (`S`, `Q`, Ctrl+C, `omnihash-engine stop`) or timer expires.
pub fn run_headless_live_monitor_loop_interval(
    supervisor: &mut LiveMiningSupervisor,
    get_sys: &dyn Fn() -> EngineSnapshot,
    interactive_tty: bool,
    refresh_secs: u64,
) {
    #[cfg_attr(not(feature = "tui"), allow(unused_mut))]
    let mut pane = HeadlessPane::Operations;
    let refresh_interval = if interactive_tty {
        Duration::from_millis(900)
    } else {
        Duration::from_secs(refresh_secs.clamp(1, 300))
    };
    let mut last_draw = Instant::now() - refresh_interval;

    #[cfg(feature = "tui")]
    struct RawModeGuard(bool);
    #[cfg(feature = "tui")]
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            if self.0 {
                let _ = crossterm::terminal::disable_raw_mode();
            }
        }
    }

    #[cfg(feature = "tui")]
    let _raw_guard = RawModeGuard(if interactive_tty {
        crossterm::terminal::enable_raw_mode().is_ok()
    } else {
        false
    });
    #[cfg(feature = "tui")]
    let raw_ok = _raw_guard.0;
    #[cfg(not(feature = "tui"))]
    let raw_ok = false;

    loop {
        if last_draw.elapsed() >= refresh_interval {
            let msnap = supervisor.get_snapshot();
            let sys = get_sys();
            let txt = render_headless_dashboard_string(&msnap, &sys, pane);
            if interactive_tty {
                print!("\x1B[2J\x1B[1;1H");
            } else {
                println!();
            }
            print!("{}", txt);
            let _ = io::stdout().flush();
            last_draw = Instant::now();
        }

        #[cfg(feature = "tui")]
        if raw_ok {
            while crossterm::event::poll(Duration::from_millis(50)).unwrap_or(false) {
                if let Ok(crossterm::event::Event::Key(k)) = crossterm::event::read() {
                    if k.kind == crossterm::event::KeyEventKind::Press {
                        match k.code {
                            crossterm::event::KeyCode::F(1) => {
                                pane = HeadlessPane::ExplainMining;
                                last_draw = Instant::now() - Duration::from_secs(10);
                            }
                            crossterm::event::KeyCode::F(2) => {
                                pane = HeadlessPane::Hardware;
                                last_draw = Instant::now() - Duration::from_secs(10);
                            }
                            crossterm::event::KeyCode::F(3) => {
                                pane = HeadlessPane::PoolAndShares;
                                last_draw = Instant::now() - Duration::from_secs(10);
                            }
                            crossterm::event::KeyCode::F(4) => {
                                pane = HeadlessPane::Earnings;
                                last_draw = Instant::now() - Duration::from_secs(10);
                            }
                            crossterm::event::KeyCode::F(5) => {
                                pane = HeadlessPane::EventLog;
                                last_draw = Instant::now() - Duration::from_secs(10);
                            }
                            crossterm::event::KeyCode::F(6) => {
                                pane = HeadlessPane::History;
                                last_draw = Instant::now() - Duration::from_secs(10);
                            }
                            crossterm::event::KeyCode::Char('o')
                            | crossterm::event::KeyCode::Char('O') => {
                                pane = HeadlessPane::Operations;
                                last_draw = Instant::now() - Duration::from_secs(10);
                            }
                            crossterm::event::KeyCode::Char('s')
                            | crossterm::event::KeyCode::Char('S')
                            | crossterm::event::KeyCode::Char('q')
                            | crossterm::event::KeyCode::Char('Q') => {
                                supervisor.stop_gracefully();
                            }
                            crossterm::event::KeyCode::Char('c')
                                if k.modifiers
                                    .contains(crossterm::event::KeyModifiers::CONTROL) =>
                            {
                                supervisor.stop_gracefully();
                            }
                            _ => {}
                        }
                    }
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(200));
        }

        #[cfg(not(feature = "tui"))]
        {
            let _ = raw_ok;
            std::thread::sleep(Duration::from_millis(200));
        }

        let cur = supervisor.get_snapshot();
        if !cur.active_session_running || supervisor.is_finished() {
            break;
        }
    }

    #[cfg(feature = "tui")]
    drop(_raw_guard);

    supervisor.stop_gracefully();
    let final_snap = supervisor.get_snapshot();
    let final_sys = get_sys();
    println!(
        "\n{}",
        render_headless_dashboard_string(&final_snap, &final_sys, HeadlessPane::Operations)
    );
    if let Some(ref p) = final_snap.last_report_path {
        println!("[PERSISTED] Session report saved to: {}", p);
    }
}
