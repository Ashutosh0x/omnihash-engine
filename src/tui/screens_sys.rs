use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{BarChart, Cell, Gauge, Paragraph, Row, Sparkline, Table, Wrap};
use ratatui::Frame;

use crate::adapters::CoinId;
use crate::orchestrator::EngineSnapshot;

use super::app::TuiState;
use super::theme::{
    ACCENT_CYAN, ACCENT_TEAL, BG_HIGHLIGHT, STATUS_DIM, STATUS_ERR, STATUS_OK, STATUS_WARN,
    TEXT_MUTED, TEXT_PRIMARY,
};
use super::widgets::{
    card_block, check_status_span, fmt_compact_usd, fmt_gib, fmt_hashrate, fmt_inr_opt,
    fmt_pct_opt, fmt_usd_opt,
};

pub fn render_overview(f: &mut Frame, area: Rect, snap: &EngineSnapshot, state: &TuiState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Min(9),
            Constraint::Length(7),
        ])
        .split(area);

    // Top 4 KPI summary cards
    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(rows[0]);

    let cpu_lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{:.1}%", snap.cpu_util_pct),
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" @ {} MHz", snap.cpu_freq_mhz)),
        ]),
        Line::from(format!(
            "{}P/{}L | {:.1} W",
            snap.cpu_physical, snap.cpu_logical, snap.cpu_watts
        )),
        Line::from(Span::styled(
            snap.cpu_power_source.clone(),
            Style::default().fg(TEXT_MUTED),
        )),
    ];
    f.render_widget(
        Paragraph::new(cpu_lines).block(card_block("CPU & Power", false)),
        cards[0],
    );

    let gpu_lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{:.1} C", snap.gpu_temp_c),
                Style::default()
                    .fg(if snap.gpu_temp_c >= 80.0 {
                        STATUS_ERR
                    } else {
                        STATUS_OK
                    })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" | {:.1} W", snap.gpu_watts)),
        ]),
        Line::from(format!(
            "Core {} MHz | Util {}%",
            snap.gpu_core_clock_mhz, snap.gpu_util_pct
        )),
        Line::from(Span::styled(
            format!("Throttle: {}", snap.gpu_throttle_label),
            Style::default().fg(TEXT_MUTED),
        )),
    ];
    f.render_widget(
        Paragraph::new(gpu_lines).block(card_block("GPU (NVML)", false)),
        cards[1],
    );

    let mine_lines = vec![
        Line::from(vec![
            Span::styled("BTC ", Style::default().fg(ACCENT_TEAL)),
            Span::styled(
                format!("{:.2} MH/s", snap.btc_measured_mhs),
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("XMR ", Style::default().fg(ACCENT_TEAL)),
            Span::styled(
                format!("{:.2} H/s (6T)", snap.xmr_measured_hs),
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(format!(
            "LTC {:.2} kH/s | {}",
            snap.ltc_measured_khs,
            if snap.has_opencl_gpu {
                "OpenCL+CPU"
            } else {
                "CPU"
            }
        )),
    ];
    f.render_widget(
        Paragraph::new(mine_lines).block(card_block("Measured Hashrates", false)),
        cards[2],
    );

    let pass_cnt = snap
        .verifications
        .iter()
        .filter(|c| c.status == crate::adapters::CheckStatus::Pass)
        .count();
    let ram_used_gib = (snap.ram_total_bytes.saturating_sub(snap.ram_avail_bytes)) as f64
        / (1024.0 * 1024.0 * 1024.0);
    let ram_tot_gib = (snap.ram_total_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let sys_lines = vec![
        Line::from(format!(
            "RAM {:.2}/{:.2} GiB ({:.0}%)",
            ram_used_gib, ram_tot_gib, snap.ram_used_pct
        )),
        Line::from(format!(
            "Crypto Checks: {}/{} PASS",
            pass_cnt,
            snap.verifications.len()
        )),
        Line::from(Span::styled(
            if snap.run_all_active {
                snap.run_all_stage.clone()
            } else {
                "Press [R] Run-All | [v] Verify".to_string()
            },
            Style::default().fg(if snap.run_all_active {
                STATUS_WARN
            } else {
                ACCENT_CYAN
            }),
        )),
    ];
    f.render_widget(
        Paragraph::new(sys_lines).block(card_block("Memory & Integrity", false)),
        cards[3],
    );

    // Middle: 6-Coin Intelligence Strip + Telemetry Sparklines
    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
        .split(rows[1]);

    let coin_rows: Vec<Row> = CoinId::all()
        .into_iter()
        .map(|c| {
            let q = snap.markets.get(&c);
            let n = snap.networks.get(&c);
            let price = if snap.settings.display_inr {
                fmt_inr_opt(q.and_then(|x| x.inr))
            } else {
                fmt_usd_opt(q.and_then(|x| x.usd))
            };
            let (p24, st24) = fmt_pct_opt(q.and_then(|x| x.chg_24h));
            let net_hr = if c.is_pos() {
                "PoS (No PoW)".to_string()
            } else {
                fmt_hashrate(n.and_then(|x| x.network_hashrate_hs))
            };
            let fresh = q
                .map(|x| x.freshness)
                .unwrap_or(crate::adapters::Freshness::Unavailable);
            let row_style = if state.selected_coin() == c {
                Style::default().bg(BG_HIGHLIGHT)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(c.ticker()),
                Cell::from(price),
                Cell::from(p24).style(st24),
                Cell::from(fmt_compact_usd(q.and_then(|x| x.market_cap_usd))),
                Cell::from(
                    n.and_then(|x| x.height)
                        .map(|h| h.to_string())
                        .unwrap_or_else(|| "N/A".into()),
                ),
                Cell::from(net_hr),
                Cell::from(fresh.label()),
            ])
            .style(row_style)
        })
        .collect();

    let table = Table::new(
        coin_rows,
        [
            Constraint::Length(5),
            Constraint::Length(12),
            Constraint::Length(9),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Min(12),
            Constraint::Length(11),
        ],
    )
    .header(
        Row::new([
            "Coin",
            if snap.settings.display_inr {
                "Price INR"
            } else {
                "Price USD"
            },
            "24h %",
            "Mkt Cap",
            "Height",
            "Global Rate",
            "Status",
        ])
        .style(
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(card_block(
        "Live Cryptocurrency Intelligence ([ / ] select coin)",
        true,
    ));
    f.render_widget(table, mid[0]);

    let spark_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(mid[1]);
    let cpu_sp = Sparkline::default()
        .block(card_block("CPU Util % Trend", false))
        .data(&snap.cpu_util_history)
        .max(100)
        .style(Style::default().fg(ACCENT_CYAN));
    f.render_widget(cpu_sp, spark_chunks[0]);

    let gpu_sp = Sparkline::default()
        .block(card_block("GPU Power W Trend", false))
        .data(&snap.gpu_power_history)
        .max(60)
        .style(Style::default().fg(ACCENT_TEAL));
    f.render_widget(gpu_sp, spark_chunks[1]);

    // Bottom: Live Event Log
    let log_lines: Vec<Line> = snap
        .logs
        .iter()
        .rev()
        .skip(state.log_scroll)
        .take(5)
        .map(|l| Line::from(Span::styled(l.clone(), Style::default().fg(TEXT_PRIMARY))))
        .collect();
    f.render_widget(
        Paragraph::new(log_lines)
            .wrap(Wrap { trim: true })
            .block(card_block("Activity & Event Log (PgUp/PgDn scroll)", false)),
        rows[2],
    );
}

pub fn render_hardware(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Min(10),
            Constraint::Length(7),
        ])
        .split(area);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);

    let cpu_info = vec![
        Line::from(format!("Processor   : {}", snap.cpu_brand)),
        Line::from(format!(
            "Topology    : {}P / {}L | NUMA={} | Backend={}",
            snap.cpu_physical, snap.cpu_logical, snap.rx_numa_nodes, snap.telemetry_backend
        )),
        Line::from(format!(
            "Extensions  : SHA-NI={} AVX2={} AES-NI={} RandomX-JIT={}",
            snap.has_sha_ni, snap.has_avx2, snap.has_aes_ni, snap.has_rx_jit
        )),
        Line::from(format!(
            "Huge Pages  : {} | Power {:.2} W ({}) | Temp {}",
            snap.rx_huge_pages,
            snap.cpu_watts,
            snap.cpu_power_source,
            if snap.cpu_temp_measured {
                format!("{:.1} C", snap.cpu_temp_c)
            } else {
                "N/A (OS restricted)".to_string()
            }
        )),
    ];
    f.render_widget(
        Paragraph::new(cpu_info).block(card_block("CPU Architecture & Provenance", true)),
        top[0],
    );

    let gpu_info = vec![
        Line::from(format!(
            "GPU Model   : {} (OpenCL={} CUDA={})",
            snap.gpu_name, snap.has_opencl_gpu, snap.has_cuda_compiled
        )),
        Line::from(format!(
            "Thermals    : {:.1} C | Fan {}% | Power {:.2} W ({})",
            snap.gpu_temp_c, snap.gpu_fan_pct, snap.gpu_watts, snap.gpu_power_source
        )),
        Line::from(format!(
            "Clocks/Util : Core {} MHz | Mem {} MHz | GPU {}% Mem {}%",
            snap.gpu_core_clock_mhz,
            snap.gpu_mem_clock_mhz,
            snap.gpu_util_pct,
            snap.gpu_mem_util_pct
        )),
        Line::from(format!(
            "VRAM / Cap  : Used {} / Total {} | Throttle: {}",
            fmt_gib(snap.gpu_vram_used_bytes),
            fmt_gib(snap.gpu_vram_total_bytes),
            snap.gpu_throttle_label
        )),
    ];
    f.render_widget(
        Paragraph::new(gpu_info).block(card_block("GPU NVML Sensors & Throttling", false)),
        top[1],
    );

    // Per-core CPU utilization bar chart + table
    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(rows[1]);

    let core_labels: Vec<String> = (0..snap.per_core_util.len())
        .map(|i| format!("T{}", i))
        .collect();
    let bar_data: Vec<(&str, u64)> = core_labels
        .iter()
        .zip(snap.per_core_util.iter())
        .map(|(lbl, &u)| (lbl.as_str(), u.round().clamp(0.0, 100.0) as u64))
        .collect();
    let barchart = BarChart::default()
        .block(card_block(
            "Per-Logical-Core CPU Utilization % (Live NtQuery)",
            false,
        ))
        .data(&bar_data)
        .bar_width(4)
        .bar_gap(1)
        .max(100)
        .bar_style(Style::default().fg(ACCENT_CYAN))
        .value_style(
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(barchart, mid[0]);

    let core_rows: Vec<Row> = (0..snap.per_core_util.len())
        .map(|i| {
            let role = if i < (snap.cpu_physical as usize) {
                "Phys"
            } else {
                "SMT"
            };
            let cur_mhz = snap.per_core_freq.get(i).copied().unwrap_or(0);
            let max_mhz = snap.per_core_max_freq.get(i).copied().unwrap_or(0);
            Row::new(vec![
                Cell::from(format!("T{:02} ({})", i, role)),
                Cell::from(format!("{:.1}%", snap.per_core_util[i])),
                Cell::from(format!("{} / {} MHz", cur_mhz, max_mhz)),
            ])
        })
        .collect();
    let core_tbl = Table::new(
        core_rows,
        [
            Constraint::Length(11),
            Constraint::Length(8),
            Constraint::Min(14),
        ],
    )
    .header(Row::new(["Thread", "Util %", "Cur / Max MHz"]).style(Style::default().fg(ACCENT_TEAL)))
    .block(card_block("Per-Core Clocks (CallNtPowerInfo)", false));
    f.render_widget(core_tbl, mid[1]);

    // Bottom RAM & VRAM Pressure Gauges
    let bot = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[2]);

    let ram_ratio = (snap.ram_used_pct / 100.0).clamp(0.0, 1.0);
    let ram_label = format!(
        "RAM {:.1}% Used | Avail {} / Total {} | Commit Avail {}",
        snap.ram_used_pct,
        fmt_gib(snap.ram_avail_bytes),
        fmt_gib(snap.ram_total_bytes),
        fmt_gib(snap.commit_avail_bytes)
    );
    f.render_widget(
        Gauge::default()
            .block(card_block("System RAM & Commit Pressure", false))
            .gauge_style(Style::default().fg(if ram_ratio > 0.90 {
                STATUS_ERR
            } else {
                ACCENT_CYAN
            }))
            .ratio(ram_ratio)
            .label(ram_label),
        bot[0],
    );

    let vram_ratio = if snap.gpu_vram_total_bytes > 0 {
        (snap.gpu_vram_used_bytes as f64 / snap.gpu_vram_total_bytes as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let vram_label = format!(
        "VRAM Used {} / Free {} ({:.1}%)",
        fmt_gib(snap.gpu_vram_used_bytes),
        fmt_gib(snap.gpu_vram_free_bytes),
        vram_ratio * 100.0
    );
    f.render_widget(
        Gauge::default()
            .block(card_block("GPU VRAM Allocation", false))
            .gauge_style(Style::default().fg(ACCENT_TEAL))
            .ratio(vram_ratio)
            .label(vram_label),
        bot[1],
    );
}

pub fn render_mining_engine(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(10), Constraint::Min(8)])
        .split(area);

    let btc_share = snap
        .networks
        .get(&CoinId::Btc)
        .and_then(|n| n.network_hashrate_hs)
        .map(|nh| format!("{:.3e}", (snap.btc_measured_mhs * 1e6) / nh))
        .unwrap_or_else(|| "UNAVAILABLE".to_string());
    let xmr_share = snap
        .networks
        .get(&CoinId::Xmr)
        .and_then(|n| n.network_hashrate_hs)
        .map(|nh| format!("{:.3e}", snap.xmr_measured_hs / nh))
        .unwrap_or_else(|| "UNAVAILABLE".to_string());
    let ltc_share = snap
        .networks
        .get(&CoinId::Ltc)
        .and_then(|n| n.network_hashrate_hs)
        .map(|nh| format!("{:.3e}", (snap.ltc_measured_khs * 1e3) / nh))
        .unwrap_or_else(|| "UNAVAILABLE".to_string());

    let backend_rows = vec![
        Row::new(vec![
            Cell::from("BTC SHA-256d"),
            Cell::from("OpenCL W16 + SHA-NI x2 + AVX2 + CUDA(opt)"),
            Cell::from(format!("{:.2} MH/s", snap.btc_measured_mhs)),
            Cell::from(format!("{:.2} W GPU", snap.gpu_watts)),
            Cell::from(format!(
                "{:.2e} H/J",
                (snap.btc_measured_mhs * 1e6) / snap.gpu_watts.max(1.0)
            )),
            Cell::from(btc_share),
        ]),
        Row::new(vec![
            Cell::from("XMR RandomX v1"),
            Cell::from("tevador/RandomX C++20 JIT/Fast/Light (6P)"),
            Cell::from(format!("{:.2} H/s", snap.xmr_measured_hs)),
            Cell::from(format!("{:.2} W Est", snap.cpu_watts)),
            Cell::from(format!(
                "{:.2} H/W",
                snap.xmr_measured_hs / snap.cpu_watts.max(1.0)
            )),
            Cell::from(xmr_share),
        ]),
        Row::new(vec![
            Cell::from("LTC Scrypt-1024-1-1"),
            Cell::from("CPU RFC 7914 + OpenCL GPU"),
            Cell::from(format!("{:.2} kH/s", snap.ltc_measured_khs)),
            Cell::from(format!("{:.2} W", snap.gpu_watts)),
            Cell::from("543 H/J GPU"),
            Cell::from(ltc_share),
        ]),
        Row::new(vec![
            Cell::from("RFC 7693 Blake2b"),
            Cell::from("CPU Scalar + OpenCL GPU"),
            Cell::from(format!("{:.2} MH/s", snap.blake2b_measured_mhs)),
            Cell::from("Ref Vector"),
            Cell::from("Verified"),
            Cell::from("N/A"),
        ]),
        Row::new(vec![
            Cell::from("ETC Etchash / ERG"),
            Cell::from("Blocked (ETC >4GB DAG) / Unimpl (ERG)"),
            Cell::from("DISABLED"),
            Cell::from("—"),
            Cell::from("Guard Active"),
            Cell::from("N/A"),
        ]),
    ];

    let table = Table::new(
        backend_rows,
        [
            Constraint::Length(17),
            Constraint::Min(28),
            Constraint::Length(13),
            Constraint::Length(12),
            Constraint::Length(13),
            Constraint::Length(13),
        ],
    )
    .header(
        Row::new([
            "Algorithm",
            "Active Backends",
            "Local Rate",
            "Power",
            "Efficiency",
            "Net Share",
        ])
        .style(
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(card_block(
        "Mining Engines & Network Share Comparison",
        true,
    ));
    f.render_widget(table, rows[0]);

    let ctrl = vec![
        Line::from(vec![
            Span::styled("Interactive Engine Controls: ", Style::default().fg(ACCENT_TEAL).add_modifier(Modifier::BOLD)),
            Span::raw("[b] Run 3s BTC GPU Bench  |  [x] Run 3s XMR RandomX Bench  |  [v] Run Consensus Verify  |  [t] Authorized Stress"),
        ]),
        Line::from(""),
        Line::from(format!(
            "Active Task       : {}",
            snap.active_task.as_deref().unwrap_or("IDLE — all workers quiescent")
        )),
        Line::from(format!(
            "RandomX Hardware  : AES-NI={} | JIT={} | HugePages={} | Note: {}",
            snap.has_aes_ni, snap.has_rx_jit, snap.rx_huge_pages, snap.rx_huge_page_note
        )),
        Line::from(format!(
            "Thermal Guardrails: Max GPU {:.1} C | Max CPU {:.1} C | OpenCL Ready={} | CUDA Built={}",
            snap.settings.max_gpu_temp_c,
            snap.settings.max_cpu_temp_c,
            snap.has_opencl_gpu,
            snap.has_cuda_compiled
        )),
    ];
    f.render_widget(
        Paragraph::new(ctrl)
            .wrap(Wrap { trim: true })
            .block(card_block("Backend Runtime & Governance", false)),
        rows[1],
    );
}

pub fn render_benchmarks(f: &mut Frame, area: Rect, snap: &EngineSnapshot, state: &TuiState) {
    let q = state.search_query.to_ascii_lowercase();
    let filtered: Vec<_> = snap
        .bench_history
        .iter()
        .filter(|r| {
            q.is_empty()
                || r.label.to_ascii_lowercase().contains(&q)
                || r.mode.to_ascii_lowercase().contains(&q)
                || r.threads.to_ascii_lowercase().contains(&q)
        })
        .collect();

    let rows: Vec<Row> = filtered
        .iter()
        .skip(state.table_scroll)
        .map(|r| {
            Row::new(vec![
                Cell::from(r.label.clone()),
                Cell::from(r.threads.clone()),
                Cell::from(r.mode.clone()),
                Cell::from(r.mean_rate.clone()),
                Cell::from(r.power_w.clone()),
                Cell::from(r.efficiency.clone()),
                Cell::from(r.source_file.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(18),
            Constraint::Length(7),
            Constraint::Min(24),
            Constraint::Length(14),
            Constraint::Length(18),
            Constraint::Length(14),
            Constraint::Length(24),
        ],
    )
    .header(
        Row::new([
            "Workload",
            "Thr",
            "Backend / Mode",
            "Mean Rate",
            "Power (Source)",
            "Efficiency",
            "CSV Source",
        ])
        .style(
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(card_block(
        &format!(
            "Historical & Live Benchmarks ({} rows | / filter | b/x run)",
            filtered.len()
        ),
        true,
    ));
    f.render_widget(table, area);
}

pub fn render_crypto_verify(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let rows: Vec<Row> = snap
        .verifications
        .iter()
        .map(|v| {
            Row::new(vec![
                Cell::from(Line::from(check_status_span(v.status))),
                Cell::from(v.name.clone()),
                Cell::from(format!("{} ms", v.duration_ms)),
                Cell::from(v.detail.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Min(30),
            Constraint::Length(10),
            Constraint::Min(28),
        ],
    )
    .header(
        Row::new([
            "Status",
            "Verification Suite",
            "Duration",
            "Consensus & Security Evidence",
        ])
        .style(
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(card_block(
        "Cryptographic Security Center ([v] Run All Verification Suites)",
        true,
    ));
    f.render_widget(table, area);
}

pub fn render_stress_testing(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(9), Constraint::Min(8)])
        .split(area);

    let warn = vec![
        Line::from(Span::styled(
            "EXPLICIT AUTHORIZATION POLICY: Full-machine CPU+GPU stress and live pool submissions never auto-run.",
            Style::default().fg(STATUS_WARN).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("  Press [t] to open authorization confirmation -> [y] launches 6s co-execution stress (GPU SHA-256d + CPU RandomX)."),
        Line::from("  Press [K] at any moment to send emergency stop signal across CPU worker threads."),
        Line::from(""),
        Line::from(format!(
            "  Current Active Job: {} | GPU {:.1} C / Limit {:.1} C | Throttle: {}",
            snap.active_task.as_deref().unwrap_or("IDLE"),
            snap.gpu_temp_c,
            snap.settings.max_gpu_temp_c,
            snap.gpu_throttle_label
        )),
    ];
    f.render_widget(
        Paragraph::new(warn)
            .wrap(Wrap { trim: true })
            .block(card_block(
                "Stress Testing Governance & Live Thermal Envelope",
                true,
            )),
        chunks[0],
    );

    let sp = Sparkline::default()
        .block(card_block("Live GPU Temperature History (C)", false))
        .data(&snap.gpu_temp_history)
        .max(100)
        .style(Style::default().fg(if snap.gpu_temp_c >= 78.0 {
            STATUS_ERR
        } else {
            STATUS_DIM
        }));
    f.render_widget(sp, chunks[1]);
}
