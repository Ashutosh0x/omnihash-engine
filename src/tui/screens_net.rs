use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Clear, Paragraph, Row, Sparkline, Table, Wrap};
use ratatui::Frame;

use crate::adapters::{unix_now, CoinId};
use crate::orchestrator::EngineSnapshot;
use crate::reports_gen::list_existing_reports;

use super::app::TuiState;
use super::theme::{
    ACCENT_CYAN, ACCENT_TEAL, BG_HIGHLIGHT, BG_SURFACE, BORDER_FOCUS, STATUS_DIM, STATUS_ERR,
    STATUS_OK, STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY,
};
use super::widgets::{
    card_block, fmt_compact_usd, fmt_hashrate, fmt_inr_opt, fmt_pct_opt, fmt_supply, fmt_usd_opt,
    freshness_span,
};

pub fn render_market_intelligence(
    f: &mut Frame,
    area: Rect,
    snap: &EngineSnapshot,
    state: &TuiState,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(8)])
        .split(area);

    let q_str = state.search_query.to_ascii_lowercase();
    let coins: Vec<CoinId> = CoinId::all()
        .into_iter()
        .filter(|c| {
            q_str.is_empty()
                || c.ticker().to_ascii_lowercase().contains(&q_str)
                || c.name().to_ascii_lowercase().contains(&q_str)
        })
        .collect();

    let rows: Vec<Row> = coins
        .iter()
        .map(|&c| {
            let q = snap.markets.get(&c);
            let (c1, s1) = fmt_pct_opt(q.and_then(|x| x.chg_1h));
            let (c24, s24) = fmt_pct_opt(q.and_then(|x| x.chg_24h));
            let (c7, s7) = fmt_pct_opt(q.and_then(|x| x.chg_7d));
            let (c30, s30) = fmt_pct_opt(q.and_then(|x| x.chg_30d));
            let rem = match c {
                CoinId::Xmr => "Inf (Tail)".to_string(),
                CoinId::Eth => "PoS Retired".to_string(),
                _ => fmt_supply(q.and_then(|x| x.remaining_mineable)),
            };
            let style = if state.selected_coin() == c {
                Style::default().bg(BG_HIGHLIGHT)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(format!("{} {}", c.ticker(), c.name())),
                Cell::from(fmt_usd_opt(q.and_then(|x| x.usd))),
                Cell::from(fmt_inr_opt(q.and_then(|x| x.inr))),
                Cell::from(c1).style(s1),
                Cell::from(c24).style(s24),
                Cell::from(c7).style(s7),
                Cell::from(c30).style(s30),
                Cell::from(fmt_compact_usd(q.and_then(|x| x.market_cap_usd))),
                Cell::from(fmt_compact_usd(q.and_then(|x| x.volume_24h_usd))),
                Cell::from(fmt_supply(q.and_then(|x| x.circulating_supply))),
                Cell::from(rem),
                Cell::from(q.map(|x| x.source.as_str()).unwrap_or("NONE")),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(17),
            Constraint::Length(10),
            Constraint::Length(11),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(11),
            Constraint::Min(12),
        ],
    )
    .header(
        Row::new([
            "Asset", "USD", "INR", "1h", "24h", "7d", "30d", "MktCap", "24hVol", "Circ",
            "LeftMine", "Source",
        ])
        .style(
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(card_block(
        "Market Intelligence (BTC, XMR, LTC, ETH, ETC, ERG | / filter | [ / ] select)",
        true,
    ));
    f.render_widget(table, chunks[0]);

    let sel = state.selected_coin();
    let hist_u64: Vec<u64> = snap
        .markets
        .get(&sel)
        .map(|q| {
            q.history_usd
                .iter()
                .map(|&v| (v * 100.0).round() as u64)
                .collect()
        })
        .unwrap_or_default();
    let sp = Sparkline::default()
        .block(card_block(
            &format!("{} Live Price Sample History (USD x100)", sel.name()),
            false,
        ))
        .data(&hist_u64)
        .style(Style::default().fg(ACCENT_TEAL));
    f.render_widget(sp, chunks[1]);
}

pub fn render_network_explorer(f: &mut Frame, area: Rect, snap: &EngineSnapshot, state: &TuiState) {
    let sel = state.selected_coin();
    let m = snap.networks.get(&sel);
    let age = m
        .map(|x| {
            if x.updated_unix > 0 {
                unix_now().saturating_sub(x.updated_unix)
            } else {
                0
            }
        })
        .unwrap_or(0);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(12), Constraint::Min(6)])
        .split(area);

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("Network: {} ({})  ", sel.name(), sel.ticker()),
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            freshness_span(
                m.map(|x| x.freshness)
                    .unwrap_or(crate::adapters::Freshness::Unavailable),
            ),
            Span::raw(format!(
                "  Source: {}  Age: {}s",
                m.map(|x| x.source.as_str()).unwrap_or("NONE"),
                age
            )),
        ]),
        Line::from(format!("Consensus / Algo : {}", sel.algo_label())),
        Line::from(format!(
            "Block Height     : {}",
            m.and_then(|x| x.height)
                .map(|h| h.to_string())
                .unwrap_or_else(|| "UNAVAILABLE".into())
        )),
        Line::from(format!(
            "Block Emission   : {}",
            m.map(|x| x.block_reward.as_str()).unwrap_or("N/A")
        )),
        Line::from(format!(
            "Fee / Mempool    : {} | Pending Txs: {}",
            m.map(|x| x.fee_summary.as_str()).unwrap_or("N/A"),
            m.and_then(|x| x.mempool_txs)
                .map(|v| v.to_string())
                .unwrap_or_else(|| "N/A".into())
        )),
    ];

    if sel.is_pos() {
        lines.push(Line::from(Span::styled(
            format!(
                "PoS Consensus    : {}",
                m.and_then(|x| x.pos_summary.as_deref())
                    .unwrap_or("Proof-of-Stake (0 H/s PoW)")
            ),
            Style::default().fg(STATUS_OK).add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(format!(
            "Network Diff     : {}",
            m.and_then(|x| x.difficulty)
                .map(|d| format!("{:.4e}", d))
                .unwrap_or_else(|| "UNAVAILABLE".into())
        )));
        lines.push(Line::from(format!(
            "Global Hashrate  : {}",
            fmt_hashrate(m.and_then(|x| x.network_hashrate_hs))
        )));
        if sel == CoinId::Btc {
            lines.push(Line::from(
                "2026 Protocol    : Cluster Mempool | Core v30 IPC | Citrea/BitVM2 | OP_CAT",
            ));
        } else if sel == CoinId::Xmr {
            lines.push(Line::from(
                "2026 Protocol    : RandomX (Fast 2080MiB / HugePages) | Tari (XTM) AuxPoW | FCMP++",
            ));
        }
    }

    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(card_block(
                "Blockchain Explorer ([ / ] switch network)",
                true,
            )),
        chunks[0],
    );

    let trend_u64: Vec<u64> = m
        .map(|x| {
            x.trend_hashrate
                .iter()
                .map(|&v| (v / 1e9).round() as u64)
                .collect()
        })
        .unwrap_or_default();
    f.render_widget(
        Sparkline::default()
            .block(card_block(
                "Network Hashrate Trend (GH/s, N/A for PoS)",
                false,
            ))
            .data(&trend_u64)
            .style(Style::default().fg(ACCENT_CYAN)),
        chunks[1],
    );
}

pub fn render_wallet_security(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Min(6),
        ])
        .split(area);

    let ov = &snap.wallet_overview;
    let xmr_lines = vec![
        Line::from(vec![
            Span::styled("NON-CUSTODIAL POLICY: ", Style::default().fg(STATUS_OK).add_modifier(Modifier::BOLD)),
            Span::raw("Watch-only addresses & read-only RPC ONLY. Spend/view/seed keys permanently disabled."),
        ]),
        Line::from(format!("Monero Profile : Configured={} | {} | Addr={}", ov.xmr_wallet_configured, ov.xmr_network, ov.xmr_public_address_redacted)),
        Line::from(vec![
            Span::raw(format!("Wallet RPC     : {} ", ov.xmr_rpc_url.as_deref().unwrap_or("<none>"))),
            freshness_span(ov.xmr_rpc_status),
            Span::raw(format!(" ({})", ov.xmr_rpc_auth_note)),
        ]),
        Line::from(format!(
            "Balances       : Confirmed={} XMR | Unlocked={} XMR | Est Pool Ledger={:.12} XMR ({} accepted / {} rejected)",
            ov.xmr_confirmed_balance.as_deref().unwrap_or("N/A"),
            ov.xmr_unlocked_balance.as_deref().unwrap_or("N/A"),
            ov.xmr_ledger.estimated_pool_xmr,
            ov.xmr_ledger.accepted_shares,
            ov.xmr_ledger.rejected_shares
        )),
    ];
    f.render_widget(
        Paragraph::new(xmr_lines)
            .wrap(Wrap { trim: true })
            .block(card_block(
                "Watch-Only Monero Wallet & Accounting Separation",
                true,
            )),
        chunks[0],
    );

    let port_rows: Vec<Row> = ov
        .local_ports
        .iter()
        .map(|p| {
            let st = if p.listening {
                Span::styled(
                    "LISTENING",
                    Style::default().fg(STATUS_OK).add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled("OFFLINE", Style::default().fg(STATUS_DIM))
            };
            Row::new(vec![
                Cell::from(p.label.clone()),
                Cell::from(format!("127.0.0.1:{}", p.port)),
                Cell::from(Line::from(st)),
                Cell::from(
                    p.latency_ms
                        .map(|ms| format!("{} ms", ms))
                        .unwrap_or_else(|| "—".into()),
                ),
            ])
        })
        .collect();
    f.render_widget(
        Table::new(
            port_rows,
            [
                Constraint::Min(26),
                Constraint::Length(16),
                Constraint::Length(12),
                Constraint::Length(10),
            ],
        )
        .header(
            Row::new(["Daemon / RPC Service", "Endpoint", "State", "Latency"])
                .style(Style::default().fg(ACCENT_CYAN)),
        )
        .block(card_block("Localhost RPC Port & Auth Health Scan", false)),
        chunks[1],
    );

    let tx_rows: Vec<Row> = if ov.xmr_transfers.is_empty() && ov.btc_profiles.is_empty() {
        vec![Row::new(["No confirmed wallet TXs or BTC/LTC profiles loaded (connect via `wallet add` or `wallet monero connect`)", "—", "—"])]
    } else {
        let mut r: Vec<Row> = ov
            .btc_profiles
            .iter()
            .map(|b| {
                Row::new(vec![
                    format!("{}.{} {}", b.network, b.env, b.redacted_addr),
                    b.rpc_status.clone(),
                    format!(
                        "{} | Pool {} | RPC {} | Height {:?}",
                        b.address_type, b.pool_host, b.rpc_url, b.sync_height
                    ),
                ])
            })
            .collect();
        for tx in &ov.xmr_transfers {
            r.push(Row::new(vec![
                format!("XMR TX {}", &tx.txid[..16.min(tx.txid.len())]),
                if tx.is_mempool {
                    "PENDING".into()
                } else {
                    format!("{} confs", tx.confirmations)
                },
                format!(
                    "{} XMR (blk {})",
                    crate::monero_wallet::format_piconero_xmr(tx.amount_piconero),
                    tx.height
                ),
            ]));
        }
        r
    };
    f.render_widget(
        Table::new(
            tx_rows,
            [
                Constraint::Min(28),
                Constraint::Length(18),
                Constraint::Min(24),
            ],
        )
        .block(card_block("Configured Wallets & Incoming Transfers", false)),
        chunks[2],
    );
}

pub fn render_profitability(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let kwh_rate = snap.settings.electricity_usd_per_kwh;
    let fee = snap.settings.pool_fee_pct / 100.0;

    let btc_spot = snap.markets.get(&CoinId::Btc).and_then(|m| m.usd);
    let btc_diff = snap.networks.get(&CoinId::Btc).and_then(|n| n.difficulty);
    let xmr_spot = snap.markets.get(&CoinId::Xmr).and_then(|m| m.usd);
    let xmr_diff = snap.networks.get(&CoinId::Xmr).and_then(|n| n.difficulty);
    let ltc_spot = snap.markets.get(&CoinId::Ltc).and_then(|m| m.usd);
    let ltc_diff = snap.networks.get(&CoinId::Ltc).and_then(|n| n.difficulty);

    let btc_elec_day = (snap.gpu_watts.max(28.5) / 1000.0) * 24.0 * kwh_rate;
    let btc_row = match (btc_spot, btc_diff) {
        (Some(p), Some(d)) if d > 0.0 => {
            let hashes_day = snap.btc_measured_mhs * 1e6 * 86400.0;
            let blocks_day = hashes_day / (d * 4_294_967_296.0);
            let coin_day = blocks_day * 3.125 * (1.0 - fee);
            let gross = coin_day * p;
            let net = gross - btc_elec_day;
            let years_solo = 1.0 / (blocks_day.max(1e-18) * 365.25);
            let kwh_day = (snap.gpu_watts.max(28.5) / 1000.0) * 24.0;
            vec![
                "BTC SHA-256d".into(),
                format!("{:.2} MH/s", snap.btc_measured_mhs),
                format!("{:.8} BTC", coin_day),
                format!("${:.6}", gross),
                format!("${:.4}", btc_elec_day),
                format!("${:.4}", net),
                format!("${:.7}/kWh", gross / kwh_day.max(1e-6)),
                format!("{:.2e} yrs", years_solo),
            ]
        }
        _ => vec![
            "BTC SHA-256d".into(),
            format!("{:.2} MH/s", snap.btc_measured_mhs),
            "UNAVAILABLE".into(),
            "—".into(),
            format!("${:.4}", btc_elec_day),
            "—".into(),
            "—".into(),
            "—".into(),
        ],
    };

    let xmr_w = snap.cpu_watts.max(32.68);
    let xmr_elec_day = (xmr_w / 1000.0) * 24.0 * kwh_rate;
    let xmr_row = match (xmr_spot, xmr_diff) {
        (Some(p), Some(d)) if d > 0.0 => {
            let net_hs = d / 120.0;
            let coin_day = (snap.xmr_measured_hs / net_hs) * 720.0 * 0.6 * (1.0 - fee);
            let gross = coin_day * p;
            let net = gross - xmr_elec_day;
            let solo_days = net_hs / (snap.xmr_measured_hs.max(1.0) * 720.0);
            let kwh_day = (xmr_w / 1000.0) * 24.0;
            vec![
                "XMR RandomX".into(),
                format!("{:.2} H/s", snap.xmr_measured_hs),
                format!("{:.8} XMR", coin_day),
                format!("${:.4}", gross),
                format!("${:.4}", xmr_elec_day),
                format!("${:.4}", net),
                format!("${:.5}/kWh", gross / kwh_day.max(1e-6)),
                format!("{:.0} days", solo_days),
            ]
        }
        _ => vec![
            "XMR RandomX".into(),
            format!("{:.2} H/s", snap.xmr_measured_hs),
            "UNAVAILABLE".into(),
            "—".into(),
            format!("${:.4}", xmr_elec_day),
            "—".into(),
            "—".into(),
            "—".into(),
        ],
    };

    let ltc_elec_day = (snap.gpu_watts.max(29.8) / 1000.0) * 24.0 * kwh_rate;
    let ltc_row = match (ltc_spot, ltc_diff) {
        (Some(p), Some(d)) if d > 0.0 => {
            let hashes_day = snap.ltc_measured_khs * 1e3 * 86400.0;
            let coin_day = (hashes_day / (d * 4_294_967_296.0)) * 6.25 * (1.0 - fee);
            let gross = coin_day * p;
            let net = gross - ltc_elec_day;
            vec![
                "LTC Scrypt".into(),
                format!("{:.2} kH/s", snap.ltc_measured_khs),
                format!("{:.8} LTC", coin_day),
                format!("${:.6}", gross),
                format!("${:.4}", ltc_elec_day),
                format!("${:.4}", net),
                "<$0.0001/kWh".into(),
                "10^6+ yrs".into(),
            ]
        }
        _ => vec![
            "LTC Scrypt".into(),
            format!("{:.2} kH/s", snap.ltc_measured_khs),
            "UNAVAILABLE".into(),
            "—".into(),
            format!("${:.4}", ltc_elec_day),
            "—".into(),
            "—".into(),
            "—".into(),
        ],
    };

    let btc_net_hs = btc_diff
        .map(|d| d * 4_294_967_296.0 / 600.0)
        .unwrap_or(1.05e21);
    let btc_hp = crate::platform::economics::compute_btc_hashprice(
        btc_net_hs,
        btc_spot.unwrap_or(61_000.0),
        3.125,
        0.04,
    );
    let scrypt_aux = crate::platform::economics::compute_ltc_doge_auxpow_economics(
        snap.ltc_measured_khs * 1e3,
        1.6e15,
        ltc_spot.unwrap_or(95.0),
        0.22,
    );
    let xmr_xtm = crate::platform::economics::compute_xmr_xtm_merge_economics(
        snap.xmr_measured_hs,
        xmr_diff.map(|d| d / 120.0).unwrap_or(6.8e9),
        xmr_spot.unwrap_or(505.0),
        0.20,
        xmr_w,
        kwh_rate,
    );

    let rows: Vec<Row> = [
        btc_row,
        xmr_row,
        ltc_row,
        vec![
            "BTC Hashprice".into(),
            "1 PH/s Ref".into(),
            format!("{:.6} BTC", btc_hp.btc_per_phs_day),
            format!("${:.2}/PH/d", btc_hp.usd_per_phs_day),
            "—".into(),
            format!("${:.2} Ep6", btc_hp.epoch6_usd_per_phs_day),
            format!("{:.1} J/TH", btc_hp.epoch6_break_even_j_per_th_at_005),
            "Epoch 6 @1.05M".into(),
        ],
        vec![
            "XMR + Tari XTM".into(),
            format!("{:.2} H/s", snap.xmr_measured_hs),
            "Merge ~+20%".into(),
            format!("${:.4}", xmr_xtm.combined_usd_per_day),
            format!("${:.4}", xmr_elec_day),
            format!("${:.4}", xmr_xtm.net_usd_per_day_after_power),
            format!("${:.5}/kWh", xmr_xtm.break_even_kwh_usd),
            "P2Pool-Nano".into(),
        ],
        vec![
            "LTC + DOGE Aux".into(),
            format!("{:.2} kH/s", snap.ltc_measured_khs),
            format!("DOGE {:.1}%", scrypt_aux.doge_share_pct),
            format!("${:.5}", scrypt_aux.combined_usd_per_day),
            format!("${:.4}", ltc_elec_day),
            format!("${:.4}", scrypt_aux.combined_usd_per_day - ltc_elec_day),
            "Merged Scrypt".into(),
            "AuxPoW".into(),
        ],
        vec![
            "ETH PoS".into(),
            "0 (PoS)".into(),
            "PoS Only".into(),
            "N/A".into(),
            "—".into(),
            "—".into(),
            "—".into(),
            "PoS".into(),
        ],
    ]
    .into_iter()
    .map(Row::new)
    .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(12),
            Constraint::Length(14),
            Constraint::Length(11),
            Constraint::Length(10),
            Constraint::Length(11),
            Constraint::Length(14),
            Constraint::Min(11),
        ],
    )
    .header(
        Row::new(["Algorithm", "Local Rate", "Est Coin/Day", "Gross USD", "Elec USD", "Net Profit", "Break-Even", "Solo ETA"])
            .style(Style::default().fg(ACCENT_CYAN).add_modifier(Modifier::BOLD)),
    )
    .block(card_block(
        &format!(
            "Real-Time Mining Economics (Tariff ${:.3}/kWh [+/- adjust] | Pool Fee {:.1}% | Estimates != Confirmed Payouts)",
            kwh_rate, snap.settings.pool_fee_pct
        ),
        true,
    ));
    f.render_widget(table, area);
}

pub fn render_network_diagnostics(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(7)])
        .split(area);

    let rows: Vec<Row> = snap
        .adapter_health
        .iter()
        .map(|h| {
            let age = h
                .age_secs()
                .map(|s| format!("{}s", s))
                .unwrap_or_else(|| "—".into());
            Row::new(vec![
                Cell::from(h.name.clone()),
                Cell::from(h.endpoint.clone()),
                Cell::from(Line::from(freshness_span(h.status))),
                Cell::from(
                    h.latency_ms
                        .map(|ms| format!("{} ms", ms))
                        .unwrap_or_else(|| "—".into()),
                ),
                Cell::from(age),
                Cell::from(format!("{} / {}", h.retries, h.cache_hits)),
                Cell::from(h.last_error.clone().unwrap_or_else(|| "OK".into())),
            ])
        })
        .collect();

    f.render_widget(
        Table::new(
            rows,
            [
                Constraint::Length(22),
                Constraint::Length(24),
                Constraint::Length(13),
                Constraint::Length(9),
                Constraint::Length(6),
                Constraint::Length(10),
                Constraint::Min(16),
            ],
        )
        .header(
            Row::new([
                "Adapter",
                "Endpoint",
                "Status",
                "Latency",
                "Age",
                "Retry/Hit",
                "Last Error",
            ])
            .style(Style::default().fg(ACCENT_CYAN)),
        )
        .block(card_block(
            "Data Collection Adapter Health & Caching Status ([r] Probe)",
            true,
        )),
        chunks[0],
    );

    let pool_rows: Vec<Row> = if snap.wallet_overview.pool_probes.is_empty() {
        vec![Row::new([
            "Press [r] to run live Stratum TCP subscribe reachability probes",
            "—",
            "—",
        ])]
    } else {
        snap.wallet_overview
            .pool_probes
            .iter()
            .map(|p| {
                Row::new(vec![
                    p.endpoint.clone(),
                    if p.reachable {
                        format!("REACHABLE ({} ms)", p.latency_ms.unwrap_or(0))
                    } else {
                        "UNREACHABLE".into()
                    },
                    p.detail.clone(),
                ])
            })
            .collect()
    };
    f.render_widget(
        Table::new(
            pool_rows,
            [
                Constraint::Length(24),
                Constraint::Length(20),
                Constraint::Min(24),
            ],
        )
        .block(card_block("Stratum Pool Reachability", false)),
        chunks[1],
    );
}

pub fn render_reports(f: &mut Frame, area: Rect, snap: &EngineSnapshot, state: &TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let files = list_existing_reports();
    let f_rows: Vec<Row> = files
        .iter()
        .skip(state.table_scroll)
        .map(|(n, sz)| Row::new(vec![n.clone(), format!("{:.1} KiB", (*sz as f64) / 1024.0)]))
        .collect();
    f.render_widget(
        Table::new(f_rows, [Constraint::Min(28), Constraint::Length(12)])
            .header(
                Row::new(["Report File (reports/)", "Size"])
                    .style(Style::default().fg(ACCENT_CYAN)),
            )
            .block(card_block(
                "Generated JSON / CSV / Markdown Reports ([e] Export Bundle)",
                true,
            )),
        chunks[0],
    );

    let h_rows: Vec<Row> = snap
        .exec_history
        .iter()
        .rev()
        .take(20)
        .map(|e| {
            Row::new(vec![
                e.timestamp_unix.to_string(),
                e.task.clone(),
                e.status.clone(),
                e.detail.clone(),
            ])
        })
        .collect();
    f.render_widget(
        Table::new(
            h_rows,
            [
                Constraint::Length(12),
                Constraint::Length(20),
                Constraint::Length(10),
                Constraint::Min(18),
            ],
        )
        .header(
            Row::new(["Unix TS", "Task", "Status", "Detail"])
                .style(Style::default().fg(ACCENT_TEAL)),
        )
        .block(card_block("TUI Execution History", false)),
        chunks[1],
    );
}

pub fn render_settings(f: &mut Frame, area: Rect, snap: &EngineSnapshot, state: &TuiState) {
    let s = &snap.settings;
    let items = [
        (
            "Hardware Refresh Interval",
            format!("{} sec", s.hw_interval_secs),
        ),
        (
            "Market REST Poll Interval",
            format!("{} sec", s.market_interval_secs),
        ),
        (
            "Blockchain Explorer Poll Interval",
            format!("{} sec", s.blockchain_interval_secs),
        ),
        (
            "Wallet RPC Poll Interval",
            format!("{} sec", s.wallet_interval_secs),
        ),
        (
            "Electricity Tariff (USD / kWh)",
            format!("${:.3}/kWh", s.electricity_usd_per_kwh),
        ),
        (
            "Price Currency Display",
            if s.display_inr {
                "INR (Indian Rupee)".into()
            } else {
                "USD (US Dollar)".into()
            },
        ),
    ];

    let rows: Vec<Row> = items
        .iter()
        .enumerate()
        .map(|(idx, (k, v))| {
            let st = if idx == state.settings_cursor {
                Style::default()
                    .bg(BG_HIGHLIGHT)
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_PRIMARY)
            };
            Row::new(vec![Cell::from(*k), Cell::from(v.clone())]).style(st)
        })
        .collect();

    f.render_widget(
        Table::new(rows, [Constraint::Min(30), Constraint::Length(24)])
            .header(
                Row::new(["Setting (Up/Down select, +/- modify)", "Active Value"])
                    .style(Style::default().fg(ACCENT_TEAL)),
            )
            .block(card_block(
                "TUI Refresh, Currency & Economic Controls",
                true,
            )),
        area,
    );
}

pub fn render_help_modal(f: &mut Frame, area: Rect) {
    let box_area = centered_rect(72, 65, area);
    f.render_widget(Clear, box_area);
    let help = vec![
        Line::from(Span::styled(
            "OmniHash-Engine v0.6.0 Keyboard & Mouse Guide",
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(
            "  [1..9, 0, d, o, s] Jump directly to any of the 13 screens (or click sidebar)",
        ),
        Line::from("  [F1] / [F2] / [F3] Mining Explanation | Hardware | Live Pool & Shares"),
        Line::from("  [F4] / [F5] / [F6] Earnings & Payouts | Mining Event Log | Session History"),
        Line::from(
            "  [L] / [D] / [S]    Live Pool Auth | Start Dry-Run Sim | Graceful Stop Mining",
        ),
        Line::from("  [Tab / Shift+Tab]  Cycle screens left / right"),
        Line::from("  [[ / ]]            Cycle active coin (BTC / XMR / LTC / ETH / ETC / ERG)"),
        Line::from("  [/] / [Esc]        Filter Benchmarks or Market table live"),
        Line::from("  [v] / [b] / [x]    Verify Suite | BTC Calibration | XMR Calibration"),
        Line::from("  [R] / [t] / [e]    Run-All Pipeline | Co-Exec Stress | Export Reports"),
        Line::from("  [p] / [r] / [K]    Pause/Resume | Refresh Probe | Cancel Active Run"),
        Line::from("  [u] / [+ / -]      Toggle USD/INR | Adjust electricity kWh / Settings"),
        Line::from("  [?] / [Q]          Toggle Help | Stop Workers & Quit cleanly"),
    ];
    f.render_widget(
        Paragraph::new(help)
            .wrap(Wrap { trim: true })
            .block(card_block("Interactive Help (?)", true).style(Style::default().bg(BG_SURFACE))),
        box_area,
    );
}

pub fn render_live_mining_auth_modal(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let box_area = centered_rect(68, 42, area);
    f.render_widget(Clear, box_area);
    let elig: Vec<String> = snap
        .mining
        .workers
        .iter()
        .filter(|w| {
            matches!(
                w.status,
                crate::mining_engine::WorkerEligibilityStatus::Eligible
                    | crate::mining_engine::WorkerEligibilityStatus::Running
            )
        })
        .map(|w| {
            format!(
                "{} -> {} ({})",
                w.coin.ticker(),
                w.pool_endpoint,
                w.masked_payout_address
            )
        })
        .collect();
    let lines = vec![
        Line::from(Span::styled(
            "EXPLICIT LIVE POOL MINING AUTHORIZATION REQUIRED",
            Style::default()
                .fg(STATUS_WARN)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("OmniHash will start continuous hardware hashing and submit real PoW shares ONLY for validated configured targets:"),
        Line::from(if elig.is_empty() {
            "  <No configured pools found — configure `wallet add` / `wallet monero connect` or press [D] for --dry-run>".to_string()
        } else {
            format!("  {}", elig.join(" | "))
        }),
        Line::from(""),
        Line::from("Thermal guardrails and watch-only key isolation remain active."),
        Line::from(""),
        Line::from(vec![
            Span::styled("  [Y] ", Style::default().fg(STATUS_OK).add_modifier(Modifier::BOLD)),
            Span::raw("Authorize & Start Live Mining    "),
            Span::styled("[N / Esc] ", Style::default().fg(STATUS_ERR).add_modifier(Modifier::BOLD)),
            Span::raw("Stay Read-Only"),
        ]),
    ];
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(
            card_block("Confirm Live Pool Mining Session", true)
                .border_style(Style::default().fg(BORDER_FOCUS))
                .style(Style::default().bg(BG_SURFACE)),
        ),
        box_area,
    );
}

pub fn render_explain_modal(f: &mut Frame, area: Rect) {
    let box_area = centered_rect(84, 78, area);
    f.render_widget(Clear, box_area);
    let lines: Vec<Line> = crate::mining_engine::mining_explanation_lines()
        .into_iter()
        .map(|s| {
            let style = if s.starts_with('[') || s.starts_with("===") {
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_PRIMARY)
            };
            Line::from(Span::styled(s, style))
        })
        .collect();
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(
            card_block("How OmniHash Live Mining Works ([F1] / [Esc] close)", true)
                .style(Style::default().bg(BG_SURFACE)),
        ),
        box_area,
    );
}

pub fn render_event_log_modal(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let box_area = centered_rect(82, 72, area);
    f.render_widget(Clear, box_area);
    let mut lines: Vec<Line> = snap
        .mining
        .events
        .iter()
        .rev()
        .take(28)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|ev| {
            let color = match ev.tag.as_str() {
                "ACCEPT" => STATUS_OK,
                "REJECT" | "WARN" => STATUS_ERR,
                "SHARE" | "SUBMIT" => ACCENT_CYAN,
                "MINING" | "TELEMETRY" => ACCENT_TEAL,
                _ => TEXT_PRIMARY,
            };
            Line::from(vec![
                Span::styled(
                    format!("[{}] ", ev.time_hms),
                    Style::default().fg(TEXT_MUTED),
                ),
                Span::styled(
                    format!("[{}] ", ev.tag),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(ev.message.clone()),
            ])
        })
        .collect();
    if lines.is_empty() {
        lines.push(Line::from("No live mining events emitted yet."));
    }
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(
            card_block("Live Mining Event Stream ([F5] / [Esc] close)", true)
                .style(Style::default().bg(BG_SURFACE)),
        ),
        box_area,
    );
}

pub fn render_history_modal(f: &mut Frame, area: Rect, snap: &EngineSnapshot) {
    let box_area = centered_rect(82, 68, area);
    f.render_widget(Clear, box_area);
    let rows: Vec<Row> = snap
        .mining
        .history
        .iter()
        .take(20)
        .map(|h| {
            Row::new(vec![
                h.session_id.clone(),
                if h.is_simulated {
                    "SIM_LOCAL"
                } else {
                    "LIVE_POOL"
                }
                .to_string(),
                h.mode.clone(),
                crate::mining_engine::format_duration_hms(h.runtime_secs),
                h.total_hashes.to_string(),
                format!("{}/{}", h.shares_accepted, h.shares_rejected),
            ])
        })
        .collect();
    f.render_widget(
        Table::new(
            rows,
            [
                Constraint::Length(22),
                Constraint::Length(11),
                Constraint::Length(12),
                Constraint::Length(10),
                Constraint::Length(14),
                Constraint::Length(12),
            ],
        )
        .header(
            Row::new([
                "Session ID",
                "Type",
                "Mode",
                "Runtime",
                "Hashes",
                "Acc / Rej",
            ])
            .style(Style::default().fg(ACCENT_TEAL)),
        )
        .block(
            card_block(
                "Persisted Mining History (reports/mining/daily_summary.json | [F6]/[Esc] close)",
                true,
            )
            .style(Style::default().bg(BG_SURFACE)),
        ),
        box_area,
    );
}

pub fn render_stress_auth_modal(f: &mut Frame, area: Rect) {
    let box_area = centered_rect(64, 34, area);
    f.render_widget(Clear, box_area);
    let lines = vec![
        Line::from(Span::styled("AUTHORIZATION REQUIRED: Intensive Hardware Stress Test", Style::default().fg(STATUS_WARN).add_modifier(Modifier::BOLD))),
        Line::from(""),
        Line::from("This launches simultaneous GTX 1650 Ti OpenCL SHA-256d + Ryzen 5 4600H RandomX 6T execution for 6 seconds under thermal/power guardrails."),
        Line::from(""),
        Line::from(vec![
            Span::styled("  [Y] ", Style::default().fg(STATUS_OK).add_modifier(Modifier::BOLD)),
            Span::raw("Authorize & Run Stress Test    "),
            Span::styled("[N / Esc] ", Style::default().fg(STATUS_ERR).add_modifier(Modifier::BOLD)),
            Span::raw("Cancel"),
        ]),
    ];
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(
            card_block("Confirm Stress Execution", true)
                .border_style(Style::default().fg(BORDER_FOCUS))
                .style(Style::default().bg(BG_SURFACE)),
        ),
        box_area,
    );
}

fn centered_rect(pct_x: u16, pct_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - pct_y) / 2),
            Constraint::Percentage(pct_y),
            Constraint::Percentage((100 - pct_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - pct_x) / 2),
            Constraint::Percentage(pct_x),
            Constraint::Percentage((100 - pct_x) / 2),
        ])
        .split(vert[1])[1]
}
