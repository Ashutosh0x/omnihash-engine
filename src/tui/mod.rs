pub mod app;
pub mod screens_net;
pub mod screens_sys;
pub mod theme;
pub mod widgets;

use std::io;
use std::time::Duration;

use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, Paragraph};
use ratatui::{Frame, Terminal};

use crate::adapters::CheckStatus;
use crate::config::OmniConfig;
use crate::ffi;
use crate::orchestrator::{EngineCoordinator, EngineSnapshot};

use app::TuiState;
use theme::{
    base_bg_style, title_style, ScreenId, ACCENT_CYAN, ACCENT_TEAL, BG_HIGHLIGHT, BG_SURFACE,
    BORDER_MUTED, STATUS_ERR, STATUS_OK, STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY,
};

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen, DisableMouseCapture);
    }
}

pub fn run_tui_with_opts(
    hw: ffi::OmniHashHardwareInfo,
    app_cfg: OmniConfig,
    auto_run_all: bool,
    auto_dry_run: bool,
    auto_live_authorize: bool,
) -> Result<(), String> {
    enable_raw_mode().map_err(|e| format!("Failed enabling terminal raw mode: {}", e))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)
        .map_err(|e| format!("Failed entering alternate screen: {}", e))?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal =
        Terminal::new(backend).map_err(|e| format!("Failed initializing Ratatui: {}", e))?;

    crate::mining_engine::clear_global_stop_all();
    let coord = EngineCoordinator::start(hw, app_cfg, auto_run_all);
    let mut state = TuiState::default();
    let mut auto_started = false;

    while !state.should_quit {
        if crate::mining_engine::check_global_stop_requested() {
            coord.send(crate::orchestrator::EngineCommand::StopLiveMining);
            state.should_quit = true;
            break;
        }
        let snap = coord.get_snapshot();
        if !auto_started
            && (auto_dry_run || auto_live_authorize)
            && !snap.run_all_active
            && snap.run_all_stage.starts_with("COMPLETE")
        {
            auto_started = true;
            state.screen = ScreenId::MiningEngine;
            if auto_dry_run {
                coord.send(crate::orchestrator::EngineCommand::StartDryRunMining);
            } else if auto_live_authorize {
                coord.send(crate::orchestrator::EngineCommand::StartAuthorizedLiveMining);
            }
        }
        terminal
            .draw(|f| draw_frame(f, &snap, &mut state))
            .map_err(|e| format!("TUI draw error: {}", e))?;

        if event::poll(Duration::from_millis(120)).unwrap_or(false) {
            match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                    state.handle_key(key, Some(&coord), &snap);
                }
                Ok(Event::Mouse(m)) => {
                    state.handle_mouse(m);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

pub fn draw_frame(f: &mut Frame, snap: &EngineSnapshot, state: &mut TuiState) {
    let root = f.area();
    f.render_widget(
        ratatui::widgets::Block::default().style(base_bg_style()),
        root,
    );

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(root);

    render_header(f, outer[0], snap, state);

    // Responsive sidebar: collapse automatically on narrow terminals (< 92 cols)
    let compact = root.width < 92;
    let body_area = if compact {
        state.sidebar_rects.clear();
        outer[1]
    } else {
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(22), Constraint::Min(40)])
            .split(outer[1]);
        render_sidebar(f, body[0], state);
        body[1]
    };

    match state.screen {
        ScreenId::Overview => screens_sys::render_overview(f, body_area, snap, state),
        ScreenId::Hardware => screens_sys::render_hardware(f, body_area, snap),
        ScreenId::MarketIntelligence => {
            screens_net::render_market_intelligence(f, body_area, snap, state)
        }
        ScreenId::NetworkExplorer => {
            screens_net::render_network_explorer(f, body_area, snap, state)
        }
        ScreenId::MiningEngine => screens_sys::render_mining_engine(f, body_area, snap),
        ScreenId::Benchmarks => screens_sys::render_benchmarks(f, body_area, snap, state),
        ScreenId::CryptoVerify => screens_sys::render_crypto_verify(f, body_area, snap),
        ScreenId::WalletSecurity => screens_net::render_wallet_security(f, body_area, snap),
        ScreenId::Profitability => screens_net::render_profitability(f, body_area, snap),
        ScreenId::StressTesting => screens_sys::render_stress_testing(f, body_area, snap),
        ScreenId::NetworkDiagnostics => screens_net::render_network_diagnostics(f, body_area, snap),
        ScreenId::Reports => screens_net::render_reports(f, body_area, snap, state),
        ScreenId::Settings => screens_net::render_settings(f, body_area, snap, state),
    }

    render_footer(f, outer[2], snap, state);

    if state.show_help {
        screens_net::render_help_modal(f, root);
    } else if state.show_explain_modal {
        screens_net::render_explain_modal(f, root);
    } else if state.show_event_log_modal {
        screens_net::render_event_log_modal(f, root, snap);
    } else if state.show_history_modal {
        screens_net::render_history_modal(f, root, snap);
    } else if state.pending_stress_auth {
        screens_net::render_stress_auth_modal(f, root);
    } else if state.pending_live_mining_auth {
        screens_net::render_live_mining_auth_modal(f, root, snap);
    }
}

fn render_header(f: &mut Frame, area: Rect, snap: &EngineSnapshot, state: &TuiState) {
    let any_fail = snap
        .verifications
        .iter()
        .any(|v| v.status == CheckStatus::Fail);
    let all_pass = snap
        .verifications
        .iter()
        .all(|v| v.status == CheckStatus::Pass);
    let sec_span = if any_fail {
        Span::styled(
            "FAIL",
            Style::default().fg(STATUS_ERR).add_modifier(Modifier::BOLD),
        )
    } else if all_pass {
        Span::styled(
            "VERIFIED",
            Style::default().fg(STATUS_OK).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "UNVERIFIED",
            Style::default()
                .fg(STATUS_WARN)
                .add_modifier(Modifier::BOLD),
        )
    };

    let state_span = if snap.paused {
        Span::styled(
            "PAUSED",
            Style::default()
                .fg(STATUS_WARN)
                .add_modifier(Modifier::BOLD),
        )
    } else if let Some(ref task) = snap.active_task {
        Span::styled(
            format!("BUSY: {}", task),
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "LIVE",
            Style::default().fg(STATUS_OK).add_modifier(Modifier::BOLD),
        )
    };

    let hdr = Line::from(vec![
        Span::styled(
            " OmniHash v0.6.0 ",
            Style::default()
                .bg(ACCENT_TEAL)
                .fg(ratatui::style::Color::Black)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  Screen: "),
        Span::styled(state.screen.title(), title_style(true)),
        Span::raw("  |  Coin: "),
        Span::styled(
            state.selected_coin().ticker(),
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  |  CPU {:.0}%  GPU {:.0}C/{:.0}W  RAM {:.0}%  |  Sec: ",
            snap.cpu_util_pct, snap.gpu_temp_c, snap.gpu_watts, snap.ram_used_pct
        )),
        sec_span,
        Span::raw("  |  "),
        state_span,
    ]);

    f.render_widget(
        Paragraph::new(hdr).block(
            ratatui::widgets::Block::default()
                .borders(ratatui::widgets::Borders::ALL)
                .border_style(Style::default().fg(BORDER_MUTED))
                .style(Style::default().bg(BG_SURFACE)),
        ),
        area,
    );
}

fn render_sidebar(f: &mut Frame, area: Rect, state: &mut TuiState) {
    state.sidebar_rects.clear();
    let items: Vec<ListItem> = ScreenId::all()
        .into_iter()
        .enumerate()
        .map(|(idx, s)| {
            let active = s == state.screen;
            let row_rect = Rect::new(
                area.x + 1,
                area.y + 1 + (idx as u16),
                area.width.saturating_sub(2),
                1,
            );
            if idx < (area.height.saturating_sub(2) as usize) {
                state.sidebar_rects.push((row_rect, s));
            }
            let st = if active {
                Style::default()
                    .bg(BG_HIGHLIGHT)
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_PRIMARY)
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("[{}] ", s.shortcut()),
                    Style::default().fg(ACCENT_TEAL),
                ),
                Span::styled(s.title(), st),
            ]))
            .style(st)
        })
        .collect();

    f.render_widget(
        List::new(items).block(
            ratatui::widgets::Block::default()
                .title(Span::styled(" Navigation ", title_style(false)))
                .borders(ratatui::widgets::Borders::ALL)
                .border_style(Style::default().fg(BORDER_MUTED))
                .style(Style::default().bg(BG_SURFACE)),
        ),
        area,
    );
}

fn render_footer(f: &mut Frame, area: Rect, snap: &EngineSnapshot, state: &TuiState) {
    let line = if state.search_mode {
        Line::from(vec![
            Span::styled(
                " / Filter: ",
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "{}█  (Enter confirm, Esc clear)",
                state.search_query
            )),
        ])
    } else {
        let mut keys = "[1-9/0/d/o/s] Screens  [F1] Explain  [F2] HW  [F3] Pool  [F4] Earnings  [F5] Log  [F6] History  [L] Live  [D] Dry-Run  [S] Stop  [?] Help  [Q] Quit".to_string();
        if !state.search_query.is_empty() {
            keys = format!("Filter='{}' [Esc clear] | {}", state.search_query, keys);
        }
        if snap.run_all_active {
            keys = format!("{} | Pipeline: {}", keys, snap.run_all_stage);
        }
        Line::from(Span::styled(keys, Style::default().fg(TEXT_MUTED)))
    };

    f.render_widget(
        Paragraph::new(line).style(Style::default().bg(BG_SURFACE)),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn test_all_13_tui_screens_render_across_terminal_sizes() {
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }
        let cfg = OmniConfig::default();
        let snap = EngineSnapshot::initial(&hw, &cfg);

        for (w, h) in [(140u16, 42u16), (100, 30), (72, 22)] {
            for scr in ScreenId::all() {
                let backend = TestBackend::new(w, h);
                let mut terminal = Terminal::new(backend).unwrap();
                let mut state = TuiState {
                    screen: scr,
                    ..Default::default()
                };
                terminal
                    .draw(|f| draw_frame(f, &snap, &mut state))
                    .expect("Screen render failed");
                if scr == ScreenId::Overview && w >= 100 {
                    let buf = terminal.backend().buffer();
                    let text: String = buf.content().iter().map(|c| c.symbol()).collect();
                    assert!(text.contains("OmniHash v0.6.0"));
                    assert!(text.contains("BTC"));
                    assert!(text.contains("XMR"));
                }
            }
        }
        unsafe {
            ffi::omnihash_cleanup();
        }
    }

    #[test]
    fn test_tui_keyboard_state_navigation_and_stress_auth_gate() {
        let mut hw = ffi::OmniHashHardwareInfo::default();
        unsafe {
            ffi::omnihash_init_hardware(&mut hw);
        }
        let cfg = OmniConfig::default();
        let snap = EngineSnapshot::initial(&hw, &cfg);
        let mut st = TuiState::default();

        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        st.handle_key(
            KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert_eq!(st.screen, ScreenId::MarketIntelligence);
        st.handle_key(
            KeyEvent::new(KeyCode::Char(']'), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert_eq!(st.selected_coin(), crate::adapters::CoinId::Xmr);

        // Stress modal gating: pressing 't' opens confirmation, never launches silently
        st.handle_key(
            KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert!(st.pending_stress_auth);
        st.handle_key(
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert!(!st.pending_stress_auth);

        // F1..F6 & Live Auth modal gating
        st.handle_key(
            KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert!(st.show_explain_modal);
        st.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), None, &snap);
        assert!(!st.show_explain_modal);
        st.handle_key(
            KeyEvent::new(KeyCode::F(3), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert_eq!(st.screen, ScreenId::MiningEngine);
        st.handle_key(
            KeyEvent::new(KeyCode::Char('L'), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert!(st.pending_live_mining_auth);
        st.handle_key(
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert!(!st.pending_live_mining_auth);

        // Help toggle & quit
        st.handle_key(
            KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert!(st.show_help);
        st.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), None, &snap);
        assert!(!st.show_help);
        st.handle_key(
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
            None,
            &snap,
        );
        assert!(st.should_quit);

        unsafe {
            ffi::omnihash_cleanup();
        }
    }
}
