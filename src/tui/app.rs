use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;

use crate::adapters::CoinId;
use crate::orchestrator::{EngineCommand, EngineCoordinator, EngineSnapshot};

use super::theme::ScreenId;

#[derive(Debug, Clone)]
pub struct TuiState {
    pub screen: ScreenId,
    pub selected_coin_idx: usize,
    pub table_scroll: usize,
    pub log_scroll: usize,
    pub search_mode: bool,
    pub search_query: String,
    pub show_help: bool,
    pub show_explain_modal: bool,
    pub show_event_log_modal: bool,
    pub show_history_modal: bool,
    pub pending_stress_auth: bool,
    pub pending_live_mining_auth: bool,
    pub should_quit: bool,
    pub sidebar_rects: Vec<(Rect, ScreenId)>,
    pub settings_cursor: usize,
}

impl Default for TuiState {
    fn default() -> Self {
        Self {
            screen: ScreenId::Overview,
            selected_coin_idx: 0,
            table_scroll: 0,
            log_scroll: 0,
            search_mode: false,
            search_query: String::new(),
            show_help: false,
            show_explain_modal: false,
            show_event_log_modal: false,
            show_history_modal: false,
            pending_stress_auth: false,
            pending_live_mining_auth: false,
            should_quit: false,
            sidebar_rects: Vec::new(),
            settings_cursor: 0,
        }
    }
}

impl TuiState {
    pub fn selected_coin(&self) -> CoinId {
        let coins = CoinId::all();
        coins[self.selected_coin_idx % coins.len()]
    }

    pub fn cycle_coin(&mut self, delta: isize) {
        let len = CoinId::all().len() as isize;
        let next = (self.selected_coin_idx as isize + delta).rem_euclid(len);
        self.selected_coin_idx = next as usize;
    }

    pub fn cycle_screen(&mut self, delta: isize) {
        let all = ScreenId::all();
        let len = all.len() as isize;
        let next = (self.screen.index() as isize + delta).rem_euclid(len);
        self.screen = all[next as usize];
        self.table_scroll = 0;
    }

    pub fn handle_key(
        &mut self,
        key: KeyEvent,
        coord: Option<&EngineCoordinator>,
        snap: &EngineSnapshot,
    ) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c')) {
            self.should_quit = true;
            return;
        }

        // Authorization confirmation modal for stress-max
        if self.pending_stress_auth {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.pending_stress_auth = false;
                    if let Some(c) = coord {
                        c.send(EngineCommand::RunStressMaxAuthorized);
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.pending_stress_auth = false;
                }
                _ => {}
            }
            return;
        }

        // Authorization confirmation modal for live pool mining
        if self.pending_live_mining_auth {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.pending_live_mining_auth = false;
                    self.screen = ScreenId::MiningEngine;
                    if let Some(c) = coord {
                        c.send(EngineCommand::StartAuthorizedLiveMining);
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.pending_live_mining_auth = false;
                }
                _ => {}
            }
            return;
        }

        // Help & v0.5.1 Function-Key modals
        if self.show_help
            || self.show_explain_modal
            || self.show_event_log_modal
            || self.show_history_modal
        {
            if matches!(
                key.code,
                KeyCode::Esc
                    | KeyCode::Char('?')
                    | KeyCode::Char('q')
                    | KeyCode::F(1)
                    | KeyCode::F(5)
                    | KeyCode::F(6)
            ) {
                self.show_help = false;
                self.show_explain_modal = false;
                self.show_event_log_modal = false;
                self.show_history_modal = false;
            }
            return;
        }

        // Interactive table search bar
        if self.search_mode {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => self.search_mode = false,
                KeyCode::Backspace => {
                    self.search_query.pop();
                }
                KeyCode::Char(c) => {
                    self.search_query.push(c);
                    self.table_scroll = 0;
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Char('Q') => {
                if let Some(c) = coord {
                    c.send(EngineCommand::StopLiveMining);
                }
                self.should_quit = true;
            }
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::F(1) => self.show_explain_modal = !self.show_explain_modal,
            KeyCode::F(2) => self.screen = ScreenId::Hardware,
            KeyCode::F(3) => self.screen = ScreenId::MiningEngine,
            KeyCode::F(4) => self.screen = ScreenId::WalletSecurity,
            KeyCode::F(5) => self.show_event_log_modal = !self.show_event_log_modal,
            KeyCode::F(6) => self.show_history_modal = !self.show_history_modal,
            KeyCode::Char('S') => {
                if let Some(c) = coord {
                    c.send(EngineCommand::StopLiveMining);
                }
            }
            KeyCode::Char('L') => {
                self.pending_live_mining_auth = true;
            }
            KeyCode::Char('D') => {
                self.screen = ScreenId::MiningEngine;
                if let Some(c) = coord {
                    c.send(EngineCommand::StartDryRunMining);
                }
            }
            KeyCode::Char('/') => {
                self.search_mode = true;
            }
            KeyCode::Esc if !self.search_query.is_empty() => {
                self.search_query.clear();
                self.table_scroll = 0;
            }
            KeyCode::Tab | KeyCode::Right => self.cycle_screen(1),
            KeyCode::BackTab | KeyCode::Left => self.cycle_screen(-1),
            KeyCode::Up | KeyCode::Char('k') => {
                if self.screen == ScreenId::Settings {
                    self.settings_cursor = self.settings_cursor.saturating_sub(1);
                } else {
                    self.table_scroll = self.table_scroll.saturating_sub(1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.screen == ScreenId::Settings {
                    self.settings_cursor = (self.settings_cursor + 1).min(5);
                } else {
                    self.table_scroll = self.table_scroll.saturating_add(1);
                }
            }
            KeyCode::PageUp => self.log_scroll = self.log_scroll.saturating_add(3),
            KeyCode::PageDown => self.log_scroll = self.log_scroll.saturating_sub(3),
            KeyCode::Char('[') => self.cycle_coin(-1),
            KeyCode::Char(']') => self.cycle_coin(1),

            // Screen hotkeys
            KeyCode::Char('1') => self.screen = ScreenId::Overview,
            KeyCode::Char('2') => self.screen = ScreenId::Hardware,
            KeyCode::Char('3') => self.screen = ScreenId::MarketIntelligence,
            KeyCode::Char('4') => self.screen = ScreenId::NetworkExplorer,
            KeyCode::Char('5') => self.screen = ScreenId::MiningEngine,
            KeyCode::Char('6') => self.screen = ScreenId::Benchmarks,
            KeyCode::Char('7') => self.screen = ScreenId::CryptoVerify,
            KeyCode::Char('8') => self.screen = ScreenId::WalletSecurity,
            KeyCode::Char('9') => self.screen = ScreenId::Profitability,
            KeyCode::Char('0') => self.screen = ScreenId::StressTesting,
            KeyCode::Char('d') => self.screen = ScreenId::NetworkDiagnostics,
            KeyCode::Char('o') => self.screen = ScreenId::Reports,
            KeyCode::Char('s') => self.screen = ScreenId::Settings,

            // Live Orchestrator Actions
            KeyCode::Char('p') => {
                if let Some(c) = coord {
                    c.send(EngineCommand::TogglePause);
                }
            }
            KeyCode::Char('K') => {
                if let Some(c) = coord {
                    c.send(EngineCommand::CancelActive);
                }
            }
            KeyCode::Char('r') => {
                if let Some(c) = coord {
                    if self.screen == ScreenId::NetworkDiagnostics {
                        c.send(EngineCommand::RunNetworkDiagnostics);
                    } else {
                        c.send(EngineCommand::ForceRefreshAll);
                    }
                }
            }
            KeyCode::Char('v') => {
                if let Some(c) = coord {
                    c.send(EngineCommand::RunVerificationSuite);
                }
            }
            KeyCode::Char('b') => {
                if let Some(c) = coord {
                    c.send(EngineCommand::RunQuickBtcBenchmark);
                }
            }
            KeyCode::Char('x') => {
                if let Some(c) = coord {
                    c.send(EngineCommand::RunQuickRandomXBenchmark);
                }
            }
            KeyCode::Char('R') => {
                if let Some(c) = coord {
                    c.send(EngineCommand::RunRunAllPipeline);
                }
            }
            KeyCode::Char('e') => {
                if let Some(c) = coord {
                    c.send(EngineCommand::ExportReports);
                }
            }
            KeyCode::Char('t') => {
                self.pending_stress_auth = true;
            }
            KeyCode::Char('u') => {
                let mut ns = snap.settings.clone();
                ns.display_inr = !ns.display_inr;
                if let Some(c) = coord {
                    c.send(EngineCommand::UpdateSettings(ns));
                }
            }
            KeyCode::Char('+') | KeyCode::Char('=') => {
                let mut ns = snap.settings.clone();
                if self.screen == ScreenId::Settings {
                    adjust_setting(&mut ns, self.settings_cursor, 1);
                } else {
                    ns.electricity_usd_per_kwh = (ns.electricity_usd_per_kwh + 0.01).min(1.5);
                }
                if let Some(c) = coord {
                    c.send(EngineCommand::UpdateSettings(ns));
                }
            }
            KeyCode::Char('-') => {
                let mut ns = snap.settings.clone();
                if self.screen == ScreenId::Settings {
                    adjust_setting(&mut ns, self.settings_cursor, -1);
                } else {
                    ns.electricity_usd_per_kwh = (ns.electricity_usd_per_kwh - 0.01).max(0.0);
                }
                if let Some(c) = coord {
                    c.send(EngineCommand::UpdateSettings(ns));
                }
            }
            _ => {}
        }
    }

    pub fn handle_mouse(&mut self, m: MouseEvent) {
        if let MouseEventKind::Down(MouseButton::Left) = m.kind {
            for (rect, scr) in &self.sidebar_rects {
                if m.column >= rect.x
                    && m.column < rect.x + rect.width
                    && m.row >= rect.y
                    && m.row < rect.y + rect.height
                {
                    self.screen = *scr;
                    self.table_scroll = 0;
                    break;
                }
            }
        }
    }
}

fn adjust_setting(ns: &mut crate::orchestrator::OrchestratorSettings, row: usize, dir: i32) {
    match row {
        0 => {
            ns.hw_interval_secs = (ns.hw_interval_secs as i64 + dir as i64).clamp(1, 10) as u64;
        }
        1 => {
            ns.market_interval_secs =
                (ns.market_interval_secs as i64 + (dir * 2) as i64).clamp(5, 120) as u64;
        }
        2 => {
            ns.blockchain_interval_secs =
                (ns.blockchain_interval_secs as i64 + (dir * 5) as i64).clamp(10, 300) as u64;
        }
        3 => {
            ns.wallet_interval_secs =
                (ns.wallet_interval_secs as i64 + (dir * 5) as i64).clamp(10, 120) as u64;
        }
        4 => {
            ns.electricity_usd_per_kwh =
                (ns.electricity_usd_per_kwh + (dir as f64) * 0.01).clamp(0.0, 2.0);
        }
        _ => {
            ns.display_inr = !ns.display_inr;
        }
    }
}
