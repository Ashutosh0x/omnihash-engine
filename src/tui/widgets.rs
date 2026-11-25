use ratatui::style::{Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::{Block, BorderType, Borders};

use crate::adapters::{CheckStatus, Freshness};

use super::theme::{
    ACCENT_CYAN, BG_SURFACE, BORDER_FOCUS, BORDER_MUTED, STATUS_DIM, STATUS_ERR, STATUS_OK,
    STATUS_WARN,
};

pub fn card_block(title: &str, focused: bool) -> Block<'static> {
    Block::default()
        .title(Span::styled(
            format!(" {} ", title),
            Style::default()
                .fg(if focused {
                    ACCENT_CYAN
                } else {
                    super::theme::ACCENT_TEAL
                })
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if focused { BORDER_FOCUS } else { BORDER_MUTED }))
        .style(Style::default().bg(BG_SURFACE))
}

pub fn freshness_span(f: Freshness) -> Span<'static> {
    let color = match f {
        Freshness::Live => STATUS_OK,
        Freshness::Cached | Freshness::Stale | Freshness::Simulated => STATUS_WARN,
        Freshness::Offline | Freshness::Blocked => STATUS_ERR,
        Freshness::Unavailable | Freshness::PosRetired => STATUS_DIM,
    };
    Span::styled(
        format!("[{}]", f.label()),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    )
}

pub fn check_status_span(s: CheckStatus) -> Span<'static> {
    let color = match s {
        CheckStatus::Pass => STATUS_OK,
        CheckStatus::Fail => STATUS_ERR,
        CheckStatus::Skipped | CheckStatus::Unavailable | CheckStatus::Unverified => STATUS_WARN,
    };
    Span::styled(
        format!("{:<11}", s.label()),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    )
}

pub fn fmt_usd_opt(v: Option<f64>) -> String {
    match v {
        Some(x) if x >= 1000.0 => format!("${:.2}", x),
        Some(x) if x >= 1.0 => format!("${:.3}", x),
        Some(x) => format!("${:.5}", x),
        None => "N/A".to_string(),
    }
}

pub fn fmt_inr_opt(v: Option<f64>) -> String {
    match v {
        Some(x) if x >= 1000.0 => format!("Rs {:.0}", x),
        Some(x) => format!("Rs {:.2}", x),
        None => "N/A".to_string(),
    }
}

pub fn fmt_pct_opt(v: Option<f64>) -> (String, Style) {
    match v {
        Some(p) if p > 0.0 => (format!("+{:.2}%", p), Style::default().fg(STATUS_OK)),
        Some(p) if p < 0.0 => (format!("{:.2}%", p), Style::default().fg(STATUS_ERR)),
        Some(p) => (format!("{:.2}%", p), Style::default().fg(STATUS_DIM)),
        None => ("N/A".to_string(), Style::default().fg(STATUS_DIM)),
    }
}

pub fn fmt_compact_usd(v: Option<f64>) -> String {
    let Some(x) = v else {
        return "N/A".to_string();
    };
    if x >= 1e12 {
        format!("${:.2}T", x / 1e12)
    } else if x >= 1e9 {
        format!("${:.2}B", x / 1e9)
    } else if x >= 1e6 {
        format!("${:.2}M", x / 1e6)
    } else if x >= 1e3 {
        format!("${:.1}K", x / 1e3)
    } else {
        format!("${:.0}", x)
    }
}

pub fn fmt_supply(v: Option<f64>) -> String {
    let Some(x) = v else {
        return "N/A".to_string();
    };
    if x >= 1e6 {
        format!("{:.2}M", x / 1e6)
    } else if x >= 1e3 {
        format!("{:.1}K", x / 1e3)
    } else {
        format!("{:.0}", x)
    }
}

pub fn fmt_hashrate(hs: Option<f64>) -> String {
    let Some(h) = hs else {
        return "N/A".to_string();
    };
    if h >= 1e18 {
        format!("{:.2} EH/s", h / 1e18)
    } else if h >= 1e15 {
        format!("{:.2} PH/s", h / 1e15)
    } else if h >= 1e12 {
        format!("{:.2} TH/s", h / 1e12)
    } else if h >= 1e9 {
        format!("{:.2} GH/s", h / 1e9)
    } else if h >= 1e6 {
        format!("{:.2} MH/s", h / 1e6)
    } else if h >= 1e3 {
        format!("{:.2} kH/s", h / 1e3)
    } else {
        format!("{:.2} H/s", h)
    }
}

pub fn fmt_gib(bytes: u64) -> String {
    format!("{:.2} GiB", (bytes as f64) / (1024.0 * 1024.0 * 1024.0))
}
