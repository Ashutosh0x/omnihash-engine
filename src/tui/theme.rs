use ratatui::style::{Color, Modifier, Style};

// Deep Navy / Obsidian + Teal / Cyan Palette
pub const BG_PRIMARY: Color = Color::Rgb(10, 14, 23);
pub const BG_SURFACE: Color = Color::Rgb(15, 22, 36);
pub const BG_HIGHLIGHT: Color = Color::Rgb(24, 36, 58);

pub const BORDER_MUTED: Color = Color::Rgb(40, 56, 84);
pub const BORDER_FOCUS: Color = Color::Rgb(34, 211, 238);

pub const ACCENT_CYAN: Color = Color::Rgb(56, 189, 248);
pub const ACCENT_TEAL: Color = Color::Rgb(20, 184, 166);
pub const TEXT_PRIMARY: Color = Color::Rgb(226, 232, 240);
pub const TEXT_MUTED: Color = Color::Rgb(136, 152, 178);

pub const STATUS_OK: Color = Color::Rgb(52, 211, 153);
pub const STATUS_WARN: Color = Color::Rgb(251, 191, 36);
pub const STATUS_ERR: Color = Color::Rgb(248, 113, 113);
pub const STATUS_DIM: Color = Color::Rgb(100, 116, 139);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenId {
    Overview = 0,
    Hardware = 1,
    MarketIntelligence = 2,
    NetworkExplorer = 3,
    MiningEngine = 4,
    Benchmarks = 5,
    CryptoVerify = 6,
    WalletSecurity = 7,
    Profitability = 8,
    StressTesting = 9,
    NetworkDiagnostics = 10,
    Reports = 11,
    Settings = 12,
}

impl ScreenId {
    pub fn all() -> [Self; 13] {
        [
            Self::Overview,
            Self::Hardware,
            Self::MarketIntelligence,
            Self::NetworkExplorer,
            Self::MiningEngine,
            Self::Benchmarks,
            Self::CryptoVerify,
            Self::WalletSecurity,
            Self::Profitability,
            Self::StressTesting,
            Self::NetworkDiagnostics,
            Self::Reports,
            Self::Settings,
        ]
    }

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn shortcut(self) -> &'static str {
        match self {
            Self::Overview => "1",
            Self::Hardware => "2",
            Self::MarketIntelligence => "3",
            Self::NetworkExplorer => "4",
            Self::MiningEngine => "5",
            Self::Benchmarks => "6",
            Self::CryptoVerify => "7",
            Self::WalletSecurity => "8",
            Self::Profitability => "9",
            Self::StressTesting => "0",
            Self::NetworkDiagnostics => "d",
            Self::Reports => "o",
            Self::Settings => "s",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Hardware => "Hardware",
            Self::MarketIntelligence => "Market Intel",
            Self::NetworkExplorer => "Network Explorer",
            Self::MiningEngine => "Mining Engine",
            Self::Benchmarks => "Benchmarks",
            Self::CryptoVerify => "Crypto Security",
            Self::WalletSecurity => "Wallet Security",
            Self::Profitability => "Profitability",
            Self::StressTesting => "Stress Testing",
            Self::NetworkDiagnostics => "Net Diagnostics",
            Self::Reports => "Reports",
            Self::Settings => "Settings",
        }
    }
}

pub fn base_bg_style() -> Style {
    Style::default().bg(BG_PRIMARY).fg(TEXT_PRIMARY)
}

pub fn title_style(focused: bool) -> Style {
    Style::default()
        .fg(if focused { ACCENT_CYAN } else { ACCENT_TEAL })
        .add_modifier(Modifier::BOLD)
}
