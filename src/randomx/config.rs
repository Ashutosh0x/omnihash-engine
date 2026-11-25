use crate::wallet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RandomXMemoryMode {
    Auto,
    Light,
    Fast,
}

impl RandomXMemoryMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "light" => Ok(Self::Light),
            "fast" => Ok(Self::Fast),
            other => Err(format!(
                "Unsupported RandomX memory mode '{}'. Use auto, light, or fast.",
                other
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Fast => "fast",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RandomXExecMode {
    Auto,
    Jit,
    Interpreter,
}

impl RandomXExecMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "jit" => Ok(Self::Jit),
            "interpreter" | "interp" => Ok(Self::Interpreter),
            other => Err(format!(
                "Unsupported RandomX execution mode '{}'. Use auto, jit, or interpreter.",
                other
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Jit => "jit",
            Self::Interpreter => "interpreter",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RandomXAesMode {
    Auto,
    Hard,
    Soft,
}

impl RandomXAesMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "hard" | "aes-ni" => Ok(Self::Hard),
            "soft" | "soft-aes" => Ok(Self::Soft),
            other => Err(format!(
                "Unsupported AES mode '{}'. Use auto, hard, or soft.",
                other
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RandomXConfig {
    pub threads: usize,
    pub mem_mode: RandomXMemoryMode,
    pub exec_mode: RandomXExecMode,
    pub aes_mode: RandomXAesMode,
    pub huge_pages: bool,
    pub secure_jit: bool,
    pub allow_fallback: bool,
    pub max_cpu_temp_c: f64,
    pub max_ram_used_pct: f64,
    pub batch_nonces: u32,
    pub electricity_usd_per_kwh: f64,
    pub pool_fee_pct: f64,
    pub cpu_affinity_offset: usize,
}

impl Default for RandomXConfig {
    fn default() -> Self {
        Self {
            threads: 0, // Resolved dynamically to physical cores
            mem_mode: RandomXMemoryMode::Auto,
            exec_mode: RandomXExecMode::Auto,
            aes_mode: RandomXAesMode::Auto,
            huge_pages: true,
            secure_jit: false,
            allow_fallback: true,
            max_cpu_temp_c: 90.0,
            max_ram_used_pct: 90.0,
            batch_nonces: 64,
            electricity_usd_per_kwh: 0.12,
            pool_fee_pct: 1.0,
            cpu_affinity_offset: 0,
        }
    }
}

impl RandomXConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !self.max_cpu_temp_c.is_finite()
            || self.max_cpu_temp_c < 55.0
            || self.max_cpu_temp_c > 105.0
        {
            return Err(format!(
                "max_cpu_temp_c must be between 55.0 and 105.0 C (got {})",
                self.max_cpu_temp_c
            ));
        }
        if !self.max_ram_used_pct.is_finite()
            || self.max_ram_used_pct < 50.0
            || self.max_ram_used_pct > 99.5
        {
            return Err(format!(
                "max_ram_used_pct must be between 50.0 and 99.5 (got {})",
                self.max_ram_used_pct
            ));
        }
        if self.batch_nonces == 0 || self.batch_nonces > 65_536 {
            return Err("batch_nonces must be between 1 and 65536".to_string());
        }
        if !self.electricity_usd_per_kwh.is_finite() || self.electricity_usd_per_kwh < 0.0 {
            return Err("electricity_usd_per_kwh cannot be negative".to_string());
        }
        if !self.pool_fee_pct.is_finite() || self.pool_fee_pct < 0.0 || self.pool_fee_pct >= 100.0 {
            return Err("pool_fee_pct must be in [0.0, 100.0)".to_string());
        }
        Ok(())
    }
}

/// Validates that pool credentials / payout inputs contain ONLY public mining identifiers
/// and strictly reject Monero spend keys, view keys, 25-word seed phrases, or passwords.
pub fn validate_mining_credentials_safe(login: &str, pass: &str) -> Result<(), String> {
    if login.trim().is_empty() {
        return Err("BLOCKED: Pool login / public Monero address cannot be empty.".to_string());
    }
    if let Some(reason) = wallet::detect_secret_material(login) {
        return Err(format!(
            "SECURITY BLOCK in pool login field: {} Only public receiving addresses are allowed.",
            reason
        ));
    }
    if let Some(reason) = wallet::detect_secret_material(pass) {
        return Err(format!(
            "SECURITY BLOCK in pool password field: {} Never supply wallet keys or seeds here.",
            reason
        ));
    }
    let lower_login = login.to_ascii_lowercase();
    for forbidden in [
        "spend_key",
        "view_key",
        "secret_spend",
        "secret_view",
        "mnemonic",
        "seed_phrase",
        "transfer",
        "sign_transfer",
    ] {
        if lower_login.contains(forbidden) {
            return Err(format!(
                "SECURITY BLOCK: Forbidden wallet secret keyword '{}' rejected in miner config.",
                forbidden
            ));
        }
    }
    Ok(())
}

/// Extracts and validates the public Monero receiving address prefix from `<ADDR>`,
/// `<ADDR>.<WORKER>`, `<ADDR>+<DIFF>`, or `<ADDR>@<RIG>`.
pub fn validate_public_monero_login_address(
    login: &str,
    env: wallet::NetworkEnv,
    hw: Option<&crate::ffi::OmniHashHardwareInfo>,
) -> Result<wallet::AddressValidation, String> {
    validate_mining_credentials_safe(login, "")?;
    let trimmed = login.trim();
    let base_addr = trimmed
        .split(['.', '+', '@', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();

    let res = wallet::validate_address(base_addr, wallet::NetworkKind::Monero, env, hw);
    if !res.valid {
        return Err(format!(
            "Invalid Monero public receiving address in login: {}",
            res.error
                .unwrap_or_else(|| "unknown validation error".to_string())
        ));
    }
    Ok(res)
}
