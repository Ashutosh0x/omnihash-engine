use std::env;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct OmniConfig {
    pub pool_host: Option<String>,
    pub pool_user: Option<String>,
    pub pool_pass: String,
    pub pool_tls: bool,
    pub electricity_usd_per_kwh: f64,
    pub pool_fee_pct: f64,
    pub max_gpu_temp_c: f64,
    pub gpu_power_limit_watts: Option<u32>,
}

impl Default for OmniConfig {
    fn default() -> Self {
        Self {
            pool_host: None,
            pool_user: None,
            pool_pass: String::from("x"),
            pool_tls: false,
            electricity_usd_per_kwh: 0.12, // Safe industrial/US average default; never assume $0.00 silently
            pool_fee_pct: 1.0,
            max_gpu_temp_c: 78.0,
            gpu_power_limit_watts: None,
        }
    }
}

impl OmniConfig {
    pub fn load(config_path: Option<&str>) -> Result<Self, String> {
        let mut cfg = Self::default();
        let path_str = config_path.unwrap_or("omnihash.toml");
        if Path::new(path_str).exists() {
            let content = fs::read_to_string(path_str)
                .map_err(|e| format!("Failed reading config '{}': {}", path_str, e))?;
            cfg.apply_toml_lines(&content)?;
        }

        if let Ok(v) = env::var("OMNIHASH_POOL_HOST") {
            if !v.trim().is_empty() {
                cfg.pool_host = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = env::var("OMNIHASH_POOL_USER") {
            if !v.trim().is_empty() {
                cfg.pool_user = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = env::var("OMNIHASH_POOL_PASS") {
            cfg.pool_pass = v;
        }
        if let Ok(v) = env::var("OMNIHASH_POOL_TLS") {
            cfg.pool_tls = matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        if let Ok(v) = env::var("OMNIHASH_ELECTRICITY_USD_KWH") {
            cfg.electricity_usd_per_kwh = v
                .trim()
                .parse::<f64>()
                .map_err(|_| "Invalid OMNIHASH_ELECTRICITY_USD_KWH".to_string())?;
        }
        if let Ok(v) = env::var("OMNIHASH_MAX_GPU_TEMP_C") {
            cfg.max_gpu_temp_c = v
                .trim()
                .parse::<f64>()
                .map_err(|_| "Invalid OMNIHASH_MAX_GPU_TEMP_C".to_string())?;
        }

        cfg.validate()?;
        Ok(cfg)
    }

    fn apply_toml_lines(&mut self, content: &str) -> Result<(), String> {
        for (line_no, raw_line) in content.lines().enumerate() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with('[') {
                continue;
            }
            let (k, v_raw) = line
                .split_once('=')
                .ok_or_else(|| format!("Malformed config line {}", line_no + 1))?;
            let key = k.trim();
            let val = v_raw.trim().trim_matches('"').trim_matches('\'');
            match key {
                "pool_host" => {
                    if !val.is_empty() {
                        self.pool_host = Some(val.to_string());
                    }
                }
                "pool_user" => {
                    if !val.is_empty() {
                        self.pool_user = Some(val.to_string());
                    }
                }
                "pool_pass" => self.pool_pass = val.to_string(),
                "pool_tls" => {
                    self.pool_tls = matches!(val.to_ascii_lowercase().as_str(), "true" | "1");
                }
                "electricity_usd_per_kwh" => {
                    self.electricity_usd_per_kwh = val.parse::<f64>().map_err(|_| {
                        format!("Invalid electricity_usd_per_kwh on line {}", line_no + 1)
                    })?;
                }
                "pool_fee_pct" => {
                    self.pool_fee_pct = val
                        .parse::<f64>()
                        .map_err(|_| format!("Invalid pool_fee_pct on line {}", line_no + 1))?;
                }
                "max_gpu_temp_c" => {
                    self.max_gpu_temp_c = val
                        .parse::<f64>()
                        .map_err(|_| format!("Invalid max_gpu_temp_c on line {}", line_no + 1))?;
                }
                "gpu_power_limit_watts" => {
                    self.gpu_power_limit_watts = Some(val.parse::<u32>().map_err(|_| {
                        format!("Invalid gpu_power_limit_watts on line {}", line_no + 1)
                    })?);
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.electricity_usd_per_kwh.is_finite()
            || self.electricity_usd_per_kwh < 0.0
            || self.electricity_usd_per_kwh > 5.0
        {
            return Err("electricity_usd_per_kwh must be within [0.0, 5.0]".to_string());
        }
        if !self.pool_fee_pct.is_finite() || self.pool_fee_pct < 0.0 || self.pool_fee_pct >= 50.0 {
            return Err("pool_fee_pct must be within [0.0, 50.0)".to_string());
        }
        if !self.max_gpu_temp_c.is_finite()
            || self.max_gpu_temp_c < 45.0
            || self.max_gpu_temp_c > 95.0
        {
            return Err("max_gpu_temp_c must be within [45.0, 95.0]".to_string());
        }
        if let Some(ref hp) = self.pool_host {
            validate_host_port(hp)?;
        }
        Ok(())
    }
}

pub fn validate_host_port(host_port: &str) -> Result<(String, u16), String> {
    let trimmed = host_port.trim();
    if trimmed.is_empty()
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.contains(' ')
    {
        return Err("Invalid host:port string".to_string());
    }
    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| "pool_host must be in host:port format".to_string())?;
    if host.is_empty() {
        return Err("Host cannot be empty".to_string());
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("Invalid port '{}'", port_str))?;
    if port == 0 {
        return Err("Port cannot be 0".to_string());
    }
    Ok((host.to_string(), port))
}

/// Redacts credentials, wallet addresses, and worker keys for safe logging.
pub fn redact_credential(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return "<empty>".to_string();
    }
    if s.len() <= 6 {
        return "***".to_string();
    }
    format!("{}****{}", &s[..4], &s[s.len() - 2..])
}
