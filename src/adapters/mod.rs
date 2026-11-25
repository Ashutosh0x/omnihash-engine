#![cfg_attr(not(feature = "tui"), allow(dead_code))]

pub mod blockchain;
pub mod json;
pub mod market;
pub mod node_rpc;
pub mod ws_feed;

use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoinId {
    Btc,
    Xmr,
    Ltc,
    Eth,
    Etc,
    Erg,
}

impl CoinId {
    pub fn all() -> [Self; 6] {
        [
            Self::Btc,
            Self::Xmr,
            Self::Ltc,
            Self::Eth,
            Self::Etc,
            Self::Erg,
        ]
    }

    pub fn ticker(self) -> &'static str {
        match self {
            Self::Btc => "BTC",
            Self::Xmr => "XMR",
            Self::Ltc => "LTC",
            Self::Eth => "ETH",
            Self::Etc => "ETC",
            Self::Erg => "ERG",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Btc => "Bitcoin",
            Self::Xmr => "Monero",
            Self::Ltc => "Litecoin",
            Self::Eth => "Ethereum",
            Self::Etc => "Ethereum Classic",
            Self::Erg => "Ergo",
        }
    }

    pub fn algo_label(self) -> &'static str {
        match self {
            Self::Btc => "SHA-256d (PoW)",
            Self::Xmr => "RandomX v1 (CPU PoW)",
            Self::Ltc => "Scrypt-1024-1-1 (PoW)",
            Self::Eth => "Proof-of-Stake (Retired PoW)",
            Self::Etc => "Etchash (GPU PoW)",
            Self::Erg => "Autolykos2 (GPU PoW)",
        }
    }

    pub fn is_pos(self) -> bool {
        matches!(self, Self::Eth)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Live,
    Cached,
    Stale,
    Offline,
    Unavailable,
    PosRetired,
    Blocked,
    Simulated,
}

impl Freshness {
    pub fn label(self) -> &'static str {
        match self {
            Self::Live => "LIVE",
            Self::Cached => "CACHED",
            Self::Stale => "STALE",
            Self::Offline => "OFFLINE",
            Self::Unavailable => "UNAVAILABLE",
            Self::PosRetired => "POS_RETIRED",
            Self::Blocked => "BLOCKED",
            Self::Simulated => "SIMULATED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Fail,
    Skipped,
    Unavailable,
    Unverified,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Skipped => "SKIPPED",
            Self::Unavailable => "UNAVAILABLE",
            Self::Unverified => "UNVERIFIED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdapterHealth {
    pub name: String,
    pub endpoint: String,
    pub status: Freshness,
    pub last_ok_unix: Option<u64>,
    pub last_attempt_unix: Option<u64>,
    pub latency_ms: Option<u64>,
    pub retries: u32,
    pub cache_hits: u32,
    pub last_error: Option<String>,
}

impl AdapterHealth {
    pub fn new(name: &str, endpoint: &str) -> Self {
        Self {
            name: name.to_string(),
            endpoint: endpoint.to_string(),
            status: Freshness::Unavailable,
            last_ok_unix: None,
            last_attempt_unix: None,
            latency_ms: None,
            retries: 0,
            cache_hits: 0,
            last_error: None,
        }
    }

    pub fn age_secs(&self) -> Option<u64> {
        let now = unix_now();
        self.last_ok_unix.map(|t| now.saturating_sub(t))
    }
}

/// TTL cache envelope that explicitly degrades Live -> Cached -> Stale on age/fallback.
#[derive(Debug, Clone)]
pub struct TtlCache<T> {
    pub data: Option<T>,
    pub updated_unix: u64,
    pub soft_ttl_secs: u64,
    pub hard_stale_secs: u64,
    pub from_cache_fallback: bool,
}

impl<T: Clone> TtlCache<T> {
    pub fn new(soft_ttl_secs: u64, hard_stale_secs: u64) -> Self {
        Self {
            data: None,
            updated_unix: 0,
            soft_ttl_secs,
            hard_stale_secs,
            from_cache_fallback: false,
        }
    }

    pub fn store_live(&mut self, value: T) {
        self.data = Some(value);
        self.updated_unix = unix_now();
        self.from_cache_fallback = false;
    }

    pub fn mark_fallback_used(&mut self) {
        if self.data.is_some() {
            self.from_cache_fallback = true;
        }
    }

    pub fn should_refresh(&self, min_interval_secs: u64) -> bool {
        if self.data.is_none() {
            return true;
        }
        unix_now().saturating_sub(self.updated_unix) >= min_interval_secs
    }

    pub fn current_with_freshness(&self) -> (Option<&T>, Freshness) {
        let Some(ref v) = self.data else {
            return (None, Freshness::Unavailable);
        };
        let age = unix_now().saturating_sub(self.updated_unix);
        if age >= self.hard_stale_secs {
            (Some(v), Freshness::Stale)
        } else if self.from_cache_fallback || age > self.soft_ttl_secs {
            (Some(v), Freshness::Cached)
        } else {
            (Some(v), Freshness::Live)
        }
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::json::parse_json;
    use super::node_rpc::probe_localhost_ports;
    use super::{CoinId, Freshness, TtlCache};

    #[test]
    fn test_pure_std_json_parser_and_ttl_cache() {
        let jv = parse_json(
            r#"{"id":"bitcoin","price":59707.93,"pos":false,"tags":["btc","pow"],"meta":{"diff":1.348e14,"empty":null}}"#,
        )
        .expect("JSON parse failed");
        assert_eq!(jv.get("id").and_then(|v| v.as_str()), Some("bitcoin"));
        assert!((jv.get("price").and_then(|v| v.as_f64()).unwrap() - 59707.93).abs() < 1e-6);
        assert_eq!(jv.get("pos").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(
            jv.get("tags")
                .and_then(|v| v.index(1))
                .and_then(|v| v.as_str()),
            Some("pow")
        );
        assert!(
            jv.get("meta")
                .and_then(|m| m.get("diff"))
                .and_then(|v| v.as_f64())
                .unwrap()
                > 1e14
        );

        // Cache state transparency: empty -> Unavailable; live -> Live; fallback -> Cached
        let mut cache: TtlCache<u64> = TtlCache::new(10, 60);
        assert_eq!(cache.current_with_freshness().1, Freshness::Unavailable);
        cache.store_live(42);
        assert_eq!(cache.current_with_freshness(), (Some(&42), Freshness::Live));
        cache.mark_fallback_used();
        assert_eq!(
            cache.current_with_freshness(),
            (Some(&42), Freshness::Cached)
        );

        // Ethereum must always report PoS rather than PoW
        assert!(CoinId::Eth.is_pos());
        assert!(!CoinId::Btc.is_pos());
        assert!(!CoinId::Xmr.is_pos());

        // Localhost port scanner must return all 8 standard daemon ports safely
        let ports = probe_localhost_ports();
        assert_eq!(ports.len(), 8);
    }
}
