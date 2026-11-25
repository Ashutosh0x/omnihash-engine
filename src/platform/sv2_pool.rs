#![allow(dead_code)]

use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct PoolEndpoint {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub worker_name: String,
    pub priority: u8,
}

#[derive(Debug, Default, Clone)]
pub struct FourStageShareLedger {
    pub local_hashes_computed: u64,
    pub valid_difficulty_shares: u64,
    pub pool_accepted_shares: u64,
    pub pool_rejected_shares: u64,
    pub pool_stale_shares: u64,
    pub confirmed_onchain_atomic_units: u128,
}

impl FourStageShareLedger {
    pub fn acceptance_ratio(&self) -> f64 {
        let total = self.pool_accepted_shares + self.pool_rejected_shares + self.pool_stale_shares;
        if total == 0 {
            1.0
        } else {
            self.pool_accepted_shares as f64 / total as f64
        }
    }
}

pub struct PoolFailoverController {
    pools: Vec<PoolEndpoint>,
    active_idx: usize,
    consecutive_failures: u32,
    last_switch: Instant,
    primary_probe_interval: Duration,
}

impl PoolFailoverController {
    pub fn new(mut pools: Vec<PoolEndpoint>) -> Result<Self, &'static str> {
        if pools.is_empty() {
            return Err("At least one pool endpoint is required");
        }
        pools.sort_by_key(|p| p.priority);
        Ok(Self {
            pools,
            active_idx: 0,
            consecutive_failures: 0,
            last_switch: Instant::now(),
            primary_probe_interval: Duration::from_secs(300),
        })
    }

    pub fn active(&self) -> &PoolEndpoint {
        &self.pools[self.active_idx]
    }

    pub fn record_submit_ack(&mut self, _latency: Duration) {
        self.consecutive_failures = 0;
    }

    pub fn record_connection_or_submit_error(&mut self) -> &PoolEndpoint {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= 3 && self.pools.len() > 1 {
            self.active_idx = (self.active_idx + 1) % self.pools.len();
            self.consecutive_failures = 0;
            self.last_switch = Instant::now();
        }
        self.active()
    }

    pub fn should_probe_primary(&self) -> bool {
        self.active_idx != 0 && self.last_switch.elapsed() >= self.primary_probe_interval
    }

    pub fn backoff_duration(&self) -> Duration {
        let shift = self.consecutive_failures.min(5);
        Duration::from_secs(2u64 << shift)
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sv2Subprotocol {
    Common = 0x00,
    MiningProtocol = 0x01,
    JobDeclaration = 0x02,
    TemplateDistribution = 0x03,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sv2Frame {
    pub extension_type: u16,
    pub msg_type: u8,
    pub payload: Vec<u8>,
}

impl Sv2Frame {
    pub const HEADER_LEN: usize = 6;
    pub const MAX_PAYLOAD_LEN: usize = (1 << 24) - 1;

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        if self.payload.len() > Self::MAX_PAYLOAD_LEN {
            return Err("SV2 payload exceeds 24-bit frame limit");
        }
        let len = self.payload.len() as u32;
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.extension_type.to_le_bytes());
        out.push(self.msg_type);
        out.push((len & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), &'static str> {
        if bytes.len() < Self::HEADER_LEN {
            return Err("Incomplete SV2 frame header");
        }
        let extension_type = u16::from_le_bytes([bytes[0], bytes[1]]);
        let msg_type = bytes[2];
        let payload_len =
            (bytes[3] as usize) | ((bytes[4] as usize) << 8) | ((bytes[5] as usize) << 16);
        let total = Self::HEADER_LEN + payload_len;
        if bytes.len() < total {
            return Err("Incomplete SV2 frame payload");
        }
        Ok((
            Self {
                extension_type,
                msg_type,
                payload: bytes[Self::HEADER_LEN..total].to_vec(),
            },
            total,
        ))
    }
}

pub trait Sv2CipherTransport: Send + Sync {
    fn verify_pool_static_pubkey(
        &self,
        server_static_pk: &[u8; 32],
        sig: &[u8],
    ) -> Result<(), String>;
    fn encrypt_frame(&mut self, plaintext_frame: &[u8]) -> Result<Vec<u8>, String>;
    fn decrypt_frame(&mut self, ciphertext_frame: &[u8]) -> Result<Vec<u8>, String>;
}
