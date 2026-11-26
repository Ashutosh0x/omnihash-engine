pub use crate::monero_wallet::*;

use crate::config;
use crate::ffi;
use crate::stratum;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_WALLET_CONFIG_PATH: &str = "omnihash_wallets.toml";
pub const UNIFIED_WALLET_CONFIG_PATH: &str = "config/wallets.toml";
pub const DEFAULT_PAYOUT_HISTORY_PATH: &str = "omnihash_payouts.toml";

/// Explicit allowlist of read-only JSON-RPC methods permitted by the non-custodial wallet module.
/// Spend, transfer, signing, and private-key export methods are permanently excluded.
pub const ALLOWED_READONLY_RPC_METHODS: &[&str] = &[
    "getblockchaininfo",
    "getmempoolinfo",
    "getblocktemplate",
    "getnetworkinfo",
    "getwalletinfo",
    "getbalances",
    "getaddressinfo",
    "listtransactions",
    "gettransaction",
    "listreceivedbyaddress",
    "get_info",
    "get_version",
    "get_address",
    "get_balance",
    "get_transfers",
    "get_height",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkKind {
    Bitcoin,
    Monero,
    Ergo,
    Litecoin,
    EthereumClassic,
    Dogecoin,
    Tari,
}

impl NetworkKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "btc" | "bitcoin" => Ok(Self::Bitcoin),
            "xmr" | "monero" => Ok(Self::Monero),
            "erg" | "ergo" => Ok(Self::Ergo),
            "ltc" | "litecoin" => Ok(Self::Litecoin),
            "etc" | "ethereum-classic" | "ethereum_classic" | "ethclassic" => {
                Ok(Self::EthereumClassic)
            }
            "doge" | "dogecoin" => Ok(Self::Dogecoin),
            "xtm" | "tari" | "minotari" => Ok(Self::Tari),
            other => Err(format!(
                "Unsupported network '{}'. Supported: btc, xmr, erg, ltc, etc, doge, xtm",
                other
            )),
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Bitcoin => "btc",
            Self::Monero => "xmr",
            Self::Ergo => "erg",
            Self::Litecoin => "ltc",
            Self::EthereumClassic => "etc",
            Self::Dogecoin => "doge",
            Self::Tari => "xtm",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Bitcoin => "Bitcoin (BTC)",
            Self::Monero => "Monero (XMR)",
            Self::Ergo => "Ergo (ERG)",
            Self::Litecoin => "Litecoin (LTC)",
            Self::EthereumClassic => "Ethereum Classic (ETC)",
            Self::Dogecoin => "Dogecoin (DOGE)",
            Self::Tari => "MinoTari (XTM)",
        }
    }

    pub fn all() -> [Self; 7] {
        [
            Self::Bitcoin,
            Self::Monero,
            Self::Ergo,
            Self::Litecoin,
            Self::EthereumClassic,
            Self::Dogecoin,
            Self::Tari,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkEnv {
    Mainnet,
    Testnet,
    Stagenet,
    Regtest,
}

impl NetworkEnv {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "main" | "mainnet" => Ok(Self::Mainnet),
            "test" | "testnet" | "signet" => Ok(Self::Testnet),
            "stage" | "stagenet" => Ok(Self::Stagenet),
            "reg" | "regtest" => Ok(Self::Regtest),
            other => Err(format!(
                "Unsupported environment '{}'. Supported: mainnet, testnet, stagenet, regtest",
                other
            )),
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Stagenet => "stagenet",
            Self::Regtest => "regtest",
        }
    }

    pub fn all() -> [Self; 4] {
        [Self::Mainnet, Self::Testnet, Self::Stagenet, Self::Regtest]
    }
}

#[derive(Debug, Clone)]
pub struct HardwareMiningSupport {
    pub network: NetworkKind,
    pub miner_implemented: bool,
    pub hardware_verified: bool,
    pub enabled_for_mining: bool,
    pub summary: String,
}

/// Evaluates whether mining implementation AND local hardware capacity are verified for a network.
/// Notably gates Ethereum Classic (ETC) unless Etchash kernel AND sufficient GPU VRAM are verified.
pub fn evaluate_network_mining_support(
    network: NetworkKind,
    hw: &ffi::OmniHashHardwareInfo,
) -> HardwareMiningSupport {
    match network {
        NetworkKind::Bitcoin => HardwareMiningSupport {
            network,
            miner_implemented: true,
            hardware_verified: true,
            enabled_for_mining: true,
            summary: format!(
                "VERIFIED (SHA-256d implemented on CPU {} + OpenCL GPU={})",
                if hw.has_sha_ni { "SHA-NI" } else { "Scalar" },
                hw.has_opencl_gpu
            ),
        },
        NetworkKind::Monero => HardwareMiningSupport {
            network,
            miner_implemented: true,
            hardware_verified: hw.system_ram_bytes >= 512 * 1024 * 1024,
            enabled_for_mining: hw.system_ram_bytes >= 512 * 1024 * 1024,
            summary: format!(
                "VERIFIED (Official tevador/RandomX v1 on {}P/{}L CPU | PhysFree {:.2} GiB)",
                hw.cpu_physical_cores,
                hw.cpu_logical_cores,
                (hw.system_ram_free_bytes as f64) / (1024.0 * 1024.0 * 1024.0)
            ),
        },
        NetworkKind::Ergo => HardwareMiningSupport {
            network,
            miner_implemented: false,
            hardware_verified: hw.has_opencl_gpu && hw.gpu_vram_bytes >= 2_700_000_000,
            enabled_for_mining: false,
            summary: format!(
                "NOT IMPLEMENTED (Autolykos2 GPU PoW missing; GPU VRAM {} MiB)",
                hw.gpu_vram_bytes / (1024 * 1024)
            ),
        },
        NetworkKind::Litecoin => HardwareMiningSupport {
            network,
            miner_implemented: true,
            hardware_verified: true,
            enabled_for_mining: true,
            summary: format!(
                "VERIFIED (Scrypt-1024-1-1 PoW implemented on CPU + OpenCL GPU={})",
                hw.has_opencl_gpu
            ),
        },
        NetworkKind::EthereumClassic => {
            // EtcHash DAG in late 2026 exceeds 3.85–4.1 GiB; GTX 1650 Ti 4096 MiB fails fit check,
            // AND no EtcHash kernel is implemented in OmniHash-Engine.
            let mut free_vram = 0u64;
            let dag_bytes = 3_950u64 * 1024 * 1024;
            let vram_ok = hw.has_opencl_gpu
                && unsafe { ffi::omnihash_check_vram_dag_fit(dag_bytes, &mut free_vram) };
            let impl_ok = false;
            HardwareMiningSupport {
                network,
                miner_implemented: impl_ok,
                hardware_verified: vram_ok,
                enabled_for_mining: impl_ok && vram_ok,
                summary: format!(
                    "BLOCKED / UNVERIFIED (Etchash 2026 ~4.45 GiB DAG; GPU free VRAM {} MiB < DAG guard)",
                    free_vram / (1024 * 1024)
                ),
            }
        }
        NetworkKind::Dogecoin => HardwareMiningSupport {
            network,
            miner_implemented: true,
            hardware_verified: true,
            enabled_for_mining: true,
            summary:
                "AUX_POW (Merged with Litecoin Scrypt-1024-1-1; ~80-86% of Scrypt pool revenue)"
                    .to_string(),
        },
        NetworkKind::Tari => HardwareMiningSupport {
            network,
            miner_implemented: true,
            hardware_verified: hw.system_ram_bytes >= 512 * 1024 * 1024,
            enabled_for_mining: hw.system_ram_bytes >= 512 * 1024 * 1024,
            summary: "AUX_POW (Merged with Monero RandomX rx/0 zero-wattage TariRx)".to_string(),
        },
    }
}

/// Validates a non-custodial Bitcoin watch-only BIP-380/386 output descriptor (`wpkh`, `tr`, `wsh`).
pub fn validate_btc_watchonly_descriptor(descriptor: &str) -> Result<String, String> {
    crate::platform::guard::validate_watchonly_descriptor(descriptor)
}

#[derive(Debug, Clone)]
pub struct AddressValidation {
    pub valid: bool,
    pub network: NetworkKind,
    pub env: NetworkEnv,
    pub address_type: String,
    pub warnings: Vec<String>,
    pub detected_mismatch: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WalletProfile {
    pub network: NetworkKind,
    pub env: NetworkEnv,
    pub address: String,
    pub address_type: String,
    pub pool_host: Option<String>,
    pub pool_tls: bool,
    pub worker_name: String,
    pub auth_format: String,
    pub payout_threshold: f64,
    pub rpc_url: Option<String>,
    pub rpc_user: Option<String>,
    pub rpc_pass_env: Option<String>,
    pub rpc_cookie_path: Option<String>,
    pub watch_only: bool,
}

impl WalletProfile {
    pub fn key(&self) -> (NetworkKind, NetworkEnv) {
        (self.network, self.env)
    }

    pub fn formatted_pool_user(&self) -> String {
        if self.worker_name.trim().is_empty() || self.auth_format == "address" {
            self.address.clone()
        } else {
            format!("{}.{}", self.address, self.worker_name)
        }
    }

    pub fn redacted_pool_user(&self) -> String {
        let addr_redacted = config::redact_credential(&self.address);
        if self.worker_name.trim().is_empty() || self.auth_format == "address" {
            addr_redacted
        } else {
            format!("{}.{}", addr_redacted, self.worker_name)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutStatus {
    Pending,
    Confirmed,
    Failed,
}

impl PayoutStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Confirmed => "CONFIRMED",
            Self::Failed => "FAILED",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "CONFIRMED" => Self::Confirmed,
            "FAILED" => Self::Failed,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutSource {
    SimulatedLocal,
    ExplorerApiVerified,
    LocalRpcVerified,
    OperatorPending,
}

impl PayoutSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SimulatedLocal => "SIMULATED_LOCAL",
            Self::ExplorerApiVerified => "ONCHAIN_EXPLORER_VERIFIED",
            Self::LocalRpcVerified => "ONCHAIN_LOCAL_RPC_VERIFIED",
            Self::OperatorPending => "OPERATOR_RECORDED_UNVERIFIED",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "SIMULATED_LOCAL" => Self::SimulatedLocal,
            "ONCHAIN_EXPLORER_VERIFIED" => Self::ExplorerApiVerified,
            "ONCHAIN_LOCAL_RPC_VERIFIED" => Self::LocalRpcVerified,
            _ => Self::OperatorPending,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PayoutRecord {
    pub id: String,
    pub network: NetworkKind,
    pub env: NetworkEnv,
    pub pool: String,
    pub txid: String,
    pub amount_coin: String,
    pub status: PayoutStatus,
    pub confirmations: u32,
    pub source: PayoutSource,
    pub timestamp_unix: u64,
    pub note: String,
}

// ============================================================================
// Pure-Rust Cryptographic Primitives for Address Verification (No Dependencies)
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for i in 0..25 {
            state[i] ^= d[i % 5];
        }

        let mut b = [0u64; 25];
        for i in 0..25 {
            b[KECCAK_PI[i]] = state[i].rotate_left(KECCAK_RHO[i]);
        }

        for y in (0..25).step_by(5) {
            for x in 0..5 {
                state[y + x] = b[y + x] ^ ((!b[y + (x + 1) % 5]) & b[y + (x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

fn keccak_absorb_squeeze(data: &[u8], rate: usize, out: &mut [u8]) {
    let mut state = [0u64; 25];
    let mut block = [0u8; 200];
    let mut offset = 0usize;

    for &byte in data {
        block[offset] = byte;
        offset += 1;
        if offset == rate {
            for i in 0..(rate / 8) {
                state[i] ^= u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
            }
            keccak_f1600(&mut state);
            offset = 0;
        }
    }

    block[offset..rate].fill(0);
    block[offset] = 0x01;
    block[rate - 1] |= 0x80;
    for i in 0..(rate / 8) {
        state[i] ^= u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
    }
    keccak_f1600(&mut state);

    for (i, chunk) in out.chunks_mut(8).enumerate() {
        let bytes = state[i].to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

/// Original Keccak-256 (0x01 domain separator), used by Monero Base58 & Ethereum/ETC EIP-55.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    keccak_absorb_squeeze(data, 136, &mut out);
    out
}

/// Original Keccak-512 (0x01 domain separator), used by Ethash/Etchash header seed & mix digest.
pub fn keccak512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    keccak_absorb_squeeze(data, 72, &mut out);
    out
}

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], t0: u64, is_last: bool) {
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t0;
    if is_last {
        v[14] ^= u64::MAX;
    }

    let mut m = [0u64; 16];
    for i in 0..16 {
        m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
    }

    let g = |v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    };

    for s in &BLAKE2B_SIGMA {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Multi-block RFC 7693 Blake2b-256 used for Ergo address checksums.
pub fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0020;

    if data.is_empty() {
        let zero = [0u8; 128];
        blake2b_compress(&mut h, &zero, 0, true);
    } else {
        let mut idx = 0usize;
        while data.len() - idx > 128 {
            let block: &[u8; 128] = data[idx..idx + 128].try_into().unwrap();
            idx += 128;
            blake2b_compress(&mut h, block, idx as u64, false);
        }
        let mut last = [0u8; 128];
        let rem = data.len() - idx;
        last[..rem].copy_from_slice(&data[idx..]);
        blake2b_compress(&mut h, &last, data.len() as u64, true);
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

const B58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_char_val(b: u8) -> Option<u32> {
    B58_ALPHABET.iter().position(|&c| c == b).map(|p| p as u32)
}

pub fn base58_decode(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("Empty Base58 string".to_string());
    }
    let bytes = input.as_bytes();
    let leading_zeros = bytes.iter().take_while(|&&b| b == b'1').count();
    let mut dec = vec![0u8; bytes.len() * 733 / 1000 + 2];

    for &ch in bytes {
        let mut carry = base58_char_val(ch)
            .ok_or_else(|| format!("Invalid Base58 character '{}'", ch as char))?;
        for slot in dec.iter_mut().rev() {
            carry += 58 * (*slot as u32);
            *slot = (carry % 256) as u8;
            carry /= 256;
        }
    }

    let first_non_zero = dec.iter().position(|&b| b != 0).unwrap_or(dec.len());
    let mut result = vec![0u8; leading_zeros];
    result.extend_from_slice(&dec[first_non_zero..]);
    Ok(result)
}

pub fn base58_encode(data: &[u8]) -> String {
    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits = vec![0u8; data.len() * 138 / 100 + 2];
    for &byte in data {
        let mut carry = byte as u32;
        for slot in digits.iter_mut().rev() {
            carry += 256 * (*slot as u32);
            *slot = (carry % 58) as u8;
            carry /= 58;
        }
    }
    let first_non_zero = digits.iter().position(|&b| b != 0).unwrap_or(digits.len());
    let mut out = String::with_capacity(leading_zeros + (digits.len() - first_non_zero));
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in &digits[first_non_zero..] {
        out.push(B58_ALPHABET[d as usize] as char);
    }
    out
}

/// Decodes CryptoNote/Monero block-encoded Base58 (8-byte blocks -> 11 chars).
pub fn monero_base58_decode(input: &str) -> Result<Vec<u8>, String> {
    const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
    let bytes = input.as_bytes();
    let full_blocks = bytes.len() / 11;
    let rem_chars = bytes.len() % 11;
    let last_bytes = ENCODED_BLOCK_SIZES
        .iter()
        .position(|&s| s == rem_chars)
        .ok_or_else(|| format!("Invalid Monero Base58 encoded length {}", bytes.len()))?;

    let mut out = Vec::with_capacity(full_blocks * 8 + last_bytes);
    let decode_block = |chunk: &[u8], out_len: usize| -> Result<Vec<u8>, String> {
        let mut val: u128 = 0;
        for &ch in chunk {
            let d = base58_char_val(ch)
                .ok_or_else(|| format!("Invalid Base58 character '{}'", ch as char))?;
            val = val * 58 + d as u128;
        }
        let max_val = if out_len == 8 {
            u64::MAX as u128
        } else {
            (1u128 << (out_len * 8)) - 1
        };
        if val > max_val {
            return Err("Non-canonical Monero Base58 block overflow".to_string());
        }
        let be = (val as u64).to_be_bytes();
        Ok(be[8 - out_len..].to_vec())
    };

    for i in 0..full_blocks {
        out.extend_from_slice(&decode_block(&bytes[i * 11..(i + 1) * 11], 8)?);
    }
    if rem_chars > 0 {
        out.extend_from_slice(&decode_block(&bytes[full_blocks * 11..], last_bytes)?);
    }
    Ok(out)
}

pub fn monero_base58_encode(data: &[u8]) -> String {
    const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
    let mut out = String::new();
    for chunk in data.chunks(8) {
        let target_len = ENCODED_BLOCK_SIZES[chunk.len()];
        let mut padded = [0u8; 8];
        padded[8 - chunk.len()..].copy_from_slice(chunk);
        let mut val = u64::from_be_bytes(padded);
        let mut chars = vec!['1'; target_len];
        for idx in (0..target_len).rev() {
            chars[idx] = B58_ALPHABET[(val % 58) as usize] as char;
            val /= 58;
        }
        for c in chars {
            out.push(c);
        }
    }
    out
}

const BECH32_CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn convert_bits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> Result<Vec<u8>, String> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret = Vec::new();
    let maxv: u32 = (1 << to_bits) - 1;
    for &value in data {
        if (value as u32) >> from_bits != 0 {
            return Err("Invalid bit group".to_string());
        }
        acc = (acc << from_bits) | (value as u32);
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err("Non-canonical Bech32 padding bits".to_string());
    }
    Ok(ret)
}

#[derive(Debug, Clone)]
pub struct SegWitDecoded {
    pub hrp: String,
    pub witness_version: u8,
    pub program: Vec<u8>,
}

pub fn decode_bech32_segwit(addr: &str) -> Result<SegWitDecoded, String> {
    if addr.len() < 8 || addr.len() > 90 {
        return Err("Bech32 address length out of bounds".to_string());
    }
    let has_lower = addr.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = addr.chars().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err("Mixed case prohibited in Bech32/Bech32m addresses".to_string());
    }
    let lower = addr.to_ascii_lowercase();
    let pos = lower
        .rfind('1')
        .ok_or_else(|| "Missing Bech32 '1' separator".to_string())?;
    if pos == 0 || pos + 7 > lower.len() {
        return Err("Invalid Bech32 HRP/checksum split".to_string());
    }
    let hrp = &lower[..pos];
    let data_str = &lower[pos + 1..];
    let mut data = Vec::with_capacity(data_str.len());
    for ch in data_str.chars() {
        let idx = BECH32_CHARSET
            .find(ch)
            .ok_or_else(|| format!("Invalid Bech32 char '{}'", ch))?;
        data.push(idx as u8);
    }

    let mut check_input = bech32_hrp_expand(hrp);
    check_input.extend_from_slice(&data);
    let polymod = bech32_polymod(&check_input);

    let witness_version = data[0];
    if witness_version > 16 {
        return Err("Witness version > 16 invalid".to_string());
    }
    let expected_const = if witness_version == 0 {
        1u32 // BIP-173 Bech32
    } else {
        0x2bc830a3u32 // BIP-350 Bech32m
    };
    if polymod != expected_const {
        return Err("Bech32/Bech32m checksum verification failed".to_string());
    }

    let prog = convert_bits(&data[1..data.len() - 6], 5, 8, false)?;
    if prog.len() < 2 || prog.len() > 40 {
        return Err("Witness program length invalid".to_string());
    }
    if witness_version == 0 && prog.len() != 20 && prog.len() != 32 {
        return Err(format!(
            "SegWit v0 witness program must be 20 or 32 bytes (got {})",
            prog.len()
        ));
    }
    if witness_version == 1 && prog.len() != 32 {
        return Err(format!(
            "Taproot v1 witness program must be 32 bytes (got {})",
            prog.len()
        ));
    }
    Ok(SegWitDecoded {
        hrp: hrp.to_string(),
        witness_version,
        program: prog,
    })
}

/// Rejects private keys, WIFs, extended private keys (`xprv`/`tprv`), and BIP-39 mnemonics.
pub fn detect_secret_material(input: &str) -> Option<&'static str> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("xprv")
        || lower.starts_with("tprv")
        || lower.starts_with("yprv")
        || lower.starts_with("zprv")
        || lower.starts_with("lprv")
    {
        return Some("Extended private key (xprv/tprv/zprv) detected");
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words.len() >= 12 {
        return Some("Mnemonic seed phrase detected (12+ words)");
    }
    // WIF private keys (uncompressed 51 chars starting '5', compressed 52 chars starting 'K'/'L'/'c')
    if (trimmed.len() == 51 && trimmed.starts_with('5'))
        || (trimmed.len() == 52
            && (trimmed.starts_with('K') || trimmed.starts_with('L') || trimmed.starts_with('c')))
    {
        if let Ok(raw) = base58_decode(trimmed) {
            if raw.len() == 37 || raw.len() == 38 {
                return Some("WIF private key detected");
            }
        }
    }
    // Raw 256-bit hex private key (64 hex chars without 0x address structure)
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some("64-char hex secret/txid ambiguity — private keys are forbidden");
    }
    None
}

// ============================================================================
// Multi-Chain Address Validation + Wrong-Network Detection
// ============================================================================

fn validate_strict_target(
    addr: &str,
    network: NetworkKind,
    env: NetworkEnv,
) -> Result<(String, Vec<String>), String> {
    let mut warnings = Vec::new();
    match network {
        NetworkKind::Bitcoin => {
            let lower = addr.to_ascii_lowercase();
            if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
                let sw = decode_bech32_segwit(addr)?;
                let expected_hrp = match env {
                    NetworkEnv::Mainnet => "bc",
                    NetworkEnv::Testnet | NetworkEnv::Stagenet => "tb",
                    NetworkEnv::Regtest => "bcrt",
                };
                if sw.hrp != expected_hrp {
                    return Err(format!(
                        "Bech32 HRP '{}' does not match Bitcoin {} (expected '{}')",
                        sw.hrp,
                        env.code(),
                        expected_hrp
                    ));
                }
                let kind = match (sw.witness_version, sw.program.len()) {
                    (0, 20) => "Bech32 P2WPKH (v0)",
                    (0, 32) => "Bech32 P2WSH (v0)",
                    (1, 32) => "Bech32m Taproot P2TR (v1)",
                    _ => "Bech32m SegWit",
                };
                return Ok((kind.to_string(), warnings));
            }
            let decoded = base58_decode(addr)?;
            if decoded.len() != 25 {
                return Err(format!(
                    "Invalid Bitcoin Base58Check length {} (expected 25 bytes)",
                    decoded.len()
                ));
            }
            let checksum = stratum::sha256d_bytes(&decoded[..21]);
            if checksum[..4] != decoded[21..25] {
                return Err("Bitcoin Base58Check checksum mismatch".to_string());
            }
            let ver = decoded[0];
            let expected_kind = match (env, ver) {
                (NetworkEnv::Mainnet, 0x00) => "Base58Check P2PKH Mainnet",
                (NetworkEnv::Mainnet, 0x05) => "Base58Check P2SH Mainnet",
                (NetworkEnv::Testnet | NetworkEnv::Stagenet | NetworkEnv::Regtest, 0x6f) => {
                    "Base58Check P2PKH Testnet"
                }
                (NetworkEnv::Testnet | NetworkEnv::Stagenet | NetworkEnv::Regtest, 0xc4) => {
                    "Base58Check P2SH Testnet"
                }
                _ => {
                    return Err(format!(
                        "Version byte 0x{:02x} invalid for Bitcoin {}",
                        ver,
                        env.code()
                    ))
                }
            };
            Ok((expected_kind.to_string(), warnings))
        }
        NetworkKind::Litecoin => {
            let lower = addr.to_ascii_lowercase();
            if lower.starts_with("ltc1") || lower.starts_with("tltc1") || lower.starts_with("rltc1")
            {
                let sw = decode_bech32_segwit(addr)?;
                let expected_hrp = match env {
                    NetworkEnv::Mainnet => "ltc",
                    NetworkEnv::Testnet | NetworkEnv::Stagenet => "tltc",
                    NetworkEnv::Regtest => "rltc",
                };
                if sw.hrp != expected_hrp {
                    return Err(format!(
                        "Bech32 HRP '{}' does not match Litecoin {} (expected '{}')",
                        sw.hrp,
                        env.code(),
                        expected_hrp
                    ));
                }
                let kind = if sw.witness_version == 0 {
                    "Litecoin Bech32 SegWit"
                } else {
                    "Litecoin Bech32m Taproot/MWEB"
                };
                return Ok((kind.to_string(), warnings));
            }
            let decoded = base58_decode(addr)?;
            if decoded.len() != 25 {
                return Err(format!(
                    "Invalid Litecoin Base58Check length {} (expected 25 bytes)",
                    decoded.len()
                ));
            }
            let checksum = stratum::sha256d_bytes(&decoded[..21]);
            if checksum[..4] != decoded[21..25] {
                return Err("Litecoin Base58Check checksum mismatch".to_string());
            }
            let ver = decoded[0];
            let kind = match (env, ver) {
                (NetworkEnv::Mainnet, 0x30) => "Litecoin Base58Check P2PKH (L...)",
                (NetworkEnv::Mainnet, 0x32) => "Litecoin Base58Check P2SH (M...)",
                (NetworkEnv::Mainnet, 0x05) => {
                    warnings.push(
                        "Legacy Litecoin '3...' (0x05) prefix overlaps Bitcoin P2SH; prefer 'M...' or 'ltc1...'."
                            .to_string(),
                    );
                    "Litecoin Legacy P2SH (0x05)"
                }
                (NetworkEnv::Testnet | NetworkEnv::Stagenet | NetworkEnv::Regtest, 0x6f) => {
                    "Litecoin Base58Check P2PKH Testnet"
                }
                (NetworkEnv::Testnet | NetworkEnv::Stagenet | NetworkEnv::Regtest, 0x3a) => {
                    "Litecoin Base58Check P2SH Testnet (Q...)"
                }
                _ => {
                    return Err(format!(
                        "Version byte 0x{:02x} invalid for Litecoin {}",
                        ver,
                        env.code()
                    ))
                }
            };
            Ok((kind.to_string(), warnings))
        }
        NetworkKind::Monero => {
            if addr.len() != 95 && addr.len() != 106 {
                return Err(format!(
                    "Invalid Monero address length {} (expected 95 standard/subaddress or 106 integrated)",
                    addr.len()
                ));
            }
            let decoded = monero_base58_decode(addr)?;
            let expected_decoded_len = if addr.len() == 95 { 69 } else { 77 };
            if decoded.len() != expected_decoded_len {
                return Err(format!(
                    "Invalid Monero decoded payload length {} (expected {})",
                    decoded.len(),
                    expected_decoded_len
                ));
            }
            let hash = keccak256(&decoded[..decoded.len() - 4]);
            if hash[..4] != decoded[decoded.len() - 4..] {
                return Err("Monero Keccak-256 checksum verification failed".to_string());
            }
            let net_byte = decoded[0];
            let kind = match (env, net_byte, addr.len()) {
                (NetworkEnv::Mainnet, 18, 95) => "Monero Mainnet Standard (4...)",
                (NetworkEnv::Mainnet, 42, 95) => "Monero Mainnet Subaddress (8...)",
                (NetworkEnv::Mainnet, 19, 106) => "Monero Mainnet Integrated (4...)",
                (NetworkEnv::Testnet | NetworkEnv::Regtest, 53, 95) => "Monero Testnet Standard",
                (NetworkEnv::Testnet | NetworkEnv::Regtest, 63, 95) => "Monero Testnet Subaddress",
                (NetworkEnv::Testnet | NetworkEnv::Regtest, 54, 106) => "Monero Testnet Integrated",
                (NetworkEnv::Stagenet, 24, 95) => "Monero Stagenet Standard (5...)",
                (NetworkEnv::Stagenet, 36, 95) => "Monero Stagenet Subaddress (7...)",
                (NetworkEnv::Stagenet, 25, 106) => "Monero Stagenet Integrated",
                _ => {
                    return Err(format!(
                        "Monero prefix byte {} invalid for {}",
                        net_byte,
                        env.code()
                    ))
                }
            };
            Ok((kind.to_string(), warnings))
        }
        NetworkKind::Ergo => {
            let decoded = base58_decode(addr)?;
            if decoded.len() < 6 {
                return Err("Ergo address payload too short".to_string());
            }
            let hash = blake2b_256(&decoded[..decoded.len() - 4]);
            if hash[..4] != decoded[decoded.len() - 4..] {
                return Err("Ergo Blake2b-256 checksum verification failed".to_string());
            }
            let prefix = decoded[0];
            let net_type = prefix & 0xF0;
            let addr_type = prefix & 0x0F;
            let expected_net = match env {
                NetworkEnv::Mainnet => 0x00,
                _ => 0x10,
            };
            if net_type != expected_net {
                return Err(format!(
                    "Ergo network byte 0x{:02x} does not match {}",
                    net_type,
                    env.code()
                ));
            }
            let kind = match addr_type {
                1 => {
                    if decoded.len() != 38 {
                        return Err(format!(
                            "Ergo P2PK decoded length must be 38 bytes (got {})",
                            decoded.len()
                        ));
                    }
                    "Ergo P2PK (secp256k1 compressed)"
                }
                2 => "Ergo Pay-to-Script-Hash (P2SH)",
                3 => "Ergo Pay-to-Script (P2S)",
                _ => return Err(format!("Unsupported Ergo address type {}", addr_type)),
            };
            Ok((kind.to_string(), warnings))
        }
        NetworkKind::EthereumClassic => {
            if !addr.starts_with("0x") || addr.len() != 42 {
                return Err(
                    "Ethereum Classic address must be 42 characters starting with '0x'".to_string(),
                );
            }
            let hex_part = &addr[2..];
            if !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("Ethereum Classic address contains non-hex characters".to_string());
            }
            let all_lower = hex_part.chars().all(|c| !c.is_ascii_uppercase());
            let all_upper = hex_part.chars().all(|c| !c.is_ascii_lowercase());
            if all_lower || all_upper {
                warnings.push(
                    "Unchecksummed 0x hex address (not mixed-case EIP-55); mixed-case EIP-55 strongly recommended."
                        .to_string(),
                );
                return Ok(("EVM Account (Unchecksummed 0x)".to_string(), warnings));
            }
            let lower_hex = hex_part.to_ascii_lowercase();
            let hash = keccak256(lower_hex.as_bytes());
            for (idx, ch) in hex_part.chars().enumerate() {
                if ch.is_ascii_alphabetic() {
                    let byte = hash[idx / 2];
                    let nibble = if idx % 2 == 0 { byte >> 4 } else { byte & 0x0f };
                    let should_upper = nibble >= 8;
                    if ch.is_ascii_uppercase() != should_upper {
                        return Err("EIP-55 mixed-case Keccak-256 checksum failed".to_string());
                    }
                }
            }
            Ok(("EVM Account (EIP-55 Checksummed)".to_string(), warnings))
        }
        NetworkKind::Dogecoin => {
            let decoded = base58_decode(addr)?;
            if decoded.len() != 25 {
                return Err(format!(
                    "Invalid Dogecoin Base58Check length {} (expected 25 bytes)",
                    decoded.len()
                ));
            }
            let checksum = stratum::sha256d_bytes(&decoded[..21]);
            if checksum[..4] != decoded[21..25] {
                return Err("Dogecoin Base58Check checksum mismatch".to_string());
            }
            let ver = decoded[0];
            let kind = match (env, ver) {
                (NetworkEnv::Mainnet, 0x1e) => "Dogecoin Base58Check P2PKH Mainnet (D...)",
                (NetworkEnv::Mainnet, 0x16) => "Dogecoin Base58Check P2SH Mainnet (9../A..)",
                (NetworkEnv::Testnet | NetworkEnv::Stagenet | NetworkEnv::Regtest, 0x71) => {
                    "Dogecoin Base58Check P2PKH Testnet"
                }
                (NetworkEnv::Testnet | NetworkEnv::Stagenet | NetworkEnv::Regtest, 0xc4) => {
                    "Dogecoin Base58Check P2SH Testnet"
                }
                _ => {
                    return Err(format!(
                        "Version byte 0x{:02x} invalid for Dogecoin {}",
                        ver,
                        env.code()
                    ))
                }
            };
            Ok((kind.to_string(), warnings))
        }
        NetworkKind::Tari => {
            if addr.len() < 32 {
                return Err("MinoTari (XTM) public address/pubkey too short".to_string());
            }
            if addr.len() == 66 && addr.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok((
                    "MinoTari (XTM) Compressed Ristretto Public Key".to_string(),
                    warnings,
                ));
            }
            // Base58 Tari address (typical length 42-105 chars, versioned network + features + keys + DammSum)
            if addr.len() >= 42 && addr.len() <= 115 && base58_decode(addr).is_ok() {
                return Ok((
                    format!("MinoTari (XTM) Base58 Watch-Only Address ({})", env.code()),
                    warnings,
                ));
            }
            Err(
                "Invalid MinoTari (XTM) watch-only Base58 address or 66-hex compressed pubkey"
                    .to_string(),
            )
        }
    }
}

/// Validates an address strictly against `(network, env)` and automatically detects wrong-network matches.
pub fn validate_address(
    address: &str,
    network: NetworkKind,
    env: NetworkEnv,
    hw: Option<&ffi::OmniHashHardwareInfo>,
) -> AddressValidation {
    let trimmed = address.trim();
    if let Some(secret_reason) = detect_secret_material(trimmed) {
        return AddressValidation {
            valid: false,
            network,
            env,
            address_type: "FORBIDDEN_SECRET_MATERIAL".to_string(),
            warnings: vec![],
            detected_mismatch: None,
            error: Some(format!(
                "SECURITY BLOCK: {}. Only public receiving addresses are accepted.",
                secret_reason
            )),
        };
    }

    let mut warnings = Vec::new();
    if let Some(info) = hw {
        let support = evaluate_network_mining_support(network, info);
        if !support.enabled_for_mining {
            warnings.push(format!(
                "MINING CAPABILITY NOTICE ({}): {}",
                network.display_name(),
                support.summary
            ));
        }
    }

    match validate_strict_target(trimmed, network, env) {
        Ok((addr_type, mut extra_warn)) => {
            warnings.append(&mut extra_warn);
            AddressValidation {
                valid: true,
                network,
                env,
                address_type: addr_type,
                warnings,
                detected_mismatch: None,
                error: None,
            }
        }
        Err(err) => {
            let mut mismatch = None;
            'outer: for &other_net in &NetworkKind::all() {
                for &other_env in &NetworkEnv::all() {
                    if other_net == network && other_env == env {
                        continue;
                    }
                    if let Ok((other_kind, _)) =
                        validate_strict_target(trimmed, other_net, other_env)
                    {
                        mismatch = Some(format!(
                            "INCOMPATIBLE NETWORK: Address matches {} ({}, {}), NOT {} ({})!",
                            other_net.display_name(),
                            other_env.code(),
                            other_kind,
                            network.display_name(),
                            env.code()
                        ));
                        break 'outer;
                    }
                }
            }
            AddressValidation {
                valid: false,
                network,
                env,
                address_type: "INVALID".to_string(),
                warnings,
                detected_mismatch: mismatch,
                error: Some(err),
            }
        }
    }
}

// ============================================================================
// Persistent Wallet & Payout Storage (Separated Per Network + Env)
// ============================================================================

#[derive(Debug, Default, Clone)]
pub struct WalletStore {
    pub profiles: Vec<WalletProfile>,
}

impl WalletStore {
    pub fn load(path: &str) -> Result<Self, String> {
        if !Path::new(path).exists() {
            return Ok(Self::default());
        }
        let raw =
            fs::read_to_string(path).map_err(|e| format!("Failed reading '{}': {}", path, e))?;
        let mut store = Self::default();
        let mut current: Option<WalletProfile> = None;

        let flush =
            |cur: &mut Option<WalletProfile>, out: &mut Vec<WalletProfile>| -> Result<(), String> {
                if let Some(p) = cur.take() {
                    if !p.address.is_empty() {
                        out.push(p);
                    }
                }
                Ok(())
            };

        for (idx, line_raw) in raw.lines().enumerate() {
            let line = line_raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                flush(&mut current, &mut store.profiles)?;
                let section = line[1..line.len() - 1].trim();
                let parts: Vec<&str> = section.split('.').collect();
                if parts.len() == 3 && parts[0] == "wallet" {
                    let net = NetworkKind::parse(parts[1])?;
                    let env = NetworkEnv::parse(parts[2])?;
                    current = Some(WalletProfile {
                        network: net,
                        env,
                        address: String::new(),
                        address_type: String::new(),
                        pool_host: None,
                        pool_tls: false,
                        worker_name: String::from("worker1"),
                        auth_format: String::from("address.worker"),
                        payout_threshold: 0.0,
                        rpc_url: None,
                        rpc_user: None,
                        rpc_pass_env: None,
                        rpc_cookie_path: None,
                        watch_only: true,
                    });
                } else if parts.len() == 1 {
                    if let Ok(net) = NetworkKind::parse(parts[0]) {
                        current = Some(WalletProfile {
                            network: net,
                            env: NetworkEnv::Mainnet,
                            address: String::new(),
                            address_type: String::new(),
                            pool_host: None,
                            pool_tls: false,
                            worker_name: String::from("worker1"),
                            auth_format: String::from("address.worker"),
                            payout_threshold: 0.0,
                            rpc_url: None,
                            rpc_user: None,
                            rpc_pass_env: None,
                            rpc_cookie_path: None,
                            watch_only: true,
                        });
                    }
                }
                continue;
            }
            if let Some(ref mut prof) = current {
                let (k, v_raw) = line
                    .split_once('=')
                    .ok_or_else(|| format!("Malformed wallet config line {}", idx + 1))?;
                let key = k.trim();
                let val = v_raw.trim().trim_matches('"').trim_matches('\'');
                match key {
                    "env" | "network_env" => {
                        prof.env = NetworkEnv::parse(val)?;
                    }
                    "address" => {
                        if detect_secret_material(val).is_some() {
                            return Err(
                                "SECURITY BLOCK: Refusing secret material in wallet config"
                                    .to_string(),
                            );
                        }
                        prof.address = val.to_string();
                    }
                    "address_type" => prof.address_type = val.to_string(),
                    "pool_host" | "pool" => {
                        if !val.is_empty() {
                            prof.pool_host = Some(val.to_string());
                        }
                    }
                    "pool_tls" | "tls" => {
                        prof.pool_tls = matches!(val.to_ascii_lowercase().as_str(), "true" | "1");
                    }
                    "worker_name" | "worker" => prof.worker_name = val.to_string(),
                    "auth_format" => prof.auth_format = val.to_string(),
                    "payout_threshold" | "min_payout" => {
                        prof.payout_threshold = val.parse().unwrap_or(0.0);
                    }
                    "rpc_url" => {
                        if !val.is_empty() {
                            prof.rpc_url = Some(val.to_string());
                        }
                    }
                    "rpc_user" => {
                        if !val.is_empty() {
                            prof.rpc_user = Some(val.to_string());
                        }
                    }
                    "rpc_pass_env" => {
                        if !val.is_empty() {
                            prof.rpc_pass_env = Some(val.to_string());
                        }
                    }
                    "rpc_cookie_path" => {
                        if !val.is_empty() {
                            prof.rpc_cookie_path = Some(val.to_string());
                        }
                    }
                    "watch_only" => {
                        prof.watch_only = matches!(val.to_ascii_lowercase().as_str(), "true" | "1");
                    }
                    "private_key" | "seed" | "mnemonic" | "spend_key" | "private_spend_key"
                    | "rpc_pass" | "wif" | "xprv" => {
                        return Err(format!(
                            "SECURITY BLOCK: Forbidden credential/secret field '{}' found in '{}'",
                            key, path
                        ));
                    }
                    _ => {}
                }
            }
        }
        flush(&mut current, &mut store.profiles)?;
        Ok(store)
    }

    pub fn upsert(&mut self, prof: WalletProfile) {
        if let Some(existing) = self
            .profiles
            .iter_mut()
            .find(|p| p.network == prof.network && p.env == prof.env)
        {
            *existing = prof;
        } else {
            self.profiles.push(prof);
        }
    }

    pub fn get(&self, net: NetworkKind, env: NetworkEnv) -> Option<&WalletProfile> {
        self.profiles
            .iter()
            .find(|p| p.network == net && p.env == env)
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        let mut out = String::from(
            "# OmniHash-Engine Non-Custodial Wallet Configuration\n\
             # SECURITY: Never store seed phrases, WIF keys, or raw passwords in this file.\n\n",
        );
        for p in &self.profiles {
            out.push_str(&format!("[wallet.{}.{}]\n", p.network.code(), p.env.code()));
            out.push_str(&format!("address = \"{}\"\n", p.address));
            out.push_str(&format!("address_type = \"{}\"\n", p.address_type));
            if let Some(ref ph) = p.pool_host {
                out.push_str(&format!("pool_host = \"{}\"\n", ph));
            }
            out.push_str(&format!("pool_tls = {}\n", p.pool_tls));
            out.push_str(&format!("worker_name = \"{}\"\n", p.worker_name));
            out.push_str(&format!("auth_format = \"{}\"\n", p.auth_format));
            out.push_str(&format!("payout_threshold = {:.8}\n", p.payout_threshold));
            if let Some(ref ru) = p.rpc_url {
                out.push_str(&format!("rpc_url = \"{}\"\n", ru));
            }
            if let Some(ref user) = p.rpc_user {
                out.push_str(&format!("rpc_user = \"{}\"\n", user));
            }
            if let Some(ref env_var) = p.rpc_pass_env {
                out.push_str(&format!("rpc_pass_env = \"{}\"\n", env_var));
            }
            if let Some(ref ck) = p.rpc_cookie_path {
                out.push_str(&format!("rpc_cookie_path = \"{}\"\n", ck));
            }
            out.push_str(&format!("watch_only = {}\n\n", p.watch_only));
        }
        fs::write(path, out).map_err(|e| format!("Failed saving '{}': {}", path, e))
    }
}

#[derive(Debug, Default, Clone)]
pub struct PayoutStore {
    pub records: Vec<PayoutRecord>,
}

impl PayoutStore {
    pub fn load(path: &str) -> Result<Self, String> {
        if !Path::new(path).exists() {
            return Ok(Self::default());
        }
        let raw =
            fs::read_to_string(path).map_err(|e| format!("Failed reading '{}': {}", path, e))?;
        let mut store = Self::default();
        let mut cur: Option<PayoutRecord> = None;

        let flush = |cur: &mut Option<PayoutRecord>, out: &mut Vec<PayoutRecord>| {
            if let Some(r) = cur.take() {
                if !r.id.is_empty() {
                    out.push(r);
                }
            }
        };

        for (idx, line_raw) in raw.lines().enumerate() {
            let line = line_raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line == "[[payout]]" {
                flush(&mut cur, &mut store.records);
                cur = Some(PayoutRecord {
                    id: String::new(),
                    network: NetworkKind::Bitcoin,
                    env: NetworkEnv::Mainnet,
                    pool: String::new(),
                    txid: String::new(),
                    amount_coin: String::from("0"),
                    status: PayoutStatus::Pending,
                    confirmations: 0,
                    source: PayoutSource::OperatorPending,
                    timestamp_unix: 0,
                    note: String::new(),
                });
                continue;
            }
            if let Some(ref mut rec) = cur {
                let (k, v_raw) = line
                    .split_once('=')
                    .ok_or_else(|| format!("Malformed payout record line {}", idx + 1))?;
                let key = k.trim();
                let val = v_raw.trim().trim_matches('"').trim_matches('\'');
                match key {
                    "id" => rec.id = val.to_string(),
                    "network" => rec.network = NetworkKind::parse(val)?,
                    "env" => rec.env = NetworkEnv::parse(val)?,
                    "pool" => rec.pool = val.to_string(),
                    "txid" => rec.txid = val.to_string(),
                    "amount_coin" => rec.amount_coin = val.to_string(),
                    "status" => rec.status = PayoutStatus::parse(val),
                    "confirmations" => rec.confirmations = val.parse().unwrap_or(0),
                    "source" => rec.source = PayoutSource::parse(val),
                    "timestamp_unix" => rec.timestamp_unix = val.parse().unwrap_or(0),
                    "note" => rec.note = val.to_string(),
                    _ => {}
                }
            }
        }
        flush(&mut cur, &mut store.records);
        Ok(store)
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        let mut out = String::from(
            "# OmniHash-Engine Non-Custodial Payout Ledger\n\
             # Distinguishes simulated records from blockchain-confirmed transactions.\n\n",
        );
        for r in &self.records {
            out.push_str("[[payout]]\n");
            out.push_str(&format!("id = \"{}\"\n", r.id));
            out.push_str(&format!("network = \"{}\"\n", r.network.code()));
            out.push_str(&format!("env = \"{}\"\n", r.env.code()));
            out.push_str(&format!("pool = \"{}\"\n", r.pool));
            out.push_str(&format!("txid = \"{}\"\n", r.txid));
            out.push_str(&format!("amount_coin = \"{}\"\n", r.amount_coin));
            out.push_str(&format!("status = \"{}\"\n", r.status.as_str()));
            out.push_str(&format!("confirmations = {}\n", r.confirmations));
            out.push_str(&format!("source = \"{}\"\n", r.source.as_str()));
            out.push_str(&format!("timestamp_unix = {}\n", r.timestamp_unix));
            out.push_str(&format!("note = \"{}\"\n\n", r.note.replace('"', "'")));
        }
        fs::write(path, out).map_err(|e| format!("Failed saving '{}': {}", path, e))
    }

    /// Appends or updates a payout record while enforcing that confirmed status requires real on-chain verification.
    pub fn record(&mut self, mut rec: PayoutRecord) -> Result<(), String> {
        if rec.source == PayoutSource::SimulatedLocal && rec.status == PayoutStatus::Confirmed {
            return Err(
                "BLOCKED: Simulated payouts cannot be marked CONFIRMED on-chain".to_string(),
            );
        }
        if rec.status == PayoutStatus::Confirmed && rec.confirmations == 0 {
            rec.status = PayoutStatus::Pending;
        }
        self.records.push(rec);
        Ok(())
    }
}

// ============================================================================
// Non-Custodial Local RPC (Bitcoin Core / Monerod) & Blockchain API Lookups
// ============================================================================

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn is_rpc_method_allowed(method: &str) -> bool {
    ALLOWED_READONLY_RPC_METHODS.contains(&method.trim())
}

fn parse_http_rpc_url(url: &str) -> Result<(String, u16, String, bool), String> {
    let trimmed = url.trim();
    let (is_tls, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else {
        return Err("RPC URL must start with http:// or https://".to_string());
    };
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = config::validate_host_port(host_port)?;
    let is_loopback =
        host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "::1";
    if !is_tls && !is_loopback {
        return Err(format!(
            "SECURITY BLOCK: Refusing plain HTTP JSON-RPC to non-loopback host '{}'. Use https:// or localhost.",
            host
        ));
    }
    Ok((host, port, path.to_string(), is_tls))
}

pub fn resolve_rpc_credentials(profile: &WalletProfile) -> (Option<String>, Option<String>) {
    if let Some(ref cookie_path) = profile.rpc_cookie_path {
        if let Ok(content) = fs::read_to_string(cookie_path) {
            if let Some((u, p)) = content.trim().split_once(':') {
                return (Some(u.to_string()), Some(p.to_string()));
            }
        }
    }
    let user = profile.rpc_user.clone();
    let pass = profile
        .rpc_pass_env
        .as_deref()
        .and_then(|var| std::env::var(var).ok());
    (user, pass)
}

/// Calls an official read-only JSON-RPC method on a local Bitcoin Core / node daemon over TCP.
/// Transfer, send, and private-key methods are rejected before opening any network socket.
pub fn call_readonly_json_rpc(
    rpc_url: &str,
    rpc_user: Option<&str>,
    rpc_pass: Option<&str>,
    method: &str,
    params_json: &str,
) -> Result<String, String> {
    if !is_rpc_method_allowed(method) {
        return Err(format!(
            "SECURITY BLOCK: Non-readonly RPC method '{}' is permanently forbidden. OmniHash never initiates transfers or touches private keys.",
            method
        ));
    }
    let (host, port, path, is_tls) = parse_http_rpc_url(rpc_url)?;
    if is_tls {
        return Err(
            "HTTPS POST RPC is disabled; configure local loopback RPC http://127.0.0.1:<port>."
                .to_string(),
        );
    }

    let payload = format!(
        "{{\"jsonrpc\":\"1.0\",\"id\":\"omnihash\",\"method\":\"{}\",\"params\":{}}}",
        method, params_json
    );
    let mut auth_header = String::new();
    if let (Some(u), Some(p)) = (rpc_user, rpc_pass) {
        let encoded = base64_encode(format!("{}:{}", u, p).as_bytes());
        auth_header = format!("Authorization: Basic {}\r\n", encoded);
    }

    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: text/plain\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        host,
        port,
        auth_header,
        payload.len(),
        payload
    );

    let addr = format!("{}:{}", host, port)
        .to_socket_addrs()
        .map_err(|e| format!("RPC DNS resolve failed for {}: {}", rpc_url, e))?
        .next()
        .ok_or_else(|| format!("No socket address resolved for {}", rpc_url))?;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(4))
        .map_err(|e| format!("RPC connection failed ({}): {}", rpc_url, e))?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("RPC write failed: {}", e))?;

    let mut resp_bytes = Vec::new();
    stream
        .read_to_end(&mut resp_bytes)
        .map_err(|e| format!("RPC read failed: {}", e))?;
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    let (headers, body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from RPC endpoint".to_string())?;
    let status_line = headers.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") && !status_line.contains(" 200") {
        let sanitized_body = if body.contains("Authorization") {
            "[redacted]"
        } else {
            body.trim()
        };
        return Err(format!(
            "RPC HTTP error '{}': {}",
            status_line, sanitized_body
        ));
    }
    if let Some(err_pos) = body.find("\"error\":") {
        let after = body[err_pos + 8..].trim_start();
        if !after.starts_with("null") {
            return Err(format!("JSON-RPC returned error: {}", body.trim()));
        }
    }
    Ok(body.trim().to_string())
}

#[derive(Debug, Clone)]
pub struct OnChainTxLookup {
    pub txid: String,
    pub confirmed: bool,
    pub confirmations: u32,
    pub block_height: Option<u64>,
    pub source_name: String,
    pub raw_summary: String,
}

#[derive(Debug, Clone)]
pub struct ReadonlyAddressBalance {
    pub confirmed_coins: f64,
    pub unconfirmed_coins: f64,
    pub tx_count: usize,
    pub recent_txs: Vec<String>,
    pub source_name: String,
}

/// Read-only on-chain balance & TX verification for watch-only BTC/LTC payout addresses via TLS APIs.
pub fn lookup_address_balance_readonly_online(
    net: NetworkKind,
    env: NetworkEnv,
    address: &str,
) -> Result<ReadonlyAddressBalance, String> {
    if detect_secret_material(address).is_some() {
        return Err(
            "SECURITY BLOCK: Prohibited secret material rejected in address lookup".to_string(),
        );
    }
    let v = validate_address(address, net, env, None);
    if !v.valid {
        return Err(v
            .error
            .unwrap_or_else(|| "Invalid public address".to_string()));
    }
    let clean = address.trim();
    match (net, env) {
        (NetworkKind::Bitcoin, NetworkEnv::Mainnet) => {
            if let Ok(raw) = ffi::https_get_string(
                "blockchain.info",
                443,
                &format!("/rawaddr/{}?limit=5", clean),
            ) {
                if let Ok(jv) = crate::adapters::json::parse_json(&raw) {
                    if let Some(final_sat) = jv.get("final_balance").and_then(|x| x.as_u64()) {
                        let total_rx = jv
                            .get("total_received")
                            .and_then(|x| x.as_u64())
                            .unwrap_or(final_sat);
                        let n_tx = jv.get("n_tx").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                        let tip = ffi::https_get_string("blockchain.info", 443, "/q/getblockcount")
                            .ok()
                            .and_then(|s| s.trim().parse::<u64>().ok());
                        let mut txs = Vec::new();
                        if let Some(crate::adapters::json::JsonValue::Array(items)) = jv.get("txs")
                        {
                            for item in items.iter().take(5) {
                                if let Some(hash) = item.get("hash").and_then(|x| x.as_str()) {
                                    let bh = item.get("block_height").and_then(|x| x.as_u64());
                                    let confs = match (bh, tip) {
                                        (Some(b), Some(t)) if t >= b => (t - b + 1) as u32,
                                        (Some(_), None) => 1,
                                        _ => 0,
                                    };
                                    let short = &hash[..10.min(hash.len())];
                                    txs.push(format!("{}.. ({} confs)", short, confs));
                                }
                            }
                        }
                        let _ = total_rx;
                        return Ok(ReadonlyAddressBalance {
                            confirmed_coins: (final_sat as f64) / 1e8,
                            unconfirmed_coins: 0.0,
                            tx_count: n_tx,
                            recent_txs: txs,
                            source_name: "blockchain.info/rawaddr".to_string(),
                        });
                    }
                }
            }
            let body =
                ffi::https_get_string("blockstream.info", 443, &format!("/api/address/{}", clean))?;
            let jv = crate::adapters::json::parse_json(&body)?;
            let cs = jv.get("chain_stats");
            let ms = jv.get("mempool_stats");
            let c_in = cs
                .and_then(|x| x.get("funded_txo_sum"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let c_out = cs
                .and_then(|x| x.get("spent_txo_sum"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let m_in = ms
                .and_then(|x| x.get("funded_txo_sum"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let m_out = ms
                .and_then(|x| x.get("spent_txo_sum"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let tx_count = cs
                .and_then(|x| x.get("tx_count"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as usize;
            Ok(ReadonlyAddressBalance {
                confirmed_coins: (c_in.saturating_sub(c_out) as f64) / 1e8,
                unconfirmed_coins: (m_in.saturating_sub(m_out) as f64) / 1e8,
                tx_count,
                recent_txs: Vec::new(),
                source_name: "blockstream.info/api".to_string(),
            })
        }
        (NetworkKind::Litecoin, NetworkEnv::Mainnet) => {
            let body = ffi::https_get_string(
                "litecoinspace.org",
                443,
                &format!("/api/address/{}", clean),
            )?;
            let jv = crate::adapters::json::parse_json(&body)?;
            let cs = jv.get("chain_stats");
            let ms = jv.get("mempool_stats");
            let c_in = cs
                .and_then(|x| x.get("funded_txo_sum"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let c_out = cs
                .and_then(|x| x.get("spent_txo_sum"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let m_in = ms
                .and_then(|x| x.get("funded_txo_sum"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let m_out = ms
                .and_then(|x| x.get("spent_txo_sum"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let tx_count = cs
                .and_then(|x| x.get("tx_count"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as usize;
            Ok(ReadonlyAddressBalance {
                confirmed_coins: (c_in.saturating_sub(c_out) as f64) / 1e8,
                unconfirmed_coins: (m_in.saturating_sub(m_out) as f64) / 1e8,
                tx_count,
                recent_txs: Vec::new(),
                source_name: "litecoinspace.org/api".to_string(),
            })
        }
        _ => Err(format!(
            "Read-only online explorer balance lookup supported on BTC/LTC mainnet (got {:?}/{:?})",
            net, env
        )),
    }
}

/// Looks up a real on-chain Bitcoin transaction via public OS-verified HTTPS explorers.
pub fn lookup_btc_tx_online(txid: &str, env: NetworkEnv) -> Result<OnChainTxLookup, String> {
    let clean = txid.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("TXID must be 64 hexadecimal characters".to_string());
    }

    // Attempt blockchain.info on Mainnet (reliable on networks where mempool.space is blocked)
    if env == NetworkEnv::Mainnet {
        let tip_height = ffi::https_get_string("blockchain.info", 443, "/q/getblockcount")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let raw_path = format!("/rawtx/{}", clean);
        if let Ok(json) = ffi::https_get_string("blockchain.info", 443, &raw_path) {
            if json.contains("\"hash\"") {
                let block_height = extract_json_u64_field(&json, "\"block_height\":");
                let confirmations = match (block_height, tip_height) {
                    (Some(bh), Some(tip)) if tip >= bh => (tip - bh + 1) as u32,
                    (Some(_), None) => 1,
                    _ => 0,
                };
                return Ok(OnChainTxLookup {
                    txid: clean,
                    confirmed: confirmations > 0,
                    confirmations,
                    block_height,
                    source_name: "blockchain.info/rawtx".to_string(),
                    raw_summary: format!(
                        "block_height={:?}, confirmations={}",
                        block_height, confirmations
                    ),
                });
            }
        }
    }

    // Fallback/Testnet via blockstream.info OS-verified TLS API
    let prefix = match env {
        NetworkEnv::Mainnet => "",
        NetworkEnv::Testnet | NetworkEnv::Stagenet | NetworkEnv::Regtest => "/testnet",
    };
    let status_path = format!("{}/api/tx/{}/status", prefix, clean);
    let body = ffi::https_get_string("blockstream.info", 443, &status_path)?;
    let confirmed = body.contains("\"confirmed\":true");
    let bh = extract_json_u64_field(&body, "\"block_height\":");
    let tip = ffi::https_get_string(
        "blockstream.info",
        443,
        &format!("{}/api/blocks/tip/height", prefix),
    )
    .ok()
    .and_then(|s| s.trim().parse::<u64>().ok());
    let confirmations = if confirmed {
        match (bh, tip) {
            (Some(b), Some(t)) if t >= b => (t - b + 1) as u32,
            _ => 1,
        }
    } else {
        0
    };
    Ok(OnChainTxLookup {
        txid: clean,
        confirmed,
        confirmations,
        block_height: bh,
        source_name: "blockstream.info/api".to_string(),
        raw_summary: body,
    })
}

fn extract_json_u64_field(json: &str, key: &str) -> Option<u64> {
    let pos = json.find(key)?;
    let rest = json[pos + key.len()..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

fn extract_json_bool_field(json: &str, key: &str) -> Option<bool> {
    let pos = json.find(key)?;
    let rest = json[pos + key.len()..].trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ============================================================================
// CLI Entry Points for Module 17 (`wallet list|add|validate|status|test|payout-history`)
// ============================================================================

pub fn print_wallet_usage() {
    println!("Wallet Commands (Non-Custodial Multi-Chain Payout Manager):");
    println!("  omnihash-engine wallet list [--config PATH]");
    println!(
        "  omnihash-engine wallet add --network <btc|xmr|erg|ltc|etc|doge|xtm> [--env mainnet|testnet|stagenet|regtest]"
    );
    println!(
        "                           --address <ADDR> [--pool HOST:PORT] [--worker NAME] [--tls]"
    );
    println!(
        "                           [--threshold AMT] [--rpc-url URL] [--rpc-user U] [--rpc-pass-env VAR]"
    );
    println!("                           [--rpc-cookie PATH] [--config PATH]");
    println!("  omnihash-engine wallet validate --network <net> [--env <env>] <ADDRESS>");
    println!("  omnihash-engine wallet validate-descriptor <wpkh(...)|tr(...)|wsh(...)>");
    println!("  omnihash-engine wallet status [--network <net>] [--env <env>] [--txid TXID] [--config PATH]");
    println!("  omnihash-engine wallet test [--rpc-url URL] [--live-lookup]");
    println!("  omnihash-engine wallet payout-history [--network <net>] [--env <env>] [--lookup-txid TXID]");
    println!("                                      [--record-sim --pool P --txid ID --amount A] [--ledger PATH]");
    println!("  omnihash-engine wallet monero <connect|status|address|balance|transactions|rewards|disconnect> [...]");
}

pub fn handle_wallet_command(args: &[String], hw: &ffi::OmniHashHardwareInfo) {
    let sub = args.get(2).map(|s| s.as_str()).unwrap_or("list");
    if sub == "monero" {
        crate::monero_wallet::handle_wallet_monero_cli(args, hw);
        return;
    }
    let mut cfg_path = DEFAULT_WALLET_CONFIG_PATH.to_string();
    let mut ledger_path = DEFAULT_PAYOUT_HISTORY_PATH.to_string();
    let mut network_str: Option<String> = None;
    let mut env_str = "mainnet".to_string();
    let mut address: Option<String> = None;
    let mut pool_host: Option<String> = None;
    let mut pool_tls = false;
    let mut worker_name = "worker1".to_string();
    let mut auth_format = "address.worker".to_string();
    let mut threshold = 0.0f64;
    let mut rpc_url: Option<String> = None;
    let mut rpc_user: Option<String> = None;
    let mut rpc_pass_env: Option<String> = None;
    let mut rpc_cookie: Option<String> = None;
    let mut txid: Option<String> = None;
    let mut live_lookup = false;
    let mut record_sim = false;
    let mut sim_pool = "local-stratum-sim".to_string();
    let mut sim_amount = "0.00010000".to_string();
    let mut positional: Vec<String> = Vec::new();

    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                cfg_path = args[i + 1].clone();
                i += 1;
            }
            "--ledger" if i + 1 < args.len() => {
                ledger_path = args[i + 1].clone();
                i += 1;
            }
            "--network" if i + 1 < args.len() => {
                network_str = Some(args[i + 1].clone());
                i += 1;
            }
            "--env" if i + 1 < args.len() => {
                env_str = args[i + 1].clone();
                i += 1;
            }
            "--address" if i + 1 < args.len() => {
                address = Some(args[i + 1].clone());
                i += 1;
            }
            "--pool" if i + 1 < args.len() => {
                pool_host = Some(args[i + 1].clone());
                i += 1;
            }
            "--tls" => pool_tls = true,
            "--worker" if i + 1 < args.len() => {
                worker_name = args[i + 1].clone();
                i += 1;
            }
            "--auth-format" if i + 1 < args.len() => {
                auth_format = args[i + 1].clone();
                i += 1;
            }
            "--threshold" if i + 1 < args.len() => {
                threshold = args[i + 1].parse().unwrap_or(0.0);
                i += 1;
            }
            "--rpc-url" if i + 1 < args.len() => {
                rpc_url = Some(args[i + 1].clone());
                i += 1;
            }
            "--rpc-user" if i + 1 < args.len() => {
                rpc_user = Some(args[i + 1].clone());
                i += 1;
            }
            "--rpc-pass-env" if i + 1 < args.len() => {
                rpc_pass_env = Some(args[i + 1].clone());
                i += 1;
            }
            "--rpc-cookie" if i + 1 < args.len() => {
                rpc_cookie = Some(args[i + 1].clone());
                i += 1;
            }
            "--txid" | "--lookup-txid" if i + 1 < args.len() => {
                txid = Some(args[i + 1].clone());
                i += 1;
            }
            "--live-lookup" => live_lookup = true,
            "--record-sim" => record_sim = true,
            "--amount" if i + 1 < args.len() => {
                sim_amount = args[i + 1].clone();
                i += 1;
            }
            other if !other.starts_with("--") => positional.push(other.to_string()),
            _ => {}
        }
        i += 1;
    }

    if record_sim {
        if let Some(ref ph) = pool_host {
            sim_pool = ph.clone();
        }
    }

    match sub {
        "list" => cmd_wallet_list(&cfg_path, hw),
        "add" => {
            let net = network_str
                .as_deref()
                .ok_or_else(|| "--network <btc|xmr|erg|ltc|etc> is required".to_string())
                .and_then(NetworkKind::parse)
                .unwrap_or_else(|e| {
                    eprintln!("[ERROR] {}", e);
                    std::process::exit(1);
                });
            let env = NetworkEnv::parse(&env_str).unwrap_or_else(|e| {
                eprintln!("[ERROR] {}", e);
                std::process::exit(1);
            });
            let addr = address
                .or_else(|| positional.first().cloned())
                .unwrap_or_else(|| {
                    eprintln!("[ERROR] --address <ADDR> is required");
                    std::process::exit(1);
                });
            cmd_wallet_add(
                &cfg_path,
                WalletProfile {
                    network: net,
                    env,
                    address: addr,
                    address_type: String::new(),
                    pool_host,
                    pool_tls,
                    worker_name,
                    auth_format,
                    payout_threshold: threshold,
                    rpc_url,
                    rpc_user,
                    rpc_pass_env,
                    rpc_cookie_path: rpc_cookie,
                    watch_only: true,
                },
                hw,
            );
        }
        "validate" => {
            let net = network_str
                .as_deref()
                .ok_or_else(|| "--network <btc|xmr|erg|ltc|etc> is required".to_string())
                .and_then(NetworkKind::parse)
                .unwrap_or_else(|e| {
                    eprintln!("[ERROR] {}", e);
                    std::process::exit(1);
                });
            let env = NetworkEnv::parse(&env_str).unwrap_or_else(|e| {
                eprintln!("[ERROR] {}", e);
                std::process::exit(1);
            });
            let addr = address
                .or_else(|| positional.first().cloned())
                .unwrap_or_else(|| {
                    eprintln!("[ERROR] Address argument is required for validation");
                    std::process::exit(1);
                });
            cmd_wallet_validate(&addr, net, env, hw);
        }
        "validate-descriptor" | "descriptor" => {
            let desc = address
                .or_else(|| positional.first().cloned())
                .unwrap_or_else(|| {
                    eprintln!(
                        "[ERROR] Descriptor argument is required (e.g., wpkh(...) or tr(...))"
                    );
                    std::process::exit(1);
                });
            match validate_btc_watchonly_descriptor(&desc) {
                Ok(summary) => println!("[PASS] Watch-only descriptor valid: {}", summary),
                Err(e) => {
                    eprintln!("[REJECTED] {}", e);
                    std::process::exit(2);
                }
            }
        }
        "status" => cmd_wallet_status(
            &cfg_path,
            network_str.as_deref(),
            &env_str,
            txid.as_deref(),
            hw,
        ),
        "test" => cmd_wallet_test(rpc_url.as_deref(), live_lookup, hw),
        "payout-history" => cmd_wallet_payout_history(
            &ledger_path,
            network_str.as_deref(),
            &env_str,
            txid.as_deref(),
            record_sim,
            &sim_pool,
            &sim_amount,
        ),
        _ => print_wallet_usage(),
    }
}

fn cmd_wallet_list(cfg_path: &str, hw: &ffi::OmniHashHardwareInfo) {
    println!("==================================================================");
    println!("   OmniHash Multi-Chain Non-Custodial Wallet Manager Dashboard    ");
    println!("==================================================================");
    println!("Security Model: WATCH-ONLY / PUBLIC PAYOUT ADDRESSES ONLY");
    println!("Transfer Auth : DISABLED (No private keys, no spend RPC, no auto-withdraw)");
    println!("Config File   : {}\n", cfg_path);

    println!("--- Supported Blockchain Networks & Hardware Verification Matrix ---");
    for &net in &NetworkKind::all() {
        let sup = evaluate_network_mining_support(net, hw);
        println!(
            "  - {:<24} [code={}, impl={}, hw={}] | {}",
            net.display_name(),
            sup.network.code(),
            sup.miner_implemented,
            sup.hardware_verified,
            sup.summary
        );
    }

    println!("\n--- Configured Separate Network Payout Profiles ---");
    match WalletStore::load(cfg_path) {
        Ok(store) if store.profiles.is_empty() => {
            println!("  (No wallet profiles saved yet. Run `omnihash-engine wallet add ...`.)");
        }
        Ok(store) => {
            for p in &store.profiles {
                let sup = evaluate_network_mining_support(p.network, hw);
                println!(
                    "  [{}.{}] {} ({})",
                    p.network.code(),
                    p.env.code(),
                    p.address,
                    p.address_type
                );
                println!(
                    "      Pool Auth User (Redacted): {} | Pool: {} (TLS={}) | Threshold: {:.8}",
                    p.redacted_pool_user(),
                    p.pool_host.as_deref().unwrap_or("<unconfigured>"),
                    p.pool_tls,
                    p.payout_threshold
                );
                println!(
                    "      Watch-Only RPC: {} (User={}, EnvPass={}) | Mining: {}",
                    p.rpc_url.as_deref().unwrap_or("<none>"),
                    p.rpc_user
                        .as_deref()
                        .map(config::redact_credential)
                        .unwrap_or_else(|| "<none>".to_string()),
                    p.rpc_pass_env.as_deref().unwrap_or("<cookie/none>"),
                    if sup.enabled_for_mining {
                        "ACTIVE_CAPABLE"
                    } else {
                        "WALLET_ONLY (MINER_NOT_VERIFIED)"
                    }
                );
            }
        }
        Err(e) => {
            eprintln!("[ERROR] {}", e);
            std::process::exit(1);
        }
    }
    println!("==================================================================");
}

fn cmd_wallet_add(cfg_path: &str, mut prof: WalletProfile, hw: &ffi::OmniHashHardwareInfo) {
    // Requirement 5: Ethereum Classic (ETC) allowed ONLY if mining implementation AND hardware are verified.
    if prof.network == NetworkKind::EthereumClassic {
        let sup = evaluate_network_mining_support(NetworkKind::EthereumClassic, hw);
        if !sup.enabled_for_mining {
            eprintln!(
                "[BLOCKED] Cannot add Ethereum Classic (ETC) mining wallet: {}",
                sup.summary
            );
            std::process::exit(2);
        }
    }

    let check = validate_address(&prof.address, prof.network, prof.env, Some(hw));
    if !check.valid {
        eprintln!(
            "[ERROR] Address rejected for {} ({}): {}",
            prof.network.display_name(),
            prof.env.code(),
            check.error.as_deref().unwrap_or("Invalid address")
        );
        if let Some(m) = check.detected_mismatch {
            eprintln!("[WARNING] {}", m);
        }
        std::process::exit(1);
    }

    if let Some(ref ph) = prof.pool_host {
        if let Err(e) = config::validate_host_port(ph) {
            eprintln!("[ERROR] Invalid pool host:port '{}': {}", ph, e);
            std::process::exit(1);
        }
    }
    if let Some(ref url) = prof.rpc_url {
        if let Err(e) = parse_http_rpc_url(url) {
            eprintln!("[ERROR] {}", e);
            std::process::exit(1);
        }
    }

    prof.address_type = check.address_type.clone();
    let mut store = WalletStore::load(cfg_path).unwrap_or_else(|e| {
        eprintln!("[ERROR] {}", e);
        std::process::exit(1);
    });
    let redacted = prof.redacted_pool_user();
    store.upsert(prof.clone());
    if let Err(e) = store.save(cfg_path) {
        eprintln!("[ERROR] {}", e);
        std::process::exit(1);
    }

    println!(
        "[WALLET SAVED] Network={} Env={} Type='{}'",
        prof.network.display_name(),
        prof.env.code(),
        prof.address_type
    );
    println!("  Pool Stratum Worker (Redacted): {}", redacted);
    for w in &check.warnings {
        println!("  [WARNING] {}", w);
    }
}

fn cmd_wallet_validate(
    addr: &str,
    net: NetworkKind,
    env: NetworkEnv,
    hw: &ffi::OmniHashHardwareInfo,
) {
    let res = validate_address(addr, net, env, Some(hw));
    println!(
        "Validation Target: {} ({})",
        res.network.display_name(),
        res.env.code()
    );
    if res.valid {
        println!("[VALID] Address Type: {}", res.address_type);
        if net == NetworkKind::EthereumClassic {
            let sup = evaluate_network_mining_support(net, hw);
            if !sup.enabled_for_mining {
                println!(
                    "[HARDWARE GATE WARNING] ETC mining remains BLOCKED on this machine: {}",
                    sup.summary
                );
            }
        }
        for w in &res.warnings {
            println!("[WARNING] {}", w);
        }
    } else {
        eprintln!(
            "[INVALID] {}",
            res.error.as_deref().unwrap_or("Validation failed")
        );
        if let Some(m) = res.detected_mismatch {
            eprintln!("[INCOMPATIBLE] {}", m);
        }
        std::process::exit(1);
    }
}

fn cmd_wallet_status(
    cfg_path: &str,
    net_filter: Option<&str>,
    env_filter: &str,
    txid_lookup: Option<&str>,
    hw: &ffi::OmniHashHardwareInfo,
) {
    println!("==================================================================");
    println!("     OmniHash Watch-Only Wallet & Blockchain Lookup Status        ");
    println!("==================================================================");

    let parsed_net = net_filter.and_then(|s| NetworkKind::parse(s).ok());
    let parsed_env = NetworkEnv::parse(env_filter).unwrap_or(NetworkEnv::Mainnet);

    if let Some(tx) = txid_lookup {
        let target_net = parsed_net.unwrap_or(NetworkKind::Bitcoin);
        if target_net != NetworkKind::Bitcoin {
            println!(
                "[UNSUPPORTED EXPLORER] Online explorer lookup currently implemented for BTC; local RPC required for {}.",
                target_net.display_name()
            );
        } else {
            println!(
                "[LIVE NETWORK] Looking up BTC ({}) txid {}...",
                parsed_env.code(),
                tx
            );
            match lookup_btc_tx_online(tx, parsed_env) {
                Ok(info) => {
                    println!(
                        "  [ONCHAIN_EXPLORER_VERIFIED] Source={} Confirmed={} Confirmations={} Block={:?} ({})",
                        info.source_name,
                        info.confirmed,
                        info.confirmations,
                        info.block_height,
                        info.raw_summary
                    );
                }
                Err(e) => {
                    println!("  [LIVE LOOKUP FAILED / BLOCKED] {}", e);
                }
            }
        }
    }

    let store = WalletStore::load(cfg_path).unwrap_or_else(|e| {
        eprintln!("[ERROR] {}", e);
        std::process::exit(1);
    });

    if store.profiles.is_empty() {
        println!("No configured wallets in '{}'.", cfg_path);
        return;
    }

    for p in &store.profiles {
        if let Some(f) = parsed_net {
            if p.network != f {
                continue;
            }
        }
        let sup = evaluate_network_mining_support(p.network, hw);
        println!(
            "\n--- [{}.{}] {} ---",
            p.network.code(),
            p.env.code(),
            p.address
        );
        println!("  Mining Status: {}", sup.summary);
        println!(
            "  Pool Auth    : {} @ {}",
            p.redacted_pool_user(),
            p.pool_host.as_deref().unwrap_or("<none>")
        );

        if let Some(ref rpc) = p.rpc_url {
            let (u, pass) = resolve_rpc_credentials(p);
            match p.network {
                NetworkKind::Bitcoin | NetworkKind::Litecoin => {
                    match call_readonly_json_rpc(
                        rpc,
                        u.as_deref(),
                        pass.as_deref(),
                        "getblockchaininfo",
                        "[]",
                    ) {
                        Ok(chain_json) => {
                            let blocks = extract_json_u64_field(&chain_json, "\"blocks\":");
                            println!(
                                "  [LOCAL RPC CONNECTED] getblockchaininfo blocks={:?}",
                                blocks
                            );
                            let addr_param = format!("[\"{}\"]", p.address);
                            if let Ok(winfo) = call_readonly_json_rpc(
                                rpc,
                                u.as_deref(),
                                pass.as_deref(),
                                "getwalletinfo",
                                "[]",
                            ) {
                                let pk =
                                    extract_json_bool_field(&winfo, "\"private_keys_enabled\":");
                                println!(
                                    "  [WATCH-ONLY CHECK] getwalletinfo private_keys_enabled={:?}",
                                    pk
                                );
                            }
                            if let Ok(ainfo) = call_readonly_json_rpc(
                                rpc,
                                u.as_deref(),
                                pass.as_deref(),
                                "getaddressinfo",
                                &addr_param,
                            ) {
                                let wo = extract_json_bool_field(&ainfo, "\"iswatchonly\":");
                                println!("  [ADDRESS CHECK] getaddressinfo iswatchonly={:?}", wo);
                            }
                        }
                        Err(e) => println!("  [LOCAL RPC OFFLINE / ERROR] {}", e),
                    }
                }
                NetworkKind::Monero => {
                    match call_readonly_json_rpc(
                        rpc,
                        u.as_deref(),
                        pass.as_deref(),
                        "get_info",
                        "{}",
                    ) {
                        Ok(info_json) => {
                            let h = extract_json_u64_field(&info_json, "\"height\":");
                            println!("  [MONEROD RPC CONNECTED] height={:?}", h);
                        }
                        Err(e) => println!("  [MONEROD RPC OFFLINE / ERROR] {}", e),
                    }
                }
                _ => println!("  Local RPC configured at {} (read-only JSON-RPC).", rpc),
            }
        } else {
            println!("  Local RPC: Not configured (watch-only offline profile).");
        }

        if p.network == NetworkKind::Bitcoin && p.env == NetworkEnv::Mainnet {
            let path = format!("/rawaddr/{}?limit=0", p.address);
            match ffi::https_get_string("blockchain.info", 443, &path) {
                Ok(resp) if resp.contains("\"final_balance\"") => {
                    let bal = extract_json_u64_field(&resp, "\"final_balance\":");
                    let ntx = extract_json_u64_field(&resp, "\"n_tx\":");
                    println!(
                        "  [LIVE EXPLORER (blockchain.info)] final_balance_sat={:?}, n_tx={:?}",
                        bal, ntx
                    );
                }
                Ok(_) => println!("  [LIVE EXPLORER] Unexpected response format."),
                Err(e) => println!("  [LIVE EXPLORER TIMEOUT/ERROR] {}", e),
            }
        }
    }
}

fn cmd_wallet_test(explicit_rpc: Option<&str>, live_lookup: bool, hw: &ffi::OmniHashHardwareInfo) {
    println!("==================================================================");
    println!("     OmniHash Module 17 Wallet & Payout Verification Suite        ");
    println!("==================================================================");
    let mut passed = 0usize;
    let mut failed = 0usize;

    let mut check = |name: &str, ok: bool, detail: &str| {
        if ok {
            passed += 1;
            println!("  PASS: {} -> {}", name, detail);
        } else {
            failed += 1;
            eprintln!("  FAIL: {} -> {}", name, detail);
        }
    };

    // 1. Canonical multi-chain address validation
    let btc_bech = validate_address(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        NetworkKind::Bitcoin,
        NetworkEnv::Mainnet,
        Some(hw),
    );
    check("BTC Mainnet Bech32", btc_bech.valid, &btc_bech.address_type);

    let btc_taproot = validate_address(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        NetworkKind::Bitcoin,
        NetworkEnv::Mainnet,
        Some(hw),
    );
    check(
        "BTC Mainnet Taproot (Bech32m)",
        btc_taproot.valid,
        &btc_taproot.address_type,
    );

    let btc_test = validate_address(
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        NetworkKind::Bitcoin,
        NetworkEnv::Testnet,
        Some(hw),
    );
    check("BTC Testnet Bech32", btc_test.valid, &btc_test.address_type);

    let wrong_net = validate_address(
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        NetworkKind::Bitcoin,
        NetworkEnv::Mainnet,
        Some(hw),
    );
    check(
        "Wrong-Network Rejection (Testnet on Mainnet)",
        !wrong_net.valid && wrong_net.detected_mismatch.is_some(),
        wrong_net
            .detected_mismatch
            .as_deref()
            .unwrap_or("No mismatch message"),
    );

    let etc_eip55 = validate_address(
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        NetworkKind::EthereumClassic,
        NetworkEnv::Mainnet,
        Some(hw),
    );
    let etc_sup = evaluate_network_mining_support(NetworkKind::EthereumClassic, hw);
    check(
        "ETC EIP-55 Checksum & Hardware Block Gate",
        etc_eip55.valid && !etc_sup.enabled_for_mining,
        &etc_sup.summary,
    );

    let synth_xmr = build_valid_monero_test_address(18);
    let xmr_check = validate_address(
        &synth_xmr,
        NetworkKind::Monero,
        NetworkEnv::Mainnet,
        Some(hw),
    );
    check(
        "XMR Base58 + Keccak-256 Validation",
        xmr_check.valid,
        &xmr_check.address_type,
    );

    let synth_erg = build_valid_ergo_test_address(0x01);
    let erg_check = validate_address(&synth_erg, NetworkKind::Ergo, NetworkEnv::Mainnet, Some(hw));
    check(
        "ERG Base58 + Blake2b-256 Validation",
        erg_check.valid,
        &erg_check.address_type,
    );

    let synth_ltc = build_valid_base58check_address(0x30, &[0x11; 20]);
    let ltc_check = validate_address(
        &synth_ltc,
        NetworkKind::Litecoin,
        NetworkEnv::Mainnet,
        Some(hw),
    );
    check(
        "LTC Base58Check P2PKH Validation",
        ltc_check.valid,
        &ltc_check.address_type,
    );

    // 1b. Pool worker formatting, credential redaction, and separate-network store isolation
    let mut iso_store = WalletStore::default();
    let p_btc = WalletProfile {
        network: NetworkKind::Bitcoin,
        env: NetworkEnv::Testnet,
        address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
        address_type: btc_test.address_type,
        pool_host: Some("127.0.0.1:3333".to_string()),
        pool_tls: false,
        worker_name: "worker4600h".to_string(),
        auth_format: "address.worker".to_string(),
        payout_threshold: 0.001,
        rpc_url: None,
        rpc_user: None,
        rpc_pass_env: None,
        rpc_cookie_path: None,
        watch_only: true,
    };
    let expected_redacted = p_btc.redacted_pool_user();
    let full_len = p_btc.formatted_pool_user().len();
    let p_key = p_btc.key();
    iso_store.upsert(p_btc);
    let stored = iso_store.get(p_key.0, p_key.1);
    check(
        "Pool Worker Auth & Credential Redaction",
        stored.is_some()
            && full_len > expected_redacted.len()
            && expected_redacted.contains("****"),
        &format!("redacted='{}'", expected_redacted),
    );

    // 2. Non-custodial spend RPC blocklist check
    let spend_block = call_readonly_json_rpc(
        "http://127.0.0.1:8332",
        None,
        None,
        "sendtoaddress",
        "[\"bc1q...\", 1.0]",
    );
    check(
        "Non-Custodial Spend RPC Block",
        spend_block.is_err(),
        spend_block.err().unwrap_or_default().as_str(),
    );

    // 3. Secret key rejection & redaction
    let xprv_reject = validate_address(
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        NetworkKind::Bitcoin,
        NetworkEnv::Mainnet,
        None,
    );
    check(
        "Reject Extended Private Key Input",
        !xprv_reject.valid,
        xprv_reject.error.as_deref().unwrap_or(""),
    );

    // 4. Local Watch-Only Bitcoin Core JSON-RPC Test (Real TCP loopback server)
    let rpc_res = run_local_watchonly_rpc_test(explicit_rpc);
    match rpc_res {
        Ok(msg) => check("Watch-Only Bitcoin Core JSON-RPC Roundtrip", true, &msg),
        Err(e) => check("Watch-Only Bitcoin Core JSON-RPC Roundtrip", false, &e),
    }

    // 5. Real On-Chain Transaction Lookup (Bitcoin Block #0/early confirmed mainnet tx) if requested
    if live_lookup {
        // Real historical confirmed mainnet Bitcoin txid (Block #170 Hal Finney 10 BTC tx)
        let hal_tx = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";
        match lookup_btc_tx_online(hal_tx, NetworkEnv::Mainnet) {
            Ok(info) => check(
                "[LIVE NETWORK] Confirmed Bitcoin Mainnet TX Lookup",
                info.confirmed && info.confirmations > 100_000,
                &format!(
                    "tx={} source={} confs={}",
                    &info.txid[..12],
                    info.source_name,
                    info.confirmations
                ),
            ),
            Err(e) => println!("  WARN (Live Lookup Blocked/Timeout): {}", e),
        }
    } else {
        println!("  INFO: Pass `--live-lookup` to execute live HTTPS on-chain TX verification.");
    }

    println!(
        "\nModule 17 Self-Test Result: {} PASSED, {} FAILED",
        passed, failed
    );
    if failed > 0 {
        std::process::exit(1);
    }
}

fn cmd_wallet_payout_history(
    ledger_path: &str,
    net_filter: Option<&str>,
    env_filter: &str,
    lookup_txid: Option<&str>,
    record_sim: bool,
    sim_pool: &str,
    sim_amount: &str,
) {
    let mut store = PayoutStore::load(ledger_path).unwrap_or_else(|e| {
        eprintln!("[ERROR] {}", e);
        std::process::exit(1);
    });
    let net = net_filter
        .map(NetworkKind::parse)
        .transpose()
        .unwrap_or_else(|e| {
            eprintln!("[ERROR] {}", e);
            std::process::exit(1);
        });
    let env = NetworkEnv::parse(env_filter).unwrap_or(NetworkEnv::Mainnet);

    if let Some(tx) = lookup_txid {
        let target_net = net.unwrap_or(NetworkKind::Bitcoin);
        if target_net != NetworkKind::Bitcoin {
            eprintln!(
                "[UNSUPPORTED] Live public TX verification currently supports BTC (configure local RPC for {}).",
                target_net.display_name()
            );
            std::process::exit(2);
        }
        match lookup_btc_tx_online(tx, env) {
            Ok(info) => {
                let status = if info.confirmed && info.confirmations >= 1 {
                    PayoutStatus::Confirmed
                } else {
                    PayoutStatus::Pending
                };
                let rec = PayoutRecord {
                    id: format!("tx_{}", &info.txid[..8]),
                    network: NetworkKind::Bitcoin,
                    env,
                    pool: "explorer_lookup".to_string(),
                    txid: info.txid.clone(),
                    amount_coin: "verified_tx".to_string(),
                    status,
                    confirmations: info.confirmations,
                    source: PayoutSource::ExplorerApiVerified,
                    timestamp_unix: now_unix(),
                    note: format!("Verified via {} ({})", info.source_name, info.raw_summary),
                };
                store.record(rec).ok();
                store.save(ledger_path).ok();
                println!(
                    "[{}] Verified TX {} -> status={} confirmations={} source={}",
                    info.source_name,
                    info.txid,
                    status.as_str(),
                    info.confirmations,
                    PayoutSource::ExplorerApiVerified.as_str()
                );
            }
            Err(e) => {
                eprintln!("[LOOKUP FAILED] {}", e);
                std::process::exit(1);
            }
        }
    } else if record_sim {
        let target_net = net.unwrap_or(NetworkKind::Bitcoin);
        let ts = now_unix();
        let rec = PayoutRecord {
            id: format!("sim_{}", ts),
            network: target_net,
            env,
            pool: sim_pool.to_string(),
            txid: format!("SIMULATED_NO_ONCHAIN_TX_{}", ts),
            amount_coin: sim_amount.to_string(),
            status: PayoutStatus::Pending,
            confirmations: 0,
            source: PayoutSource::SimulatedLocal,
            timestamp_unix: ts,
            note: "[SIMULATED - NOT A REAL ON-CHAIN PAYOUT]".to_string(),
        };
        store.record(rec).unwrap();
        store.save(ledger_path).unwrap();
        println!(
            "[SIMULATED RECORD SAVED] Recorded non-confirmed local simulator payout entry in '{}'.",
            ledger_path
        );
    }

    println!("==================================================================");
    println!("   OmniHash Non-Custodial Payout Ledger (Confirmed vs Simulated)  ");
    println!("==================================================================");
    if store.records.is_empty() {
        println!(
            "  (No payout transactions recorded in '{}'. OmniHash will NEVER fabricate payouts.)",
            ledger_path
        );
    } else {
        for r in &store.records {
            if let Some(nf) = net {
                if r.network != nf {
                    continue;
                }
            }
            println!(
                "  [{}] {}/{} | Status={} ({} conf) | Pool={} | Amount={} | Source={}",
                r.id,
                r.network.code(),
                r.env.code(),
                r.status.as_str(),
                r.confirmations,
                r.pool,
                r.amount_coin,
                r.source.as_str()
            );
            println!("     TXID: {} | Note: {}", r.txid, r.note);
        }
    }
    println!("==================================================================");
}

// ============================================================================
// Watch-Only RPC Simulator & Cryptographic Address Vector Builders (For Tests)
// ============================================================================

pub fn build_valid_base58check_address(version: u8, payload20: &[u8; 20]) -> String {
    let mut raw = Vec::with_capacity(25);
    raw.push(version);
    raw.extend_from_slice(payload20);
    let cksum = stratum::sha256d_bytes(&raw);
    raw.extend_from_slice(&cksum[..4]);
    base58_encode(&raw)
}

pub fn build_valid_monero_test_address(net_byte: u8) -> String {
    let mut raw = Vec::with_capacity(69);
    raw.push(net_byte);
    raw.extend_from_slice(&[0x42u8; 32]);
    raw.extend_from_slice(&[0x77u8; 32]);
    let hash = keccak256(&raw);
    raw.extend_from_slice(&hash[..4]);
    monero_base58_encode(&raw)
}

pub fn build_valid_ergo_test_address(prefix: u8) -> String {
    let mut raw = Vec::with_capacity(38);
    raw.push(prefix);
    raw.push(0x02); // compressed secp256k1 pubkey prefix
    raw.extend_from_slice(&[0xab; 32]);
    let hash = blake2b_256(&raw);
    raw.extend_from_slice(&hash[..4]);
    base58_encode(&raw)
}

pub fn run_local_watchonly_rpc_test(explicit_url: Option<&str>) -> Result<String, String> {
    if let Some(url) = explicit_url {
        let info = call_readonly_json_rpc(url, None, None, "getblockchaininfo", "[]")?;
        return Ok(format!(
            "Live/Operator RPC responded ({} bytes)",
            info.len()
        ));
    }

    // Bind real OS loopback TCP server speaking Bitcoin Core JSON-RPC HTTP/1.1 protocol
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let srv_handle = thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                if let Ok(n) = stream.read(&mut buf) {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let has_auth = req.contains("Authorization: Basic ");
                    let body = if !has_auth {
                        r#"{"result":null,"error":{"code":-1,"message":"Unauthorized"},"id":"omnihash"}"#
                            .to_string()
                    } else if req.contains("getblockchaininfo") {
                        r#"{"result":{"chain":"test","blocks":3124500,"headers":3124500},"error":null,"id":"omnihash"}"#
                            .to_string()
                    } else if req.contains("getwalletinfo") {
                        r#"{"result":{"walletname":"omnihash_watch","private_keys_enabled":false,"balance":0.00125},"error":null,"id":"omnihash"}"#
                            .to_string()
                    } else if req.contains("getaddressinfo") {
                        r#"{"result":{"ismine":false,"iswatchonly":true,"solvable":true},"error":null,"id":"omnihash"}"#
                            .to_string()
                    } else {
                        r#"{"result":[],"error":null,"id":"omnihash"}"#.to_string()
                    };
                    let status = if has_auth {
                        "HTTP/1.1 200 OK"
                    } else {
                        "HTTP/1.1 401 Unauthorized"
                    };
                    let resp = format!(
                        "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status,
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        }
    });

    let url = format!("http://127.0.0.1:{}", port);
    let c1 = call_readonly_json_rpc(
        &url,
        Some("watchrpc"),
        Some("ro_token"),
        "getblockchaininfo",
        "[]",
    )?;
    let w1 = call_readonly_json_rpc(
        &url,
        Some("watchrpc"),
        Some("ro_token"),
        "getwalletinfo",
        "[]",
    )?;
    let a1 = call_readonly_json_rpc(
        &url,
        Some("watchrpc"),
        Some("ro_token"),
        "getaddressinfo",
        "[\"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx\"]",
    )?;
    // Verify HTTP 401 auth failure handling explicitly
    let auth_fail = call_readonly_json_rpc(&url, None, None, "getblockchaininfo", "[]");
    let _ = srv_handle.join();

    if auth_fail.is_ok() {
        return Err("Expected HTTP 401 rejection on unauthenticated RPC call".to_string());
    }
    let pk_disabled = extract_json_bool_field(&w1, "\"private_keys_enabled\":") == Some(false);
    let is_wo = extract_json_bool_field(&a1, "\"iswatchonly\":") == Some(true);
    if !pk_disabled || !is_wo || !c1.contains("\"blocks\":3124500") {
        return Err("Watch-only RPC response missing expected fields".to_string());
    }
    Ok(
        "[LOCAL TEST] Watch-only Bitcoin Core RPC verified (private_keys_enabled=false, iswatchonly=true, 401 auth-fail handled)"
            .to_string(),
    )
}
