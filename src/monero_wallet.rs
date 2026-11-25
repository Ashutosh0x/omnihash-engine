use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{config, ffi, wallet};

pub const DEFAULT_MONERO_WALLET_CONFIG: &str = "omnihash_xmr_wallet.toml";
pub const DEFAULT_MONERO_ACCOUNTING_FILE: &str = "omnihash_xmr_accounting.toml";
pub const PICONERO_PER_XMR: u128 = 1_000_000_000_000;

pub const ALLOWED_MONERO_READONLY_RPC_METHODS: &[&str] = &[
    "get_version",
    "get_address",
    "get_balance",
    "get_transfers",
    "get_height",
    "get_info",
];

// ============================================================================
// Pure-Rust Std RFC 1321 MD5 (Strictly for RFC 2617 HTTP Digest Wallet Auth)
// ============================================================================

fn md5_digest_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = Vec::with_capacity(16);
    digest.extend_from_slice(&a0.to_le_bytes());
    digest.extend_from_slice(&b0.to_le_bytes());
    digest.extend_from_slice(&c0.to_le_bytes());
    digest.extend_from_slice(&d0.to_le_bytes());
    ffi::hex_encode(&digest)
}

pub fn format_piconero_xmr(piconero: u64) -> String {
    let p = piconero as u128;
    let whole = p / PICONERO_PER_XMR;
    let frac = p % PICONERO_PER_XMR;
    format!("{}.{:012}", whole, frac)
}

// ============================================================================
// Read-Only Monero Wallet Config & Strict Secret Rejection
// ============================================================================

#[derive(Debug, Clone)]
pub struct MoneroWalletConfig {
    pub network: wallet::NetworkEnv,
    pub public_address: String,
    pub address_type: String,
    pub wallet_rpc_url: Option<String>,
    pub daemon_rpc_url: Option<String>,
    pub rpc_user: Option<String>,
    pub rpc_pass_env: Option<String>,
    pub pool_host: Option<String>,
    pub pool_tls: bool,
    pub worker_name: String,
    pub account_index: u32,
    pub watch_only: bool,
}

impl Default for MoneroWalletConfig {
    fn default() -> Self {
        Self {
            network: wallet::NetworkEnv::Mainnet,
            public_address: String::new(),
            address_type: String::new(),
            wallet_rpc_url: None,
            daemon_rpc_url: None,
            rpc_user: None,
            rpc_pass_env: None,
            pool_host: None,
            pool_tls: true,
            worker_name: "omnihash_xmr".to_string(),
            account_index: 0,
            watch_only: true,
        }
    }
}

pub fn reject_monero_secret_text(value: &str, field_name: &str) -> Result<(), String> {
    if let Some(reason) = wallet::detect_secret_material(value) {
        return Err(format!(
            "SECURITY BLOCK in '{}': {} Private keys and seeds are never accepted.",
            field_name, reason
        ));
    }
    let words: Vec<&str> = value.split_whitespace().collect();
    if words.len() >= 12 {
        return Err(format!(
            "SECURITY BLOCK in '{}': Monero 25-word/mnemonic seed phrases are forbidden.",
            field_name
        ));
    }
    let low = value.to_ascii_lowercase();
    for forbidden in [
        "spend_key",
        "secret_spend",
        "view_key",
        "secret_view",
        "mnemonic",
        "seed",
        "private_key",
    ] {
        if low.contains(forbidden) {
            return Err(format!(
                "SECURITY BLOCK in '{}': Forbidden secret identifier '{}' rejected.",
                field_name, forbidden
            ));
        }
    }
    Ok(())
}

impl MoneroWalletConfig {
    pub fn load(path: &str) -> Result<Self, String> {
        let text =
            fs::read_to_string(path).map_err(|e| format!("Failed reading '{}': {}", path, e))?;
        let mut cfg = Self::default();
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v_raw) = line
                .split_once('=')
                .ok_or_else(|| format!("Malformed config line {} in {}", idx + 1, path))?;
            let key = k.trim();
            let val = v_raw.trim().trim_matches('"').trim_matches('\'');
            reject_monero_secret_text(key, path)?;
            reject_monero_secret_text(val, key)?;
            match key {
                "network" => cfg.network = wallet::NetworkEnv::parse(val)?,
                "public_address" => cfg.public_address = val.to_string(),
                "address_type" => cfg.address_type = val.to_string(),
                "wallet_rpc_url" if !val.is_empty() => cfg.wallet_rpc_url = Some(val.to_string()),
                "daemon_rpc_url" if !val.is_empty() => cfg.daemon_rpc_url = Some(val.to_string()),
                "rpc_user" if !val.is_empty() => cfg.rpc_user = Some(val.to_string()),
                "rpc_pass_env" if !val.is_empty() => cfg.rpc_pass_env = Some(val.to_string()),
                "pool_host" if !val.is_empty() => cfg.pool_host = Some(val.to_string()),
                "pool_tls" => cfg.pool_tls = val.eq_ignore_ascii_case("true"),
                "worker_name" if !val.is_empty() => cfg.worker_name = val.to_string(),
                "account_index" => cfg.account_index = val.parse().unwrap_or(0),
                "watch_only" => cfg.watch_only = val.eq_ignore_ascii_case("true"),
                "spend_key" | "view_key" | "secret_spend_key" | "secret_view_key" | "mnemonic"
                | "seed" | "rpc_password" => {
                    return Err(format!(
                        "SECURITY BLOCK: Forbidden secret field '{}' present in {}",
                        key, path
                    ));
                }
                _ => {}
            }
        }
        Ok(cfg)
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        let mut out = String::from(
            "# OmniHash-Engine Non-Custodial Watch-Only Monero Wallet Profile\n\
             # Security Policy: Public addresses & read-only RPC env-var names ONLY.\n\
             # Private spend keys, private view keys, seeds, and raw passwords are strictly excluded.\n\n",
        );
        out.push_str(&format!("network = \"{}\"\n", self.network.code()));
        out.push_str(&format!("public_address = \"{}\"\n", self.public_address));
        out.push_str(&format!("address_type = \"{}\"\n", self.address_type));
        if let Some(ref url) = self.wallet_rpc_url {
            out.push_str(&format!("wallet_rpc_url = \"{}\"\n", url));
        }
        if let Some(ref url) = self.daemon_rpc_url {
            out.push_str(&format!("daemon_rpc_url = \"{}\"\n", url));
        }
        if let Some(ref u) = self.rpc_user {
            out.push_str(&format!("rpc_user = \"{}\"\n", u));
        }
        if let Some(ref env_var) = self.rpc_pass_env {
            out.push_str(&format!("rpc_pass_env = \"{}\"\n", env_var));
        }
        if let Some(ref ph) = self.pool_host {
            out.push_str(&format!("pool_host = \"{}\"\n", ph));
        }
        out.push_str(&format!("pool_tls = {}\n", self.pool_tls));
        out.push_str(&format!("worker_name = \"{}\"\n", self.worker_name));
        out.push_str(&format!("account_index = {}\n", self.account_index));
        out.push_str("watch_only = true\n");
        fs::write(path, out).map_err(|e| format!("Failed writing '{}': {}", path, e))
    }

    pub fn resolve_rpc_creds(&self) -> (Option<String>, Option<String>) {
        let pass = self
            .rpc_pass_env
            .as_deref()
            .and_then(|v| std::env::var(v).ok());
        (self.rpc_user.clone(), pass)
    }
}

// ============================================================================
// Monero JSON-RPC 2.0 Read-Only Client (Digest + Basic Auth, Non-Spend Firewall)
// ============================================================================

pub fn is_monero_readonly_method(method: &str) -> bool {
    ALLOWED_MONERO_READONLY_RPC_METHODS.contains(&method.trim())
}

fn parse_loopback_or_https_url(rpc_url: &str) -> Result<(String, u16, String, bool), String> {
    let trimmed = rpc_url.trim();
    let (is_tls, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else {
        return Err("Monero RPC URL must begin with http:// or https://".to_string());
    };
    let (host_port, raw_path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/json_rpc"),
    };
    let path = if raw_path == "/" {
        "/json_rpc"
    } else {
        raw_path
    };
    let (host, port) = config::validate_host_port(host_port)?;
    let is_loopback =
        host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "::1";
    if !is_tls && !is_loopback {
        return Err(format!(
            "SECURITY BLOCK: Refusing unencrypted remote Monero HTTP RPC to '{}'. Only localhost/127.0.0.1 is allowed over HTTP.",
            host
        ));
    }
    Ok((host, port, path.to_string(), is_tls))
}

fn extract_digest_param(header: &str, key: &str) -> Option<String> {
    let pat = format!("{}=", key);
    let idx = header.find(&pat)?;
    let rest = &header[idx + pat.len()..];
    if let Some(q) = rest.strip_prefix('"') {
        let end = q.find('"')?;
        Some(q[..end].to_string())
    } else {
        let end = rest.find([',', ' ', '\r', '\n']).unwrap_or(rest.len());
        Some(rest[..end].to_string())
    }
}

fn base64_basic_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let b0 = c[0] as u32;
        let b1 = if c.len() > 1 { c[1] as u32 } else { 0 };
        let b2 = if c.len() > 2 { c[2] as u32 } else { 0 };
        let tr = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((tr >> 18) & 63) as usize] as char);
        out.push(TBL[((tr >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 {
            TBL[((tr >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            TBL[(tr & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn http_post_raw(
    host: &str,
    port: u16,
    path: &str,
    auth_header: Option<&str>,
    body: &str,
) -> Result<(String, String, String), String> {
    let addr = format!("{}:{}", host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}:{}: {}", host, port, e))?
        .next()
        .ok_or_else(|| format!("No socket address resolved for {}:{}", host, port))?;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(4))
        .map_err(|e| format!("Monero RPC connection failed ({}:{}): {}", host, port, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let auth_line = auth_header
        .map(|h| format!("Authorization: {}\r\n", h))
        .unwrap_or_default();
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        host,
        port,
        auth_line,
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Monero RPC write failed: {}", e))?;

    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| format!("Monero RPC read failed: {}", e))?;
    let raw = String::from_utf8_lossy(&buf);
    let (hdrs, resp_body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from Monero RPC".to_string())?;
    let status = hdrs.lines().next().unwrap_or("").to_string();
    Ok((status, hdrs.to_string(), resp_body.trim().to_string()))
}

pub fn call_monero_readonly_rpc(
    rpc_url: &str,
    rpc_user: Option<&str>,
    rpc_pass: Option<&str>,
    method: &str,
    params_json: &str,
) -> Result<String, String> {
    if !is_monero_readonly_method(method) {
        return Err(format!(
            "SECURITY BLOCK: Monero RPC method '{}' is strictly blocked. Only read-only queries (get_version, get_address, get_balance, get_transfers, get_height, get_info) are allowed.",
            method
        ));
    }
    let low_params = params_json.to_ascii_lowercase();
    if low_params.contains("spend_key")
        || low_params.contains("view_key")
        || low_params.contains("mnemonic")
        || low_params.contains("key_type")
    {
        return Err(
            "SECURITY BLOCK: Parameter referencing private keys or mnemonic rejected.".to_string(),
        );
    }

    let (host, port, path, is_tls) = parse_loopback_or_https_url(rpc_url)?;
    if is_tls {
        return Err(
            "Remote HTTPS JSON-RPC POST requires loopback SSH tunnel or local http://127.0.0.1:<port>."
                .to_string(),
        );
    }

    let payload = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"{}\",\"params\":{}}}",
        method, params_json
    );

    let (status, hdrs, body) = http_post_raw(&host, port, &path, None, &payload)?;
    if status.contains(" 401 ") {
        let (user, pass) = match (rpc_user, rpc_pass) {
            (Some(u), Some(p)) => (u, p),
            _ => {
                return Err(
                    "Monero RPC returned HTTP 401 Unauthorized; configure --rpc-user & --rpc-pass-env (e.g. OMNIHASH_XMR_RPC_PASS)."
                        .to_string(),
                )
            }
        };

        let www_auth = hdrs
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("www-authenticate:"))
            .unwrap_or("");

        let auth_hdr = if www_auth.to_ascii_lowercase().contains("digest") {
            let realm =
                extract_digest_param(www_auth, "realm").unwrap_or_else(|| "monero-rpc".to_string());
            let nonce = extract_digest_param(www_auth, "nonce")
                .ok_or_else(|| "Digest challenge missing nonce".to_string())?;
            let qop = extract_digest_param(www_auth, "qop").unwrap_or_else(|| "auth".to_string());
            let nc = "00000001";
            let cnonce = "0a4f113b";
            let ha1 = md5_digest_hex(format!("{}:{}:{}", user, realm, pass).as_bytes());
            let ha2 = md5_digest_hex(format!("POST:{}", path).as_bytes());
            let response = md5_digest_hex(
                format!("{}:{}:{}:{}:{}:{}", ha1, nonce, nc, cnonce, qop, ha2).as_bytes(),
            );
            format!(
                "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", qop={}, nc={}, cnonce=\"{}\", response=\"{}\"",
                user, realm, nonce, path, qop, nc, cnonce, response
            )
        } else {
            let b64 = base64_basic_encode(format!("{}:{}", user, pass).as_bytes());
            format!("Basic {}", b64)
        };

        let (st2, _, body2) = http_post_raw(&host, port, &path, Some(&auth_hdr), &payload)?;
        if !st2.contains(" 200 ") && !st2.contains(" 200") {
            return Err(format!("Monero RPC auth failed ({})", st2));
        }
        return check_monero_rpc_error(&body2);
    }

    if !status.contains(" 200 ") && !status.contains(" 200") {
        return Err(format!("Monero RPC HTTP error '{}'", status));
    }
    check_monero_rpc_error(&body)
}

fn check_monero_rpc_error(body: &str) -> Result<String, String> {
    if let Some(pos) = body.find("\"error\"") {
        let after = body[pos..].trim_start();
        if !after.contains("\"error\":null") && !after.contains("\"error\": null") {
            return Err(format!("Monero JSON-RPC error: {}", body));
        }
    }
    Ok(body.to_string())
}

// ============================================================================
// Parsed Monero Wallet Telemetry & Incoming Transfers (Read-Only)
// ============================================================================

#[derive(Debug, Clone)]
pub struct MoneroBalanceInfo {
    pub balance_piconero: u64,
    pub unlocked_piconero: u64,
    pub blocks_to_unlock: u64,
}

#[derive(Debug, Clone)]
pub struct MoneroIncomingTx {
    pub txid: String,
    pub amount_piconero: u64,
    pub height: u64,
    pub confirmations: u64,
    pub is_mempool: bool,
    pub timestamp: u64,
}

pub fn query_monero_balance(cfg: &MoneroWalletConfig) -> Result<MoneroBalanceInfo, String> {
    let url = cfg
        .wallet_rpc_url
        .as_deref()
        .ok_or_else(|| "No wallet_rpc_url configured in Monero wallet profile.".to_string())?;
    let (u, p) = cfg.resolve_rpc_creds();
    let params = format!("{{\"account_index\":{}}}", cfg.account_index);
    let body = call_monero_readonly_rpc(url, u.as_deref(), p.as_deref(), "get_balance", &params)?;

    let bal = extract_json_num_field(&body, "balance").unwrap_or(0);
    let unl = extract_json_num_field(&body, "unlocked_balance").unwrap_or(0);
    let btu = extract_json_num_field(&body, "blocks_to_unlock").unwrap_or(0);
    Ok(MoneroBalanceInfo {
        balance_piconero: bal,
        unlocked_piconero: unl,
        blocks_to_unlock: btu,
    })
}

pub fn query_monero_incoming_transfers(
    cfg: &MoneroWalletConfig,
) -> Result<Vec<MoneroIncomingTx>, String> {
    let url = cfg
        .wallet_rpc_url
        .as_deref()
        .ok_or_else(|| "No wallet_rpc_url configured in Monero wallet profile.".to_string())?;
    let (u, p) = cfg.resolve_rpc_creds();
    let params = format!(
        "{{\"in\":true,\"out\":false,\"pending\":true,\"failed\":false,\"pool\":true,\"account_index\":{}}}",
        cfg.account_index
    );
    let body = call_monero_readonly_rpc(url, u.as_deref(), p.as_deref(), "get_transfers", &params)?;

    let mut txs = Vec::new();
    for (section, is_mempool) in [("in", false), ("pool", true), ("pending", true)] {
        if let Some(arr) = extract_json_array_after(&body, section) {
            for obj in split_flat_json_objects(&arr) {
                let txid = crate::randomx::pool::extract_json_str(&obj, "txid")
                    .unwrap_or_else(|| "<unknown>".to_string());
                let amount_piconero = extract_json_num_field(&obj, "amount").unwrap_or(0);
                let height = extract_json_num_field(&obj, "height").unwrap_or(0);
                let confirmations = extract_json_num_field(&obj, "confirmations").unwrap_or(0);
                let timestamp = extract_json_num_field(&obj, "timestamp").unwrap_or(0);
                txs.push(MoneroIncomingTx {
                    txid,
                    amount_piconero,
                    height,
                    confirmations,
                    is_mempool,
                    timestamp,
                });
            }
        }
    }
    Ok(txs)
}

fn extract_json_num_field(haystack: &str, key: &str) -> Option<u64> {
    crate::randomx::pool::extract_json_u64(haystack, key)
}

fn extract_json_array_after(haystack: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = haystack.find(&pat)?;
    let rest = &haystack[idx + pat.len()..];
    let open = rest.find('[')?;
    let sub = &rest[open..];
    let mut depth = 0i32;
    for (i, ch) in sub.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(sub[..=i].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

fn split_flat_json_objects(arr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = None;
    for (i, ch) in arr.char_indices() {
        match ch {
            '{' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start {
                        out.push(arr[s..=i].to_string());
                    }
                    start = None;
                }
            }
            _ => {}
        }
    }
    out
}

// ============================================================================
// Persistent Local Mining vs Confirmed Wallet Accounting Ledger (`v0.4.1`)
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct MoneroAccountingLedger {
    pub live_sessions: u64,
    pub sim_sessions: u64,
    pub total_hashes: u64,
    pub last_avg_hs: f64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub estimated_pool_xmr: f64,
    pub simulated_xmr_estimate: f64,
    pub last_pool: String,
    pub updated_unix: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct MoneroSessionRecord<'a> {
    pub pool: &'a str,
    pub hashes: u64,
    pub avg_hs: f64,
    pub accepted: u64,
    pub rejected: u64,
    pub est_xmr: f64,
    pub is_sim: bool,
}

impl MoneroAccountingLedger {
    pub fn load_or_default(path: &str) -> Self {
        let Ok(text) = fs::read_to_string(path) else {
            return Self::default();
        };
        let mut l = Self::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let val = v.trim().trim_matches('"');
                match k.trim() {
                    "live_sessions" => l.live_sessions = val.parse().unwrap_or(0),
                    "sim_sessions" => l.sim_sessions = val.parse().unwrap_or(0),
                    "total_hashes" => l.total_hashes = val.parse().unwrap_or(0),
                    "last_avg_hs" => l.last_avg_hs = val.parse().unwrap_or(0.0),
                    "accepted_shares" => l.accepted_shares = val.parse().unwrap_or(0),
                    "rejected_shares" => l.rejected_shares = val.parse().unwrap_or(0),
                    "estimated_pool_xmr" => l.estimated_pool_xmr = val.parse().unwrap_or(0.0),
                    "simulated_xmr_estimate" => {
                        l.simulated_xmr_estimate = val.parse().unwrap_or(0.0)
                    }
                    "last_pool" => l.last_pool = val.to_string(),
                    "updated_unix" => l.updated_unix = val.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
        l
    }

    pub fn record_mining_session(&mut self, rec: &MoneroSessionRecord<'_>) {
        if rec.is_sim {
            self.sim_sessions += 1;
            self.simulated_xmr_estimate += rec.est_xmr;
        } else {
            self.live_sessions += 1;
            self.estimated_pool_xmr += rec.est_xmr;
        }
        self.total_hashes = self.total_hashes.saturating_add(rec.hashes);
        self.last_avg_hs = rec.avg_hs;
        self.accepted_shares = self.accepted_shares.saturating_add(rec.accepted);
        self.rejected_shares = self.rejected_shares.saturating_add(rec.rejected);
        self.last_pool = rec.pool.to_string();
        self.updated_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        let content = format!(
            "# OmniHash-Engine Monero Mining & Pool Estimate Accounting Ledger\n\
             # Note: estimated_pool_xmr != confirmed wallet balance until pool pays out on-chain.\n\n\
             live_sessions = {}\n\
             sim_sessions = {}\n\
             total_hashes = {}\n\
             last_avg_hs = {:.4}\n\
             accepted_shares = {}\n\
             rejected_shares = {}\n\
             estimated_pool_xmr = {:.12}\n\
             simulated_xmr_estimate = {:.12}\n\
             last_pool = \"{}\"\n\
             updated_unix = {}\n",
            self.live_sessions,
            self.sim_sessions,
            self.total_hashes,
            self.last_avg_hs,
            self.accepted_shares,
            self.rejected_shares,
            self.estimated_pool_xmr,
            self.simulated_xmr_estimate,
            self.last_pool.replace('"', "'"),
            self.updated_unix
        );
        fs::write(path, content).map_err(|e| format!("Failed saving '{}': {}", path, e))
    }
}

// ============================================================================
// CLI Entry Points: `wallet monero ...`, `randomx wallet|earnings|...`, `monero dashboard`
// ============================================================================

pub fn handle_wallet_monero_cli(args: &[String], hw: &ffi::OmniHashHardwareInfo) {
    let sub = args.get(3).map(String::as_str).unwrap_or("status");
    let mut cfg_path = DEFAULT_MONERO_WALLET_CONFIG.to_string();
    let mut ledger_path = DEFAULT_MONERO_ACCOUNTING_FILE.to_string();
    let mut env = wallet::NetworkEnv::Mainnet;
    let mut public_address: Option<String> = None;
    let mut wallet_rpc: Option<String> = None;
    let mut daemon_rpc: Option<String> = None;
    let mut rpc_user: Option<String> = None;
    let mut rpc_pass_env: Option<String> = None;
    let mut pool_host: Option<String> = None;
    let mut pool_tls = true;
    let mut worker_name = "omnihash_xmr".to_string();
    let mut account_index = 0u32;

    let mut i = 4usize;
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
            "--env" if i + 1 < args.len() => {
                env = wallet::NetworkEnv::parse(&args[i + 1]).unwrap_or_else(|e| {
                    eprintln!("[ERROR] {}", e);
                    std::process::exit(1);
                });
                i += 1;
            }
            "--address" if i + 1 < args.len() => {
                public_address = Some(args[i + 1].clone());
                i += 1;
            }
            "--wallet-rpc" | "--rpc-url" if i + 1 < args.len() => {
                wallet_rpc = Some(args[i + 1].clone());
                i += 1;
            }
            "--daemon-rpc" if i + 1 < args.len() => {
                daemon_rpc = Some(args[i + 1].clone());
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
            "--pool" if i + 1 < args.len() => {
                pool_host = Some(args[i + 1].clone());
                i += 1;
            }
            "--no-tls" => pool_tls = false,
            "--tls" => pool_tls = true,
            "--worker" if i + 1 < args.len() => {
                worker_name = args[i + 1].clone();
                i += 1;
            }
            "--account" if i + 1 < args.len() => {
                account_index = args[i + 1].parse().unwrap_or(0);
                i += 1;
            }
            "--spend-key" | "--view-key" | "--mnemonic" | "--seed" | "--rpc-pass" => {
                eprintln!(
                    "[SECURITY BLOCK] Argument '{}' is permanently forbidden. Private keys, seeds, and raw passwords must NEVER enter OmniHash.",
                    args[i]
                );
                std::process::exit(2);
            }
            _ => {}
        }
        i += 1;
    }

    match sub {
        "connect" => {
            if let Some(ref addr) = public_address {
                if let Err(e) = reject_monero_secret_text(addr, "address") {
                    eprintln!("[BLOCKED] {}", e);
                    std::process::exit(2);
                }
            }
            if let Some(ref wrpc) = wallet_rpc {
                if let Err(e) = parse_loopback_or_https_url(wrpc) {
                    eprintln!("[BLOCKED] {}", e);
                    std::process::exit(2);
                }
            }

            let mut cfg = MoneroWalletConfig {
                network: env,
                public_address: public_address.unwrap_or_default(),
                address_type: String::new(),
                wallet_rpc_url: wallet_rpc,
                daemon_rpc_url: daemon_rpc,
                rpc_user,
                rpc_pass_env,
                pool_host,
                pool_tls,
                worker_name,
                account_index,
                watch_only: true,
            };

            if let Some(ref wrpc) = cfg.wallet_rpc_url {
                let (u, p) = cfg.resolve_rpc_creds();
                match call_monero_readonly_rpc(
                    wrpc,
                    u.as_deref(),
                    p.as_deref(),
                    "get_address",
                    &format!("{{\"account_index\":{}}}", cfg.account_index),
                ) {
                    Ok(resp) => {
                        if let Some(rpc_addr) =
                            crate::randomx::pool::extract_json_str(&resp, "address")
                        {
                            if cfg.public_address.is_empty() {
                                cfg.public_address = rpc_addr.clone();
                            } else if cfg.public_address != rpc_addr {
                                eprintln!(
                                    "[ERROR] Supplied --address does not match connected read-only RPC wallet public address."
                                );
                                std::process::exit(1);
                            }
                            println!("[MONERO RPC VERIFIED] Connected read-only RPC & synced public address.");
                        }
                    }
                    Err(e) => {
                        println!("[INFO] Wallet RPC unreachable during connect ({}); saving profile cleanly.", e);
                    }
                }
            }

            if cfg.public_address.is_empty() {
                eprintln!("[ERROR] Either --address <PUBLIC_XMR_ADDR> or reachable --wallet-rpc returning get_address is required.");
                std::process::exit(1);
            }

            let val = wallet::validate_address(
                &cfg.public_address,
                wallet::NetworkKind::Monero,
                cfg.network,
                Some(hw),
            );
            if !val.valid {
                eprintln!(
                    "[INVALID ADDRESS] {}",
                    val.error.unwrap_or_else(|| "Validation failed".to_string())
                );
                std::process::exit(1);
            }
            cfg.address_type = val.address_type;
            if let Err(e) = cfg.save(&cfg_path) {
                eprintln!("[ERROR] {}", e);
                std::process::exit(1);
            }
            println!(
                "[CONNECTED] Watch-Only Monero Wallet Profile saved to {}",
                cfg_path
            );
            println!(
                "  Address ({}) : {}",
                cfg.address_type,
                config::redact_credential(&cfg.public_address)
            );
            println!(
                "  Security Policy    : READ-ONLY (Spend/View/Seed keys permanently disabled)"
            );
        }
        "status" => cmd_monero_wallet_summary(&cfg_path, hw),
        "address" => cmd_monero_address(&cfg_path),
        "balance" => cmd_monero_balance(&cfg_path),
        "transactions" => cmd_monero_transactions(&cfg_path, &ledger_path),
        "rewards" => cmd_monero_earnings(&cfg_path, &ledger_path),
        "disconnect" => {
            if std::path::Path::new(&cfg_path).exists() {
                let _ = fs::remove_file(&cfg_path);
                println!(
                    "[DISCONNECTED] Removed Monero wallet profile '{}'.",
                    cfg_path
                );
            } else {
                println!("[INFO] No Monero wallet profile found at '{}'.", cfg_path);
            }
        }
        _ => print_wallet_monero_usage(),
    }
}

pub fn print_wallet_monero_usage() {
    println!("Monero Read-Only Wallet Commands (v0.4.1 Watch-Only / Non-Custodial):");
    println!("  omnihash-engine wallet monero connect --address <PUBLIC_XMR_ADDR> [--env mainnet|testnet|stagenet] [--wallet-rpc URL] [--rpc-user U] [--rpc-pass-env VAR] [--pool H:P] [--worker W]");
    println!("  omnihash-engine wallet monero status [--config PATH]");
    println!("  omnihash-engine wallet monero address [--config PATH]");
    println!("  omnihash-engine wallet monero balance [--config PATH]");
    println!("  omnihash-engine wallet monero transactions [--config PATH]");
    println!("  omnihash-engine wallet monero rewards [--config PATH] [--ledger PATH]");
    println!("  omnihash-engine wallet monero disconnect [--config PATH]");
}

pub fn cmd_monero_wallet_summary(cfg_path: &str, hw: &ffi::OmniHashHardwareInfo) {
    println!("[Monero Watch-Only Wallet Status]");
    let Ok(cfg) = MoneroWalletConfig::load(cfg_path) else {
        println!(
            "  No Monero wallet configured at '{}'. Run `omnihash-engine wallet monero connect ...`.",
            cfg_path
        );
        return;
    };
    let sup = wallet::evaluate_network_mining_support(wallet::NetworkKind::Monero, hw);
    println!("  Config Path        : {}", cfg_path);
    println!(
        "  Network / Type     : {} | {}",
        cfg.network.code(),
        cfg.address_type
    );
    println!(
        "  Public Address     : {}",
        config::redact_credential(&cfg.public_address)
    );
    println!(
        "  Pool Config        : {} (TLS={} | Worker={})",
        cfg.pool_host.as_deref().unwrap_or("<none>"),
        cfg.pool_tls,
        cfg.worker_name
    );
    println!("  RandomX Capability : {}", sup.summary);
    println!(
        "  Wallet RPC         : {}",
        cfg.wallet_rpc_url
            .as_deref()
            .unwrap_or("<offline/not configured>")
    );
    println!(
        "  Daemon RPC         : {}",
        cfg.daemon_rpc_url.as_deref().unwrap_or("<not configured>")
    );
    if let Some(ref durl) = cfg.daemon_rpc_url {
        let (u, p) = cfg.resolve_rpc_creds();
        match call_monero_readonly_rpc(durl, u.as_deref(), p.as_deref(), "get_info", "{}") {
            Ok(info) => {
                let h = extract_json_num_field(&info, "height").unwrap_or(0);
                println!("  Daemon Height      : {} [CONNECTED]", h);
            }
            Err(e) => println!("  Daemon Probe       : {}", e),
        }
    }
    if cfg.wallet_rpc_url.is_some() {
        match query_monero_balance(&cfg) {
            Ok(b) => println!(
                "  Confirmed RPC Bal  : {} XMR total | {} XMR unlocked (locks {} blk)",
                format_piconero_xmr(b.balance_piconero),
                format_piconero_xmr(b.unlocked_piconero),
                b.blocks_to_unlock
            ),
            Err(e) => println!("  Wallet RPC Probe   : {}", e),
        }
    }
}

fn cmd_monero_address(cfg_path: &str) {
    match MoneroWalletConfig::load(cfg_path) {
        Ok(cfg) => {
            println!("[Monero Public Receiving Address]");
            println!("  Network  : {} ({})", cfg.network.code(), cfg.address_type);
            println!("  Address  : {}", cfg.public_address);
            println!(
                "  Note     : Public address only; no private spend/view keys exist in OmniHash."
            );
        }
        Err(e) => println!("[INFO] {}", e),
    }
}

fn cmd_monero_balance(cfg_path: &str) {
    let cfg = match MoneroWalletConfig::load(cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[ERROR] {}", e);
            std::process::exit(1);
        }
    };
    match query_monero_balance(&cfg) {
        Ok(b) => {
            println!("[Monero Read-Only RPC Wallet Balance]");
            println!(
                "  Total Balance      : {} XMR ({} piconero)",
                format_piconero_xmr(b.balance_piconero),
                b.balance_piconero
            );
            println!(
                "  Unlocked Balance   : {} XMR ({} piconero)",
                format_piconero_xmr(b.unlocked_piconero),
                b.unlocked_piconero
            );
            println!("  Blocks to Unlock   : {}", b.blocks_to_unlock);
        }
        Err(e) => {
            println!("[WALLET RPC UNAVAILABLE] {}", e);
        }
    }
}

pub fn cmd_monero_transactions(cfg_path: &str, ledger_path: &str) {
    println!("[Monero Incoming Payout History & Transfers]");
    match MoneroWalletConfig::load(cfg_path) {
        Ok(cfg) if cfg.wallet_rpc_url.is_some() => match query_monero_incoming_transfers(&cfg) {
            Ok(txs) if txs.is_empty() => {
                println!("  RPC Transfers      : 0 incoming transfers observed on-chain.");
            }
            Ok(txs) => {
                for tx in txs {
                    println!(
                        "  - {} | {} XMR | height={} | confs={} | ts={} | {}",
                        tx.txid,
                        format_piconero_xmr(tx.amount_piconero),
                        tx.height,
                        tx.confirmations,
                        tx.timestamp,
                        if tx.is_mempool {
                            "MEMPOOL_UNCONFIRMED"
                        } else {
                            "CONFIRMED_RPC"
                        }
                    );
                }
            }
            Err(e) => println!("  RPC Query Error    : {}", e),
        },
        Ok(_) => println!("  Wallet RPC         : Offline mode (no --wallet-rpc URL configured)."),
        Err(_) => println!("  Wallet Config      : Not connected yet."),
    }

    let ledger = MoneroAccountingLedger::load_or_default(ledger_path);
    println!("\n[Local Pool Session Share Accounting ({})]", ledger_path);
    println!(
        "  Live Pool Sessions : {} | Hashes={} | Accepted={} Rejected={}",
        ledger.live_sessions, ledger.total_hashes, ledger.accepted_shares, ledger.rejected_shares
    );
    println!(
        "  Estimated Pool XMR : {:.12} XMR (LOCAL_ESTIMATE — not confirmed payout)",
        ledger.estimated_pool_xmr
    );
    if ledger.sim_sessions > 0 {
        println!(
            "  Simulator Work     : {} local test runs ({:.12} XMR SIMULATED_LOCAL)",
            ledger.sim_sessions, ledger.simulated_xmr_estimate
        );
    }
}

pub fn cmd_monero_earnings(cfg_path: &str, ledger_path: &str) {
    println!("==================================================================");
    println!("      Monero Estimated Pool Work vs Confirmed Wallet Balance      ");
    println!("==================================================================");
    let ledger = MoneroAccountingLedger::load_or_default(ledger_path);
    println!("  [A] Local Miner Accounting ({})", ledger_path);
    println!("      Total Hashes         : {}", ledger.total_hashes);
    println!("      Last Avg Hashrate    : {:.2} H/s", ledger.last_avg_hs);
    println!(
        "      Shares (Live Pool)   : Accepted={} | Rejected={}",
        ledger.accepted_shares, ledger.rejected_shares
    );
    println!(
        "      Est. Pool Credit     : {:.12} XMR [ESTIMATED_UNCONFIRMED]",
        ledger.estimated_pool_xmr
    );

    println!("\n  [B] Authoritative Wallet RPC State (Read-Only)");
    match MoneroWalletConfig::load(cfg_path) {
        Ok(cfg) => {
            if cfg.wallet_rpc_url.is_some() {
                match query_monero_balance(&cfg) {
                    Ok(b) => {
                        println!(
                            "      Confirmed Balance    : {} XMR",
                            format_piconero_xmr(b.balance_piconero)
                        );
                        println!(
                            "      Unlocked Spendable   : {} XMR",
                            format_piconero_xmr(b.unlocked_piconero)
                        );
                    }
                    Err(e) => println!("      Wallet RPC Offline   : {}", e),
                }
            } else {
                println!("      Status               : Public address configured; no wallet-rpc attached.");
            }
        }
        Err(_) => println!("      Status               : Monero wallet not yet connected."),
    }
    println!("==================================================================");
}

pub fn cmd_monero_dashboard(cfg_path: &str, ledger_path: &str, hw: &ffi::OmniHashHardwareInfo) {
    println!("==================================================================");
    println!("      OmniHash-Engine Unified Monero Mining & Wallet Dashboard    ");
    println!("==================================================================");
    crate::randomx::cmd_randomx_hardware();
    println!();
    crate::randomx::miner::print_status_command();
    println!();
    cmd_monero_wallet_summary(cfg_path, hw);
    println!();
    cmd_monero_earnings(cfg_path, ledger_path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn test_monero_md5_rfc1321_and_piconero_precision() {
        assert_eq!(md5_digest_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_digest_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_digest_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );

        assert_eq!(format_piconero_xmr(0), "0.000000000000");
        assert_eq!(format_piconero_xmr(1), "0.000000000001");
        assert_eq!(format_piconero_xmr(1_500_000_000_000), "1.500000000000");
        assert_eq!(format_piconero_xmr(600_000_000_000), "0.600000000000");
    }

    #[test]
    fn test_monero_wallet_security_isolation_all_proofs() {
        // 1-3: Reject private spend key, private view key, 25-word mnemonic seed
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(reject_monero_secret_text(hex64, "spend").is_err());
        assert!(reject_monero_secret_text("secret_spend_key=abc", "cfg").is_err());
        assert!(reject_monero_secret_text("secret_view_key=def", "cfg").is_err());
        assert!(reject_monero_secret_text(
            "abbey absorb abuse acquire across actor actual adapt add addict adjust admit adult advice",
            "seed"
        )
        .is_err());

        // 4-5: Block all spend / transfer / signing / key-export RPC methods BEFORE network I/O
        for forbidden in [
            "transfer",
            "transfer_split",
            "sweep_all",
            "sweep_single",
            "sign_transfer",
            "submit_transfer",
            "query_key",
            "spend_key",
            "view_key",
            "mnemonic",
            "export_key_images",
            "create_wallet",
            "restore_deterministic_wallet",
        ] {
            let err = call_monero_readonly_rpc(
                "http://127.0.0.1:18082/json_rpc",
                None,
                None,
                forbidden,
                "{}",
            )
            .unwrap_err();
            assert!(
                err.contains("SECURITY BLOCK"),
                "Method '{}' must trigger SECURITY BLOCK, got {}",
                forbidden,
                err
            );
        }

        // Param-level key query block even on allowlisted name check defense-in-depth
        let p_block = call_monero_readonly_rpc(
            "http://127.0.0.1:18082/json_rpc",
            None,
            None,
            "get_version",
            "{\"key_type\":\"spend_key\"}",
        )
        .unwrap_err();
        assert!(p_block.contains("SECURITY BLOCK"));

        // 6: Refuse plaintext HTTP RPC on non-loopback host
        let remote_err = call_monero_readonly_rpc(
            "http://evil-remote.example:18082/json_rpc",
            None,
            None,
            "get_balance",
            "{}",
        )
        .unwrap_err();
        assert!(remote_err.contains("SECURITY BLOCK"));

        // 9: Config loader accepts own save() output cleanly and rejects embedded secrets on disk
        let valid_xmr_toml = std::env::temp_dir().join("omnihash_valid_xmr_wallet.toml");
        let saved_cfg = MoneroWalletConfig {
            network: wallet::NetworkEnv::Mainnet,
            public_address: wallet::build_valid_monero_test_address(18),
            address_type: "Monero Mainnet Standard (4...)".to_string(),
            pool_host: Some("pool.hashvault.pro:443".to_string()),
            pool_tls: true,
            ..Default::default()
        };
        saved_cfg.save(&valid_xmr_toml.to_string_lossy()).unwrap();
        let reloaded_cfg = MoneroWalletConfig::load(&valid_xmr_toml.to_string_lossy()).unwrap();
        assert_eq!(reloaded_cfg.public_address, saved_cfg.public_address);
        let _ = fs::remove_file(&valid_xmr_toml);

        let bad_toml = std::env::temp_dir().join("omnihash_bad_xmr_wallet.toml");
        let _ = fs::write(&bad_toml, "public_address = \"4\"\nspend_key = \"abcd\"\n");
        assert!(MoneroWalletConfig::load(&bad_toml.to_string_lossy()).is_err());
        let _ = fs::remove_file(&bad_toml);
    }

    #[test]
    fn test_monero_digest_auth_mock_wallet_rpc_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let pub_addr = wallet::build_valid_monero_test_address(18);
        let pub_addr_srv = pub_addr.clone();

        let srv = thread::spawn(move || {
            // Serve up to 6 requests: initial 401 Digest challenge + Digest-authorized follow-ups
            for _ in 0..8 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("STOP_MOCK") {
                    break;
                }
                let expected_user = "moneroro";
                let expected_realm = "monero-rpc";
                let expected_nonce = "9988776655443322";
                let expected_pass = "ro_secret_99";
                let ha1 = md5_digest_hex(
                    format!("{}:{}:{}", expected_user, expected_realm, expected_pass).as_bytes(),
                );
                let ha2 = md5_digest_hex(b"POST:/json_rpc");
                let expected_resp = md5_digest_hex(
                    format!("{}:{}:00000001:0a4f113b:auth:{}", ha1, expected_nonce, ha2).as_bytes(),
                );

                if !req.contains(&format!("response=\"{}\"", expected_resp)) {
                    let body = r#"{"error":{"code":-1,"message":"Unauthorized"}}"#;
                    let hdr = format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest qop=\"auth\",algorithm=MD5,realm=\"{}\",nonce=\"{}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        expected_realm,
                        expected_nonce,
                        body.len(),
                        body
                    );
                    let _ = s.write_all(hdr.as_bytes());
                    continue;
                }

                let body = if req.contains("get_address") {
                    format!(
                        "{{\"id\":\"0\",\"jsonrpc\":\"2.0\",\"result\":{{\"address\":\"{}\"}}}}",
                        pub_addr_srv
                    )
                } else if req.contains("get_balance") {
                    r#"{"id":"0","jsonrpc":"2.0","result":{"balance":2500000000000,"unlocked_balance":1500000000000,"blocks_to_unlock":4}}"#.to_string()
                } else if req.contains("get_transfers") {
                    r#"{"id":"0","jsonrpc":"2.0","result":{"in":[{"txid":"deadbeef11223344556677889900aabbccddeeff0011223344556677889900aa","amount":1500000000000,"height":3200100,"confirmations":15,"timestamp":1764000000}],"pool":[{"txid":"cafebabe11223344556677889900aabbccddeeff0011223344556677889900bb","amount":1000000000000,"height":0,"confirmations":0,"timestamp":1764000900}]}}"#.to_string()
                } else {
                    r#"{"id":"0","jsonrpc":"2.0","result":{"version":196614}}"#.to_string()
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(reply.as_bytes());
            }
        });

        let url = format!("http://127.0.0.1:{}/json_rpc", port);
        let ver = call_monero_readonly_rpc(
            &url,
            Some("moneroro"),
            Some("ro_secret_99"),
            "get_version",
            "{}",
        )
        .unwrap();
        assert!(ver.contains("196614"));

        let cfg = MoneroWalletConfig {
            network: wallet::NetworkEnv::Mainnet,
            public_address: pub_addr.clone(),
            address_type: "Monero Mainnet Standard (4...)".to_string(),
            wallet_rpc_url: Some(url.clone()),
            rpc_user: Some("moneroro".to_string()),
            rpc_pass_env: None,
            ..Default::default()
        };

        // Call balance via explicit credentials helper path (bypass env mut in parallel tests)
        let bal_body = call_monero_readonly_rpc(
            &url,
            Some("moneroro"),
            Some("ro_secret_99"),
            "get_balance",
            "{\"account_index\":0}",
        )
        .unwrap();
        assert_eq!(
            extract_json_num_field(&bal_body, "balance"),
            Some(2_500_000_000_000)
        );
        assert_eq!(
            extract_json_num_field(&bal_body, "unlocked_balance"),
            Some(1_500_000_000_000)
        );
        assert_eq!(
            extract_json_num_field(&bal_body, "blocks_to_unlock"),
            Some(4)
        );

        // Verify wrong password fails cleanly WITHOUT leaking secret password in error message
        let bad_err = call_monero_readonly_rpc(
            &url,
            Some("moneroro"),
            Some("WRONG_SECRET_TOKEN_XYZ"),
            "get_address",
            "{}",
        )
        .unwrap_err();
        assert!(!bad_err.contains("WRONG_SECRET_TOKEN_XYZ"));

        // Verify accounting separation (Estimated pool XMR != Confirmed RPC balance)
        let ledger_path = std::env::temp_dir().join("omnihash_test_xmr_accounting.toml");
        let _ = fs::remove_file(&ledger_path);
        let mut ledger = MoneroAccountingLedger::default();
        ledger.record_mining_session(&MoneroSessionRecord {
            pool: "p2pool.test:3333",
            hashes: 500_000,
            avg_hs: 1850.0,
            accepted: 12,
            rejected: 0,
            est_xmr: 0.00042,
            is_sim: false,
        });
        ledger.save(&ledger_path.to_string_lossy()).unwrap();
        let reloaded = MoneroAccountingLedger::load_or_default(&ledger_path.to_string_lossy());
        assert_eq!(reloaded.accepted_shares, 12);
        assert!((reloaded.estimated_pool_xmr - 0.00042).abs() < 1e-12);
        assert_eq!(reloaded.simulated_xmr_estimate, 0.0);
        let _ = fs::remove_file(&ledger_path);
        let _ = cfg;

        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.write_all(b"STOP_MOCK");
        }
        let _ = srv.join();
    }
}
