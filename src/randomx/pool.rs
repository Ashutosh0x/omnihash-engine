use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, CString};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{config, ffi, wallet};

use super::config::{
    validate_mining_credentials_safe, validate_public_monero_login_address, RandomXConfig,
};
use super::engine::{probe_hardware, RandomXContext, RandomXVm};
use super::miner::{check_external_stop_requested, clear_stop_signal, update_live_counters};
use super::scheduler::{build_thread_plan, pin_worker_physical_first};
use super::telemetry::{evaluate_guardrails, sample_host_telemetry};

#[derive(Debug, Clone)]
pub struct MoneroJob {
    pub job_id: String,
    pub blob: Vec<u8>,
    pub target_hex: String,
    pub target64: u64,
    pub effective_difficulty: u64,
    pub seed_hash: Vec<u8>,
    pub seed_hash_hex: String,
    pub height: u64,
    pub algo: String,
    pub tari_merge_detected: bool,
    pub tari_extra_hex: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct MoneroPoolStats {
    pub connected_sessions: u32,
    pub reconnects: u32,
    pub jobs_received: u32,
    pub epoch_switches: u32,
    pub keepalives_sent: u32,
    pub shares_submitted: u64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub shares_stale: u64,
    pub total_hashes: u64,
    pub avg_hashrate_hs: f64,
    pub last_difficulty: u64,
    pub estimated_xmr_reward: f64,
}

#[derive(Debug, Clone, Default)]
pub struct MoneroLiveState {
    pub connected: bool,
    pub status: String,
    pub pool_endpoint: String,
    pub latency_ms: Option<u64>,
    pub worker_label: String,
    pub current_job_id: String,
    pub job_received_unix: u64,
    pub block_height: u64,
    pub seed_hash_hex: String,
    pub nonce_range: String,
    pub pool_difficulty: u64,
    pub actual_mode: String,
    pub hashes_computed: u64,
    pub avg_hashrate_hs: f64,
    pub live_hashrate_hs: f64,
    pub peak_hashrate_hs: f64,
    pub pool_reported_hashrate_hs: Option<f64>,
    pub shares_found: u64,
    pub shares_submitted: u64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub shares_stale: u64,
    pub reconnects: u32,
    pub failover_count: u32,
    pub last_accepted_unix: Option<u64>,
    pub estimated_xmr_reward: f64,
    pub events: Vec<(u64, String, String)>,
}

#[derive(Clone)]
pub struct MoneroSessionControl {
    pub stop_flag: Arc<AtomicBool>,
    pub state: Arc<Mutex<MoneroLiveState>>,
    pub quiet_console: bool,
    pub max_cpu_temp_c: f64,
    pub cpu_affinity_offset: usize,
    pub backup_pools: Vec<(String, u16, bool)>,
    pub max_job_age_secs: u64,
    pub retry_base_ms: u64,
    pub retry_max_ms: u64,
}

impl Default for MoneroSessionControl {
    fn default() -> Self {
        Self {
            stop_flag: Arc::new(AtomicBool::new(false)),
            state: Arc::new(Mutex::new(MoneroLiveState::default())),
            quiet_console: false,
            max_cpu_temp_c: 90.0,
            cpu_affinity_offset: 0,
            backup_pools: Vec::new(),
            max_job_age_secs: 300,
            retry_base_ms: 500,
            retry_max_ms: 15_000,
        }
    }
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn push_xmr_event(ctrl: &Option<MoneroSessionControl>, tag: &str, msg: String) {
    if let Some(ref c) = ctrl {
        if let Ok(mut g) = c.state.lock() {
            g.events.push((unix_secs_now(), tag.to_string(), msg));
            if g.events.len() > 256 {
                let extra = g.events.len() - 256;
                g.events.drain(..extra);
            }
        }
    }
}

pub struct MoneroPoolSessionConfig<'a> {
    pub host: &'a str,
    pub port: u16,
    pub use_tls: bool,
    pub login: &'a str,
    pub pass: &'a str,
    pub env: wallet::NetworkEnv,
    pub is_local_test: bool,
    pub max_accepted_shares: u64,
    pub max_duration_secs: u64,
    pub inject_invalid_share: bool,
    pub network_diff_hint: f64,
    pub ledger_path: Option<&'a str>,
}

/// Parses CryptoNote/Monero compact target hex (4-byte, 8-byte, or 32-byte little-endian)
/// returning `(target64, effective_difficulty)` matching XMRig/Monero Stratum consensus rules.
pub fn parse_xmr_target_hex(target_hex: &str) -> Result<(u64, u64), String> {
    let raw = ffi::hex_decode(target_hex)?;
    match raw.len() {
        4 => {
            let t32 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if t32 == 0 {
                return Err("Monero 4-byte pool target cannot be zero".to_string());
            }
            let diff = (u32::MAX as u64) / (t32 as u64);
            let target64 = if diff <= 1 { u64::MAX } else { u64::MAX / diff };
            Ok((target64, diff.max(1)))
        }
        8 => {
            let target64 = u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);
            if target64 == 0 {
                return Err("Monero 8-byte pool target cannot be zero".to_string());
            }
            let diff = (u64::MAX / target64).max(1);
            Ok((target64, diff))
        }
        32 => {
            let target64 = u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]);
            if target64 == 0 {
                return Err("Monero 32-byte pool target top limb is zero".to_string());
            }
            let diff = (u64::MAX / target64).max(1);
            Ok((target64, diff))
        }
        n => Err(format!(
            "Unsupported Monero target byte length {} (expected 4, 8, or 32)",
            n
        )),
    }
}

pub fn extract_json_str(obj: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = obj.find(&pat)?;
    let after_key = obj[idx + pat.len()..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    let quoted = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut esc = false;
    for ch in quoted.chars() {
        if esc {
            out.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

pub fn extract_json_u64(obj: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\"", key);
    let idx = obj.find(&pat)?;
    let after_key = obj[idx + pat.len()..].trim_start();
    let rest = after_key.strip_prefix(':')?.trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u64>().ok()
}

fn parse_job_fields(obj: &str) -> Result<MoneroJob, String> {
    let job_id = extract_json_str(obj, "job_id")
        .ok_or_else(|| "Missing job_id in job object".to_string())?;
    let blob_hex =
        extract_json_str(obj, "blob").ok_or_else(|| "Missing blob in job object".to_string())?;
    let target_hex = extract_json_str(obj, "target")
        .ok_or_else(|| "Missing target in job object".to_string())?;
    let seed_hash_hex = extract_json_str(obj, "seed_hash")
        .ok_or_else(|| "Missing seed_hash in job object (not RandomX?)".to_string())?;

    let algo = extract_json_str(obj, "algo").unwrap_or_else(|| "rx/0".to_string());
    let lower_algo = algo.to_ascii_lowercase();
    if lower_algo != "rx/0" && lower_algo != "randomx" {
        return Err(format!(
            "Pool advertised unsupported Monero PoW algo '{}' (expected rx/0)",
            algo
        ));
    }

    let blob = ffi::hex_decode(&blob_hex)?;
    if blob.len() < 43 {
        return Err(format!(
            "Monero block hashing blob too short ({} bytes < 43 min)",
            blob.len()
        ));
    }
    let seed_hash = ffi::hex_decode(&seed_hash_hex)?;
    if seed_hash.len() != 32 {
        return Err(format!(
            "RandomX seed_hash must be 32 bytes (got {})",
            seed_hash.len()
        ));
    }

    let (target64, effective_difficulty) = parse_xmr_target_hex(&target_hex)?;
    let height = extract_json_u64(obj, "height").unwrap_or(0);
    let tari_extra_hex = extract_json_str(obj, "tari_rx")
        .or_else(|| extract_json_str(obj, "tari_seed"))
        .or_else(|| extract_json_str(obj, "mm_extra"));
    let tari_merge_detected =
        tari_extra_hex.is_some() || obj.contains("\"merge_mining\"") || obj.contains("\"tari\"");

    Ok(MoneroJob {
        job_id,
        blob,
        target_hex,
        target64,
        effective_difficulty,
        seed_hash,
        seed_hash_hex,
        height,
        algo,
        tari_merge_detected,
        tari_extra_hex,
    })
}

pub fn parse_monero_job_line(line: &str) -> Option<MoneroJob> {
    if !line.contains("\"job_id\"") || !line.contains("\"blob\"") {
        return None;
    }
    parse_job_fields(line).ok()
}

pub fn parse_monero_login_response(line: &str) -> Result<(String, Option<MoneroJob>), String> {
    if line.contains("\"result\":null") || line.contains("\"result\": null") {
        if let Some(msg) = extract_json_str(line, "message") {
            return Err(format!("Pool login rejected: {}", msg));
        }
        return Err("Pool login returned null result".to_string());
    }
    let res_pos = line.find("\"result\"").ok_or_else(|| {
        if let Some(msg) = extract_json_str(line, "message") {
            format!("Pool login rejected: {}", msg)
        } else {
            "Invalid Monero pool login response".to_string()
        }
    })?;
    let res_slice = &line[res_pos..];
    let id = extract_json_str(res_slice, "id")
        .ok_or_else(|| "Missing session id in Monero pool login result".to_string())?;
    let job = if res_slice.contains("\"job\"") && res_slice.contains("\"blob\"") {
        Some(parse_job_fields(res_slice)?)
    } else {
        None
    };
    Ok((id, job))
}

pub fn build_login_json(req_id: u64, login: &str, pass: &str) -> String {
    format!(
        "{{\"id\":{},\"jsonrpc\":\"2.0\",\"method\":\"login\",\"params\":{{\"login\":\"{}\",\"pass\":\"{}\",\"agent\":\"OmniHash-Engine/0.4\"}}}}\n",
        req_id,
        escape_json_str(login),
        escape_json_str(pass)
    )
}

pub fn build_submit_json(
    req_id: u64,
    session_id: &str,
    job_id: &str,
    nonce_le: u32,
    result_hash: &[u8; 32],
) -> String {
    let nonce_hex = ffi::hex_encode(&nonce_le.to_le_bytes());
    let hash_hex = ffi::hex_encode(result_hash);
    format!(
        "{{\"id\":{},\"jsonrpc\":\"2.0\",\"method\":\"submit\",\"params\":{{\"id\":\"{}\",\"job_id\":\"{}\",\"nonce\":\"{}\",\"result\":\"{}\"}}}}\n",
        req_id,
        escape_json_str(session_id),
        escape_json_str(job_id),
        nonce_hex,
        hash_hex
    )
}

pub fn build_keepalived_json(req_id: u64, session_id: &str) -> String {
    format!(
        "{{\"id\":{},\"jsonrpc\":\"2.0\",\"method\":\"keepalived\",\"params\":{{\"id\":\"{}\"}}}}\n",
        req_id,
        escape_json_str(session_id)
    )
}

fn escape_json_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn drain_xmr_buffered_line(buf: &mut Vec<u8>) -> Option<String> {
    buf.iter().position(|&b| b == b'\n').map(|pos| {
        let chunk: Vec<u8> = buf.drain(..=pos).collect();
        String::from_utf8_lossy(&chunk).trim().to_string()
    })
}

enum PoolStream {
    Plain(TcpStream, Vec<u8>),
    Tls(TlsConn),
}

struct TlsConn {
    handle: *mut c_void,
    pending: Vec<u8>,
}

impl Drop for TlsConn {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                ffi::omnihash_tls_close(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

impl PoolStream {
    fn connect(host: &str, port: u16, use_tls: bool) -> Result<Self, String> {
        if use_tls {
            let c_host = CString::new(host).map_err(|_| "Invalid hostname".to_string())?;
            let mut out_err: i32 = 0;
            let mut err_buf = [0i8; 256];
            let handle = unsafe {
                ffi::omnihash_tls_connect(
                    c_host.as_ptr(),
                    port,
                    &mut out_err,
                    err_buf.as_mut_ptr(),
                    err_buf.len() as u32,
                )
            };
            if handle.is_null() {
                return Err(format!(
                    "SChannel TLS connect {}:{} failed ({}): {}",
                    host,
                    port,
                    out_err,
                    ffi::cstr_from_ptr(&err_buf)
                ));
            }
            Ok(Self::Tls(TlsConn {
                handle,
                pending: Vec::new(),
            }))
        } else {
            let stream = TcpStream::connect((host, port))
                .map_err(|e| format!("TCP connect {}:{} failed: {}", host, port, e))?;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            Ok(Self::Plain(stream, Vec::new()))
        }
    }

    fn send_line(&mut self, line: &str) -> Result<(), String> {
        match self {
            Self::Plain(wr, _) => {
                wr.write_all(line.as_bytes())
                    .map_err(|e| format!("Pool write error: {}", e))?;
                wr.flush().map_err(|e| format!("Pool flush error: {}", e))
            }
            Self::Tls(tls) => {
                let bytes = line.as_bytes();
                let sent = unsafe {
                    ffi::omnihash_tls_send(tls.handle, bytes.as_ptr(), bytes.len() as u32)
                };
                if sent < 0 {
                    Err(format!("TLS send error ({})", sent))
                } else {
                    Ok(())
                }
            }
        }
    }

    fn try_read_line(&mut self) -> Result<Option<String>, String> {
        match self {
            Self::Plain(sock, buf) => {
                if let Some(line) = drain_xmr_buffered_line(buf) {
                    return Ok(Some(line));
                }
                let mut tmp = [0u8; 4096];
                match sock.read(&mut tmp) {
                    Ok(0) => Err("Pool closed TCP connection".to_string()),
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        Ok(drain_xmr_buffered_line(buf))
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        Ok(None)
                    }
                    Err(e) => Err(format!("Pool read error: {}", e)),
                }
            }
            Self::Tls(tls) => {
                if let Some(line) = drain_xmr_buffered_line(&mut tls.pending) {
                    return Ok(Some(line));
                }
                let ready = unsafe { ffi::omnihash_tls_poll_readable(tls.handle, 50) };
                if ready == 0 {
                    return Ok(None);
                }
                if ready < 0 {
                    return Err("TLS poll error".to_string());
                }
                let mut tmp = [0u8; 4096];
                let n = unsafe {
                    ffi::omnihash_tls_recv(tls.handle, tmp.as_mut_ptr(), tmp.len() as u32)
                };
                if n == 0 {
                    return Err("Pool closed TLS connection".to_string());
                }
                if n < 0 {
                    return Err(format!("TLS read error ({})", n));
                }
                tls.pending.extend_from_slice(&tmp[..n as usize]);
                Ok(drain_xmr_buffered_line(&mut tls.pending))
            }
        }
    }
}

pub fn run_monero_pool_session(
    hw: &ffi::OmniHashHardwareInfo,
    cfg: &RandomXConfig,
    sess: &MoneroPoolSessionConfig,
) -> Result<MoneroPoolStats, String> {
    run_monero_pool_session_with_control(hw, cfg, sess, None)
}

pub fn run_monero_pool_session_with_control(
    hw: &ffi::OmniHashHardwareInfo,
    cfg: &RandomXConfig,
    sess: &MoneroPoolSessionConfig,
    ctrl: Option<MoneroSessionControl>,
) -> Result<MoneroPoolStats, String> {
    let quiet = ctrl.as_ref().map(|c| c.quiet_console).unwrap_or(false);
    cfg.validate()?;
    validate_mining_credentials_safe(sess.login, sess.pass)?;
    if !sess.is_local_test {
        let val = validate_public_monero_login_address(sess.login, sess.env, Some(hw))?;
        if !quiet {
            println!(
                "[XMR Wallet Verified] {} ({}) | Login={}",
                val.address_type,
                sess.env.code(),
                config::redact_credential(sess.login)
            );
        }
        push_xmr_event(
            &ctrl,
            "INFO",
            format!(
                "XMR payout identity validated ({}, {})",
                val.address_type,
                config::redact_credential(sess.login)
            ),
        );
    }

    let caps = probe_hardware()?;
    let plan = build_thread_plan(cfg.threads, &caps);
    clear_stop_signal();

    let worker_desc = format!(
        "CPU-01..{:02} ({}P+{}SMT)",
        plan.active_threads, plan.physical_workers, plan.smt_workers
    );
    if !quiet {
        println!(
            "[Monero RandomX Pool Client] Target={}:{} (TLS={}) | Mode={} | Threads={} ({}P+{}SMT)",
            sess.host,
            sess.port,
            sess.use_tls,
            cfg.mem_mode.as_str(),
            plan.active_threads,
            plan.physical_workers,
            plan.smt_workers
        );
    }
    if let Some(ref c) = ctrl {
        if let Ok(mut g) = c.state.lock() {
            g.pool_endpoint = format!("{}:{} (TLS={})", sess.host, sess.port, sess.use_tls);
            g.worker_label = worker_desc.clone();
            g.status = "CONNECTING".to_string();
        }
    }

    let mut stats = MoneroPoolStats::default();
    if let Some(ref c) = ctrl {
        if let Ok(g) = c.state.lock() {
            stats.total_hashes = g.hashes_computed;
            stats.shares_submitted = g.shares_submitted;
            stats.shares_accepted = g.shares_accepted;
            stats.shares_rejected = g.shares_rejected;
            stats.shares_stale = g.shares_stale;
            stats.reconnects = g.reconnects;
            stats.estimated_xmr_reward = g.estimated_xmr_reward;
        }
    }
    let session_start = Instant::now();
    let mut cached_ctx: Option<Arc<RandomXContext>> = None;
    let mut attempt = 0u32;
    let mut ep_idx = 0usize;
    let mut endpoints: Vec<(String, u16, bool)> =
        vec![(sess.host.to_string(), sess.port, sess.use_tls)];
    if let Some(ref c) = ctrl {
        for b in &c.backup_pools {
            if !b.0.trim().is_empty() && b.1 > 0 {
                endpoints.push(b.clone());
            }
        }
    }
    let aff_offset = ctrl
        .as_ref()
        .map(|c| c.cpu_affinity_offset)
        .filter(|&v| v > 0)
        .unwrap_or(cfg.cpu_affinity_offset);
    let max_job_age_secs = ctrl.as_ref().map(|c| c.max_job_age_secs).unwrap_or(300);
    let retry_base_ms = ctrl
        .as_ref()
        .map(|c| c.retry_base_ms.max(100))
        .unwrap_or(500);
    let retry_max_ms = ctrl
        .as_ref()
        .map(|c| c.retry_max_ms.max(500))
        .unwrap_or(15_000);
    let prior_hashes = stats.total_hashes;
    let mut window_samples: Vec<(u64, u64)> = vec![(0, prior_hashes)];
    let mut last_nonce_cursor: u32 = 0;

    let is_stopped = |c: &Option<MoneroSessionControl>| -> bool {
        check_external_stop_requested()
            || c.as_ref()
                .map(|x| x.stop_flag.load(Ordering::Acquire))
                .unwrap_or(false)
    };

    loop {
        if is_stopped(&ctrl) {
            if !quiet {
                println!("[STOP] Operator stop signal detected; terminating pool client cleanly.");
            }
            push_xmr_event(
                &ctrl,
                "STOP",
                "Operator stop requested for RandomX worker".to_string(),
            );
            break;
        }
        if sess.max_duration_secs > 0 && session_start.elapsed().as_secs() >= sess.max_duration_secs
        {
            break;
        }
        if sess.max_accepted_shares > 0 && stats.shares_accepted >= sess.max_accepted_shares {
            break;
        }

        attempt += 1;
        let (ref cur_host, cur_port, cur_tls) = endpoints[ep_idx % endpoints.len()];
        if let Some(ref c) = ctrl {
            if let Ok(mut g) = c.state.lock() {
                g.pool_endpoint = format!("{}:{} (TLS={})", cur_host, cur_port, cur_tls);
            }
        }
        let conn_t0 = Instant::now();
        let mut conn = match PoolStream::connect(cur_host, cur_port, cur_tls) {
            Ok(s) => s,
            Err(e) => {
                stats.reconnects += 1;
                let switched = if endpoints.len() > 1 {
                    ep_idx = (ep_idx + 1) % endpoints.len();
                    true
                } else {
                    false
                };
                push_xmr_event(
                    &ctrl,
                    "WARN",
                    format!(
                        "Monero pool connect failed ({}): {}{}",
                        cur_host,
                        e,
                        if switched {
                            " — rotating to failover pool"
                        } else {
                            " — retrying"
                        }
                    ),
                );
                if let Some(ref c) = ctrl {
                    if let Ok(mut g) = c.state.lock() {
                        g.connected = false;
                        g.status = "RECONNECTING".to_string();
                        g.reconnects = stats.reconnects;
                        if switched {
                            g.failover_count += 1;
                        }
                    }
                }
                if ctrl.is_none() && attempt >= 4 {
                    return Err(e);
                }
                let backoff_ms =
                    (retry_base_ms.saturating_mul(1u64 << attempt.min(5))).min(retry_max_ms);
                if !quiet {
                    println!("[RECONNECT] {} — retrying in {} ms", e, backoff_ms);
                }
                let mut slept = 0u64;
                while slept < backoff_ms && !is_stopped(&ctrl) {
                    thread::sleep(Duration::from_millis(50));
                    slept += 50;
                }
                continue;
            }
        };
        stats.connected_sessions += 1;

        let mut req_id = 1u64;
        if let Err(e) = conn.send_line(&build_login_json(req_id, sess.login, sess.pass)) {
            stats.reconnects += 1;
            push_xmr_event(
                &ctrl,
                "WARN",
                format!("Monero pool login write failed: {}", e),
            );
            continue;
        }
        req_id += 1;

        // Wait up to 6s for login result
        let login_deadline = Instant::now() + Duration::from_secs(6);
        let mut session_id = String::new();
        let mut initial_job: Option<MoneroJob> = None;
        while Instant::now() < login_deadline && !is_stopped(&ctrl) {
            match conn.try_read_line() {
                Ok(Some(line)) if !line.is_empty() => {
                    if line.contains("\"id\":1") || line.contains("\"result\"") {
                        let (sid, job_opt) = parse_monero_login_response(&line)?;
                        session_id = sid;
                        initial_job = job_opt;
                        break;
                    }
                }
                Ok(_) => thread::sleep(Duration::from_millis(20)),
                Err(e) => {
                    if !quiet {
                        println!("[POOL DISCONNECT] {}", e);
                    }
                    push_xmr_event(&ctrl, "WARN", format!("Pool login disconnected: {}", e));
                    break;
                }
            }
        }
        if session_id.is_empty() {
            stats.reconnects += 1;
            continue;
        }
        let rtt_ms = conn_t0.elapsed().as_millis() as u64;
        push_xmr_event(
            &ctrl,
            "INFO",
            format!(
                "RandomX pool connection established ({}:{}, {} ms)",
                cur_host, cur_port, rtt_ms
            ),
        );
        if let Some(ref c) = ctrl {
            if let Ok(mut g) = c.state.lock() {
                g.connected = true;
                g.status = "RUNNING".to_string();
                g.latency_ms = Some(rtt_ms);
                g.reconnects = stats.reconnects;
            }
        }

        let current_job: Arc<Mutex<Option<MoneroJob>>> = Arc::new(Mutex::new(initial_job.clone()));
        let active_epoch = Arc::new(AtomicU64::new(1));
        let stop_workers = Arc::new(AtomicU32::new(0));
        let hash_counter = Arc::new(AtomicU64::new(stats.total_hashes));
        let (share_tx, share_rx) = std::sync::mpsc::channel::<(String, u32, [u8; 32], u64)>();

        if let Some(ref j) = initial_job {
            stats.jobs_received += 1;
            stats.last_difficulty = j.effective_difficulty;
            let need_init = cached_ctx
                .as_ref()
                .map(|c| c.seed_key != j.seed_hash)
                .unwrap_or(true);
            if need_init {
                if cached_ctx.is_some() {
                    stats.epoch_switches += 1;
                }
                let ctx = RandomXContext::new(&super::engine::RandomXContextOptions {
                    key: &j.seed_hash,
                    mem_mode: cfg.mem_mode,
                    exec_mode: cfg.exec_mode,
                    aes_mode: cfg.aes_mode,
                    use_large_pages: cfg.huge_pages,
                    use_secure_jit: cfg.secure_jit,
                    allow_fallback: cfg.allow_fallback,
                    init_threads: caps.physical_cores.max(1),
                })?;
                if !quiet {
                    println!(
                        "[RANDOMX EPOCH] Height={} Algo={} Target={} Seed={}.. | {} {} | Cache={:.1}ms Dataset={:.1}ms",
                        j.height,
                        j.algo,
                        j.target_hex,
                        &j.seed_hash_hex[..16.min(j.seed_hash_hex.len())],
                        ctx.actual_mode_label(),
                        ctx.actual_exec_label(),
                        ctx.report.cache_init_ms,
                        ctx.report.dataset_init_ms
                    );
                }
                if let Some(ref c) = ctrl {
                    if let Ok(mut g) = c.state.lock() {
                        g.actual_mode =
                            format!("{} {}", ctx.actual_mode_label(), ctx.actual_exec_label());
                    }
                }
                cached_ctx = Some(ctx);
            }
            push_xmr_event(
                &ctrl,
                "INFO",
                format!(
                    "RandomX mining job received: {} (Height={}, Diff={})",
                    j.job_id, j.height, j.effective_difficulty
                ),
            );
            if let Some(ref c) = ctrl {
                if let Ok(mut g) = c.state.lock() {
                    g.current_job_id = j.job_id.clone();
                    g.job_received_unix = unix_secs_now();
                    g.block_height = j.height;
                    g.seed_hash_hex = j.seed_hash_hex.clone();
                    g.pool_difficulty = j.effective_difficulty;
                }
            }
        }
        push_xmr_event(
            &ctrl,
            "INFO",
            format!("Workers {} started for RandomX rx/0", worker_desc),
        );

        let ctx_slot: Arc<Mutex<Option<Arc<RandomXContext>>>> =
            Arc::new(Mutex::new(cached_ctx.clone()));

        let mut worker_handles = Vec::with_capacity(plan.active_threads);
        for tid in 0..plan.active_threads {
            let job_arc = Arc::clone(&current_job);
            let ctx_arc = Arc::clone(&ctx_slot);
            let epoch_arc = Arc::clone(&active_epoch);
            let stop_arc = Arc::clone(&stop_workers);
            let hashes_arc = Arc::clone(&hash_counter);
            let tx = share_tx.clone();
            let aes_mode = cfg.aes_mode;
            let batch = cfg.batch_nonces;
            let ctrl_c = ctrl.clone();
            let pin_slot = tid + aff_offset;

            worker_handles.push(thread::spawn(move || {
                pin_worker_physical_first(pin_slot);
                let mut local_epoch = 0u64;
                let mut local_vm: Option<RandomXVm> = None;
                let mut nonce = (tid as u32).wrapping_mul(0x1000_0000);
                let mut panics = 0u32;

                while stop_arc.load(Ordering::Relaxed) == 0 && panics < 3 {
                    let res_pan = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        while stop_arc.load(Ordering::Relaxed) == 0 {
                            let job_opt = job_arc.lock().ok().and_then(|g| g.clone());
                            let job = match job_opt {
                                Some(j) => j,
                                None => {
                                    thread::sleep(Duration::from_millis(25));
                                    continue;
                                }
                            };

                            let ep = epoch_arc.load(Ordering::Acquire);
                            if ep != local_epoch || local_vm.is_none() {
                                local_vm = None;
                                let ctx_opt = ctx_arc.lock().ok().and_then(|g| g.clone());
                                if let Some(ctx) = ctx_opt {
                                    if let Ok(vm) = RandomXVm::create(ctx, aes_mode) {
                                        local_vm = Some(vm);
                                        local_epoch = ep;
                                    }
                                }
                                if local_vm.is_none() {
                                    thread::sleep(Duration::from_millis(25));
                                    continue;
                                }
                            }

                            if let Some(ref mut vm) = local_vm {
                                if let Ok(res) = vm.mine_batch(
                                    &job.blob,
                                    39,
                                    nonce,
                                    batch,
                                    job.target64,
                                    &stop_arc,
                                ) {
                                    hashes_arc.fetch_add(res.hashes_completed, Ordering::Relaxed);
                                    if res.share_found {
                                        let _ = tx.send((
                                            job.job_id.clone(),
                                            res.winning_nonce,
                                            res.winning_hash,
                                            job.effective_difficulty,
                                        ));
                                    }
                                }
                                nonce = nonce.wrapping_add(batch);
                            }
                        }
                    }));
                    if res_pan.is_err() {
                        panics += 1;
                        local_vm = None;
                        push_xmr_event(
                            &ctrl_c,
                            "WARN",
                            format!(
                                "RandomX worker thread {} recovered after panic ({}/3)",
                                tid, panics
                            ),
                        );
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }));
        }
        drop(share_tx);

        let mut last_keepalive = Instant::now();
        let mut last_telemetry = Instant::now();
        let mut last_ui_sync = Instant::now();
        let mut last_mining_log = Instant::now();
        let mut job_received_at = Instant::now();
        let mut pending_submits: HashMap<u64, u64> = HashMap::new();
        let mut seen_shares: HashSet<(String, u32)> = HashSet::new();
        let mut injected_bad = false;
        let mut reconnect_needed = false;

        loop {
            if is_stopped(&ctrl) {
                push_xmr_event(
                    &ctrl,
                    "STOP",
                    "Stop signal received; stopping RandomX workers".to_string(),
                );
                break;
            }
            if sess.max_duration_secs > 0
                && session_start.elapsed().as_secs() >= sess.max_duration_secs
            {
                break;
            }
            if sess.max_accepted_shares > 0 && stats.shares_accepted >= sess.max_accepted_shares {
                break;
            }

            // Drain ready async pool messages before flushing new shares
            for _ in 0..8 {
                match conn.try_read_line() {
                    Ok(Some(line)) if !line.is_empty() => {
                        if let Some(job) = parse_monero_job_line(&line) {
                            stats.jobs_received += 1;
                            stats.last_difficulty = job.effective_difficulty;
                            let need_reseed = cached_ctx
                                .as_ref()
                                .map(|c| c.seed_key != job.seed_hash)
                                .unwrap_or(true);
                            if need_reseed {
                                let new_ctx =
                                    RandomXContext::new(&super::engine::RandomXContextOptions {
                                        key: &job.seed_hash,
                                        mem_mode: cfg.mem_mode,
                                        exec_mode: cfg.exec_mode,
                                        aes_mode: cfg.aes_mode,
                                        use_large_pages: cfg.huge_pages,
                                        use_secure_jit: cfg.secure_jit,
                                        allow_fallback: cfg.allow_fallback,
                                        init_threads: caps.physical_cores.max(1),
                                    })?;
                                stats.epoch_switches += 1;
                                if job.tari_merge_detected && !quiet {
                                    println!(
                                        "[TARI AUXPOW READY] Job {} carries Tari (XTM) merge-mining metadata (extra={})",
                                        job.job_id,
                                        job.tari_extra_hex.as_deref().unwrap_or("present")
                                    );
                                }
                                if !quiet {
                                    println!(
                                        "[EPOCH SWITCH] New seed={}.. | {} | Cache={:.1}ms Dataset={:.1}ms",
                                        &job.seed_hash_hex[..16.min(job.seed_hash_hex.len())],
                                        new_ctx.actual_mode_label(),
                                        new_ctx.report.cache_init_ms,
                                        new_ctx.report.dataset_init_ms
                                    );
                                }
                                push_xmr_event(
                                    &ctrl,
                                    "INFO",
                                    format!(
                                        "RandomX epoch switch -> seed={}.. ({}){}",
                                        &job.seed_hash_hex[..16.min(job.seed_hash_hex.len())],
                                        new_ctx.actual_mode_label(),
                                        if job.tari_merge_detected {
                                            " [XTM AuxPoW]"
                                        } else {
                                            ""
                                        }
                                    ),
                                );
                                if let Some(ref c) = ctrl {
                                    if let Ok(mut g) = c.state.lock() {
                                        g.actual_mode = format!(
                                            "{} {}",
                                            new_ctx.actual_mode_label(),
                                            new_ctx.actual_exec_label()
                                        );
                                    }
                                }
                                cached_ctx = Some(Arc::clone(&new_ctx));
                                if let Ok(mut guard) = ctx_slot.lock() {
                                    *guard = Some(new_ctx);
                                }
                                active_epoch.fetch_add(1, Ordering::Release);
                            }
                            push_xmr_event(
                                &ctrl,
                                "INFO",
                                format!(
                                    "RandomX job updated: {} (Height={}, Diff={})",
                                    job.job_id, job.height, job.effective_difficulty
                                ),
                            );
                            if let Some(ref c) = ctrl {
                                if let Ok(mut g) = c.state.lock() {
                                    g.current_job_id = job.job_id.clone();
                                    g.job_received_unix = unix_secs_now();
                                    g.block_height = job.height;
                                    g.seed_hash_hex = job.seed_hash_hex.clone();
                                    g.pool_difficulty = job.effective_difficulty;
                                }
                            }
                            job_received_at = Instant::now();
                            if let Ok(mut g) = current_job.lock() {
                                *g = Some(job);
                            }
                        } else if line.contains("\"status\":\"OK\"") {
                            stats.shares_accepted += 1;
                            let reply_id = extract_json_u64(&line, "id");
                            let credited_diff = reply_id
                                .and_then(|id| pending_submits.remove(&id))
                                .unwrap_or(stats.last_difficulty);
                            let net_diff = sess.network_diff_hint.max(1.0);
                            // Credit unconfirmed pool estimate strictly after pool confirms ACCEPT
                            let est = ((credited_diff as f64) / net_diff) * 0.6;
                            stats.estimated_xmr_reward += est;
                            if !quiet {
                                println!(
                                    "[POOL ACCEPTED] accepted={} rejected={}",
                                    stats.shares_accepted, stats.shares_rejected
                                );
                            }
                            push_xmr_event(
                                &ctrl,
                                "ACCEPT",
                                format!(
                                    "Pool confirmed RandomX share (accepted={}, rejected={})",
                                    stats.shares_accepted, stats.shares_rejected
                                ),
                            );
                            if let Some(ref c) = ctrl {
                                if let Ok(mut g) = c.state.lock() {
                                    g.shares_accepted = stats.shares_accepted;
                                    g.last_accepted_unix = Some(unix_secs_now());
                                    g.estimated_xmr_reward = stats.estimated_xmr_reward;
                                }
                            }
                        } else if line.contains("\"error\"") && !line.contains("\"error\":null") {
                            if let Some(id) = extract_json_u64(&line, "id") {
                                pending_submits.remove(&id);
                            }
                            let msg = extract_json_str(&line, "message")
                                .unwrap_or_else(|| "Pool error".to_string());
                            if msg.to_ascii_lowercase().contains("stale")
                                || msg.to_ascii_lowercase().contains("expired")
                            {
                                stats.shares_stale += 1;
                                push_xmr_event(
                                    &ctrl,
                                    "STALE",
                                    format!("RandomX stale share: {}", msg),
                                );
                            } else {
                                stats.shares_rejected += 1;
                                push_xmr_event(
                                    &ctrl,
                                    "REJECT",
                                    format!("RandomX share rejected: {}", msg),
                                );
                            }
                            if !quiet {
                                println!("[POOL REJECTED] {}", msg);
                            }
                            if let Some(ref c) = ctrl {
                                if let Ok(mut g) = c.state.lock() {
                                    g.shares_rejected = stats.shares_rejected;
                                    g.shares_stale = stats.shares_stale;
                                }
                            }
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(e) => {
                        if !quiet {
                            println!("[POOL DISCONNECT] {}", e);
                        }
                        stats.reconnects += 1;
                        reconnect_needed = true;
                        push_xmr_event(&ctrl, "WARN", format!("Monero pool disconnected: {}", e));
                        if let Some(ref c) = ctrl {
                            if let Ok(mut g) = c.state.lock() {
                                g.connected = false;
                                g.status = "RECONNECTING".to_string();
                                g.reconnects = stats.reconnects;
                            }
                        }
                        break;
                    }
                }
            }
            if reconnect_needed {
                break;
            }

            // Flush solved shares with duplicate suppression and job expiration guards
            while let Ok((job_id, nonce, hash, share_diff)) = share_rx.try_recv() {
                last_nonce_cursor = nonce;
                if let Some(ref c) = ctrl {
                    if let Ok(mut g) = c.state.lock() {
                        g.shares_found += 1;
                    }
                }
                if seen_shares.len() > 4096 {
                    seen_shares.clear();
                }
                if !seen_shares.insert((job_id.clone(), nonce)) {
                    stats.shares_stale += 1;
                    push_xmr_event(
                        &ctrl,
                        "STALE",
                        format!(
                            "Duplicate RandomX share suppressed (job={}, nonce=0x{:08x})",
                            job_id, nonce
                        ),
                    );
                    if let Some(ref c) = ctrl {
                        if let Ok(mut g) = c.state.lock() {
                            g.shares_stale = stats.shares_stale;
                        }
                    }
                    continue;
                }
                if max_job_age_secs > 0 && job_received_at.elapsed().as_secs() > max_job_age_secs {
                    stats.shares_stale += 1;
                    push_xmr_event(
                        &ctrl,
                        "STALE",
                        format!(
                            "Expired RandomX job {} (age > {}s); share not submitted",
                            job_id, max_job_age_secs
                        ),
                    );
                    if let Some(ref c) = ctrl {
                        if let Ok(mut g) = c.state.lock() {
                            g.shares_stale = stats.shares_stale;
                        }
                    }
                    continue;
                }
                push_xmr_event(
                    &ctrl,
                    "SHARE",
                    format!(
                        "Candidate RandomX share found (job={}, nonce=0x{:08x})",
                        job_id, nonce
                    ),
                );
                if sess.inject_invalid_share && !injected_bad {
                    injected_bad = true;
                    let bad_msg = build_submit_json(
                        req_id,
                        &session_id,
                        &job_id,
                        nonce ^ 0xDEAD,
                        &[0xFF; 32],
                    );
                    req_id += 1;
                    stats.shares_submitted += 1;
                    let _ = conn.send_line(&bad_msg);
                }
                let sid = req_id;
                let sub_msg = build_submit_json(sid, &session_id, &job_id, nonce, &hash);
                req_id += 1;
                pending_submits.insert(sid, share_diff);
                stats.shares_submitted += 1;
                if let Err(e) = conn.send_line(&sub_msg) {
                    if !quiet {
                        println!("[POOL DISCONNECT] {}", e);
                    }
                    pending_submits.remove(&sid);
                    stats.reconnects += 1;
                    reconnect_needed = true;
                    push_xmr_event(&ctrl, "WARN", format!("Share submit failed: {}", e));
                    break;
                }
                push_xmr_event(
                    &ctrl,
                    "SUBMIT",
                    format!(
                        "RandomX share submitted to {} (total={})",
                        cur_host, stats.shares_submitted
                    ),
                );
                if let Some(ref c) = ctrl {
                    if let Ok(mut g) = c.state.lock() {
                        g.shares_submitted = stats.shares_submitted;
                    }
                }
            }
            if reconnect_needed {
                break;
            }

            if last_keepalive.elapsed() >= Duration::from_secs(45) {
                let ka = build_keepalived_json(req_id, &session_id);
                req_id += 1;
                if let Err(e) = conn.send_line(&ka) {
                    if !quiet {
                        println!("[POOL DISCONNECT] {}", e);
                    }
                    stats.reconnects += 1;
                    reconnect_needed = true;
                    push_xmr_event(&ctrl, "WARN", format!("Keepalived failed: {}", e));
                    break;
                }
                stats.keepalives_sent += 1;
                last_keepalive = Instant::now();
            }

            if last_ui_sync.elapsed() >= Duration::from_millis(250) {
                let total_h = hash_counter.load(Ordering::Relaxed);
                let now_ms = session_start.elapsed().as_millis() as u64;
                window_samples.push((now_ms, total_h));
                while window_samples.len() > 2 && now_ms.saturating_sub(window_samples[0].0) > 5000
                {
                    window_samples.remove(0);
                }
                let rolling_hs = if window_samples.len() >= 2 {
                    let (t0, h0) = window_samples[0];
                    let dt_s = (now_ms.saturating_sub(t0) as f64) / 1000.0;
                    if dt_s >= 0.25 {
                        (total_h.saturating_sub(h0) as f64) / dt_s
                    } else {
                        (total_h.saturating_sub(prior_hashes) as f64)
                            / session_start.elapsed().as_secs_f64().max(1e-6)
                    }
                } else {
                    0.0
                };
                if let Some(ref c) = ctrl {
                    if let Ok(mut g) = c.state.lock() {
                        g.hashes_computed = total_h;
                        g.avg_hashrate_hs = (total_h.saturating_sub(prior_hashes) as f64)
                            / session_start.elapsed().as_secs_f64().max(1e-6);
                        g.live_hashrate_hs = rolling_hs;
                        if rolling_hs > g.peak_hashrate_hs {
                            g.peak_hashrate_hs = rolling_hs;
                        }
                        g.nonce_range = format!(
                            "0x{:08x}..0x{:08x} ({} threads)",
                            last_nonce_cursor,
                            last_nonce_cursor.wrapping_add(cfg.batch_nonces),
                            plan.active_threads
                        );
                    }
                }
                if last_mining_log.elapsed() >= Duration::from_secs(6) && rolling_hs > 0.0 {
                    push_xmr_event(
                        &ctrl,
                        "MINING",
                        format!(
                            "RandomX local live rate: {:.2} H/s (hashes={})",
                            rolling_hs, total_h
                        ),
                    );
                    last_mining_log = Instant::now();
                }
                last_ui_sync = Instant::now();
            }

            if last_telemetry.elapsed() >= Duration::from_secs(1) {
                let total_h = hash_counter.load(Ordering::Relaxed);
                let dt = session_start.elapsed().as_secs_f64().max(1e-6);
                let rate = (total_h as f64) / dt;
                update_live_counters(
                    true,
                    if sess.is_local_test {
                        "LOCAL_SIM"
                    } else {
                        "LIVE_POOL"
                    },
                    rate,
                    total_h,
                    stats.shares_accepted,
                    stats.shares_rejected,
                    sess.host,
                );
                let snap = sample_host_telemetry();
                let mut eff_cfg = cfg.clone();
                if let Some(ref c) = ctrl {
                    if c.max_cpu_temp_c > 0.0 {
                        eff_cfg.max_cpu_temp_c = c.max_cpu_temp_c;
                    }
                }
                if let Err(err) = evaluate_guardrails(&snap, &eff_cfg) {
                    push_xmr_event(
                        &ctrl,
                        "WARN",
                        format!("Thermal guardrail triggered: {}", err),
                    );
                    stop_workers.store(1, Ordering::Release);
                    for h in worker_handles {
                        let _ = h.join();
                    }
                    return Err(err);
                }
                last_telemetry = Instant::now();
            }

            thread::sleep(Duration::from_millis(20));
        }

        stop_workers.store(1, Ordering::Release);
        for h in worker_handles {
            let _ = h.join();
        }
        stats.total_hashes = hash_counter.load(Ordering::Relaxed);
        let dt = session_start.elapsed().as_secs_f64().max(1e-6);
        stats.avg_hashrate_hs = (stats.total_hashes as f64) / dt;
        if let Some(ref c) = ctrl {
            if let Ok(mut g) = c.state.lock() {
                g.hashes_computed = stats.total_hashes;
            }
        }

        if !reconnect_needed || is_stopped(&ctrl) {
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }

    if let Some(ref c) = ctrl {
        if let Ok(mut g) = c.state.lock() {
            g.connected = false;
            g.status = "STOPPED".to_string();
        }
    }

    update_live_counters(
        false,
        if sess.is_local_test {
            "SIM_DONE"
        } else {
            "STOPPED"
        },
        stats.avg_hashrate_hs,
        stats.total_hashes,
        stats.shares_accepted,
        stats.shares_rejected,
        sess.host,
    );

    if let Some(ledger_path) = sess.ledger_path {
        let mut ledger = wallet::MoneroAccountingLedger::load_or_default(ledger_path);
        ledger.record_mining_session(&wallet::MoneroSessionRecord {
            pool: if sess.is_local_test {
                "LOCAL_SIMULATOR"
            } else {
                sess.host
            },
            hashes: stats.total_hashes,
            avg_hs: stats.avg_hashrate_hs,
            accepted: stats.shares_accepted,
            rejected: stats.shares_rejected,
            est_xmr: stats.estimated_xmr_reward,
            is_sim: sess.is_local_test,
        });
        let _ = ledger.save(ledger_path);
    }

    Ok(stats)
}

/// Spawns a continuous isolated localhost Monero CryptoNote JSON-RPC 2.0 simulator
/// used only when `--dry-run` is explicitly passed to `run-all`.
pub fn spawn_continuous_monero_sim_server(
    stop_flag: Arc<AtomicBool>,
) -> Result<(u16, thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed binding dry-run Monero simulator: {}", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading dry-run Monero port: {}", e))?
        .port();
    let _ = listener.set_nonblocking(true);

    let handle = thread::spawn(move || {
        let seed1 = "74657374206b6579203030300000000000000000000000000000000000000000";
        let blob_hex = format!("1000{}", "11".repeat(74));
        // Compact target -> 0x01ff0000 -> ~128 difficulty so local sim solves shares at a realistic cadence
        let sim_target = "0000ff01";

        while !stop_flag.load(Ordering::Relaxed) {
            let (mut sock, _) = match listener.accept() {
                Ok(c) => c,
                Err(_) => {
                    thread::sleep(Duration::from_millis(40));
                    continue;
                }
            };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
            let cloned = match sock.try_clone() {
                Ok(c) => c,
                Err(_) => continue,
            };
            let mut reader = BufReader::new(cloned);
            let mut line = String::new();
            while !stop_flag.load(Ordering::Relaxed) {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if line.contains("\"method\":\"login\"") {
                            let id = extract_json_u64(&line, "id").unwrap_or(1);
                            let resp = format!(
                                "{{\"id\":{},\"jsonrpc\":\"2.0\",\"error\":null,\"result\":{{\"id\":\"dry_xmr_1\",\"job\":{{\"blob\":\"{}\",\"job_id\":\"dry_xmr_job_1\",\"target\":\"{}\",\"seed_hash\":\"{}\",\"height\":3814275,\"algo\":\"rx/0\"}},\"status\":\"OK\"}}}}\n",
                                id, blob_hex, sim_target, seed1
                            );
                            let _ = sock.write_all(resp.as_bytes());
                        } else if line.contains("\"method\":\"submit\"") {
                            let sid = extract_json_u64(&line, "id").unwrap_or(2);
                            let jid = extract_json_str(&line, "job_id").unwrap_or_default();
                            let nonce_h = extract_json_str(&line, "nonce").unwrap_or_default();
                            let res_hex = extract_json_str(&line, "result").unwrap_or_default();
                            let target64 = parse_xmr_target_hex(sim_target)
                                .map(|(t, _)| t)
                                .unwrap_or(0x01ff_0000);
                            let valid_share = jid == "dry_xmr_job_1"
                                && nonce_h.len() == 8
                                && ffi::hex_decode(&res_hex)
                                    .ok()
                                    .filter(|b| b.len() == 32)
                                    .map(|b| {
                                        let top = u64::from_le_bytes([
                                            b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
                                        ]);
                                        top < target64 && !res_hex.starts_with("ffffffff")
                                    })
                                    .unwrap_or(false);
                            if !valid_share {
                                let err_msg = format!(
                                    "{{\"id\":{},\"jsonrpc\":\"2.0\",\"error\":{{\"code\":-1,\"message\":\"Invalid or low difficulty share\"}},\"result\":null}}\n",
                                    sid
                                );
                                let _ = sock.write_all(err_msg.as_bytes());
                            } else {
                                let ok_msg = format!(
                                    "{{\"id\":{},\"jsonrpc\":\"2.0\",\"error\":null,\"result\":{{\"status\":\"OK\"}}}}\n",
                                    sid
                                );
                                let _ = sock.write_all(ok_msg.as_bytes());
                            }
                        } else if line.contains("\"method\":\"keepalived\"") {
                            let kid = extract_json_u64(&line, "id").unwrap_or(9);
                            let ka = format!(
                                "{{\"id\":{},\"jsonrpc\":\"2.0\",\"error\":null,\"result\":{{\"status\":\"KEEPALIVED\"}}}}\n",
                                kid
                            );
                            let _ = sock.write_all(ka.as_bytes());
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
        }
    });

    Ok((port, handle))
}

/// Runs an isolated localhost CryptoNote JSON-RPC server testing real RandomX login,
/// low-difficulty share solving, invalid-share rejection, disconnect reconnect recovery,
/// and live `seed_hash` epoch switching without touching any mainnet pool.
pub fn run_local_monero_pool_simulator(
    hw: &ffi::OmniHashHardwareInfo,
    cfg: &RandomXConfig,
) -> Result<MoneroPoolStats, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed binding local Monero Stratum simulator: {}", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading simulator port: {}", e))?
        .port();

    let server_stop = Arc::new(AtomicBool::new(false));
    let server_stop_c = Arc::clone(&server_stop);

    let seed1 = "74657374206b6579203030300000000000000000000000000000000000000000"; // "test key 000" padded to 32B
    let seed2 = "74657374206b6579203030310000000000000000000000000000000000000000"; // "test key 001" padded to 32B
    let blob_hex = format!("1000{}", "11".repeat(74));
    // Target diff ~4 -> compact 4-byte LE 0x3FFFFFFF ("ffffff3f")
    let easy_target = "ffffff3f";

    let server_handle = thread::spawn(move || {
        let mut conn_num = 0u32;
        while !server_stop_c.load(Ordering::Relaxed) {
            let (mut sock, _) = match listener.accept() {
                Ok(c) => c,
                Err(_) => break,
            };
            conn_num += 1;
            let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
            let cloned = match sock.try_clone() {
                Ok(c) => c,
                Err(_) => continue,
            };
            let mut reader = BufReader::new(cloned);
            let mut line = String::new();

            // 1. Read login
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let req_id = extract_json_u64(&line, "id").unwrap_or(1);
            let active_seed = if conn_num == 1 { seed1 } else { seed2 };
            let jid = format!("sim_job_{}", conn_num);

            let resp = format!(
                "{{\"id\":{},\"jsonrpc\":\"2.0\",\"error\":null,\"result\":{{\"id\":\"sim_sess_{}\",\"job\":{{\"blob\":\"{}\",\"job_id\":\"{}\",\"target\":\"{}\",\"seed_hash\":\"{}\",\"height\":3200000,\"algo\":\"rx/0\"}},\"status\":\"OK\"}}}}\n",
                req_id, conn_num, blob_hex, jid, easy_target, active_seed
            );
            let _ = sock.write_all(resp.as_bytes());

            let mut accepted_in_conn = 0u32;
            while !server_stop_c.load(Ordering::Relaxed) {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if line.contains("\"method\":\"submit\"") {
                            let sid = extract_json_u64(&line, "id").unwrap_or(2);
                            let res_hex = extract_json_str(&line, "result").unwrap_or_default();
                            if res_hex.starts_with("ffffffff") {
                                let err_msg = format!(
                                    "{{\"id\":{},\"jsonrpc\":\"2.0\",\"error\":{{\"code\":-1,\"message\":\"Low difficulty share\"}},\"result\":null}}\n",
                                    sid
                                );
                                let _ = sock.write_all(err_msg.as_bytes());
                            } else {
                                let ok_msg = format!(
                                    "{{\"id\":{},\"jsonrpc\":\"2.0\",\"error\":null,\"result\":{{\"status\":\"OK\"}}}}\n",
                                    sid
                                );
                                let _ = sock.write_all(ok_msg.as_bytes());
                                accepted_in_conn += 1;
                                // On first accepted share in conn 1, push async epoch-switch job (seed2)
                                if conn_num == 1 && accepted_in_conn == 1 {
                                    let push_job = format!(
                                        "{{\"jsonrpc\":\"2.0\",\"method\":\"job\",\"params\":{{\"blob\":\"{}\",\"job_id\":\"sim_job_epoch2\",\"target\":\"{}\",\"seed_hash\":\"{}\",\"height\":3200001,\"algo\":\"rx/0\"}}}}\n",
                                        blob_hex, easy_target, seed2
                                    );
                                    let _ = sock.write_all(push_job.as_bytes());
                                }
                                // After second accepted share on conn 1, drop socket to test clean reconnect recovery
                                if conn_num == 1 && accepted_in_conn >= 2 {
                                    break;
                                }
                            }
                        } else if line.contains("\"method\":\"keepalived\"") {
                            let kid = extract_json_u64(&line, "id").unwrap_or(9);
                            let ka = format!(
                                "{{\"id\":{},\"jsonrpc\":\"2.0\",\"error\":null,\"result\":{{\"status\":\"KEEPALIVED\"}}}}\n",
                                kid
                            );
                            let _ = sock.write_all(ka.as_bytes());
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
        }
    });

    let mut sim_cfg = cfg.clone();
    if sim_cfg.threads == 0 {
        sim_cfg.threads = 2.min(hw.cpu_physical_cores.max(1) as usize);
    }

    let sess_cfg = MoneroPoolSessionConfig {
        host: "127.0.0.1",
        port,
        use_tls: false,
        login: &format!("{}.sim_worker", wallet::build_valid_monero_test_address(18)),
        pass: "x",
        env: wallet::NetworkEnv::Mainnet,
        is_local_test: true,
        max_accepted_shares: 3,
        max_duration_secs: 20,
        inject_invalid_share: true,
        network_diff_hint: 300_000_000_000.0,
        ledger_path: None,
    };

    let stats = run_monero_pool_session(hw, &sim_cfg, &sess_cfg);
    server_stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(("127.0.0.1", port));
    let _ = server_handle.join();
    stats
}
