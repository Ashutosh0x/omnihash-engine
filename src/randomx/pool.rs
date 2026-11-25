use std::ffi::{c_void, CString};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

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

enum PoolStream {
    Plain(BufReader<TcpStream>, TcpStream),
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
            let cloned = stream
                .try_clone()
                .map_err(|e| format!("TCP clone failed: {}", e))?;
            Ok(Self::Plain(BufReader::new(cloned), stream))
        }
    }

    fn send_line(&mut self, line: &str) -> Result<(), String> {
        match self {
            Self::Plain(_, wr) => wr
                .write_all(line.as_bytes())
                .map_err(|e| format!("Pool write error: {}", e)),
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
            Self::Plain(reader, _) => {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => Err("Pool closed TCP connection".to_string()),
                    Ok(_) => Ok(Some(line.trim().to_string())),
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
                if let Some(pos) = tls.pending.iter().position(|&b| b == b'\n') {
                    let chunk: Vec<u8> = tls.pending.drain(..=pos).collect();
                    return Ok(Some(String::from_utf8_lossy(&chunk).trim().to_string()));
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
                if let Some(pos) = tls.pending.iter().position(|&b| b == b'\n') {
                    let chunk: Vec<u8> = tls.pending.drain(..=pos).collect();
                    return Ok(Some(String::from_utf8_lossy(&chunk).trim().to_string()));
                }
                Ok(None)
            }
        }
    }
}

pub fn run_monero_pool_session(
    hw: &ffi::OmniHashHardwareInfo,
    cfg: &RandomXConfig,
    sess: &MoneroPoolSessionConfig,
) -> Result<MoneroPoolStats, String> {
    cfg.validate()?;
    validate_mining_credentials_safe(sess.login, sess.pass)?;
    if !sess.is_local_test {
        let val = validate_public_monero_login_address(sess.login, sess.env, Some(hw))?;
        println!(
            "[XMR Wallet Verified] {} ({}) | Login={}",
            val.address_type,
            sess.env.code(),
            config::redact_credential(sess.login)
        );
    }

    let caps = probe_hardware()?;
    let plan = build_thread_plan(cfg.threads, &caps);
    clear_stop_signal();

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

    let mut stats = MoneroPoolStats::default();
    let session_start = Instant::now();
    let mut cached_ctx: Option<Arc<RandomXContext>> = None;
    let mut attempt = 0u32;

    loop {
        if check_external_stop_requested() {
            println!("[STOP] Operator stop signal detected; terminating pool client cleanly.");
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
        let mut conn = match PoolStream::connect(sess.host, sess.port, sess.use_tls) {
            Ok(s) => s,
            Err(e) => {
                stats.reconnects += 1;
                if attempt >= 4 {
                    return Err(e);
                }
                let backoff_ms = 500u64 * (1u64 << attempt.min(4));
                println!("[RECONNECT] {} — retrying in {} ms", e, backoff_ms);
                thread::sleep(Duration::from_millis(backoff_ms));
                continue;
            }
        };
        stats.connected_sessions += 1;

        let mut req_id = 1u64;
        conn.send_line(&build_login_json(req_id, sess.login, sess.pass))?;
        req_id += 1;

        // Wait up to 6s for login result
        let login_deadline = Instant::now() + Duration::from_secs(6);
        let mut session_id = String::new();
        let mut initial_job: Option<MoneroJob> = None;
        while Instant::now() < login_deadline {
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
                    println!("[POOL DISCONNECT] {}", e);
                    break;
                }
            }
        }
        if session_id.is_empty() {
            stats.reconnects += 1;
            continue;
        }

        let current_job: Arc<Mutex<Option<MoneroJob>>> = Arc::new(Mutex::new(initial_job.clone()));
        let active_epoch = Arc::new(AtomicU64::new(1));
        let stop_workers = Arc::new(AtomicU32::new(0));
        let hash_counter = Arc::new(AtomicU64::new(0));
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
                cached_ctx = Some(ctx);
            }
        }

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

            worker_handles.push(thread::spawn(move || {
                pin_worker_physical_first(tid);
                let mut local_epoch = 0u64;
                let mut local_vm: Option<RandomXVm> = None;
                let mut nonce = (tid as u32).wrapping_mul(0x1000_0000);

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
                        if let Ok(res) =
                            vm.mine_batch(&job.blob, 39, nonce, batch, job.target64, &stop_arc)
                        {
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
        }
        drop(share_tx);

        let mut last_keepalive = Instant::now();
        let mut last_telemetry = Instant::now();
        let mut injected_bad = false;
        let mut reconnect_needed = false;

        loop {
            if check_external_stop_requested() {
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
                                println!(
                                    "[EPOCH SWITCH] New seed={}.. | {} | Cache={:.1}ms Dataset={:.1}ms",
                                    &job.seed_hash_hex[..16.min(job.seed_hash_hex.len())],
                                    new_ctx.actual_mode_label(),
                                    new_ctx.report.cache_init_ms,
                                    new_ctx.report.dataset_init_ms
                                );
                                cached_ctx = Some(Arc::clone(&new_ctx));
                                if let Ok(mut guard) = ctx_slot.lock() {
                                    *guard = Some(new_ctx);
                                }
                                active_epoch.fetch_add(1, Ordering::Release);
                            }
                            if let Ok(mut g) = current_job.lock() {
                                *g = Some(job);
                            }
                        } else if line.contains("\"status\":\"OK\"") {
                            stats.shares_accepted += 1;
                            println!(
                                "[POOL ACCEPTED] accepted={} rejected={}",
                                stats.shares_accepted, stats.shares_rejected
                            );
                        } else if line.contains("\"error\"") && !line.contains("\"error\":null") {
                            let msg = extract_json_str(&line, "message")
                                .unwrap_or_else(|| "Pool error".to_string());
                            if msg.to_ascii_lowercase().contains("stale")
                                || msg.to_ascii_lowercase().contains("expired")
                            {
                                stats.shares_stale += 1;
                            } else {
                                stats.shares_rejected += 1;
                            }
                            println!("[POOL REJECTED] {}", msg);
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(e) => {
                        println!("[POOL DISCONNECT] {}", e);
                        stats.reconnects += 1;
                        reconnect_needed = true;
                        break;
                    }
                }
            }
            if reconnect_needed {
                break;
            }

            // Flush solved shares
            while let Ok((job_id, nonce, hash, share_diff)) = share_rx.try_recv() {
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
                let sub_msg = build_submit_json(req_id, &session_id, &job_id, nonce, &hash);
                req_id += 1;
                stats.shares_submitted += 1;
                if let Err(e) = conn.send_line(&sub_msg) {
                    println!("[POOL DISCONNECT] {}", e);
                    stats.reconnects += 1;
                    reconnect_needed = true;
                    break;
                }
                let net_diff = sess.network_diff_hint.max(1.0);
                // Honest estimated XMR share attribution (never confirmed until wallet RPC observes)
                let est = ((share_diff as f64) / net_diff) * 0.6;
                stats.estimated_xmr_reward += est;
            }
            if reconnect_needed {
                break;
            }

            if last_keepalive.elapsed() >= Duration::from_secs(45) {
                let ka = build_keepalived_json(req_id, &session_id);
                req_id += 1;
                if let Err(e) = conn.send_line(&ka) {
                    println!("[POOL DISCONNECT] {}", e);
                    stats.reconnects += 1;
                    reconnect_needed = true;
                    break;
                }
                stats.keepalives_sent += 1;
                last_keepalive = Instant::now();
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
                if let Err(err) = evaluate_guardrails(&snap, cfg) {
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

        if !reconnect_needed {
            break;
        }
        thread::sleep(Duration::from_millis(300));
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
