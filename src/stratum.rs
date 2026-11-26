use crate::config;
use crate::ffi::{
    self, OmniHashWorkPayload, OMNI_ALGO_SHA256D, OMNI_CPU_AUTO, OMNI_WORK_FAST_BENCH,
    OMNI_WORK_GPU_YIELD, OMNI_WORK_SKIP_LAST_HASH,
};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::raw::c_void;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut padded = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for t in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256d_bytes(data: &[u8]) -> [u8; 32] {
    sha256_bytes(&sha256_bytes(data))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StratumJob {
    pub job_id: String,
    pub prevhash_hex: String,
    pub coinb1_hex: String,
    pub coinb2_hex: String,
    pub merkle_branches: Vec<String>,
    pub version_hex: String,
    pub nbits_hex: String,
    pub ntime_hex: String,
    pub clean_jobs: bool,
}

#[derive(Debug, Default, Clone)]
pub struct StratumStats {
    pub connections: u32,
    pub reconnects: u32,
    pub jobs_received: u32,
    pub extranonce_updates: u32,
    pub shares_submitted: u32,
    pub shares_accepted: u32,
    pub shares_rejected: u32,
    pub last_difficulty: f64,
}

fn swap_words_32(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for chunk in out.as_chunks_mut::<4>().0 {
        chunk.reverse();
    }
    out
}

pub fn assemble_block_header(
    job: &StratumJob,
    extranonce1_hex: &str,
    extranonce2_hex: &str,
) -> Result<[u8; 80], String> {
    if job.job_id.is_empty() {
        return Err("Empty Stratum job_id".to_string());
    }
    let cb_hex = format!(
        "{}{}{}{}",
        job.coinb1_hex, extranonce1_hex, extranonce2_hex, job.coinb2_hex
    );
    let cb_bytes = ffi::hex_decode(&cb_hex)?;
    let mut merkle_root = sha256d_bytes(&cb_bytes);

    for branch_hex in &job.merkle_branches {
        let branch = ffi::hex_decode(branch_hex)?;
        if branch.len() != 32 {
            return Err("Invalid merkle branch length (expected 32 bytes)".to_string());
        }
        let mut concat = [0u8; 64];
        concat[0..32].copy_from_slice(&merkle_root);
        concat[32..64].copy_from_slice(&branch);
        merkle_root = sha256d_bytes(&concat);
    }

    let version_be = ffi::hex_decode(&job.version_hex)?;
    let prevhash_raw = ffi::hex_decode(&job.prevhash_hex)?;
    let ntime_be = ffi::hex_decode(&job.ntime_hex)?;
    let nbits_be = ffi::hex_decode(&job.nbits_hex)?;

    if version_be.len() != 4
        || prevhash_raw.len() != 32
        || ntime_be.len() != 4
        || nbits_be.len() != 4
    {
        return Err("Invalid Stratum header field length".to_string());
    }

    let mut header = [0u8; 80];
    let mut ver_le = version_be;
    ver_le.reverse();
    header[0..4].copy_from_slice(&ver_le);

    let prev_internal = swap_words_32(&prevhash_raw);
    header[4..36].copy_from_slice(&prev_internal);

    header[36..68].copy_from_slice(&merkle_root);

    let mut ntime_le = ntime_be;
    ntime_le.reverse();
    header[68..72].copy_from_slice(&ntime_le);

    let mut nbits_le = nbits_be;
    nbits_le.reverse();
    header[72..76].copy_from_slice(&nbits_le);

    Ok(header)
}

pub fn extract_json_strings(line: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            strings.push(String::from_utf8_lossy(&bytes[start..i]).to_string());
        }
        i += 1;
    }
    strings
}

pub fn extract_json_id(line: &str) -> Option<u64> {
    let idx = line.find("\"id\"")?;
    let rest = &line[idx + 4..];
    let colon = rest.find(':')?;
    let digits: String = rest[colon + 1..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

pub fn parse_subscribe_response(line: &str) -> Option<(String, usize)> {
    let id = extract_json_id(line)?;
    if id != 1 {
        return None;
    }
    let res_idx = line.find("\"result\"")?;
    let after_res = &line[res_idx..];
    let last_bracket = after_res.rfind(']')?;
    let tail = &after_res[..last_bracket];
    let comma = tail.rfind(',')?;
    let en2_size = tail[comma + 1..]
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|&v| v > 0 && v <= 16)?;

    let before_comma = &tail[..comma];
    let strs = extract_json_strings(before_comma);
    let en1 = strs.last()?.clone();
    Some((en1, en2_size))
}

pub fn parse_set_extranonce(line: &str) -> Option<(String, usize)> {
    if !line.contains("\"mining.set_extranonce\"") {
        return None;
    }
    let params_idx = line.find("\"params\"")?;
    let arr_start = line[params_idx..].find('[')? + params_idx;
    let arr_end = line[arr_start..].find(']')? + arr_start;
    let inside = &line[arr_start + 1..arr_end];
    let strs = extract_json_strings(inside);
    let en1 = strs.first()?.clone();
    let comma = inside.rfind(',')?;
    let en2_sz = inside[comma + 1..]
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|&v| v > 0 && v <= 16)?;
    Some((en1, en2_sz))
}

pub fn parse_set_difficulty(line: &str) -> Option<f64> {
    if !line.contains("\"mining.set_difficulty\"") {
        return None;
    }
    let params_idx = line.find("\"params\"")?;
    let start = line[params_idx..].find('[')? + params_idx;
    let end = line[start..].find(']')? + start;
    let val = line[start + 1..end].trim().parse::<f64>().ok()?;
    if val > 0.0 && val.is_finite() {
        Some(val)
    } else {
        None
    }
}

pub fn parse_notify_line(line: &str) -> Option<StratumJob> {
    if !line.contains("\"mining.notify\"") {
        return None;
    }
    let params_idx = line.find("\"params\"")?;
    let arr_start = line[params_idx..].find('[')? + params_idx;
    let slice = &line[arr_start..];
    let bracket_inner_start = slice[1..].find('[')? + 1;
    let bracket_inner_end = slice[bracket_inner_start..].find(']')? + bracket_inner_start;

    let before_merkle = extract_json_strings(&slice[..bracket_inner_start]);
    let branches = extract_json_strings(&slice[bracket_inner_start..=bracket_inner_end]);
    let after_merkle = extract_json_strings(&slice[bracket_inner_end..]);

    if before_merkle.len() < 4 || after_merkle.len() < 3 {
        return None;
    }
    let clean_jobs = slice[bracket_inner_end..].contains("true");
    let job = StratumJob {
        job_id: before_merkle[0].clone(),
        prevhash_hex: before_merkle[1].clone(),
        coinb1_hex: before_merkle[2].clone(),
        coinb2_hex: before_merkle[3].clone(),
        merkle_branches: branches,
        version_hex: after_merkle[0].clone(),
        nbits_hex: after_merkle[1].clone(),
        ntime_hex: after_merkle[2].clone(),
        clean_jobs,
    };
    if job.job_id.is_empty()
        || job.prevhash_hex.len() != 64
        || job.nbits_hex.len() != 8
        || job.ntime_hex.len() != 8
    {
        return None;
    }
    Some(job)
}

pub fn format_submit_json(
    id: u64,
    user: &str,
    job_id: &str,
    en2_hex: &str,
    ntime_hex: &str,
    nonce_be_hex: &str,
) -> String {
    format!(
        "{{\"id\":{},\"method\":\"mining.submit\",\"params\":[\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"]}}\n",
        id, user, job_id, en2_hex, ntime_hex, nonce_be_hex
    )
}

fn drain_buffered_line(buf: &mut Vec<u8>) -> Option<String> {
    buf.iter().position(|&b| b == b'\n').map(|pos| {
        let chunk: Vec<u8> = buf.drain(..=pos).collect();
        String::from_utf8_lossy(&chunk).trim().to_string()
    })
}

enum StratumStream {
    Plain(TcpStream, Vec<u8>),
    Tls(*mut c_void, Vec<u8>),
}

impl Drop for StratumStream {
    fn drop(&mut self) {
        if let StratumStream::Tls(ptr, _) = self {
            if !ptr.is_null() {
                unsafe {
                    ffi::omnihash_tls_close(*ptr);
                }
                *ptr = std::ptr::null_mut();
            }
        }
    }
}

impl StratumStream {
    fn connect(host: &str, port: u16, use_tls: bool) -> Result<Self, String> {
        if use_tls {
            let c_host = CString::new(host).map_err(|e| e.to_string())?;
            let mut err_code = 0i32;
            let mut err_buf = vec![0i8; 256];
            let handle = unsafe {
                ffi::omnihash_tls_connect(
                    c_host.as_ptr(),
                    port,
                    &mut err_code,
                    err_buf.as_mut_ptr(),
                    err_buf.len() as u32,
                )
            };
            if handle.is_null() {
                let msg = ffi::cstr_from_ptr(&err_buf);
                return Err(format!(
                    "TLS connection failed ({}:{}): {} (code={})",
                    host, port, msg, err_code
                ));
            }
            Ok(StratumStream::Tls(handle, Vec::new()))
        } else {
            let addr_str = format!("{}:{}", host, port);
            let addrs: Vec<_> = addr_str
                .to_socket_addrs()
                .map_err(|e| format!("DNS error for {}: {}", addr_str, e))?
                .collect();
            let first = addrs.first().ok_or_else(|| "No DNS records".to_string())?;
            let sock = TcpStream::connect_timeout(first, Duration::from_secs(6))
                .map_err(|e| format!("TCP connection failed ({}): {}", addr_str, e))?;
            sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
            sock.set_write_timeout(Some(Duration::from_secs(10))).ok();
            Ok(StratumStream::Plain(sock, Vec::new()))
        }
    }

    fn write_line(&mut self, msg: &str) -> Result<(), String> {
        match self {
            StratumStream::Plain(sock, _) => {
                sock.write_all(msg.as_bytes()).map_err(|e| e.to_string())?;
                sock.flush().map_err(|e| e.to_string())
            }
            StratumStream::Tls(handle, _) => {
                let bytes = msg.as_bytes();
                let sent =
                    unsafe { ffi::omnihash_tls_send(*handle, bytes.as_ptr(), bytes.len() as u32) };
                if sent < 0 || (sent as usize) != bytes.len() {
                    Err("TLS send failed".to_string())
                } else {
                    Ok(())
                }
            }
        }
    }

    fn read_line(&mut self) -> Result<Option<String>, String> {
        let mut tmp = [0u8; 4096];
        match self {
            StratumStream::Plain(sock, buf) => loop {
                if let Some(line) = drain_buffered_line(buf) {
                    return Ok(Some(line));
                }
                let n = sock.read(&mut tmp).map_err(|e| e.to_string())?;
                if n == 0 {
                    return Ok(None);
                }
                buf.extend_from_slice(&tmp[..n]);
            },
            StratumStream::Tls(handle, buf) => loop {
                if let Some(line) = drain_buffered_line(buf) {
                    return Ok(Some(line));
                }
                let n =
                    unsafe { ffi::omnihash_tls_recv(*handle, tmp.as_mut_ptr(), tmp.len() as u32) };
                if n == 0 {
                    return Ok(None);
                }
                if n < 0 {
                    return Err("TLS read failed or timed out".to_string());
                }
                buf.extend_from_slice(&tmp[..n as usize]);
            },
        }
    }

    fn enable_poll_timeout(&self) {
        if let StratumStream::Plain(ref sock, _) = self {
            let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
        }
    }

    fn try_read_line(&mut self) -> Result<Option<String>, String> {
        match self {
            StratumStream::Plain(sock, buf) => {
                if let Some(line) = drain_buffered_line(buf) {
                    return Ok(Some(line));
                }
                let mut tmp = [0u8; 4096];
                match sock.read(&mut tmp) {
                    Ok(0) => Err("Pool closed TCP connection".to_string()),
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        Ok(drain_buffered_line(buf))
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
            StratumStream::Tls(handle, buf) => {
                if let Some(line) = drain_buffered_line(buf) {
                    return Ok(Some(line));
                }
                let ready = unsafe { ffi::omnihash_tls_poll_readable(*handle, 50) };
                if ready == 0 {
                    return Ok(None);
                }
                if ready < 0 {
                    return Err("TLS poll error".to_string());
                }
                let mut tmp = [0u8; 4096];
                let n =
                    unsafe { ffi::omnihash_tls_recv(*handle, tmp.as_mut_ptr(), tmp.len() as u32) };
                if n == 0 {
                    return Err("Pool closed TLS connection".to_string());
                }
                if n < 0 {
                    return Err(format!("TLS read error ({})", n));
                }
                buf.extend_from_slice(&tmp[..n as usize]);
                Ok(drain_buffered_line(buf))
            }
        }
    }
}

/// Configuration for a Stratum V1 client session.
pub struct StratumSessionConfig<'a> {
    pub host: &'a str,
    pub port: u16,
    pub use_tls: bool,
    pub user: &'a str,
    pub pass: &'a str,
    pub max_shares_or_jobs: usize,
    pub is_local_test: bool,
    pub inject_one_invalid_share: bool,
}

/// Runs a real Stratum V1 client session against a local TCP simulator or authorized live pool.
pub fn run_stratum_session(cfg: &StratumSessionConfig<'_>) -> Result<StratumStats, String> {
    let label = if cfg.is_local_test {
        "[LOCAL TEST]"
    } else {
        "[LIVE NETWORK]"
    };
    let safe_user = if cfg.is_local_test {
        cfg.user.to_string()
    } else {
        config::redact_credential(cfg.user)
    };
    println!(
        "{} Connecting to Stratum V1 {}:{} (TLS={}) as '{}'...",
        label, cfg.host, cfg.port, cfg.use_tls, safe_user
    );

    let mut stats = StratumStats::default();
    let mut extranonce1 = String::from("00000000");
    let mut extranonce2_size: usize = 4;
    let mut current_diff = 1.0f64;
    let mut next_submit_id = 10u64;
    let mut pending_submits: HashMap<u64, String> = HashMap::new();
    let mut invalid_injected = false;

    for attempt in 0..3u32 {
        if attempt > 0 {
            stats.reconnects += 1;
            let backoff_ms = 250u64 * (1u64 << attempt);
            println!(
                "{} Reconnecting in {} ms (attempt {})...",
                label,
                backoff_ms,
                attempt + 1
            );
            thread::sleep(Duration::from_millis(backoff_ms));
        }

        let mut stream = match StratumStream::connect(cfg.host, cfg.port, cfg.use_tls) {
            Ok(s) => {
                stats.connections += 1;
                s
            }
            Err(e) => {
                if attempt == 2 {
                    return Err(e);
                }
                println!("{} Connection warning: {}", label, e);
                continue;
            }
        };

        if let Err(e) = stream.write_line(
            "{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"OmniHash-Engine/0.2\"]}\n",
        ) {
            if attempt == 2 {
                return Err(e);
            }
            println!(
                "{} Subscribe write interrupted ({}); reconnecting...",
                label, e
            );
            continue;
        }
        let auth = format!(
            "{{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"{}\",\"{}\"]}}\n",
            cfg.user, cfg.pass
        );
        if let Err(e) = stream.write_line(&auth) {
            if attempt == 2 {
                return Err(e);
            }
            println!(
                "{} Authorize write interrupted ({}); reconnecting...",
                label, e
            );
            continue;
        }

        let mut disconnected_err: Option<String> = None;
        loop {
            let trimmed = match stream.read_line() {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(e) => {
                    disconnected_err = Some(e);
                    break;
                }
            };
            if trimmed.is_empty() {
                continue;
            }
            if let Some((en1, en2_sz)) = parse_subscribe_response(&trimmed) {
                extranonce1 = en1;
                extranonce2_size = en2_sz;
                println!(
                    "{} Subscribed (extranonce1={}, en2_size={})",
                    label, extranonce1, extranonce2_size
                );
                continue;
            }
            if let Some(id) = extract_json_id(&trimmed) {
                if id == 2 {
                    let authorized =
                        trimmed.contains("\"result\":true") || trimmed.contains("\"result\": true");
                    println!(
                        "{} Authorize status: {}",
                        label,
                        if authorized { "AUTHORIZED" } else { "FAILED" }
                    );
                    if !authorized {
                        return Err(format!("Pool rejected authorization for {}", safe_user));
                    }
                    continue;
                }
                if let Some(tag) = pending_submits.remove(&id) {
                    if trimmed.contains("\"result\":true") || trimmed.contains("\"result\": true") {
                        stats.shares_accepted += 1;
                        println!(
                            "[POOL ACCEPTED] Share id={} ({}) verified by pool!",
                            id, tag
                        );
                    } else {
                        stats.shares_rejected += 1;
                        println!(
                            "[POOL REJECTED] Share id={} ({}) reply: {}",
                            id, tag, trimmed
                        );
                    }
                    if (stats.shares_accepted + stats.shares_rejected) as usize
                        >= cfg.max_shares_or_jobs
                    {
                        return Ok(stats);
                    }
                    continue;
                }
            }
            if let Some(d) = parse_set_difficulty(&trimmed) {
                current_diff = d;
                stats.last_difficulty = d;
                println!("{} Difficulty updated -> {:.6}", label, current_diff);
                continue;
            }
            if let Some((en1, en2_sz)) = parse_set_extranonce(&trimmed) {
                extranonce1 = en1;
                extranonce2_size = en2_sz;
                stats.extranonce_updates += 1;
                println!(
                    "{} Extranonce updated -> ({}, {})",
                    label, extranonce1, extranonce2_size
                );
                continue;
            }
            if let Some(job) = parse_notify_line(&trimmed) {
                stats.jobs_received += 1;
                println!(
                    "{} Job '{}' (clean_jobs={}, branches={}, diff={:.6})",
                    label,
                    job.job_id,
                    job.clean_jobs,
                    job.merkle_branches.len(),
                    current_diff
                );
                let en2 = "00".repeat(extranonce2_size);
                let header = assemble_block_header(&job, &extranonce1, &en2)?;
                let target_be = ffi::difficulty_to_target_be(current_diff);
                let max_chunks: u32 = if cfg.is_local_test { 16 } else { 4 };
                let mut res = ffi::OmniHashResult::default();
                for chunk_idx in 0..max_chunks {
                    let work: OmniHashWorkPayload = ffi::build_work_from_header80(
                        OMNI_ALGO_SHA256D,
                        OMNI_CPU_AUTO,
                        &header,
                        chunk_idx * 2_000_000,
                        2_000_000,
                        target_be,
                    );
                    unsafe {
                        ffi::omnihash_execute_cpu_batch(&work, &mut res);
                    }
                    if res.target_found {
                        break;
                    }
                }
                if res.target_found {
                    let nonce_be_hex = format!("{:08x}", res.winning_nonce);
                    let id = next_submit_id;
                    next_submit_id += 1;
                    let submit = format_submit_json(
                        id,
                        cfg.user,
                        &job.job_id,
                        &en2,
                        &job.ntime_hex,
                        &nonce_be_hex,
                    );
                    pending_submits.insert(id, format!("valid nonce 0x{}", nonce_be_hex));
                    stats.shares_submitted += 1;
                    if let Err(e) = stream.write_line(&submit) {
                        disconnected_err = Some(e);
                        break;
                    }
                }

                if cfg.inject_one_invalid_share && !invalid_injected {
                    invalid_injected = true;
                    let bad_id = next_submit_id;
                    next_submit_id += 1;
                    let bad_submit = format_submit_json(
                        bad_id,
                        cfg.user,
                        &job.job_id,
                        &en2,
                        &job.ntime_hex,
                        "deadbeef",
                    );
                    pending_submits.insert(bad_id, "intentional invalid nonce".to_string());
                    stats.shares_submitted += 1;
                    if let Err(e) = stream.write_line(&bad_submit) {
                        disconnected_err = Some(e);
                        break;
                    }
                }
            }
        }
        if let Some(e) = disconnected_err {
            println!("{} Connection interrupted ({})", label, e);
            if attempt == 2 && stats.shares_accepted == 0 && stats.shares_rejected == 0 {
                return Err(e);
            }
        }
        if cfg.is_local_test
            && (stats.shares_accepted + stats.shares_rejected) as usize >= cfg.max_shares_or_jobs
        {
            return Ok(stats);
        }
    }

    Ok(stats)
}

/// Runs a real local multi-threaded TCP Stratum V1 simulator on 127.0.0.1 and validates
/// protocol framing, real SHA-256d share verification, invalid share rejection, extranonce updates, and reconnects.
pub fn run_local_stratum_simulator(micro_difficulty: f64) -> Result<StratumStats, String> {
    println!("==================================================================");
    println!("     OmniHash Local Stratum V1 Protocol Simulator [LOCAL TEST]    ");
    println!("==================================================================");

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let stop_srv = Arc::new(AtomicBool::new(false));
    let conn_counter = Arc::new(AtomicUsize::new(0));
    let stop_c = Arc::clone(&stop_srv);
    let cc_c = Arc::clone(&conn_counter);

    let job1 = StratumJob {
        job_id: "sim_job_001".to_string(),
        prevhash_hex: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        coinb1_hex: "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff1003010000".to_string(),
        coinb2_hex: "000000000100f2052a010000001976a914000000000000000000000000000000000000000088ac00000000".to_string(),
        merkle_branches: vec![],
        version_hex: "20000000".to_string(),
        nbits_hex: "1d00ffff".to_string(),
        ntime_hex: "67441000".to_string(),
        clean_jobs: true,
    };

    let srv_handle = thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let conn_idx = cc_c.fetch_add(1, Ordering::Relaxed);
                    let job = job1.clone();
                    let stop_inner = Arc::clone(&stop_c);
                    thread::spawn(move || {
                        client.set_nonblocking(false).ok();
                        client.set_read_timeout(Some(Duration::from_secs(5))).ok();
                        let mut reader = BufReader::new(client.try_clone().unwrap());
                        let mut line = String::new();
                        let mut active_en1 = "cafebabe".to_string();

                        while !stop_inner.load(Ordering::Relaxed) {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    let t = line.trim();
                                    let id = extract_json_id(t).unwrap_or(0);
                                    if t.contains("\"mining.subscribe\"") {
                                        let r = format!(
                                            "{{\"id\":{},\"result\":[[[\"mining.set_difficulty\",\"sub1\"],[\"mining.notify\",\"sub2\"]],\"{}\",4],\"error\":null}}\n",
                                            id, active_en1
                                        );
                                        let _ = client.write_all(r.as_bytes());
                                    } else if t.contains("\"mining.authorize\"") {
                                        let r = format!(
                                            "{{\"id\":{},\"result\":true,\"error\":null}}\n",
                                            id
                                        );
                                        let _ = client.write_all(r.as_bytes());

                                        // Deterministically drop first connection right after auth to validate reconnect recovery
                                        if conn_idx == 0 {
                                            thread::sleep(Duration::from_millis(20));
                                            break;
                                        }

                                        let diff_msg = format!(
                                            "{{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[{}]}}\n",
                                            micro_difficulty
                                        );
                                        let _ = client.write_all(diff_msg.as_bytes());

                                        let notify = format!(
                                            "{{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"{}\",\"{}\",\"{}\",\"{}\",[],\"{}\",\"{}\",\"{}\",true]}}\n",
                                            job.job_id, job.prevhash_hex, job.coinb1_hex, job.coinb2_hex, job.version_hex, job.nbits_hex, job.ntime_hex
                                        );
                                        let _ = client.write_all(notify.as_bytes());
                                    } else if t.contains("\"mining.submit\"") {
                                        let strs = extract_json_strings(t);
                                        // JSON params follow keys: params = [user, job_id, en2, ntime, nonce]
                                        let mut valid = false;
                                        if strs.len() >= 8 {
                                            let en2 = &strs[strs.len() - 3];
                                            let nonce_hex = &strs[strs.len() - 1];
                                            if let (Ok(mut hdr), Ok(nb)) = (
                                                assemble_block_header(&job, &active_en1, en2),
                                                ffi::hex_decode(nonce_hex),
                                            ) {
                                                if nb.len() == 4 {
                                                    let nonce_be = u32::from_be_bytes([
                                                        nb[0], nb[1], nb[2], nb[3],
                                                    ]);
                                                    hdr[76..80]
                                                        .copy_from_slice(&nonce_be.to_le_bytes());
                                                    let digest = sha256d_bytes(&hdr);
                                                    let tgt = ffi::difficulty_to_target_be(
                                                        micro_difficulty,
                                                    );
                                                    let mut ok_tgt = true;
                                                    for w in 0..8 {
                                                        let hw = u32::from_be_bytes([
                                                            digest[31 - w * 4],
                                                            digest[30 - w * 4],
                                                            digest[29 - w * 4],
                                                            digest[28 - w * 4],
                                                        ]);
                                                        if hw < tgt[w] {
                                                            ok_tgt = true;
                                                            break;
                                                        }
                                                        if hw > tgt[w] {
                                                            ok_tgt = false;
                                                            break;
                                                        }
                                                    }
                                                    valid = ok_tgt;
                                                }
                                            }
                                        }
                                        if valid {
                                            let r = format!(
                                                "{{\"id\":{},\"result\":true,\"error\":null}}\n",
                                                id
                                            );
                                            let _ = client.write_all(r.as_bytes());
                                            active_en1 = "feedface".to_string();
                                            let ex = format!("{{\"id\":null,\"method\":\"mining.set_extranonce\",\"params\":[\"{}\",4]}}\n", active_en1);
                                            let _ = client.write_all(ex.as_bytes());
                                        } else {
                                            let r = format!("{{\"id\":{},\"result\":false,\"error\":[23,\"Low difficulty share\",null]}}\n", id);
                                            let _ = client.write_all(r.as_bytes());
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    });

    let res = run_stratum_session(&StratumSessionConfig {
        host: "127.0.0.1",
        port,
        use_tls: false,
        user: "local_sim_worker",
        pass: "x",
        max_shares_or_jobs: 2,
        is_local_test: true,
        inject_one_invalid_share: true,
    });

    stop_srv.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    let stats = res?;
    println!(
        "[LOCAL TEST] Summary: conns={} reconnects={} jobs={} extranonce_upd={} accepted={} rejected={}",
        stats.connections,
        stats.reconnects,
        stats.jobs_received,
        stats.extranonce_updates,
        stats.shares_accepted,
        stats.shares_rejected
    );
    Ok(stats)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StratumAlgorithm {
    BitcoinSha256d,
    LitecoinScrypt,
}

impl StratumAlgorithm {
    pub fn name(self) -> &'static str {
        match self {
            Self::BitcoinSha256d => "SHA-256d",
            Self::LitecoinScrypt => "Scrypt-1024-1-1",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct StratumLiveState {
    pub connected: bool,
    pub status: String,
    pub pool_endpoint: String,
    pub latency_ms: Option<u64>,
    pub worker_label: String,
    pub extranonce1: String,
    pub pool_difficulty: f64,
    pub current_job_id: String,
    pub job_received_unix: u64,
    pub nonce_range: String,
    pub hashes_computed: u64,
    pub cpu_hashes_computed: u64,
    pub gpu_hashes_computed: u64,
    pub cpu_live_hashrate_hs: f64,
    pub gpu_live_hashrate_hs: f64,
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
    pub estimated_coin_reward: f64,
    pub events: Vec<(u64, String, String)>,
}

#[derive(Clone)]
pub struct StratumLiveRunConfig {
    pub algo: StratumAlgorithm,
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub user: String,
    pub pass: String,
    pub use_cpu: bool,
    pub use_gpu: bool,
    pub cpu_threads: usize,
    pub cpu_affinity_offset: usize,
    pub backup_pools: Vec<(String, u16, bool)>,
    pub max_job_age_secs: u64,
    pub retry_base_ms: u64,
    pub retry_max_ms: u64,
    pub is_simulated: bool,
    pub max_duration_secs: u64,
    pub max_gpu_temp_c: f64,
    pub network_diff_hint: f64,
    pub block_reward_hint: f64,
    pub stop_flag: Arc<AtomicBool>,
    pub state: Arc<Mutex<StratumLiveState>>,
    pub gpu_mutex: Arc<Mutex<()>>,
}

#[derive(Clone)]
struct ActiveStratumJob {
    job: StratumJob,
    en1: String,
    en2_size: usize,
    diff: f64,
    epoch: u64,
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn push_stratum_event(state: &Arc<Mutex<StratumLiveState>>, tag: &str, msg: String) {
    if let Ok(mut g) = state.lock() {
        g.events.push((unix_secs_now(), tag.to_string(), msg));
        if g.events.len() > 256 {
            let extra = g.events.len() - 256;
            g.events.drain(..extra);
        }
    }
}

/// Runs a continuous, non-blocking CPU/GPU Stratum V1 mining session against an authorized
/// pool or an explicit local `--dry-run` simulator, updating rolling hashes, shares, and events live.
pub fn run_stratum_live_miner(cfg: &StratumLiveRunConfig) -> Result<StratumStats, String> {
    let mut stats = StratumStats::default();
    let session_start = Instant::now();
    let (prior_total, prior_cpu, prior_gpu) = if let Ok(g) = cfg.state.lock() {
        stats.shares_submitted = g.shares_submitted as u32;
        stats.shares_accepted = g.shares_accepted as u32;
        stats.shares_rejected = g.shares_rejected as u32;
        stats.reconnects = g.reconnects;
        (
            g.hashes_computed,
            g.cpu_hashes_computed,
            g.gpu_hashes_computed,
        )
    } else {
        (0, 0, 0)
    };
    let total_hashes = Arc::new(AtomicU64::new(prior_total));
    let cpu_hashes = Arc::new(AtomicU64::new(prior_cpu));
    let gpu_hashes = Arc::new(AtomicU64::new(prior_gpu));
    let current_nonce_hint = Arc::new(AtomicU64::new(0));

    let backend_tag = match (cfg.use_gpu, cfg.use_cpu) {
        (true, true) => format!("GPU-01 + CPU ({}T)", cfg.cpu_threads.max(1)),
        (true, false) => "GPU-01 (OpenCL)".to_string(),
        (false, true) => format!("CPU ({}T)", cfg.cpu_threads.max(1)),
        (false, false) => "NONE".to_string(),
    };

    if let Ok(mut g) = cfg.state.lock() {
        g.pool_endpoint = format!("{}:{} (TLS={})", cfg.host, cfg.port, cfg.use_tls);
        g.worker_label = backend_tag.clone();
        g.status = "CONNECTING".to_string();
    }
    if !cfg.use_cpu && !cfg.use_gpu {
        return Err("No CPU or GPU workers enabled for Stratum session".to_string());
    }

    let mut extranonce1 = String::from("00000000");
    let mut extranonce2_size: usize = 4;
    let mut current_diff = 1.0f64;
    let mut next_submit_id = 10u64;
    let mut pending_submits: HashMap<u64, (String, f64)> = HashMap::new();
    let mut seen_shares: HashSet<(String, String, String, String)> = HashSet::new();
    let mut rolling_total: Vec<(u64, u64, u64, u64)> = vec![(0, prior_total, prior_cpu, prior_gpu)];
    let mut attempt = 0u32;
    let mut ep_idx = 0usize;
    let mut endpoints: Vec<(String, u16, bool)> = vec![(cfg.host.clone(), cfg.port, cfg.use_tls)];
    for b in &cfg.backup_pools {
        if !b.0.trim().is_empty() && b.1 > 0 {
            endpoints.push(b.clone());
        }
    }
    let retry_base = cfg.retry_base_ms.max(100);
    let retry_max = cfg.retry_max_ms.max(500);
    let max_job_age = cfg.max_job_age_secs;

    while !cfg.stop_flag.load(Ordering::Acquire) {
        if cfg.max_duration_secs > 0 && session_start.elapsed().as_secs() >= cfg.max_duration_secs {
            break;
        }
        attempt += 1;
        let (ref cur_host, cur_port, cur_tls) = endpoints[ep_idx % endpoints.len()];
        if let Ok(mut g) = cfg.state.lock() {
            g.pool_endpoint = format!("{}:{} (TLS={})", cur_host, cur_port, cur_tls);
        }
        let conn_t0 = Instant::now();
        let mut stream = match StratumStream::connect(cur_host, cur_port, cur_tls) {
            Ok(s) => {
                stats.connections += 1;
                s.enable_poll_timeout();
                s
            }
            Err(e) => {
                stats.reconnects += 1;
                let switched = if endpoints.len() > 1 {
                    ep_idx = (ep_idx + 1) % endpoints.len();
                    true
                } else {
                    false
                };
                push_stratum_event(
                    &cfg.state,
                    "WARN",
                    format!(
                        "{} pool connect failed ({}): {}{}",
                        cfg.algo.name(),
                        cur_host,
                        e,
                        if switched {
                            " — rotating to failover pool"
                        } else {
                            " — retrying"
                        }
                    ),
                );
                if let Ok(mut g) = cfg.state.lock() {
                    g.connected = false;
                    g.status = "RECONNECTING".to_string();
                    g.reconnects = stats.reconnects;
                    if switched {
                        g.failover_count += 1;
                    }
                }
                let wait_ms = (retry_base.saturating_mul(1u64 << attempt.min(5))).min(retry_max);
                let mut elapsed = 0u64;
                while elapsed < wait_ms && !cfg.stop_flag.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(50));
                    elapsed += 50;
                }
                continue;
            }
        };

        let _ = stream.write_line(
            "{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"OmniHash-Engine/0.6.0\"]}\n",
        );
        let auth = format!(
            "{{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"{}\",\"{}\"]}}\n",
            cfg.user, cfg.pass
        );
        if let Err(e) = stream.write_line(&auth) {
            stats.reconnects += 1;
            push_stratum_event(
                &cfg.state,
                "WARN",
                format!("Stratum auth write failed: {}", e),
            );
            continue;
        }

        let shared_job: Arc<Mutex<Option<ActiveStratumJob>>> = Arc::new(Mutex::new(None));
        let job_epoch = Arc::new(AtomicU64::new(0));
        let en2_counter = Arc::new(AtomicU64::new(1));
        let workers_stop = Arc::new(AtomicBool::new(false));
        let (share_tx, share_rx) =
            std::sync::mpsc::channel::<(String, String, String, String, f64, u64)>();

        let mut worker_handles = Vec::new();
        if cfg.use_gpu {
            let job_arc = Arc::clone(&shared_job);
            let epoch_arc = Arc::clone(&job_epoch);
            let en2_arc = Arc::clone(&en2_counter);
            let w_stop = Arc::clone(&workers_stop);
            let g_stop = Arc::clone(&cfg.stop_flag);
            let tot_arc = Arc::clone(&total_hashes);
            let gpu_arc = Arc::clone(&gpu_hashes);
            let nonce_arc = Arc::clone(&current_nonce_hint);
            let gpu_mtx = Arc::clone(&cfg.gpu_mutex);
            let tx = share_tx.clone();
            let algo = cfg.algo;
            worker_handles.push(thread::spawn(move || {
                let mut local_epoch = 0u64;
                let mut cached_job: Option<ActiveStratumJob> = None;
                let mut nonce = 0u32;
                let mut en2_val = en2_arc.fetch_add(1, Ordering::Relaxed);
                let mut header = [0u8; 80];
                // Adaptive OpenCL batch steering toward ~18 ms per launch eliminates 1s quantization jitter
                let mut adaptive_btc_batch: u32 = 8_388_608;

                while !w_stop.load(Ordering::Relaxed) && !g_stop.load(Ordering::Acquire) {
                    let ep = epoch_arc.load(Ordering::Acquire);
                    if ep == 0 {
                        thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                    if ep != local_epoch || cached_job.is_none() {
                        if let Ok(g) = job_arc.lock() {
                            if let Some(ref aj) = *g {
                                cached_job = Some(aj.clone());
                                local_epoch = aj.epoch;
                                nonce = 0;
                                en2_val = en2_arc.fetch_add(1, Ordering::Relaxed);
                                let en2_hex =
                                    format!("{:0width$x}", en2_val, width = aj.en2_size * 2);
                                let en2_trim = &en2_hex[en2_hex.len() - aj.en2_size * 2..];
                                if let Ok(h) = assemble_block_header(&aj.job, &aj.en1, en2_trim) {
                                    header = h;
                                }
                            }
                        }
                    }
                    let Some(ref aj) = cached_job else {
                        thread::sleep(Duration::from_millis(25));
                        continue;
                    };
                    let en2_hex = format!("{:0width$x}", en2_val, width = aj.en2_size * 2);
                    let en2_trim = en2_hex[en2_hex.len() - aj.en2_size * 2..].to_string();
                    let mut res = ffi::OmniHashResult::default();
                    let launch_batch = match algo {
                        StratumAlgorithm::BitcoinSha256d => adaptive_btc_batch,
                        StratumAlgorithm::LitecoinScrypt => 8_192u32,
                    };
                    let ok = match algo {
                        StratumAlgorithm::BitcoinSha256d => {
                            let target_be = ffi::difficulty_to_target_be(aj.diff);
                            let mut work = ffi::build_work_from_header80(
                                OMNI_ALGO_SHA256D,
                                OMNI_CPU_AUTO,
                                &header,
                                nonce,
                                launch_batch,
                                target_be,
                            );
                            work.flags = OMNI_WORK_FAST_BENCH
                                | OMNI_WORK_SKIP_LAST_HASH
                                | OMNI_WORK_GPU_YIELD;
                            let _guard = gpu_mtx.lock();
                            unsafe { ffi::omnihash_execute_gpu_batch(&work, &mut res) }
                        }
                        StratumAlgorithm::LitecoinScrypt => {
                            let target_be = ffi::scrypt_difficulty_to_target_be(aj.diff);
                            let _guard = gpu_mtx.lock();
                            unsafe {
                                ffi::omnihash_execute_gpu_scrypt_batch(
                                    header.as_ptr(),
                                    nonce,
                                    launch_batch,
                                    target_be.as_ptr(),
                                    32,
                                    OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH,
                                    &mut res,
                                )
                            }
                        }
                    };
                    if ok && res.ok {
                        if algo == StratumAlgorithm::BitcoinSha256d && res.elapsed_ns > 0 {
                            let dt_s = (res.elapsed_ns as f64) / 1e9;
                            let ratio = (0.018 / dt_s.max(1e-4)).clamp(0.75, 1.35);
                            let raw_next = (adaptive_btc_batch as f64) * ratio;
                            adaptive_btc_batch =
                                ((raw_next as u32) / 32 * 32).clamp(1_048_576, 33_554_432);
                        }
                        tot_arc.fetch_add(res.hashes_completed, Ordering::Relaxed);
                        gpu_arc.fetch_add(res.hashes_completed, Ordering::Relaxed);
                        nonce_arc.store(nonce as u64, Ordering::Relaxed);
                        if res.target_found {
                            let nonce_be_hex = format!("{:08x}", res.winning_nonce);
                            let _ = tx.send((
                                aj.job.job_id.clone(),
                                en2_trim,
                                aj.job.ntime_hex.clone(),
                                nonce_be_hex,
                                aj.diff,
                                aj.epoch,
                            ));
                            let (next_n, wrapped) = nonce.overflowing_add(
                                res.hashes_completed.min(u32::MAX as u64).max(1) as u32,
                            );
                            nonce = next_n;
                            if wrapped {
                                en2_val = en2_arc.fetch_add(1, Ordering::Relaxed);
                                let new_en2 =
                                    format!("{:0width$x}", en2_val, width = aj.en2_size * 2);
                                if let Ok(h) = assemble_block_header(
                                    &aj.job,
                                    &aj.en1,
                                    &new_en2[new_en2.len() - aj.en2_size * 2..],
                                ) {
                                    header = h;
                                }
                            }
                            continue;
                        }
                    } else {
                        thread::sleep(Duration::from_millis(50));
                    }
                    let (next_n, wrapped) = nonce.overflowing_add(launch_batch);
                    nonce = next_n;
                    if wrapped {
                        en2_val = en2_arc.fetch_add(1, Ordering::Relaxed);
                        let new_en2 = format!("{:0width$x}", en2_val, width = aj.en2_size * 2);
                        if let Ok(h) = assemble_block_header(
                            &aj.job,
                            &aj.en1,
                            &new_en2[new_en2.len() - aj.en2_size * 2..],
                        ) {
                            header = h;
                        }
                    }
                }
            }));
        }

        if cfg.use_cpu {
            let thr_count = cfg.cpu_threads.max(1);
            let aff_off = cfg.cpu_affinity_offset;
            for tid in 0..thr_count {
                let job_arc = Arc::clone(&shared_job);
                let epoch_arc = Arc::clone(&job_epoch);
                let en2_arc = Arc::clone(&en2_counter);
                let w_stop = Arc::clone(&workers_stop);
                let g_stop = Arc::clone(&cfg.stop_flag);
                let tot_arc = Arc::clone(&total_hashes);
                let cpu_arc = Arc::clone(&cpu_hashes);
                let nonce_arc = Arc::clone(&current_nonce_hint);
                let tx = share_tx.clone();
                let st_arc = Arc::clone(&cfg.state);
                let algo = cfg.algo;
                worker_handles.push(thread::spawn(move || {
                    unsafe {
                        ffi::omnihash_pin_current_thread((tid + aff_off) as u32);
                    }
                    let mut panics = 0u32;
                    while !w_stop.load(Ordering::Relaxed)
                        && !g_stop.load(Ordering::Acquire)
                        && panics < 3
                    {
                        let r_pan = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let mut local_epoch = 0u64;
                            let mut cached_job: Option<ActiveStratumJob> = None;
                            let mut nonce = (tid as u32).wrapping_mul(0x1000_0000);
                            let mut en2_val = en2_arc.fetch_add(1, Ordering::Relaxed);
                            let mut header = [0u8; 80];

                            while !w_stop.load(Ordering::Relaxed) && !g_stop.load(Ordering::Acquire)
                            {
                                let ep = epoch_arc.load(Ordering::Acquire);
                                if ep == 0 {
                                    thread::sleep(Duration::from_millis(25));
                                    continue;
                                }
                                if ep != local_epoch || cached_job.is_none() {
                                    if let Ok(g) = job_arc.lock() {
                                        if let Some(ref aj) = *g {
                                            cached_job = Some(aj.clone());
                                            local_epoch = aj.epoch;
                                            nonce = (tid as u32).wrapping_mul(0x1000_0000);
                                            en2_val = en2_arc.fetch_add(1, Ordering::Relaxed);
                                            let en2_hex = format!(
                                                "{:0width$x}",
                                                en2_val,
                                                width = aj.en2_size * 2
                                            );
                                            let en2_trim =
                                                &en2_hex[en2_hex.len() - aj.en2_size * 2..];
                                            if let Ok(h) =
                                                assemble_block_header(&aj.job, &aj.en1, en2_trim)
                                            {
                                                header = h;
                                            }
                                        }
                                    }
                                }
                                let Some(ref aj) = cached_job else {
                                    thread::sleep(Duration::from_millis(25));
                                    continue;
                                };
                                let en2_hex =
                                    format!("{:0width$x}", en2_val, width = aj.en2_size * 2);
                                let en2_trim =
                                    en2_hex[en2_hex.len() - aj.en2_size * 2..].to_string();
                                let mut res = ffi::OmniHashResult::default();
                                match algo {
                                    StratumAlgorithm::BitcoinSha256d => {
                                        let target_be = ffi::difficulty_to_target_be(aj.diff);
                                        let mut work = ffi::build_work_from_header80(
                                            OMNI_ALGO_SHA256D,
                                            OMNI_CPU_AUTO,
                                            &header,
                                            nonce,
                                            2_000_000,
                                            target_be,
                                        );
                                        work.flags =
                                            OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH;
                                        unsafe {
                                            ffi::omnihash_execute_cpu_batch(&work, &mut res);
                                        }
                                    }
                                    StratumAlgorithm::LitecoinScrypt => {
                                        let target_be =
                                            ffi::scrypt_difficulty_to_target_be(aj.diff);
                                        unsafe {
                                            ffi::omnihash_execute_cpu_scrypt_batch(
                                                header.as_ptr(),
                                                nonce,
                                                1_024,
                                                target_be.as_ptr(),
                                                OMNI_WORK_FAST_BENCH | OMNI_WORK_SKIP_LAST_HASH,
                                                &mut res,
                                            );
                                        }
                                    }
                                }
                                if res.ok {
                                    tot_arc.fetch_add(res.hashes_completed, Ordering::Relaxed);
                                    cpu_arc.fetch_add(res.hashes_completed, Ordering::Relaxed);
                                    if tid == 0 {
                                        nonce_arc.store(nonce as u64, Ordering::Relaxed);
                                    }
                                    if res.target_found {
                                        let nonce_be_hex = format!("{:08x}", res.winning_nonce);
                                        let _ = tx.send((
                                            aj.job.job_id.clone(),
                                            en2_trim,
                                            aj.job.ntime_hex.clone(),
                                            nonce_be_hex,
                                            aj.diff,
                                            aj.epoch,
                                        ));
                                    }
                                }
                                let step = match algo {
                                    StratumAlgorithm::BitcoinSha256d => 2_000_000u32,
                                    StratumAlgorithm::LitecoinScrypt => 1_024u32,
                                };
                                let (next_n, wrapped) = nonce.overflowing_add(step);
                                nonce = next_n;
                                if wrapped {
                                    en2_val = en2_arc.fetch_add(1, Ordering::Relaxed);
                                    let new_en2 =
                                        format!("{:0width$x}", en2_val, width = aj.en2_size * 2);
                                    if let Ok(h) = assemble_block_header(
                                        &aj.job,
                                        &aj.en1,
                                        &new_en2[new_en2.len() - aj.en2_size * 2..],
                                    ) {
                                        header = h;
                                    }
                                }
                            }
                        }));
                        if r_pan.is_err() {
                            panics += 1;
                            push_stratum_event(
                                &st_arc,
                                "WARN",
                                format!(
                                    "{} CPU worker {} recovered after panic ({}/3)",
                                    algo.name(),
                                    tid,
                                    panics
                                ),
                            );
                            thread::sleep(Duration::from_millis(100));
                        }
                    }
                }));
            }
        }
        drop(share_tx);

        let mut reconnect_needed = false;
        let mut last_ui_sync = Instant::now();
        let mut last_mining_log = Instant::now();
        let mut job_received_at = Instant::now();
        let mut authorized_logged = false;

        while !cfg.stop_flag.load(Ordering::Acquire) {
            if cfg.max_duration_secs > 0
                && session_start.elapsed().as_secs() >= cfg.max_duration_secs
            {
                break;
            }

            for _ in 0..8 {
                match stream.try_read_line() {
                    Ok(Some(trimmed)) if !trimmed.is_empty() => {
                        if let Some((en1, en2_sz)) = parse_subscribe_response(&trimmed) {
                            extranonce1 = en1;
                            extranonce2_size = en2_sz.clamp(2, 8);
                            if let Ok(mut g) = cfg.state.lock() {
                                g.extranonce1 = extranonce1.clone();
                            }
                            push_stratum_event(
                                &cfg.state,
                                "INFO",
                                format!(
                                    "{} Stratum subscribed ({}:{}, en2={}B)",
                                    cfg.algo.name(),
                                    cfg.host,
                                    cfg.port,
                                    extranonce2_size
                                ),
                            );
                        } else if let Some(id) = extract_json_id(&trimmed) {
                            if id == 2 {
                                let authorized = trimmed.contains("\"result\":true")
                                    || trimmed.contains("\"result\": true");
                                let rtt = conn_t0.elapsed().as_millis() as u64;
                                if authorized {
                                    if let Ok(mut g) = cfg.state.lock() {
                                        g.connected = true;
                                        g.status = "RUNNING".to_string();
                                        g.latency_ms = Some(rtt);
                                        g.reconnects = stats.reconnects;
                                    }
                                    if !authorized_logged {
                                        authorized_logged = true;
                                        push_stratum_event(
                                            &cfg.state,
                                            "INFO",
                                            format!(
                            "{}{} pool connection established & authorized ({} ms) | Workers: {}",
                            if cfg.is_simulated { "[SIM_LOCAL] " } else { "" },
                            cfg.algo.name(),
                            rtt,
                            backend_tag
                        ),
                                        );
                                    }
                                } else {
                                    push_stratum_event(
                                        &cfg.state,
                                        "WARN",
                                        format!(
                                            "{} pool rejected worker authorization",
                                            cfg.algo.name()
                                        ),
                                    );
                                    workers_stop.store(true, Ordering::Release);
                                    for h in worker_handles {
                                        let _ = h.join();
                                    }
                                    return Err(format!(
                                        "{} pool rejected worker authorization",
                                        cfg.algo.name()
                                    ));
                                }
                            } else if let Some((tag, share_diff)) = pending_submits.remove(&id) {
                                if trimmed.contains("\"result\":true")
                                    || trimmed.contains("\"result\": true")
                                {
                                    stats.shares_accepted += 1;
                                    let est_blk = if cfg.network_diff_hint > 0.0 {
                                        (share_diff / cfg.network_diff_hint) * cfg.block_reward_hint
                                    } else {
                                        0.0
                                    };
                                    if let Ok(mut g) = cfg.state.lock() {
                                        g.shares_accepted = stats.shares_accepted as u64;
                                        g.last_accepted_unix = Some(unix_secs_now());
                                        g.estimated_coin_reward += est_blk;
                                    }
                                    push_stratum_event(
                                        &cfg.state,
                                        "ACCEPT",
                                        format!(
                                            "{} pool accepted share #{} ({})",
                                            cfg.algo.name(),
                                            stats.shares_accepted,
                                            tag
                                        ),
                                    );
                                } else {
                                    let is_stale = trimmed.to_ascii_lowercase().contains("stale")
                                        || trimmed.contains("[21,");
                                    if is_stale {
                                        if let Ok(mut g) = cfg.state.lock() {
                                            g.shares_stale += 1;
                                        }
                                        push_stratum_event(
                                            &cfg.state,
                                            "STALE",
                                            format!(
                                                "{} pool marked share stale ({})",
                                                cfg.algo.name(),
                                                tag
                                            ),
                                        );
                                    } else {
                                        stats.shares_rejected += 1;
                                        if let Ok(mut g) = cfg.state.lock() {
                                            g.shares_rejected = stats.shares_rejected as u64;
                                        }
                                        push_stratum_event(
                                            &cfg.state,
                                            "REJECT",
                                            format!(
                                                "{} pool rejected share ({}): {}",
                                                cfg.algo.name(),
                                                tag,
                                                trimmed
                                            ),
                                        );
                                    }
                                }
                            }
                        } else if let Some(d) = parse_set_difficulty(&trimmed) {
                            current_diff = d.max(1e-9);
                            stats.last_difficulty = current_diff;
                            if let Ok(mut g) = cfg.state.lock() {
                                g.pool_difficulty = current_diff;
                            }
                            if let Ok(mut g) = shared_job.lock() {
                                if let Some(ref mut aj) = *g {
                                    aj.diff = current_diff;
                                }
                            }
                        } else if let Some((en1, en2_sz)) = parse_set_extranonce(&trimmed) {
                            extranonce1 = en1;
                            extranonce2_size = en2_sz.clamp(2, 8);
                            stats.extranonce_updates += 1;
                            if let Ok(mut g) = cfg.state.lock() {
                                g.extranonce1 = extranonce1.clone();
                            }
                        } else if trimmed.contains("\"client.reconnect\"") {
                            push_stratum_event(
                                &cfg.state,
                                "INFO",
                                format!("{} pool requested client.reconnect", cfg.algo.name()),
                            );
                            stats.reconnects += 1;
                            reconnect_needed = true;
                            break;
                        } else if let Some(job) = parse_notify_line(&trimmed) {
                            job_received_at = Instant::now();
                            stats.jobs_received += 1;
                            let new_ep = if job.clean_jobs {
                                job_epoch.fetch_add(1, Ordering::AcqRel) + 1
                            } else {
                                let cur = job_epoch.load(Ordering::Acquire);
                                if cur == 0 {
                                    job_epoch.store(1, Ordering::Release);
                                    1
                                } else {
                                    cur
                                }
                            };
                            if let Ok(mut g) = shared_job.lock() {
                                *g = Some(ActiveStratumJob {
                                    job: job.clone(),
                                    en1: extranonce1.clone(),
                                    en2_size: extranonce2_size,
                                    diff: current_diff,
                                    epoch: new_ep,
                                });
                            }
                            if let Ok(mut g) = cfg.state.lock() {
                                g.current_job_id = job.job_id.clone();
                                g.job_received_unix = unix_secs_now();
                                g.pool_difficulty = current_diff;
                            }
                            push_stratum_event(
                                &cfg.state,
                                "INFO",
                                format!(
                                    "{} mining job received: {} (diff={:.4}, clean={})",
                                    cfg.algo.name(),
                                    job.job_id,
                                    current_diff,
                                    job.clean_jobs
                                ),
                            );
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(e) => {
                        push_stratum_event(
                            &cfg.state,
                            "WARN",
                            format!("{} pool disconnected: {}", cfg.algo.name(), e),
                        );
                        stats.reconnects += 1;
                        reconnect_needed = true;
                        if let Ok(mut g) = cfg.state.lock() {
                            g.connected = false;
                            g.status = "RECONNECTING".to_string();
                            g.reconnects = stats.reconnects;
                        }
                        break;
                    }
                }
            }
            if reconnect_needed {
                break;
            }

            while let Ok((job_id, en2, ntime, nonce_hex, share_diff, ep)) = share_rx.try_recv() {
                if let Ok(mut g) = cfg.state.lock() {
                    g.shares_found += 1;
                }
                if seen_shares.len() > 4096 {
                    seen_shares.clear();
                }
                if !seen_shares.insert((
                    job_id.clone(),
                    en2.clone(),
                    ntime.clone(),
                    nonce_hex.clone(),
                )) {
                    if let Ok(mut g) = cfg.state.lock() {
                        g.shares_stale += 1;
                    }
                    push_stratum_event(
                        &cfg.state,
                        "STALE",
                        format!(
                            "{} duplicate share suppressed (job={}, nonce=0x{})",
                            cfg.algo.name(),
                            job_id,
                            nonce_hex
                        ),
                    );
                    continue;
                }
                if max_job_age > 0 && job_received_at.elapsed().as_secs() > max_job_age {
                    if let Ok(mut g) = cfg.state.lock() {
                        g.shares_stale += 1;
                    }
                    push_stratum_event(
                        &cfg.state,
                        "STALE",
                        format!(
                            "{} expired job {} (> {}s); candidate skipped locally",
                            cfg.algo.name(),
                            job_id,
                            max_job_age
                        ),
                    );
                    continue;
                }
                push_stratum_event(
                    &cfg.state,
                    "SHARE",
                    format!(
                        "{} candidate share found (job={}, nonce=0x{})",
                        cfg.algo.name(),
                        job_id,
                        nonce_hex
                    ),
                );
                let cur_ep = job_epoch.load(Ordering::Acquire);
                if ep + 1 < cur_ep {
                    if let Ok(mut g) = cfg.state.lock() {
                        g.shares_stale += 1;
                    }
                    push_stratum_event(
                        &cfg.state,
                        "STALE",
                        format!(
                            "{} candidate skipped locally (superseded by clean job)",
                            cfg.algo.name()
                        ),
                    );
                    continue;
                }
                let sid = next_submit_id;
                next_submit_id += 1;
                let sub = format_submit_json(sid, &cfg.user, &job_id, &en2, &ntime, &nonce_hex);
                pending_submits.insert(sid, (format!("nonce 0x{}", nonce_hex), share_diff));
                stats.shares_submitted += 1;
                if let Err(e) = stream.write_line(&sub) {
                    push_stratum_event(
                        &cfg.state,
                        "WARN",
                        format!("{} share submit failed: {}", cfg.algo.name(), e),
                    );
                    stats.reconnects += 1;
                    reconnect_needed = true;
                    break;
                }
                if let Ok(mut g) = cfg.state.lock() {
                    g.shares_submitted = stats.shares_submitted as u64;
                }
                push_stratum_event(
                    &cfg.state,
                    "SUBMIT",
                    format!(
                        "{} share submitted to {} (id={})",
                        cfg.algo.name(),
                        cfg.host,
                        sid
                    ),
                );
            }
            if reconnect_needed {
                break;
            }

            if last_ui_sync.elapsed() >= Duration::from_millis(250) {
                let th = total_hashes.load(Ordering::Relaxed);
                let ch = cpu_hashes.load(Ordering::Relaxed);
                let gh = gpu_hashes.load(Ordering::Relaxed);
                let now_ms = session_start.elapsed().as_millis() as u64;
                rolling_total.push((now_ms, th, ch, gh));
                while rolling_total.len() > 2 && now_ms.saturating_sub(rolling_total[0].0) > 5000 {
                    rolling_total.remove(0);
                }
                let (tot_r, cpu_r, gpu_r) = if rolling_total.len() >= 2 {
                    let (t0, h0, c0, g0) = rolling_total[0];
                    let dt_s = (now_ms.saturating_sub(t0) as f64) / 1000.0;
                    if dt_s >= 0.25 {
                        (
                            (th.saturating_sub(h0) as f64) / dt_s,
                            (ch.saturating_sub(c0) as f64) / dt_s,
                            (gh.saturating_sub(g0) as f64) / dt_s,
                        )
                    } else {
                        let s = session_start.elapsed().as_secs_f64().max(1e-6);
                        (
                            (th.saturating_sub(prior_total) as f64) / s,
                            (ch.saturating_sub(prior_cpu) as f64) / s,
                            (gh.saturating_sub(prior_gpu) as f64) / s,
                        )
                    }
                } else {
                    (0.0, 0.0, 0.0)
                };
                let n_cur = current_nonce_hint.load(Ordering::Relaxed) as u32;
                let span = if cfg.algo == StratumAlgorithm::BitcoinSha256d {
                    16_777_216u32
                } else {
                    8_192u32
                };
                if let Ok(mut g) = cfg.state.lock() {
                    g.hashes_computed = th;
                    g.cpu_hashes_computed = ch;
                    g.gpu_hashes_computed = gh;
                    g.avg_hashrate_hs = (th.saturating_sub(prior_total) as f64)
                        / session_start.elapsed().as_secs_f64().max(1e-6);
                    g.live_hashrate_hs = tot_r;
                    g.cpu_live_hashrate_hs = cpu_r;
                    g.gpu_live_hashrate_hs = gpu_r;
                    if tot_r > g.peak_hashrate_hs {
                        g.peak_hashrate_hs = tot_r;
                    }
                    g.nonce_range = format!("0x{:08x}..0x{:08x}", n_cur, n_cur.wrapping_add(span));
                }

                // Thermal guard on GPU when active
                if cfg.use_gpu && cfg.max_gpu_temp_c > 0.0 {
                    let mut snap = ffi::OmniHashTelemetrySnapshot::default();
                    unsafe {
                        ffi::omnihash_get_telemetry(&mut snap);
                    }
                    if snap.gpu_telemetry_live && snap.gpu_temp_c >= cfg.max_gpu_temp_c {
                        push_stratum_event(
                            &cfg.state,
                            "WARN",
                            format!(
                                "Thermal guardrail reached: GPU {:.1} C >= {:.1} C — stopping worker",
                                snap.gpu_temp_c, cfg.max_gpu_temp_c
                            ),
                        );
                        cfg.stop_flag.store(true, Ordering::Release);
                    }
                }

                if last_mining_log.elapsed() >= Duration::from_secs(6) && tot_r > 0.0 {
                    let unit_str = if tot_r >= 1e6 {
                        format!("{:.2} MH/s", tot_r / 1e6)
                    } else if tot_r >= 1e3 {
                        format!("{:.2} kH/s", tot_r / 1e3)
                    } else {
                        format!("{:.2} H/s", tot_r)
                    };
                    push_stratum_event(
                        &cfg.state,
                        "MINING",
                        format!(
                            "{} local live rate: {} (hashes={})",
                            cfg.algo.name(),
                            unit_str,
                            th
                        ),
                    );
                    last_mining_log = Instant::now();
                }
                last_ui_sync = Instant::now();
            }

            thread::sleep(Duration::from_millis(20));
        }

        workers_stop.store(true, Ordering::Release);
        for h in worker_handles {
            let _ = h.join();
        }
        if !reconnect_needed || cfg.stop_flag.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }

    if let Ok(mut g) = cfg.state.lock() {
        g.connected = false;
        g.status = "STOPPED".to_string();
        let th = total_hashes.load(Ordering::Relaxed);
        g.hashes_computed = th;
        g.cpu_hashes_computed = cpu_hashes.load(Ordering::Relaxed);
        g.gpu_hashes_computed = gpu_hashes.load(Ordering::Relaxed);
        let elapsed_s = session_start.elapsed().as_secs_f64();
        if th > 0 && elapsed_s > 0.05 && g.live_hashrate_hs == 0.0 {
            g.live_hashrate_hs = (th as f64) / elapsed_s;
        }
    }
    push_stratum_event(
        &cfg.state,
        "STOP",
        format!("{} worker shut down cleanly", cfg.algo.name()),
    );
    Ok(stats)
}

/// Spawns an isolated continuous localhost Stratum V1 simulator for `run-all --dry-run`.
/// Validates every submitted SHA-256d/Scrypt candidate header before sending `result: true`.
pub fn spawn_continuous_stratum_sim_server(
    algo: StratumAlgorithm,
    difficulty: f64,
    stop_flag: Arc<AtomicBool>,
) -> Result<(u16, thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let _ = listener.set_nonblocking(true);

    let handle = thread::spawn(move || {
        let base_job = StratumJob {
            job_id: if algo == StratumAlgorithm::BitcoinSha256d {
                "dry_btc_job_1".to_string()
            } else {
                "dry_ltc_job_1".to_string()
            },
            prevhash_hex: "00".repeat(32),
            coinb1_hex: "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0403010000".to_string(),
            coinb2_hex: "ffffffff0100f2052a010000001976a914000000000000000000000000000000000000000088ac00000000".to_string(),
            merkle_branches: vec![],
            version_hex: "20000000".to_string(),
            nbits_hex: "1d00ffff".to_string(),
            ntime_hex: "66000000".to_string(),
            clean_jobs: true,
        };

        while !stop_flag.load(Ordering::Relaxed) {
            let (mut client, _) = match listener.accept() {
                Ok(c) => c,
                Err(_) => {
                    thread::sleep(Duration::from_millis(30));
                    continue;
                }
            };
            let stop_c = Arc::clone(&stop_flag);
            let job = base_job.clone();
            thread::spawn(move || {
                let _ = client.set_nonblocking(false);
                let _ = client.set_read_timeout(Some(Duration::from_millis(250)));
                let mut reader = BufReader::new(match client.try_clone() {
                    Ok(c) => c,
                    Err(_) => return,
                });
                let mut line = String::new();
                let en1 = "cafe1234";

                while !stop_c.load(Ordering::Relaxed) {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            let t = line.trim();
                            let id = extract_json_id(t).unwrap_or(0);
                            if t.contains("\"mining.subscribe\"") {
                                let r = format!(
                                    "{{\"id\":{},\"result\":[[[\"mining.set_difficulty\",\"s1\"],[\"mining.notify\",\"s2\"]],\"{}\",4],\"error\":null}}\n",
                                    id, en1
                                );
                                let _ = client.write_all(r.as_bytes());
                            } else if t.contains("\"mining.authorize\"") {
                                let r =
                                    format!("{{\"id\":{},\"result\":true,\"error\":null}}\n", id);
                                let _ = client.write_all(r.as_bytes());
                                let dm = format!(
                                    "{{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[{}]}}\n",
                                    difficulty
                                );
                                let _ = client.write_all(dm.as_bytes());
                                let nm = format!(
                                    "{{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"{}\",\"{}\",\"{}\",\"{}\",[],\"{}\",\"{}\",\"{}\",true]}}\n",
                                    job.job_id,
                                    job.prevhash_hex,
                                    job.coinb1_hex,
                                    job.coinb2_hex,
                                    job.version_hex,
                                    job.nbits_hex,
                                    job.ntime_hex
                                );
                                let _ = client.write_all(nm.as_bytes());
                            } else if t.contains("\"mining.submit\"") {
                                let strs = extract_json_strings(t);
                                let mut valid = false;
                                if strs.len() >= 8 {
                                    let en2 = &strs[strs.len() - 3];
                                    let nonce_hex = &strs[strs.len() - 1];
                                    if let (Ok(mut hdr), Ok(nb)) = (
                                        assemble_block_header(&job, en1, en2),
                                        ffi::hex_decode(nonce_hex),
                                    ) {
                                        if nb.len() == 4 {
                                            let nonce_be =
                                                u32::from_be_bytes([nb[0], nb[1], nb[2], nb[3]]);
                                            hdr[76..80].copy_from_slice(&nonce_be.to_le_bytes());
                                            let mut digest = [0u8; 32];
                                            let tgt = match algo {
                                                StratumAlgorithm::BitcoinSha256d => {
                                                    digest = sha256d_bytes(&hdr);
                                                    ffi::difficulty_to_target_be(difficulty)
                                                }
                                                StratumAlgorithm::LitecoinScrypt => {
                                                    unsafe {
                                                        ffi::omnihash_scrypt_ltc_header(
                                                            hdr.as_ptr(),
                                                            digest.as_mut_ptr(),
                                                        );
                                                    }
                                                    ffi::scrypt_difficulty_to_target_be(difficulty)
                                                }
                                            };
                                            let mut ok_tgt = true;
                                            for w in 0..8 {
                                                let hw = u32::from_be_bytes([
                                                    digest[31 - w * 4],
                                                    digest[30 - w * 4],
                                                    digest[29 - w * 4],
                                                    digest[28 - w * 4],
                                                ]);
                                                if hw < tgt[w] {
                                                    ok_tgt = true;
                                                    break;
                                                }
                                                if hw > tgt[w] {
                                                    ok_tgt = false;
                                                    break;
                                                }
                                            }
                                            valid = ok_tgt;
                                        }
                                    }
                                }
                                let r = if valid {
                                    format!("{{\"id\":{},\"result\":true,\"error\":null}}\n", id)
                                } else {
                                    format!(
                                        "{{\"id\":{},\"result\":false,\"error\":[23,\"Low difficulty share\",null]}}\n",
                                        id
                                    )
                                };
                                let _ = client.write_all(r.as_bytes());
                            }
                        }
                        Err(ref e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut => {}
                        Err(_) => break,
                    }
                }
            });
        }
    });

    Ok((port, handle))
}
