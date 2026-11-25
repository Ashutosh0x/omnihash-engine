use crate::config;
use crate::ffi::{self, OmniHashWorkPayload, OMNI_ALGO_SHA256D, OMNI_CPU_AUTO};
use std::collections::HashMap;
use std::ffi::CString;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::raw::c_void;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::Duration;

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

enum StratumStream {
    Plain(BufReader<TcpStream>, TcpStream),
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
            let reader_sock = sock.try_clone().map_err(|e| e.to_string())?;
            Ok(StratumStream::Plain(BufReader::new(reader_sock), sock))
        }
    }

    fn write_line(&mut self, msg: &str) -> Result<(), String> {
        match self {
            StratumStream::Plain(_, sock) => {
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
        match self {
            StratumStream::Plain(reader, _) => {
                let mut line = String::new();
                let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
                if n == 0 {
                    Ok(None)
                } else {
                    Ok(Some(line.trim().to_string()))
                }
            }
            StratumStream::Tls(handle, buf) => {
                let mut tmp = [0u8; 4096];
                loop {
                    if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                        let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
                        return Ok(Some(
                            String::from_utf8_lossy(&line_bytes).trim().to_string(),
                        ));
                    }
                    let n = unsafe {
                        ffi::omnihash_tls_recv(*handle, tmp.as_mut_ptr(), tmp.len() as u32)
                    };
                    if n == 0 {
                        return Ok(None);
                    }
                    if n < 0 {
                        return Err("TLS read failed or timed out".to_string());
                    }
                    buf.extend_from_slice(&tmp[..n as usize]);
                }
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
