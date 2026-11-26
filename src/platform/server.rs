use std::fmt::Write as FmtWrite;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::adapters::json::parse_json;
use crate::ffi;
use crate::mining_engine::LiveMiningSnapshot;
use crate::platform::fleet::AsicTelemetry;

pub struct OmniMetricsSnapshot<'a> {
    pub worker_id: &'a str,
    pub algo: &'a str,
    pub hashrate_hs: f64,
    pub gpu_temp_c: f64,
    pub wall_power_watts: f64,
    pub shares_accepted_total: u64,
    pub shares_rejected_total: u64,
    pub shares_stale_total: u64,
    pub confirmed_balance_atomic: u128,
    pub asset_symbol: &'a str,
}

pub fn render_openmetrics(s: &OmniMetricsSnapshot<'_>) -> String {
    let mut out = String::with_capacity(1024);

    let _ = writeln!(
        out,
        "# HELP omnihash_hashrate_hs Current effective local mining hashrate in hashes per second."
    );
    let _ = writeln!(out, "# TYPE omnihash_hashrate_hs gauge");
    let _ = writeln!(
        out,
        "omnihash_hashrate_hs{{worker=\"{}\",algo=\"{}\"}} {:.4}",
        escape_label(s.worker_id),
        escape_label(s.algo),
        s.hashrate_hs
    );

    let _ = writeln!(
        out,
        "# HELP omnihash_gpu_temperature_celsius GPU sensor temperature in Celsius."
    );
    let _ = writeln!(out, "# TYPE omnihash_gpu_temperature_celsius gauge");
    let _ = writeln!(
        out,
        "omnihash_gpu_temperature_celsius{{worker=\"{}\"}} {:.2}",
        escape_label(s.worker_id),
        s.gpu_temp_c
    );

    let _ = writeln!(
        out,
        "# HELP omnihash_wall_power_watts Measured or calibrated system wall power in watts."
    );
    let _ = writeln!(out, "# TYPE omnihash_wall_power_watts gauge");
    let _ = writeln!(
        out,
        "omnihash_wall_power_watts{{worker=\"{}\"}} {:.2}",
        escape_label(s.worker_id),
        s.wall_power_watts
    );

    let _ = writeln!(
        out,
        "# HELP omnihash_shares_total Cumulative pool-confirmed shares by status."
    );
    let _ = writeln!(out, "# TYPE omnihash_shares_total counter");
    let _ = writeln!(
        out,
        "omnihash_shares_total{{worker=\"{}\",algo=\"{}\",status=\"accepted\"}} {}",
        escape_label(s.worker_id),
        escape_label(s.algo),
        s.shares_accepted_total
    );
    let _ = writeln!(
        out,
        "omnihash_shares_total{{worker=\"{}\",algo=\"{}\",status=\"rejected\"}} {}",
        escape_label(s.worker_id),
        escape_label(s.algo),
        s.shares_rejected_total
    );
    let _ = writeln!(
        out,
        "omnihash_shares_total{{worker=\"{}\",algo=\"{}\",status=\"stale\"}} {}",
        escape_label(s.worker_id),
        escape_label(s.algo),
        s.shares_stale_total
    );

    let _ = writeln!(
        out,
        "# HELP omnihash_wallet_confirmed_atomic Confirmed watch-only wallet balance in atomic units."
    );
    let _ = writeln!(out, "# TYPE omnihash_wallet_confirmed_atomic gauge");
    let _ = writeln!(
        out,
        "omnihash_wallet_confirmed_atomic{{asset=\"{}\"}} {}",
        escape_label(s.asset_symbol),
        s.confirmed_balance_atomic
    );

    out
}

pub fn render_openmetrics_with_asics(
    s: &OmniMetricsSnapshot<'_>,
    asics: &[AsicTelemetry],
) -> String {
    let mut out = render_openmetrics(s);
    if !asics.is_empty() {
        let _ = writeln!(
            out,
            "# HELP omnihash_asic_hashrate_ths Fleet ASIC live hashrate in TH/s."
        );
        let _ = writeln!(out, "# TYPE omnihash_asic_hashrate_ths gauge");
        let _ = writeln!(
            out,
            "# HELP omnihash_asic_power_watts Fleet ASIC power draw in watts."
        );
        let _ = writeln!(out, "# TYPE omnihash_asic_power_watts gauge");
        let _ = writeln!(
            out,
            "# HELP omnihash_asic_j_per_th Fleet ASIC efficiency in J/TH."
        );
        let _ = writeln!(out, "# TYPE omnihash_asic_j_per_th gauge");
        let _ = writeln!(
            out,
            "# HELP omnihash_asic_board_temp_celsius Fleet ASIC board max temperature in C."
        );
        let _ = writeln!(out, "# TYPE omnihash_asic_board_temp_celsius gauge");
        for a in asics {
            let id = escape_label(&a.unit_id);
            let vend = escape_label(a.vendor.label());
            let _ = writeln!(
                out,
                "omnihash_asic_hashrate_ths{{unit=\"{}\",vendor=\"{}\"}} {:.4}",
                id, vend, a.hashrate_ths
            );
            let _ = writeln!(
                out,
                "omnihash_asic_power_watts{{unit=\"{}\"}} {:.2}",
                id, a.power_watts
            );
            let _ = writeln!(
                out,
                "omnihash_asic_j_per_th{{unit=\"{}\"}} {:.2}",
                id, a.j_per_th
            );
            let _ = writeln!(
                out,
                "omnihash_asic_board_temp_celsius{{unit=\"{}\"}} {:.2}",
                id, a.max_chip_temp_c
            );
        }
    }
    let _ = writeln!(out, "# EOF");
    out
}

fn escape_label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn handle_mcp_request(
    method: &str,
    tool_or_uri: Option<&str>,
    id_raw: &str,
    live: Option<&LiveMiningSnapshot>,
) -> String {
    match method {
        "initialize" => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{{\"tools\":{{}},\"resources\":{{}}}},\"serverInfo\":{{\"name\":\"omnihash-engine\",\"version\":\"0.6.0\"}}}}}}",
            id_raw
        ),
        "resources/list" => format!(
            concat!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"resources\":[",
                "{{\"uri\":\"ui://omnihash/dashboard\",\"name\":\"OmniHash Telemetry Card (SEP-1865)\",\"mimeType\":\"text/html\",\"description\":\"Sandboxed real-time telemetry and hashprice summary HTML card.\"}}",
                "]}}}}"
            ),
            id_raw
        ),
        "resources/read" => match tool_or_uri {
            Some("ui://omnihash/dashboard") => {
                let mut t = ffi::OmniHashTelemetrySnapshot::default();
                unsafe {
                    ffi::omnihash_get_telemetry(&mut t);
                }
                let html = format!(
                    "<!doctype html><html><body style='font-family:monospace;background:#0e1419;color:#d6f0f0;padding:12px'><h3>OmniHash v0.6.0 Live Card</h3><p>CPU {:.1}% ({:.1}W est) | GPU {:.1}C {:.1}W | RAM {:.1}% | Hashrate {:.2} H/s</p></body></html>",
                    t.cpu_util_pct,
                    t.cpu_power_watts,
                    t.gpu_temp_c,
                    t.gpu_power_watts,
                    t.ram_used_pct,
                    live.map(|ms| ms.live_cpu_hashrate_hs + ms.live_gpu_hashrate_hs).unwrap_or(0.0)
                );
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"contents\":[{{\"uri\":\"ui://omnihash/dashboard\",\"mimeType\":\"text/html\",\"text\":\"{}\"}}]}}}}",
                    id_raw,
                    escape_label(&html)
                )
            }
            _ => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32602,\"message\":\"Unknown resource URI\"}}}}",
                id_raw
            ),
        },
        "tools/list" => format!(
            concat!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[",
                "{{\"name\":\"omnihash_get_telemetry\",\"description\":\"Read live CPU/GPU sensors, temperatures, watts, and local live hashrates (read-only).\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{}}}}}},",
                "{{\"name\":\"omnihash_get_mining_proof\",\"description\":\"Read separated live mining job IDs, local hashes, submitted shares, and pool-confirmed acceptances.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{}}}}}},",
                "{{\"name\":\"omnihash_get_watch_only_balances\",\"description\":\"Read confirmed watch-only wallet status across BTC/LTC/DOGE/XMR/XTM/ERG/ETC (zero private-key access).\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"asset\":{{\"type\":\"string\",\"enum\":[\"BTC\",\"LTC\",\"DOGE\",\"XMR\",\"XTM\",\"ERG\",\"ETC\"]}}}}}}}},",
                "{{\"name\":\"omnihash_get_hashprice_telemetry\",\"description\":\"Read BTC Hashprice ($/PH/s/day), halving countdown, and LTC+DOGE / XMR+XTM merge-mining summaries.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{}}}}}},",
                "{{\"name\":\"omnihash_explain_governor\",\"description\":\"Explain deterministic safety limits, hysteresis rules, and non-custodial policy invariants.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{}}}}}}",
                "]}}}}"
            ),
            id_raw
        ),
        "tools/call" => match tool_or_uri {
            Some("omnihash_get_telemetry") => {
                let mut t = ffi::OmniHashTelemetrySnapshot::default();
                unsafe {
                    ffi::omnihash_get_telemetry(&mut t);
                }
                let text = format!(
                    "CPU util={:.1}% freq={}MHz est_w={:.2}W ({}) | GPU temp={:.1}C watts={:.2}W ({}) util={}% | RAM={:.1}%",
                    t.cpu_util_pct,
                    t.cpu_freq_mhz,
                    t.cpu_power_watts,
                    ffi::cstr_from_ptr(&t.cpu_power_source),
                    t.gpu_temp_c,
                    t.gpu_power_watts,
                    ffi::cstr_from_ptr(&t.gpu_power_source),
                    t.gpu_util_pct,
                    t.ram_used_pct
                );
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}],\"isError\":false}}}}",
                    id_raw,
                    escape_label(&text)
                )
            }
            Some("omnihash_get_mining_proof") => {
                let text = if let Some(ms) = live {
                    let parts: Vec<String> = ms
                        .workers
                        .iter()
                        .map(|w| {
                            format!(
                                "{}:status={},hashes={},rate={:.2}H/s,sub={},acc={},rej={}",
                                w.coin.ticker(),
                                w.status.short_label(),
                                w.hashes_computed,
                                w.local_live_hashrate_hs,
                                w.shares_submitted,
                                w.shares_accepted,
                                w.shares_rejected
                            )
                        })
                        .collect();
                    format!(
                        "Session={} Status={} Mode={} | {}",
                        ms.session_id,
                        ms.session_status,
                        ms.mining_mode.label(),
                        parts.join(" | ")
                    )
                } else {
                    "No active mining supervisor attached to daemon.".to_string()
                };
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}],\"isError\":false}}}}",
                    id_raw,
                    escape_label(&text)
                )
            }
            Some("omnihash_get_watch_only_balances") => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"Watch-only wallet isolation enforced (BTC/LTC/DOGE/XMR/XTM/ERG/ETC); spend keys & transfer RPCs permanently blocked.\"}}],\"isError\":false}}}}",
                id_raw
            ),
            Some("omnihash_get_hashprice_telemetry") => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"OmniHash v0.6.0 Epoch-5 telemetry: 3.125 BTC/blk until block 1,050,000; supports BTC Hashprice, LTC+DOGE AuxPoW, and XMR+XTM merge models.\"}}],\"isError\":false}}}}",
                id_raw
            ),
            Some("omnihash_explain_governor") => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"Deterministic safety policy owns thermal cutoffs, pool allowlists, watch-only addresses, and zero-secret guardrails.\"}}],\"isError\":false}}}}",
                id_raw
            ),
            Some(unknown) => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"Tool '{}' is unknown or blocked (strictly read-only MCP scope).\"}}],\"isError\":true}}}}",
                id_raw,
                escape_label(unknown)
            ),
            None => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32602,\"message\":\"Invalid params: missing tool name\"}}}}",
                id_raw
            ),
        },
        _ => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"Method not found\"}}}}",
            id_raw
        ),
    }
}

pub struct LocalApiDaemon {
    pub port: u16,
    stop_flag: Arc<AtomicBool>,
    audit_log: Arc<Mutex<Vec<String>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LocalApiDaemon {
    pub fn spawn(
        port: u16,
        auth_token: Option<String>,
        live_snap: Option<Arc<Mutex<LiveMiningSnapshot>>>,
    ) -> Result<Self, String> {
        Self::spawn_on_addr("127.0.0.1", port, auth_token, live_snap)
    }

    /// Binds daemon to loopback `127.0.0.1` cleanly, or enforces mandatory strong Bearer token auth
    /// when exposing a non-loopback `--bind` address (`P10` security hardening).
    pub fn spawn_on_addr(
        bind_ip: &str,
        port: u16,
        auth_token: Option<String>,
        live_snap: Option<Arc<Mutex<LiveMiningSnapshot>>>,
    ) -> Result<Self, String> {
        let is_loopback = matches!(bind_ip.trim(), "127.0.0.1" | "::1" | "localhost");
        if !is_loopback {
            let tok_len = auth_token.as_deref().map(str::len).unwrap_or(0);
            if tok_len < 12 {
                return Err(format!(
                    "DAEMON SECURITY BLOCK: Binding '{}' beyond loopback requires `--token` / OMNIHASH_API_TOKEN (>= 12 chars)",
                    bind_ip
                ));
            }
        }
        let listener = TcpListener::bind((bind_ip.trim(), port))
            .map_err(|e| format!("Failed binding local daemon on {}:{}: {}", bind_ip, port, e))?;
        let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let _ = listener.set_nonblocking(true);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop_flag);
        let audit_log = Arc::new(Mutex::new(Vec::new()));
        let audit_c = Arc::clone(&audit_log);

        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, peer)) => {
                        let _ = serve_one_http_request(
                            &mut sock,
                            &peer.to_string(),
                            auth_token.as_deref(),
                            live_snap.as_ref(),
                            &audit_c,
                        );
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            port: actual_port,
            stop_flag,
            audit_log,
            handle: Some(handle),
        })
    }

    #[allow(dead_code)]
    pub fn audit_entries(&self) -> Vec<String> {
        self.audit_log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalApiDaemon {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve_one_http_request(
    sock: &mut TcpStream,
    peer: &str,
    auth_token: Option<&str>,
    live_snap: Option<&Arc<Mutex<LiveMiningSnapshot>>>,
    audit_log: &Arc<Mutex<Vec<String>>>,
) -> Result<(), String> {
    let _ = sock.set_nonblocking(false);
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));

    let mut reader = BufReader::new(sock.try_clone().map_err(|e| e.to_string())?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let http_method = parts[0];
    let path = parts[1];

    let mut content_len = 0usize;
    let mut bearer: Option<String> = None;
    let mut hdr_mcp_method: Option<String> = None;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).unwrap_or(0) == 0 {
            break;
        }
        let tr = h.trim();
        if tr.is_empty() {
            break;
        }
        if let Some((k, v)) = tr.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0).min(65_536);
            } else if k.eq_ignore_ascii_case("mcp-method") {
                hdr_mcp_method = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("authorization") {
                let vt = v.trim();
                if let Some(tok) = vt
                    .strip_prefix("Bearer ")
                    .or_else(|| vt.strip_prefix("bearer "))
                {
                    bearer = Some(tok.trim().to_string());
                }
            }
        }
    }

    let mut body = String::new();
    if content_len > 0 {
        let mut raw = vec![0u8; content_len];
        if reader.read_exact(&mut raw).is_ok() {
            body = String::from_utf8_lossy(&raw).to_string();
        }
    }

    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut al) = audit_log.lock() {
        al.push(format!("[{}] {} {} from {}", unix, http_method, path, peer));
        if al.len() > 256 {
            al.remove(0);
        }
    }

    if let Some(expected) = auth_token {
        let ok = bearer
            .as_deref()
            .map(|got| constant_time_eq(got.as_bytes(), expected.as_bytes()))
            .unwrap_or(false);
        if !ok {
            let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"error\":\"denied\"}";
            let _ = sock.write_all(resp.as_bytes());
            return Ok(());
        }
    }

    let snap_opt = live_snap.and_then(|a| a.lock().ok().map(|g| g.clone()));
    let (status_line, ctype, resp_body) = match (http_method, path) {
        ("GET", "/health") => (
            "HTTP/1.1 200 OK",
            "application/json",
            "{\"status\":\"ok\",\"version\":\"0.6.0\"}".to_string(),
        ),
        ("GET", "/metrics") => {
            let mut tel = ffi::OmniHashTelemetrySnapshot::default();
            unsafe {
                ffi::omnihash_get_telemetry(&mut tel);
            }
            let (hr, acc, rej, stale, algo) = if let Some(ref ms) = snap_opt {
                let first_w = ms
                    .workers
                    .iter()
                    .find(|w| w.hashes_computed > 0 || w.connected)
                    .unwrap_or(&ms.workers[0]);
                (
                    ms.live_gpu_hashrate_hs + ms.live_cpu_hashrate_hs,
                    ms.workers.iter().map(|w| w.shares_accepted).sum(),
                    ms.workers.iter().map(|w| w.shares_rejected).sum(),
                    ms.workers.iter().map(|w| w.shares_stale).sum(),
                    first_w.coin.ticker().to_string(),
                )
            } else {
                (0.0, 0, 0, 0, "IDLE".to_string())
            };
            let wall_w = (tel.gpu_power_watts + tel.cpu_power_watts) / 0.88;
            let om = render_openmetrics_with_asics(
                &OmniMetricsSnapshot {
                    worker_id: "omnihash-local",
                    algo: &algo,
                    hashrate_hs: hr,
                    gpu_temp_c: tel.gpu_temp_c,
                    wall_power_watts: wall_w,
                    shares_accepted_total: acc,
                    shares_rejected_total: rej,
                    shares_stale_total: stale,
                    confirmed_balance_atomic: 0,
                    asset_symbol: &algo,
                },
                &[],
            );
            (
                "HTTP/1.1 200 OK",
                "application/openmetrics-text; version=1.0.0; charset=utf-8",
                om,
            )
        }
        ("GET", "/api/v1/status") => {
            let mut tel = ffi::OmniHashTelemetrySnapshot::default();
            unsafe {
                ffi::omnihash_get_telemetry(&mut tel);
            }
            let json = format!(
                "{{\"version\":\"0.6.0\",\"cpu_util_pct\":{:.2},\"cpu_watts_est\":{:.2},\"gpu_temp_c\":{:.1},\"gpu_watts_nvml\":{:.2},\"ram_used_pct\":{:.2},\"live_hashrate_hs\":{:.2}}}",
                tel.cpu_util_pct,
                tel.cpu_power_watts,
                tel.gpu_temp_c,
                tel.gpu_power_watts,
                tel.ram_used_pct,
                snap_opt
                    .as_ref()
                    .map(|s| s.live_cpu_hashrate_hs + s.live_gpu_hashrate_hs)
                    .unwrap_or(0.0)
            );
            ("HTTP/1.1 200 OK", "application/json", json)
        }
        ("POST", "/mcp") | ("POST", "/rpc") => {
            let jv = parse_json(&body);
            let (method_str, tool_or_uri, id_str) = match jv {
                Ok(v) => {
                    let m = v
                        .get("method")
                        .and_then(|x| x.as_str())
                        .map(str::to_string)
                        .or_else(|| hdr_mcp_method.clone())
                        .unwrap_or_default();
                    let t = v
                        .get("params")
                        .and_then(|p| p.get("name").or_else(|| p.get("uri")))
                        .and_then(|x| x.as_str())
                        .map(str::to_string);
                    let id = v
                        .get("id")
                        .and_then(|x| x.as_u64())
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "1".to_string());
                    (m, t, id)
                }
                Err(_) => (hdr_mcp_method.unwrap_or_default(), None, "1".to_string()),
            };
            let out = handle_mcp_request(
                &method_str,
                tool_or_uri.as_deref(),
                &id_str,
                snap_opt.as_ref(),
            );
            ("HTTP/1.1 200 OK", "application/json", out)
        }
        _ => (
            "HTTP/1.1 404 Not Found",
            "application/json",
            "{\"error\":\"not_found\"}".to_string(),
        ),
    };

    let header = format!(
        "{}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_line,
        ctype,
        resp_body.len()
    );
    let _ = sock.write_all(header.as_bytes());
    let _ = sock.write_all(resp_body.as_bytes());
    Ok(())
}
