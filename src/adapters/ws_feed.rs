use std::collections::HashMap;
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::ffi;

use super::json::{parse_json, JsonValue};
use super::{unix_now, AdapterHealth, CoinId, Freshness};

#[derive(Debug, Clone)]
pub struct WsStreamState {
    pub spots: HashMap<CoinId, (f64, u64)>,
    pub health: AdapterHealth,
    pub ticks_received: u64,
}

impl Default for WsStreamState {
    fn default() -> Self {
        Self {
            spots: HashMap::new(),
            health: AdapterHealth::new("Exchange WebSocket", "ws.kraken.com:443"),
            ticks_received: 0,
        }
    }
}

pub struct WsFeedHandle {
    pub state: Arc<Mutex<WsStreamState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl WsFeedHandle {
    pub fn spawn() -> Self {
        let state = Arc::new(Mutex::new(WsStreamState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let st_c = Arc::clone(&state);
        let stop_c = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            ws_worker_loop(st_c, stop_c);
        });

        Self {
            state,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for WsFeedHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct TlsGuard(*mut std::ffi::c_void);
impl Drop for TlsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ffi::omnihash_tls_close(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

fn ws_worker_loop(state: Arc<Mutex<WsStreamState>>, stop: Arc<AtomicBool>) {
    let mut backoff_ms = 2000u64;
    while !stop.load(Ordering::Relaxed) {
        let ok = run_single_ws_session("ws.kraken.com", 443, "/v2", &state, &stop);
        if ok {
            backoff_ms = 2000;
        } else {
            backoff_ms = (backoff_ms * 2).min(30_000);
        }
        let waited = Instant::now();
        while waited.elapsed() < Duration::from_millis(backoff_ms) {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_millis(200));
        }
    }
}

fn run_single_ws_session(
    host: &str,
    port: u16,
    path: &str,
    state: &Arc<Mutex<WsStreamState>>,
    stop: &AtomicBool,
) -> bool {
    let now = unix_now();
    if let Ok(mut g) = state.lock() {
        g.health.last_attempt_unix = Some(now);
        g.health.endpoint = format!("wss://{}:{}{}", host, port, path);
    }

    let c_host = match CString::new(host) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let mut err_code = 0i32;
    let mut err_buf = [0i8; 256];
    let t0 = Instant::now();
    let raw_tls = unsafe {
        ffi::omnihash_tls_connect(
            c_host.as_ptr(),
            port,
            &mut err_code,
            err_buf.as_mut_ptr(),
            err_buf.len() as u32,
        )
    };
    if raw_tls.is_null() {
        let msg = format!(
            "SChannel TLS handshake failed ({}): {}",
            err_code,
            ffi::cstr_from_ptr(&err_buf)
        );
        if let Ok(mut g) = state.lock() {
            g.health.retries += 1;
            g.health.status = Freshness::Unavailable;
            g.health.last_error = Some(msg);
        }
        return false;
    }
    let tls = TlsGuard(raw_tls);

    // RFC 6455 HTTP Upgrade request
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: b21uaWhhc2gtdnMwNTAwMA==\r\nSec-WebSocket-Version: 13\r\nUser-Agent: OmniHash-Engine/0.5.0\r\n\r\n",
        path, host
    );
    let sent = unsafe { ffi::omnihash_tls_send(tls.0, req.as_ptr(), req.len() as u32) };
    if sent <= 0 {
        if let Ok(mut g) = state.lock() {
            g.health.retries += 1;
            g.health.status = Freshness::Unavailable;
            g.health.last_error = Some("WebSocket HTTP upgrade send failed".to_string());
        }
        return false;
    }

    let mut rx_buf = Vec::<u8>::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        let n = unsafe { ffi::omnihash_tls_recv(tls.0, tmp.as_mut_ptr(), tmp.len() as u32) };
        if n <= 0 {
            if let Ok(mut g) = state.lock() {
                g.health.retries += 1;
                g.health.status = Freshness::Unavailable;
                g.health.last_error = Some("WebSocket handshake closed before 101".to_string());
            }
            return false;
        }
        rx_buf.extend_from_slice(&tmp[..n as usize]);
        if let Some(pos) = rx_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if rx_buf.len() > 16384 {
            return false;
        }
    }

    let hdr_str = String::from_utf8_lossy(&rx_buf[..header_end]);
    if !hdr_str.contains("101 ") {
        if let Ok(mut g) = state.lock() {
            g.health.retries += 1;
            g.health.status = Freshness::Unavailable;
            g.health.last_error = Some(format!(
                "WebSocket rejected upgrade: {}",
                hdr_str.lines().next().unwrap_or("unknown")
            ));
        }
        return false;
    }
    rx_buf.drain(..header_end);

    // Subscribe to Kraken v2 ticker channel for BTC, XMR, LTC, ETH, ETC
    let sub_msg = r#"{"method":"subscribe","params":{"channel":"ticker","symbol":["BTC/USD","XMR/USD","LTC/USD","ETH/USD","ETC/USD"]}}"#;
    if !send_ws_frame(tls.0, 0x81, sub_msg.as_bytes()) {
        return false;
    }

    if let Ok(mut g) = state.lock() {
        g.health.status = Freshness::Live;
        g.health.last_ok_unix = Some(unix_now());
        g.health.latency_ms = Some(t0.elapsed().as_millis() as u64);
        g.health.last_error = None;
    }

    let mut received_any = false;
    while !stop.load(Ordering::Relaxed) {
        while let Some((opcode, payload)) = try_decode_ws_frame(&mut rx_buf) {
            match opcode {
                0x1 => {
                    let text = String::from_utf8_lossy(&payload);
                    if parse_kraken_v2_ticker(&text, state) {
                        received_any = true;
                    }
                }
                0x9 => {
                    // Ping -> Pong
                    let _ = send_ws_frame(tls.0, 0x8A, &payload);
                }
                0x8 => {
                    return received_any;
                }
                _ => {}
            }
        }
        let n = unsafe { ffi::omnihash_tls_recv(tls.0, tmp.as_mut_ptr(), tmp.len() as u32) };
        if n <= 0 {
            if let Ok(mut g) = state.lock() {
                g.health.status = Freshness::Offline;
                g.health.last_error = Some("WebSocket stream EOF/timeout".to_string());
            }
            return received_any;
        }
        rx_buf.extend_from_slice(&tmp[..n as usize]);
    }
    true
}

fn send_ws_frame(tls: *mut std::ffi::c_void, first_byte: u8, payload: &[u8]) -> bool {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(first_byte);
    let len = payload.len();
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask = [0x39u8, 0xA4u8, 0x17u8, 0xC2u8];
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    unsafe { ffi::omnihash_tls_send(tls, frame.as_ptr(), frame.len() as u32) > 0 }
}

fn try_decode_ws_frame(buf: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    if buf.len() < 2 {
        return None;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    let mut idx = 2usize;
    let mut len = (b1 & 0x7F) as usize;
    if len == 126 {
        if buf.len() < 4 {
            return None;
        }
        len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        idx = 4;
    } else if len == 127 {
        if buf.len() < 10 {
            return None;
        }
        len = u64::from_be_bytes(buf[2..10].try_into().ok()?) as usize;
        idx = 10;
    }
    let mask_bytes = if masked {
        if buf.len() < idx + 4 {
            return None;
        }
        let m = [buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]];
        idx += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < idx + len {
        return None;
    }
    let mut payload = buf[idx..idx + len].to_vec();
    if let Some(m) = mask_bytes {
        for (i, p) in payload.iter_mut().enumerate() {
            *p ^= m[i % 4];
        }
    }
    buf.drain(..idx + len);
    Some((opcode, payload))
}

fn parse_kraken_v2_ticker(text: &str, state: &Arc<Mutex<WsStreamState>>) -> bool {
    let Ok(jv) = parse_json(text) else {
        return false;
    };
    if jv.get("channel").and_then(|v| v.as_str()) != Some("ticker") {
        return false;
    }
    let Some(JsonValue::Array(items)) = jv.get("data") else {
        return false;
    };
    let mut updated = false;
    let now = unix_now();
    if let Ok(mut g) = state.lock() {
        for item in items {
            let sym = item.get("symbol").and_then(|v| v.as_str()).unwrap_or("");
            let coin = match sym {
                "BTC/USD" => Some(CoinId::Btc),
                "XMR/USD" => Some(CoinId::Xmr),
                "LTC/USD" => Some(CoinId::Ltc),
                "ETH/USD" => Some(CoinId::Eth),
                "ETC/USD" => Some(CoinId::Etc),
                _ => None,
            };
            let last = item.get("last").and_then(|v| v.as_f64());
            if let (Some(c), Some(price)) = (coin, last.filter(|&p| p > 0.0)) {
                g.spots.insert(c, (price, now));
                g.ticks_received += 1;
                g.health.status = Freshness::Live;
                g.health.last_ok_unix = Some(now);
                g.health.last_error = None;
                updated = true;
            }
        }
    }
    updated
}
