use crate::ffi;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct LiveBitcoinMetrics {
    pub block_height: Option<u64>,
    pub difficulty: Option<f64>,
    pub network_hashrate_ghs: Option<f64>,
    pub btc_price_usd: Option<f64>,
    pub timestamp_unix: u64,
    pub sources: Vec<String>,
    pub warnings: Vec<String>,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_coinbase_amount(json: &str) -> Option<f64> {
    let idx = json.find("\"amount\"")?;
    let rest = &json[idx..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if let Some(stripped) = after.strip_prefix('"') {
        let end = stripped.find('"')?;
        return stripped[..end].parse::<f64>().ok();
    }
    None
}

pub fn fetch_live_bitcoin_metrics() -> LiveBitcoinMetrics {
    let mut out = LiveBitcoinMetrics {
        block_height: None,
        difficulty: None,
        network_hashrate_ghs: None,
        btc_price_usd: None,
        timestamp_unix: unix_now_secs(),
        sources: Vec::new(),
        warnings: Vec::new(),
    };

    match ffi::https_get_string("blockchain.info", 443, "/q/getblockcount") {
        Ok(body) => {
            if let Ok(h) = body.trim().parse::<u64>() {
                out.block_height = Some(h);
                out.sources
                    .push("blockchain.info/q/getblockcount".to_string());
            } else {
                out.warnings
                    .push(format!("Unparseable blockcount: {}", body));
            }
        }
        Err(e) => out.warnings.push(e),
    }

    match ffi::https_get_string("blockchain.info", 443, "/q/getdifficulty") {
        Ok(body) => {
            if let Ok(d) = body.trim().parse::<f64>() {
                out.difficulty = Some(d);
                out.sources
                    .push("blockchain.info/q/getdifficulty".to_string());
            } else {
                out.warnings
                    .push(format!("Unparseable difficulty: {}", body));
            }
        }
        Err(e) => out.warnings.push(e),
    }

    match ffi::https_get_string("blockchain.info", 443, "/q/hashrate") {
        Ok(body) => {
            if let Ok(ghs) = body.trim().parse::<f64>() {
                out.network_hashrate_ghs = Some(ghs);
                out.sources.push("blockchain.info/q/hashrate".to_string());
            } else {
                out.warnings.push(format!("Unparseable hashrate: {}", body));
            }
        }
        Err(e) => out.warnings.push(e),
    }

    match ffi::https_get_string("api.coinbase.com", 443, "/v2/prices/BTC-USD/spot") {
        Ok(body) => {
            if let Some(p) = parse_coinbase_amount(&body) {
                out.btc_price_usd = Some(p);
                out.sources
                    .push("api.coinbase.com/v2/prices/BTC-USD/spot".to_string());
            } else {
                out.warnings
                    .push(format!("Unparseable Coinbase price JSON: {}", body));
            }
        }
        Err(e) => out.warnings.push(e),
    }

    out
}

/// Read-only public Stratum V1 subscription handshake probe (NO authorization, NO mining).
pub fn probe_public_stratum_subscribe(host: &str, port: u16) -> Result<String, String> {
    let addr_str = format!("{}:{}", host, port);
    let addrs: Vec<_> = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("DNS error for {}: {}", addr_str, e))?
        .collect();
    let first = addrs.first().ok_or_else(|| "No DNS records".to_string())?;
    let mut stream = TcpStream::connect_timeout(first, Duration::from_secs(4))
        .map_err(|e| format!("TCP connect failed ({}): {}", addr_str, e))?;
    stream.set_read_timeout(Some(Duration::from_secs(4))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(4))).ok();

    let sub = "{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"OmniHash-Probe/0.1\"]}\n";
    stream
        .write_all(sub.as_bytes())
        .map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("Server closed before responding to mining.subscribe".to_string());
    }
    Ok(line.trim().to_string())
}

pub fn run_network_status() {
    println!("==================================================================");
    println!("      OmniHash Live Network & Protocol Reachability Audit         ");
    println!("==================================================================");

    let metrics = fetch_live_bitcoin_metrics();
    println!(
        "[LIVE NETWORK] Timestamp (Unix UTC): {}",
        metrics.timestamp_unix
    );
    println!(
        "  Block Height     : {}",
        metrics
            .block_height
            .map_or("UNAVAILABLE".to_string(), |v| v.to_string())
    );
    println!(
        "  Difficulty       : {}",
        metrics
            .difficulty
            .map_or("UNAVAILABLE".to_string(), |v| format!(
                "{:.3e} ({:.2} T)",
                v,
                v / 1e12
            ))
    );
    println!(
        "  Network Hashrate : {}",
        metrics
            .network_hashrate_ghs
            .map_or("UNAVAILABLE".to_string(), |v| format!(
                "{:.2} EH/s",
                v / 1e9
            ))
    );
    println!(
        "  BTC Spot Price   : {}",
        metrics
            .btc_price_usd
            .map_or("UNAVAILABLE".to_string(), |v| format!("${:.2} USD", v))
    );
    println!("  Sources          : {}", metrics.sources.join(", "));
    if !metrics.warnings.is_empty() {
        println!("  Warnings         : {}", metrics.warnings.join(" | "));
    }

    println!("\n[LIVE NETWORK] HTTPS Reachability Probe (OS-Verified TLS):");
    match ffi::https_get_string("mempool.space", 443, "/api/blocks/tip/height") {
        Ok(h) => println!("  mempool.space:443  -> PASS (tip={})", h),
        Err(e) => println!("  mempool.space:443  -> BLOCKED / TIMEOUT ({})", e),
    }

    println!("\n[LIVE NETWORK] Read-Only Public Stratum V1 Subscribe Probe (No Auth / No Mining):");
    for (host, port) in [("solo.ckpool.org", 3333u16), ("public-pool.io", 21496u16)] {
        match probe_public_stratum_subscribe(host, port) {
            Ok(resp) => {
                let preview = if resp.len() > 120 {
                    &resp[..120]
                } else {
                    &resp
                };
                println!("  {}:{} -> PASS (reply: {})", host, port, preview);
            }
            Err(e) => println!("  {}:{} -> FAIL ({})", host, port, e),
        }
    }
    println!("==================================================================");
}
