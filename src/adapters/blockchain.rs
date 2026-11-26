use std::collections::HashMap;
use std::time::Instant;

use crate::ffi;

use super::json::parse_json;
use super::{unix_now, AdapterHealth, CoinId, Freshness, TtlCache};

#[derive(Debug, Clone)]
pub struct NetworkMetrics {
    pub coin: CoinId,
    pub height: Option<u64>,
    pub latest_block_unix: Option<u64>,
    pub difficulty: Option<f64>,
    pub network_hashrate_hs: Option<f64>,
    pub block_reward: String,
    pub mempool_txs: Option<u64>,
    pub fee_summary: String,
    pub pos_summary: Option<String>,
    pub source: String,
    pub freshness: Freshness,
    pub updated_unix: u64,
    pub trend_hashrate: Vec<f64>,
}

impl NetworkMetrics {
    pub fn empty(coin: CoinId) -> Self {
        Self {
            coin,
            height: None,
            latest_block_unix: None,
            difficulty: None,
            network_hashrate_hs: None,
            block_reward: match coin {
                CoinId::Btc => "3.125 BTC / blk".to_string(),
                CoinId::Xmr => "0.60 XMR (Tail Emission)".to_string(),
                CoinId::Ltc => "6.25 LTC / blk".to_string(),
                CoinId::Eth => "PoS Staking + EIP-1559 Burn".to_string(),
                CoinId::Etc => "2.048 ETC / blk (5M20)".to_string(),
                CoinId::Erg => "Emission Schedule (97.7M cap)".to_string(),
            },
            mempool_txs: None,
            fee_summary: "UNAVAILABLE".to_string(),
            pos_summary: if coin.is_pos() {
                Some("Proof-of-Stake (The Merge Sept 2022 — Zero PoW Mining)".to_string())
            } else {
                None
            },
            source: "UNINITIALIZED".to_string(),
            freshness: if coin.is_pos() {
                Freshness::PosRetired
            } else {
                Freshness::Unavailable
            },
            updated_unix: 0,
            trend_hashrate: Vec::new(),
        }
    }
}

pub struct BlockchainAdapter {
    pub cache: TtlCache<HashMap<CoinId, NetworkMetrics>>,
    pub btc_health: AdapterHealth,
    pub xmr_health: AdapterHealth,
    pub ltc_health: AdapterHealth,
    pub eth_health: AdapterHealth,
    pub etc_health: AdapterHealth,
    pub erg_health: AdapterHealth,
    trends: HashMap<CoinId, Vec<f64>>,
}

impl BlockchainAdapter {
    pub fn new() -> Self {
        Self {
            cache: TtlCache::new(30, 180),
            btc_health: AdapterHealth::new("BTC Explorer", "blockchain.info + blockchair"),
            xmr_health: AdapterHealth::new("XMR Explorer", "api.blockchair.com/monero/stats"),
            ltc_health: AdapterHealth::new("LTC Explorer", "litecoinspace.org + blockchair"),
            eth_health: AdapterHealth::new(
                "ETH Beacon PoS",
                "publicnode-beacon + eth.blockscout.com",
            ),
            etc_health: AdapterHealth::new("ETC Blockscout", "etc.blockscout.com"),
            erg_health: AdapterHealth::new("Ergo Platform", "api.ergoplatform.com"),
            trends: HashMap::new(),
        }
    }

    pub fn refresh_if_due(&mut self, min_interval_secs: u64) -> HashMap<CoinId, NetworkMetrics> {
        if self.cache.should_refresh(min_interval_secs) {
            self.fetch_all_networks();
        }
        let (opt, global_fresh) = self.cache.current_with_freshness();
        let mut out = opt.cloned().unwrap_or_else(|| {
            CoinId::all()
                .into_iter()
                .map(|c| (c, NetworkMetrics::empty(c)))
                .collect()
        });
        for m in out.values_mut() {
            if !m.coin.is_pos() && m.freshness == Freshness::Live {
                m.freshness = global_fresh;
            }
        }
        out
    }

    fn record_trend(&mut self, coin: CoinId, v: f64) -> Vec<f64> {
        let ring = self.trends.entry(coin).or_default();
        if v.is_finite() && v > 0.0 {
            ring.push(v);
            if ring.len() > 48 {
                ring.remove(0);
            }
        }
        ring.clone()
    }

    fn fetch_all_networks(&mut self) {
        let mut map = self.cache.data.clone().unwrap_or_else(|| {
            CoinId::all()
                .into_iter()
                .map(|c| (c, NetworkMetrics::empty(c)))
                .collect()
        });
        let mut any_ok = false;

        // 1. BTC: blockchain.info + mempool.space
        if let Some(m) = fetch_btc_metrics(&mut self.btc_health) {
            let trend = m
                .network_hashrate_hs
                .map(|h| self.record_trend(CoinId::Btc, h))
                .unwrap_or_default();
            let mut m = m;
            m.trend_hashrate = trend;
            map.insert(CoinId::Btc, m);
            any_ok = true;
        }
        // 2. XMR: blockchair / xmrchain
        if let Some(m) = fetch_xmr_metrics(&mut self.xmr_health) {
            let trend = m
                .network_hashrate_hs
                .map(|h| self.record_trend(CoinId::Xmr, h))
                .unwrap_or_default();
            let mut m = m;
            m.trend_hashrate = trend;
            map.insert(CoinId::Xmr, m);
            any_ok = true;
        }
        // 3. LTC: litecoinspace / blockchair
        if let Some(m) = fetch_ltc_metrics(&mut self.ltc_health) {
            let trend = m
                .network_hashrate_hs
                .map(|h| self.record_trend(CoinId::Ltc, h))
                .unwrap_or_default();
            let mut m = m;
            m.trend_hashrate = trend;
            map.insert(CoinId::Ltc, m);
            any_ok = true;
        }
        // 4. ETH: PoS Beacon & Validators ONLY (Zero PoW)
        if let Some(m) = fetch_eth_pos_metrics(&mut self.eth_health) {
            map.insert(CoinId::Eth, m);
            any_ok = true;
        }
        // 5. ETC: Blockscout
        if let Some(m) = fetch_etc_metrics(&mut self.etc_health) {
            map.insert(CoinId::Etc, m);
            any_ok = true;
        }
        // 6. ERG: Ergo Platform API
        if let Some(m) = fetch_erg_metrics(&mut self.erg_health) {
            let trend = m
                .network_hashrate_hs
                .map(|h| self.record_trend(CoinId::Erg, h))
                .unwrap_or_default();
            let mut m = m;
            m.trend_hashrate = trend;
            map.insert(CoinId::Erg, m);
            any_ok = true;
        }

        if any_ok {
            self.cache.store_live(map);
        } else {
            self.cache.mark_fallback_used();
        }
    }
}

fn fetch_btc_metrics(health: &mut AdapterHealth) -> Option<NetworkMetrics> {
    let now = unix_now();
    health.last_attempt_unix = Some(now);
    let t0 = Instant::now();
    let mut m = NetworkMetrics::empty(CoinId::Btc);
    let mut got_any = false;

    if let Ok(raw) =
        ffi::https_get_string_with_cap("api.blockchair.com", 443, "/bitcoin/stats", 65_536)
    {
        if let Ok(jv) = parse_json(&raw) {
            if let Some(d) = jv.get("data") {
                m.height = d
                    .get("best_block_height")
                    .and_then(|v| v.as_u64())
                    .or_else(|| d.get("blocks").and_then(|v| v.as_u64()));
                let diff = d.get("difficulty").and_then(|v| v.as_f64());
                m.difficulty = diff;
                m.network_hashrate_hs = d
                    .get("hashrate_24h")
                    .and_then(|v| v.as_f64())
                    .or_else(|| diff.map(|x| x * 4_294_967_296.0 / 600.0));
                m.mempool_txs = d.get("mempool_transactions").and_then(|v| v.as_u64());
                let fee_sat = d
                    .get("suggested_transaction_fee_per_byte_sat")
                    .and_then(|v| v.as_u64());
                if let Some(f) = fee_sat {
                    m.fee_summary = format!("suggested ~{} sat/vB (Blockchair)", f);
                }
                m.source = "blockchair+blockchain.info".to_string();
                got_any = m.height.is_some() || m.difficulty.is_some();
            }
        }
    }

    if let Ok(raw) = ffi::https_get_string_with_cap("blockchain.info", 443, "/latestblock", 524_288)
    {
        if let Ok(jv) = parse_json(&raw) {
            if let Some(h) = jv.get("height").and_then(|v| v.as_u64()) {
                m.height = Some(m.height.map_or(h, |cur| cur.max(h)));
            }
            m.latest_block_unix = jv.get("time").and_then(|v| v.as_u64());
            if m.source == "UNINITIALIZED" {
                m.source = "blockchain.info".to_string();
            }
            got_any = true;
        }
    }

    if m.height.is_none() {
        if let Ok(h_str) = ffi::https_get_string("blockchain.info", 443, "/q/getblockcount") {
            if let Ok(h) = h_str.trim().parse::<u64>() {
                m.height = Some(h);
                if m.source == "UNINITIALIZED" {
                    m.source = "blockchain.info".to_string();
                }
                got_any = true;
            }
        }
    }
    if m.difficulty.is_none() {
        if let Ok(d_str) = ffi::https_get_string("blockchain.info", 443, "/q/getdifficulty") {
            if let Ok(d) = d_str.trim().parse::<f64>() {
                if d > 0.0 {
                    m.difficulty = Some(d);
                    m.network_hashrate_hs = Some(d * 4_294_967_296.0 / 600.0);
                    got_any = true;
                }
            }
        }
    }
    if m.mempool_txs.is_none() {
        if let Ok(u_str) = ffi::https_get_string("blockchain.info", 443, "/q/unconfirmedcount") {
            m.mempool_txs = u_str.trim().parse::<u64>().ok();
        }
    }
    if m.fee_summary == "UNAVAILABLE" && m.mempool_txs.is_some() {
        m.fee_summary =
            "blockchain.info unconfirmed feed active | Cluster Mempool active".to_string();
    } else if m.fee_summary != "UNAVAILABLE" {
        m.fee_summary = format!("{} | Cluster Mempool + Core v30 IPC", m.fee_summary);
    }
    if let Some(h) = m.height {
        let next_halving = 1_050_000u64;
        let rem = next_halving.saturating_sub(h);
        let est_days = (rem as f64) * 10.0 / 1440.0;
        let epoch = (h / 210_000) + 1;
        let pct_mined =
            ((19_687_500.0 + (h.saturating_sub(840_000) as f64) * 3.125) / 21_000_000.0 * 100.0)
                .clamp(0.0, 100.0);
        m.block_reward = format!(
            "3.125 BTC (Epoch {}) | Next Halving #5 in {} blks (~{:.0}d) | {:.2}% mined",
            epoch, rem, est_days, pct_mined
        );
    }

    if got_any {
        m.freshness = Freshness::Live;
        m.updated_unix = now;
        health.status = Freshness::Live;
        health.last_ok_unix = Some(now);
        health.latency_ms = Some(t0.elapsed().as_millis() as u64);
        health.last_error = None;
        Some(m)
    } else {
        health.retries += 1;
        health.status = Freshness::Unavailable;
        health.last_error = Some("BTC explorer endpoints unreachable".to_string());
        None
    }
}

fn fetch_xmr_metrics(health: &mut AdapterHealth) -> Option<NetworkMetrics> {
    let now = unix_now();
    health.last_attempt_unix = Some(now);
    let t0 = Instant::now();
    let mut m = NetworkMetrics::empty(CoinId::Xmr);

    if let Ok(raw) = ffi::https_get_string("api.blockchair.com", 443, "/monero/stats") {
        if let Ok(jv) = parse_json(&raw) {
            if let Some(d) = jv.get("data") {
                m.height = d.get("blocks").and_then(|v| v.as_u64());
                let diff = d.get("difficulty").and_then(|v| v.as_f64());
                m.difficulty = diff;
                m.network_hashrate_hs = d
                    .get("hashrate_24h")
                    .and_then(|v| v.as_f64())
                    .or_else(|| diff.map(|x| x / 120.0));
                m.mempool_txs = d.get("mempool_transactions").and_then(|v| v.as_u64());
                m.fee_summary = format!(
                    "mempool txs={} (median fee API optional)",
                    m.mempool_txs.unwrap_or(0)
                );
                m.source = "blockchair/monero".to_string();
                m.freshness = Freshness::Live;
                m.updated_unix = now;
                health.status = Freshness::Live;
                health.last_ok_unix = Some(now);
                health.latency_ms = Some(t0.elapsed().as_millis() as u64);
                health.last_error = None;
                return Some(m);
            }
        }
    }

    health.retries += 1;
    health.status = Freshness::Unavailable;
    health.last_error = Some("XMR public stats unreachable (rate-limited or offline)".to_string());
    None
}

fn fetch_ltc_metrics(health: &mut AdapterHealth) -> Option<NetworkMetrics> {
    let now = unix_now();
    health.last_attempt_unix = Some(now);
    let t0 = Instant::now();
    let mut m = NetworkMetrics::empty(CoinId::Ltc);

    if let Ok(raw) = ffi::https_get_string("litecoinspace.org", 443, "/api/blocks/tip/height") {
        if let Ok(h) = raw.trim().parse::<u64>() {
            m.height = Some(h);
            m.source = "litecoinspace.org".to_string();
        }
    }
    if let Ok(raw) = ffi::https_get_string("litecoinspace.org", 443, "/api/mempool") {
        if let Ok(jv) = parse_json(&raw) {
            m.mempool_txs = jv.get("count").and_then(|v| v.as_u64());
        }
    }
    if let Ok(raw) = ffi::https_get_string("litecoinspace.org", 443, "/api/v1/fees/recommended") {
        if let Ok(jv) = parse_json(&raw) {
            let f = jv.get("fastestFee").and_then(|v| v.as_u64()).unwrap_or(0);
            if f > 0 {
                m.fee_summary = format!("fastest {} litoshi/vB", f);
            }
        }
    }
    if let Ok(raw) = ffi::https_get_string_with_cap(
        "litecoinspace.org",
        443,
        "/api/v1/mining/hashrate/1w",
        65_536,
    ) {
        if let Ok(jv) = parse_json(&raw) {
            if let Some(d) = jv.get("currentDifficulty").and_then(|v| v.as_f64()) {
                m.difficulty = Some(d);
            }
            if let Some(hr) = jv.get("currentHashrate").and_then(|v| v.as_f64()) {
                m.network_hashrate_hs = Some(hr);
            }
        }
    }
    if m.height.is_none() || m.difficulty.is_none() {
        if let Ok(raw) = ffi::https_get_string("api.blockchair.com", 443, "/litecoin/stats") {
            if let Ok(jv) = parse_json(&raw) {
                if let Some(d) = jv.get("data") {
                    m.height = m
                        .height
                        .or_else(|| d.get("blocks").and_then(|v| v.as_u64()));
                    let diff = d.get("difficulty").and_then(|v| v.as_f64());
                    m.difficulty = diff;
                    m.network_hashrate_hs = d
                        .get("hashrate_24h")
                        .and_then(|v| v.as_f64())
                        .or_else(|| diff.map(|x| x * 4_294_967_296.0 / 150.0));
                    m.mempool_txs = m
                        .mempool_txs
                        .or_else(|| d.get("mempool_transactions").and_then(|v| v.as_u64()));
                    if m.source == "UNINITIALIZED" {
                        m.source = "blockchair/litecoin".to_string();
                    }
                }
            }
        }
    }

    if m.height.is_some() || m.difficulty.is_some() {
        m.freshness = Freshness::Live;
        m.updated_unix = now;
        health.status = Freshness::Live;
        health.last_ok_unix = Some(now);
        health.latency_ms = Some(t0.elapsed().as_millis() as u64);
        health.last_error = None;
        Some(m)
    } else {
        health.retries += 1;
        health.status = Freshness::Unavailable;
        health.last_error = Some("LTC explorer endpoints unreachable".to_string());
        None
    }
}

fn fetch_eth_pos_metrics(health: &mut AdapterHealth) -> Option<NetworkMetrics> {
    let now = unix_now();
    health.last_attempt_unix = Some(now);
    let t0 = Instant::now();
    let mut m = NetworkMetrics::empty(CoinId::Eth);

    // Explicitly enforce ZERO PoW metrics on Ethereum
    m.difficulty = None;
    m.network_hashrate_hs = None;

    let mut got = false;
    let mut slot_opt = None;
    let mut proposer_opt = None;
    if let Ok(raw) = ffi::https_get_string(
        "ethereum-beacon-api.publicnode.com",
        443,
        "/eth/v1/beacon/headers/head",
    ) {
        if let Ok(jv) = parse_json(&raw) {
            if let Some(msg) = jv
                .get("data")
                .and_then(|d| d.get("header"))
                .and_then(|h| h.get("message"))
            {
                slot_opt = msg.get("slot").and_then(|v| v.as_u64());
                proposer_opt = msg.get("proposer_index").and_then(|v| v.as_u64());
            }
        }
    }
    let mut justified_opt = None;
    let mut finalized_opt = None;
    if let Ok(raw) = ffi::https_get_string(
        "ethereum-beacon-api.publicnode.com",
        443,
        "/eth/v1/beacon/states/head/finality_checkpoints",
    ) {
        if let Ok(jv) = parse_json(&raw) {
            if let Some(d) = jv.get("data") {
                justified_opt = d
                    .get("current_justified")
                    .and_then(|x| x.get("epoch"))
                    .and_then(|v| v.as_u64());
                finalized_opt = d
                    .get("finalized")
                    .and_then(|x| x.get("epoch"))
                    .and_then(|v| v.as_u64());
            }
        }
    }
    if slot_opt.is_some() || finalized_opt.is_some() {
        m.pos_summary = Some(format!(
            "PoS Beacon Slot {} | Justified Ep {} | Finalized Ep {} | Proposer #{}",
            slot_opt.unwrap_or(0),
            justified_opt.unwrap_or(0),
            finalized_opt.unwrap_or(0),
            proposer_opt.unwrap_or(0)
        ));
        m.source = "publicnode-beacon (PoS)".to_string();
        got = true;
    }

    if let Ok(raw) = ffi::https_get_string("eth.blockscout.com", 443, "/api/v2/stats") {
        if let Ok(jv) = parse_json(&raw) {
            if let Some(tb) = jv.get("total_blocks").and_then(|v| v.as_u64()) {
                m.height = Some(tb);
            }
            if let Some(gp) = jv.get("gas_prices") {
                let avg = gp.get("average").and_then(|v| v.as_f64()).unwrap_or(0.0);
                if avg > 0.0 {
                    m.fee_summary = format!("avg gas {:.2} Gwei (EIP-1559)", avg);
                }
            }
            if got {
                m.source = "publicnode-beacon + eth.blockscout".to_string();
            } else {
                m.source = "eth.blockscout.com (PoS)".to_string();
            }
            got = true;
        }
    }

    if got {
        m.freshness = Freshness::PosRetired;
        m.updated_unix = now;
        health.status = Freshness::Live;
        health.last_ok_unix = Some(now);
        health.latency_ms = Some(t0.elapsed().as_millis() as u64);
        health.last_error = None;
        Some(m)
    } else {
        health.retries += 1;
        health.status = Freshness::Unavailable;
        health.last_error = Some("ETH PoS Beacon/Blockscout unreachable".to_string());
        None
    }
}

fn fetch_etc_metrics(health: &mut AdapterHealth) -> Option<NetworkMetrics> {
    let now = unix_now();
    health.last_attempt_unix = Some(now);
    let t0 = Instant::now();
    let mut m = NetworkMetrics::empty(CoinId::Etc);

    if let Ok(raw) = ffi::https_get_string("etc.blockscout.com", 443, "/api/v2/stats") {
        if let Ok(jv) = parse_json(&raw) {
            m.height = jv.get("total_blocks").and_then(|v| v.as_u64());
            if let Some(gp) = jv.get("gas_prices") {
                let avg = gp.get("average").and_then(|v| v.as_f64()).unwrap_or(0.0);
                if avg > 0.0 {
                    m.fee_summary = format!("avg gas {:.2} Gwei", avg);
                }
            }
            if m.height.is_some() {
                m.source = "etc.blockscout.com".to_string();
                m.freshness = Freshness::Live;
                m.updated_unix = now;
                health.status = Freshness::Live;
                health.last_ok_unix = Some(now);
                health.latency_ms = Some(t0.elapsed().as_millis() as u64);
                health.last_error = None;
                return Some(m);
            }
        }
    }

    health.retries += 1;
    health.status = Freshness::Unavailable;
    health.last_error = Some("ETC Blockscout API unreachable".to_string());
    None
}

fn fetch_erg_metrics(health: &mut AdapterHealth) -> Option<NetworkMetrics> {
    let now = unix_now();
    health.last_attempt_unix = Some(now);
    let t0 = Instant::now();
    let mut m = NetworkMetrics::empty(CoinId::Erg);

    if let Ok(raw) = ffi::https_get_string("api.ergoplatform.com", 443, "/api/v1/info") {
        if let Ok(jv) = parse_json(&raw) {
            m.height = jv.get("height").and_then(|v| v.as_u64());
            m.difficulty = jv.get("difficulty").and_then(|v| v.as_f64());
            if let Some(d) = m.difficulty {
                m.network_hashrate_hs = Some(d / 120.0);
            }
        }
    }
    if let Ok(raw) = ffi::https_get_string("api.ergoplatform.com", 443, "/api/v1/blocks?limit=1") {
        if let Ok(jv) = parse_json(&raw) {
            if let Some(blk) = jv.get("items").and_then(|i| i.index(0)) {
                if m.height.is_none() {
                    m.height = blk.get("height").and_then(|v| v.as_u64());
                }
                if m.difficulty.is_none() {
                    m.difficulty = blk.get("difficulty").and_then(|v| v.as_f64());
                    if let Some(d) = m.difficulty {
                        m.network_hashrate_hs = Some(d / 120.0);
                    }
                }
                if let Some(ts_ms) = blk.get("timestamp").and_then(|v| v.as_u64()) {
                    m.latest_block_unix = Some(ts_ms / 1000);
                }
                if let Some(rew_nano) = blk.get("minerReward").and_then(|v| v.as_f64()) {
                    if rew_nano > 0.0 {
                        m.block_reward = format!("{:.2} ERG / blk", rew_nano / 1_000_000_000.0);
                    }
                }
            }
        }
    }
    if m.height.is_some() {
        m.source = "api.ergoplatform.com".to_string();
        m.fee_summary = "0.0011 ERG min fee".to_string();
        m.freshness = Freshness::Live;
        m.updated_unix = now;
        health.status = Freshness::Live;
        health.last_ok_unix = Some(now);
        health.latency_ms = Some(t0.elapsed().as_millis() as u64);
        health.last_error = None;
        return Some(m);
    }

    health.retries += 1;
    health.status = Freshness::Unavailable;
    health.last_error = Some("Ergo API unreachable".to_string());
    None
}
