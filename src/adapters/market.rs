use std::collections::HashMap;
use std::time::Instant;

use crate::ffi;

use super::json::{parse_json, JsonValue};
use super::{unix_now, AdapterHealth, CoinId, Freshness, TtlCache};

#[derive(Debug, Clone)]
pub struct MarketCoinQuote {
    pub usd: Option<f64>,
    pub inr: Option<f64>,
    pub chg_1h: Option<f64>,
    pub chg_24h: Option<f64>,
    pub chg_7d: Option<f64>,
    pub chg_30d: Option<f64>,
    pub market_cap_usd: Option<f64>,
    pub volume_24h_usd: Option<f64>,
    pub circulating_supply: Option<f64>,
    pub max_supply: Option<f64>,
    pub remaining_mineable: Option<f64>,
    pub source: String,
    pub freshness: Freshness,
    pub updated_unix: u64,
    pub history_usd: Vec<f64>,
}

impl MarketCoinQuote {
    pub fn empty(coin: CoinId) -> Self {
        Self {
            usd: None,
            inr: None,
            chg_1h: None,
            chg_24h: None,
            chg_7d: None,
            chg_30d: None,
            market_cap_usd: None,
            volume_24h_usd: None,
            circulating_supply: None,
            max_supply: match coin {
                CoinId::Btc => Some(21_000_000.0),
                CoinId::Ltc => Some(84_000_000.0),
                CoinId::Etc => Some(210_700_000.0),
                CoinId::Erg => Some(97_739_924.0),
                CoinId::Xmr | CoinId::Eth => None,
            },
            remaining_mineable: None,
            source: "UNINITIALIZED".to_string(),
            freshness: Freshness::Unavailable,
            updated_unix: 0,
            history_usd: Vec::new(),
        }
    }
}

pub struct MarketAdapter {
    pub cache: TtlCache<HashMap<CoinId, MarketCoinQuote>>,
    pub usd_inr_fx: Option<(f64, String, u64)>,
    pub cg_health: AdapterHealth,
    pub kraken_health: AdapterHealth,
    pub fx_health: AdapterHealth,
    history_ring: HashMap<CoinId, Vec<f64>>,
}

impl MarketAdapter {
    pub fn new() -> Self {
        Self {
            cache: TtlCache::new(15, 90),
            usd_inr_fx: None,
            cg_health: AdapterHealth::new("CoinGecko Markets REST", "api.coingecko.com:443"),
            kraken_health: AdapterHealth::new("Kraken Public REST", "api.kraken.com:443"),
            fx_health: AdapterHealth::new("USD/INR FX REST", "open.er-api.com:443"),
            history_ring: HashMap::new(),
        }
    }

    pub fn refresh_if_due(
        &mut self,
        min_interval_secs: u64,
        ws_spots: &HashMap<CoinId, (f64, u64)>,
    ) -> HashMap<CoinId, MarketCoinQuote> {
        if self.cache.should_refresh(min_interval_secs) {
            self.fetch_live_batch(ws_spots);
        }
        let (opt, freshness) = self.cache.current_with_freshness();
        let mut out = opt.cloned().unwrap_or_else(|| {
            CoinId::all()
                .into_iter()
                .map(|c| (c, MarketCoinQuote::empty(c)))
                .collect()
        });

        let now = unix_now();
        for (coin, quote) in &mut out {
            // Apply live WebSocket tick overlay when strictly fresher than REST poll
            if let Some(&(ws_usd, ws_ts)) = ws_spots.get(coin) {
                if ws_usd > 0.0 && now.saturating_sub(ws_ts) <= 10 {
                    quote.usd = Some(ws_usd);
                    if let Some((fx, _, _)) = self.usd_inr_fx {
                        quote.inr = Some(ws_usd * fx);
                    }
                    quote.freshness = Freshness::Live;
                    quote.source = "EXCHANGE_WS+REST".to_string();
                    quote.updated_unix = ws_ts;
                    let hist = self.history_ring.entry(*coin).or_default();
                    if hist.last().copied() != Some(ws_usd) {
                        hist.push(ws_usd);
                        if hist.len() > 64 {
                            hist.remove(0);
                        }
                    }
                    quote.history_usd = hist.clone();
                    continue;
                }
            }
            if quote.usd.is_some() && quote.freshness == Freshness::Live {
                quote.freshness = freshness;
            }
        }
        out
    }

    fn fetch_live_batch(&mut self, _ws_spots: &HashMap<CoinId, (f64, u64)>) {
        let now = unix_now();
        // 1. Live USD -> INR FX rate (120s cache)
        let fx_stale = self
            .usd_inr_fx
            .as_ref()
            .map(|(_, _, ts)| now.saturating_sub(*ts) >= 120)
            .unwrap_or(true);
        if fx_stale {
            self.fx_health.last_attempt_unix = Some(now);
            let t0 = Instant::now();
            match ffi::https_get_string_with_cap("open.er-api.com", 443, "/v6/latest/USD", 65_536) {
                Ok(raw) => {
                    if let Ok(jv) = parse_json(&raw) {
                        if let Some(inr) = jv
                            .get("rates")
                            .and_then(|r| r.get("INR"))
                            .and_then(|v| v.as_f64())
                        {
                            self.usd_inr_fx = Some((inr, "open.er-api.com".to_string(), now));
                            self.fx_health.status = Freshness::Live;
                            self.fx_health.last_ok_unix = Some(now);
                            self.fx_health.latency_ms = Some(t0.elapsed().as_millis() as u64);
                            self.fx_health.last_error = None;
                        }
                    }
                }
                Err(e) => {
                    self.fx_health.retries += 1;
                    self.fx_health.status = Freshness::Unavailable;
                    self.fx_health.last_error = Some(e);
                }
            }
        }

        let mut quotes: HashMap<CoinId, MarketCoinQuote> =
            self.cache.data.clone().unwrap_or_else(|| {
                CoinId::all()
                    .into_iter()
                    .map(|c| (c, MarketCoinQuote::empty(c)))
                    .collect()
            });

        // 2. Primary CoinGecko markets call (1h/24h/7d/30d %, market cap, supply, volume)
        self.cg_health.last_attempt_unix = Some(now);
        let t0 = Instant::now();
        let cg_path = "/api/v3/coins/markets?vs_currency=usd&ids=bitcoin,monero,litecoin,ethereum,ethereum-classic,ergo&order=market_cap_desc&per_page=10&page=1&sparkline=false&price_change_percentage=1h,24h,7d,30d";
        let mut any_live = false;
        match ffi::https_get_string_with_cap("api.coingecko.com", 443, cg_path, 262_144) {
            Ok(raw) => {
                if let Ok(JsonValue::Array(items)) = parse_json(&raw) {
                    for item in items {
                        let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        let coin = match id {
                            "bitcoin" => CoinId::Btc,
                            "monero" => CoinId::Xmr,
                            "litecoin" => CoinId::Ltc,
                            "ethereum" => CoinId::Eth,
                            "ethereum-classic" => CoinId::Etc,
                            "ergo" => CoinId::Erg,
                            _ => continue,
                        };
                        let q = quotes
                            .entry(coin)
                            .or_insert_with(|| MarketCoinQuote::empty(coin));
                        let usd = item.get("current_price").and_then(|v| v.as_f64());
                        q.usd = usd;
                        if let (Some(u), Some((fx, _, _))) = (usd, &self.usd_inr_fx) {
                            q.inr = Some(u * fx);
                        }
                        q.chg_1h = item
                            .get("price_change_percentage_1h_in_currency")
                            .and_then(|v| v.as_f64());
                        q.chg_24h = item
                            .get("price_change_percentage_24h_in_currency")
                            .and_then(|v| v.as_f64())
                            .or_else(|| {
                                item.get("price_change_percentage_24h")
                                    .and_then(|v| v.as_f64())
                            });
                        q.chg_7d = item
                            .get("price_change_percentage_7d_in_currency")
                            .and_then(|v| v.as_f64());
                        q.chg_30d = item
                            .get("price_change_percentage_30d_in_currency")
                            .and_then(|v| v.as_f64());
                        q.market_cap_usd = item.get("market_cap").and_then(|v| v.as_f64());
                        q.volume_24h_usd = item.get("total_volume").and_then(|v| v.as_f64());
                        q.circulating_supply =
                            item.get("circulating_supply").and_then(|v| v.as_f64());
                        if let Some(ms) = item.get("max_supply").and_then(|v| v.as_f64()) {
                            q.max_supply = Some(ms);
                        }
                        q.remaining_mineable = match (coin, q.circulating_supply, q.max_supply) {
                            (
                                CoinId::Btc | CoinId::Ltc | CoinId::Etc | CoinId::Erg,
                                Some(c),
                                Some(m),
                            ) => Some((m - c).max(0.0)),
                            _ => None,
                        };
                        q.source = "COINGECKO_REST".to_string();
                        q.freshness = Freshness::Live;
                        q.updated_unix = now;
                        if let Some(u) = usd {
                            let hist = self.history_ring.entry(coin).or_default();
                            hist.push(u);
                            if hist.len() > 64 {
                                hist.remove(0);
                            }
                            q.history_usd = hist.clone();
                        }
                        any_live = true;
                    }
                    if any_live {
                        self.cg_health.status = Freshness::Live;
                        self.cg_health.last_ok_unix = Some(now);
                        self.cg_health.latency_ms = Some(t0.elapsed().as_millis() as u64);
                        self.cg_health.last_error = None;
                    }
                } else {
                    self.cg_health.retries += 1;
                    self.cg_health.status = Freshness::Cached;
                    self.cg_health.last_error =
                        Some("CoinGecko JSON unexpected (rate limit or payload)".to_string());
                }
            }
            Err(e) => {
                self.cg_health.retries += 1;
                self.cg_health.status = Freshness::Unavailable;
                self.cg_health.last_error = Some(e);
            }
        }

        // 3. Kraken public spot fallback when CoinGecko unavailable/rate-limited
        if !any_live {
            self.kraken_health.last_attempt_unix = Some(now);
            let t1 = Instant::now();
            match ffi::https_get_string_with_cap(
                "api.kraken.com",
                443,
                "/0/public/Ticker?pair=XBTUSD,XMRUSD,LTCUSD,ETHUSD,ETCUSD",
                65_536,
            ) {
                Ok(raw) => {
                    if let Ok(jv) = parse_json(&raw) {
                        if let Some(res) = jv.get("result") {
                            for (pair_keys, coin) in [
                                (&["XXBTZUSD", "XBTUSD"][..], CoinId::Btc),
                                (&["XXMRZUSD", "XMRUSD"][..], CoinId::Xmr),
                                (&["XLTCZUSD", "LTCUSD"][..], CoinId::Ltc),
                                (&["XETHZUSD", "ETHUSD"][..], CoinId::Eth),
                                (&["XETCZUSD", "ETCUSD"][..], CoinId::Etc),
                            ] {
                                let pair_obj = pair_keys.iter().find_map(|k| res.get(k));
                                if let Some(po) = pair_obj {
                                    let last = po
                                        .get("c")
                                        .and_then(|c| c.index(0))
                                        .and_then(|v| v.as_f64());
                                    let open = po.get("o").and_then(|v| v.as_f64());
                                    let vol = po
                                        .get("v")
                                        .and_then(|v| v.index(1))
                                        .and_then(|v| v.as_f64());
                                    if let Some(u) = last {
                                        let q = quotes
                                            .entry(coin)
                                            .or_insert_with(|| MarketCoinQuote::empty(coin));
                                        q.usd = Some(u);
                                        if let Some((fx, _, _)) = &self.usd_inr_fx {
                                            q.inr = Some(u * fx);
                                        }
                                        if let Some(o) = open.filter(|&x| x > 0.0) {
                                            q.chg_24h = Some(((u - o) / o) * 100.0);
                                        }
                                        if let Some(v) = vol {
                                            q.volume_24h_usd = Some(v * u);
                                        }
                                        q.source = "KRAKEN_REST".to_string();
                                        q.freshness = Freshness::Live;
                                        q.updated_unix = now;
                                        let hist = self.history_ring.entry(coin).or_default();
                                        hist.push(u);
                                        if hist.len() > 64 {
                                            hist.remove(0);
                                        }
                                        q.history_usd = hist.clone();
                                        any_live = true;
                                    }
                                }
                            }
                            if any_live {
                                self.kraken_health.status = Freshness::Live;
                                self.kraken_health.last_ok_unix = Some(now);
                                self.kraken_health.latency_ms =
                                    Some(t1.elapsed().as_millis() as u64);
                                self.kraken_health.last_error = None;
                            }
                        }
                    }
                }
                Err(e) => {
                    self.kraken_health.retries += 1;
                    self.kraken_health.status = Freshness::Unavailable;
                    self.kraken_health.last_error = Some(e);
                }
            }
        }

        if any_live {
            self.cache.store_live(quotes);
        } else {
            self.cache.mark_fallback_used();
            self.cg_health.cache_hits += 1;
        }
    }
}
