#![allow(dead_code)]

//! Late-2026 BTC Halving & Macro Economics Engine (`P8`):
//! - Epoch 5 reward = 3.125 BTC; Epoch 6 (Block 1,050,000, ~April 2028) reward = 1.5625 BTC
//! - BTC Hashprice (`$/PH/s/day` and `BTC/PH/s/day`)
//! - LTC + Dogecoin (`DOGE`) Scrypt AuxPoW merge economics
//! - Monero (`XMR`) + Tari (`XTM`) RandomX merge economics
//! - P2Pool tier selector (`Main` vs `Mini` vs `Nano`) from measured CPU hashrate

pub const BTC_EPOCH5_SUBSIDY_BTC: f64 = 3.125;
pub const BTC_EPOCH6_SUBSIDY_BTC: f64 = 1.5625;
pub const BTC_EPOCH6_HALVING_HEIGHT: u64 = 1_050_000;
pub const BLOCKS_PER_DAY_BTC: f64 = 144.0;
pub const SATS_PER_BTC: f64 = 100_000_000.0;

#[derive(Debug, Clone)]
pub struct BtcHashpriceMetrics {
    pub network_hashrate_eh_s: f64,
    pub btc_price_usd: f64,
    pub subsidy_btc: f64,
    pub avg_tx_fees_btc_per_block: f64,
    pub btc_per_phs_day: f64,
    pub usd_per_phs_day: f64,
    pub epoch6_usd_per_phs_day: f64,
    pub epoch6_break_even_j_per_th_at_005: f64,
    pub epoch6_break_even_j_per_th_at_012: f64,
}

pub fn compute_btc_hashprice(
    network_hashrate_hs: f64,
    btc_price_usd: f64,
    subsidy_btc: f64,
    avg_tx_fees_btc_per_block: f64,
) -> BtcHashpriceMetrics {
    let safe_net_hs = network_hashrate_hs.max(1e18); // floor 1 EH/s
    let total_block_reward_btc = subsidy_btc.max(0.0) + avg_tx_fees_btc_per_block.max(0.0);
    let daily_network_btc = total_block_reward_btc * BLOCKS_PER_DAY_BTC;
    let phs_share = 1e15 / safe_net_hs;
    let btc_per_phs_day = daily_network_btc * phs_share;
    let usd_per_phs_day = btc_per_phs_day * btc_price_usd.max(0.0);

    // Epoch 6 stress test (1.5625 BTC subsidy + same fee baseline)
    let epoch6_daily_btc =
        (BTC_EPOCH6_SUBSIDY_BTC + avg_tx_fees_btc_per_block.max(0.0)) * BLOCKS_PER_DAY_BTC;
    let epoch6_usd_per_phs_day = epoch6_daily_btc * phs_share * btc_price_usd.max(0.0);

    // 1 PH/s = 1,000 TH/s. Daily revenue per TH/s = epoch6_usd_per_phs_day / 1000.
    // Daily power cost per TH/s at J/TH and $/kWh = (J/TH * 24 / 1000) * kwh_usd.
    // Break-even J/TH = (revenue_per_th_day) / (0.024 * kwh_usd).
    let rev_per_th_epoch6 = epoch6_usd_per_phs_day / 1000.0;
    let be_005 = (rev_per_th_epoch6 / (0.024 * 0.05)).max(0.0);
    let be_012 = (rev_per_th_epoch6 / (0.024 * 0.12)).max(0.0);

    BtcHashpriceMetrics {
        network_hashrate_eh_s: safe_net_hs / 1e18,
        btc_price_usd,
        subsidy_btc,
        avg_tx_fees_btc_per_block,
        btc_per_phs_day,
        usd_per_phs_day,
        epoch6_usd_per_phs_day,
        epoch6_break_even_j_per_th_at_005: be_005,
        epoch6_break_even_j_per_th_at_012: be_012,
    }
}

#[derive(Debug, Clone)]
pub struct ScryptMergeEconomics {
    pub your_hashrate_hs: f64,
    pub ltc_usd_per_day: f64,
    pub doge_usd_per_day: f64,
    pub combined_usd_per_day: f64,
    pub doge_share_pct: f64,
}

/// Model LTC + DOGE Scrypt AuxPoW combined payout (~80-86% from DOGE at late-2026 block rewards).
pub fn compute_ltc_doge_auxpow_economics(
    your_hashrate_hs: f64,
    ltc_net_hs: f64,
    ltc_price_usd: f64,
    doge_price_usd: f64,
) -> ScryptMergeEconomics {
    let net_hs = ltc_net_hs.max(1e14);
    let share = your_hashrate_hs.max(0.0) / net_hs;
    // LTC: ~576 blocks/day * 6.25 LTC = 3,600 LTC/day
    let ltc_usd_per_day = share * 3600.0 * ltc_price_usd.max(0.0);
    // DOGE: ~1,440 blocks/day * 10,000 DOGE = 14,400,000 DOGE/day
    let doge_usd_per_day = share * 14_400_000.0 * doge_price_usd.max(0.0);
    let combined_usd_per_day = ltc_usd_per_day + doge_usd_per_day;
    let doge_share_pct = if combined_usd_per_day > 0.0 {
        (doge_usd_per_day / combined_usd_per_day) * 100.0
    } else {
        0.0
    };
    ScryptMergeEconomics {
        your_hashrate_hs,
        ltc_usd_per_day,
        doge_usd_per_day,
        combined_usd_per_day,
        doge_share_pct,
    }
}

#[derive(Debug, Clone)]
pub struct RandomXMergeEconomics {
    pub your_hashrate_hs: f64,
    pub xmr_usd_per_day: f64,
    pub xtm_usd_per_day: f64,
    pub combined_usd_per_day: f64,
    pub net_usd_per_day_after_power: f64,
    pub break_even_kwh_usd: f64,
}

/// Model Monero (RandomX) + Tari (XTM AuxPoW merge mining with ~0 extra watts).
pub fn compute_xmr_xtm_merge_economics(
    your_hashrate_hs: f64,
    xmr_net_hs: f64,
    xmr_price_usd: f64,
    xtm_daily_bonus_fraction: f64,
    wall_watts: f64,
    kwh_cost_usd: f64,
) -> RandomXMergeEconomics {
    let net_hs = xmr_net_hs.max(1e9);
    let share = your_hashrate_hs.max(0.0) / net_hs;
    // Monero tail emission ~0.6 XMR / 2 min = 432 XMR/day
    let xmr_usd_per_day = share * 432.0 * xmr_price_usd.max(0.0);
    let xtm_usd_per_day = xmr_usd_per_day * xtm_daily_bonus_fraction.clamp(0.0, 2.0);
    let combined_usd_per_day = xmr_usd_per_day + xtm_usd_per_day;
    let kwh_day = (wall_watts.max(0.0) / 1000.0) * 24.0;
    let power_cost_day = kwh_day * kwh_cost_usd.max(0.0);
    let break_even_kwh_usd = if kwh_day > 0.0 {
        combined_usd_per_day / kwh_day
    } else {
        0.0
    };
    RandomXMergeEconomics {
        your_hashrate_hs,
        xmr_usd_per_day,
        xtm_usd_per_day,
        combined_usd_per_day,
        net_usd_per_day_after_power: combined_usd_per_day - power_cost_day,
        break_even_kwh_usd,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2PoolTier {
    Main,
    Mini,
    Nano,
}

impl P2PoolTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Main => "Main",
            Self::Mini => "Mini",
            Self::Nano => "Nano",
        }
    }
}

#[derive(Debug, Clone)]
pub struct P2PoolTierRecommendation {
    pub tier: P2PoolTier,
    pub expected_pplns_window_shares: f64,
    pub rationale: String,
}

/// Recommend P2Pool sidechain tier based on measured RandomX H/s so solo/desktop miners find frequent shares:
/// - `< 3.5 kH/s`: Nano (lowest sidechain diff, ideal for laptops/workstations e.g. ~1.1 kH/s)
/// - `3.5 kH/s .. 25 kH/s`: Mini (mid-range Ryzen desktops)
/// - `>= 25 kH/s`: Main (multi-rig / Threadripper / EPYC fleets)
pub fn recommend_p2pool_tier(hashrate_hs: f64) -> P2PoolTierRecommendation {
    if hashrate_hs < 3_500.0 {
        P2PoolTierRecommendation {
            tier: P2PoolTier::Nano,
            expected_pplns_window_shares: (hashrate_hs / 1_000.0).max(0.2) * 3.0,
            rationale: format!(
                "{hashrate_hs:.1} H/s < 3.5 kH/s: P2Pool-Nano yields reliable PPLNS window shares & Tari XTM merge eligibility with 0% pool fee"
            ),
        }
    } else if hashrate_hs < 25_000.0 {
        P2PoolTierRecommendation {
            tier: P2PoolTier::Mini,
            expected_pplns_window_shares: (hashrate_hs / 5_000.0) * 4.0,
            rationale: format!(
                "{hashrate_hs:.1} H/s fits P2Pool-Mini (balanced variance + 0% fee decentralized payout)"
            ),
        }
    } else {
        P2PoolTierRecommendation {
            tier: P2PoolTier::Main,
            expected_pplns_window_shares: (hashrate_hs / 25_000.0) * 6.0,
            rationale: format!(
                "{hashrate_hs:.1} H/s >= 25 kH/s qualifies for P2Pool-Main low-overhead payout windows"
            ),
        }
    }
}
