use std::fmt::Write;
use std::path::Path;

use crate::mining_engine::{format_hms, load_session_history};

#[derive(Debug, Clone)]
pub struct FinancialLedgerRow {
    pub utc_iso8601: String,
    pub asset: String,
    pub algo: String,
    pub source_kind: &'static str, // "CONFIRMED_ONCHAIN_RPC" | "ESTIMATED_POOL_UNCONFIRMED" | "SIMULATED_LOCAL" | "ENERGY_COST" | "AUXPOW_MERGED_LOT"
    pub quantity_atomic: i128,
    pub spot_usd_at_time: f64,
    pub kwh_consumed: f64,
    pub electricity_cost_usd: f64,
    pub txid_or_ref: String,
}

#[derive(Debug, Clone)]
pub struct AuxPowMergeInput<'a> {
    pub utc_iso8601: &'a str,
    pub primary_asset: &'a str,
    pub primary_atomic: i128,
    pub primary_spot_usd: f64,
    pub merged_asset: &'a str,
    pub merged_atomic: i128,
    pub merged_spot_usd: f64,
    pub algo: &'a str,
    pub kwh_consumed: f64,
    pub kwh_cost_usd: f64,
    pub txid: &'a str,
}

/// Separate primary PoW coinbase/pool lot and AuxPoW merged-chain lot (`LTC`+`DOGE` or `XMR`+`XTM`)
/// for accurate multi-jurisdiction cost-basis accounting (`P8`).
pub fn build_auxpow_merged_rows(inp: &AuxPowMergeInput<'_>) -> Vec<FinancialLedgerRow> {
    let power_cost = inp.kwh_consumed.max(0.0) * inp.kwh_cost_usd.max(0.0);
    vec![
        FinancialLedgerRow {
            utc_iso8601: inp.utc_iso8601.to_string(),
            asset: inp.primary_asset.to_string(),
            algo: inp.algo.to_string(),
            source_kind: "CONFIRMED_ONCHAIN_RPC",
            quantity_atomic: inp.primary_atomic,
            spot_usd_at_time: inp.primary_spot_usd,
            kwh_consumed: inp.kwh_consumed,
            electricity_cost_usd: power_cost,
            txid_or_ref: inp.txid.to_string(),
        },
        FinancialLedgerRow {
            utc_iso8601: inp.utc_iso8601.to_string(),
            asset: inp.merged_asset.to_string(),
            algo: format!("{}+AuxPoW", inp.algo),
            source_kind: "AUXPOW_MERGED_LOT",
            quantity_atomic: inp.merged_atomic,
            spot_usd_at_time: inp.merged_spot_usd,
            kwh_consumed: 0.0, // Merged chain incurs zero incremental electricity cost
            electricity_cost_usd: 0.0,
            txid_or_ref: format!("{}-auxpow", inp.txid),
        },
    ]
}

pub fn export_tax_csv(rows: &[FinancialLedgerRow]) -> String {
    let mut out = String::from(
        "utc_iso8601,asset,algo,source_kind,quantity_atomic,spot_usd,kwh_consumed,electricity_cost_usd,txid_or_ref\n",
    );
    for r in rows {
        let safe_ref = r.txid_or_ref.replace(',', "_").replace('\n', "");
        let _ = writeln!(
            out,
            "{},{},{},{},{},{:.4},{:.6},{:.4},{}",
            r.utc_iso8601,
            r.asset,
            r.algo,
            r.source_kind,
            r.quantity_atomic,
            r.spot_usd_at_time,
            r.kwh_consumed,
            r.electricity_cost_usd,
            safe_ref
        );
    }
    out
}

pub fn build_tax_csv_from_mining_reports(dir: &Path, kwh_cost_usd: f64) -> String {
    let sessions = load_session_history(dir);
    let mut rows = Vec::new();
    for s in sessions {
        let est_kwh = 0.045 * (s.runtime_secs as f64 / 3600.0);
        let inferred_asset = if s.mode.contains("monero") || s.mode.contains("randomx") {
            "XMR+XTM"
        } else if s.mode.contains("litecoin") || s.mode.contains("scrypt") {
            "LTC+DOGE"
        } else if s.mode.contains("sha256d") || s.mode.contains("btc") {
            "BTC"
        } else {
            "MULTI"
        };
        rows.push(FinancialLedgerRow {
            utc_iso8601: format_hms(s.started_unix),
            asset: inferred_asset.to_string(),
            algo: s.mode.clone(),
            source_kind: if s.is_simulated {
                "SIMULATED_LOCAL"
            } else {
                "ESTIMATED_POOL_UNCONFIRMED"
            },
            quantity_atomic: 0,
            spot_usd_at_time: 0.0,
            kwh_consumed: est_kwh,
            electricity_cost_usd: est_kwh * kwh_cost_usd,
            txid_or_ref: s.session_id,
        });
    }
    export_tax_csv(&rows)
}
