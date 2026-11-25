use std::fmt::Write;
use std::path::Path;

use crate::mining_engine::{format_hms, load_session_history};

#[derive(Debug, Clone)]
pub struct FinancialLedgerRow {
    pub utc_iso8601: String,
    pub asset: String,
    pub algo: String,
    pub source_kind: &'static str, // "CONFIRMED_ONCHAIN_RPC" | "ESTIMATED_POOL_UNCONFIRMED" | "SIMULATED_LOCAL" | "ENERGY_COST"
    pub quantity_atomic: i128,
    pub spot_usd_at_time: f64,
    pub kwh_consumed: f64,
    pub electricity_cost_usd: f64,
    pub txid_or_ref: String,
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
        rows.push(FinancialLedgerRow {
            utc_iso8601: format_hms(s.started_unix),
            asset: "MULTI".to_string(),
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
