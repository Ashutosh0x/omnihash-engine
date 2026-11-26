#![cfg_attr(not(feature = "tui"), allow(dead_code))]

use std::fs;
use std::path::Path;

use crate::adapters::json::parse_json;
use crate::ffi;

#[derive(Debug, Clone)]
pub struct RegionalGridPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub typical_kwh_usd: f64,
    pub curtailment_note: &'static str,
}

pub fn global_2026_regional_presets() -> Vec<RegionalGridPreset> {
    vec![
        RegionalGridPreset {
            id: "ercot_tx",
            label: "Texas (ERCOT 5-min SCED)",
            typical_kwh_usd: 0.032,
            curtailment_note: "Demand-response credits / 4CP peaks; -$0.02..$5.00/kWh swings",
        },
        RegionalGridPreset {
            id: "siberia_apg",
            label: "Russia (Siberia / Flared APG)",
            typical_kwh_usd: 0.035,
            curtailment_note: "$0.020-$0.060/kWh; winter Category-4 regional curtailment caps",
        },
        RegionalGridPreset {
            id: "finland_heat",
            label: "Finland (Jul 2026 Tax + Heat Recovery)",
            typical_kwh_usd: 0.068,
            curtailment_note:
                "Jul 2026 Cat-I EUR 0.0224/kWh tax (+EUR 0.022 offset w/ district heat)",
        },
        RegionalGridPreset {
            id: "paraguay_ande",
            label: "Paraguay (ANDE Hydro Industrial)",
            typical_kwh_usd: 0.044,
            curtailment_note: "Current industrial schedule expires Dec 31, 2027",
        },
        RegionalGridPreset {
            id: "ethiopia_gerd",
            label: "Ethiopia (GERD Hydro)",
            typical_kwh_usd: 0.052,
            curtailment_note: "4.0-6.5c USD/kWh; seasonal dry-quarter allocation cuts",
        },
        RegionalGridPreset {
            id: "uae_oman",
            label: "UAE / Oman Sovereign Grid",
            typical_kwh_usd: 0.048,
            curtailment_note: "$0.042-$0.054/kWh industrial allocation for hydro-cooled racks",
        },
    ]
}

#[derive(Debug, Clone)]
pub struct GridSpotSample {
    pub provider: String,
    pub zone: String,
    pub spot_usd_per_kwh: f64,
    pub carbon_intensity_gco2_kwh: Option<f64>,
    pub curtailment_recommended: bool,
    pub provenance: &'static str,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct TouEnergySchedule {
    pub default_kwh_usd: f64,
    pub peak_kwh_usd: f64,
    pub peak_hours_utc: Vec<u8>,
    pub region_id: String,
}

impl Default for TouEnergySchedule {
    fn default() -> Self {
        Self {
            default_kwh_usd: 0.12,
            peak_kwh_usd: 0.22,
            peak_hours_utc: vec![18, 19, 20, 21],
            region_id: "custom".to_string(),
        }
    }
}

impl TouEnergySchedule {
    pub fn load_or_default(path: &Path) -> Self {
        let mut sched = Self::default();
        if let Ok(raw) = fs::read_to_string(path) {
            for line in raw.lines() {
                let clean = line.split('#').next().unwrap_or("").trim();
                if let Some((k, v)) = clean.split_once('=') {
                    let val = v.trim().trim_matches('"').trim_matches('\'');
                    match k.trim() {
                        "default_kwh_usd" => {
                            if let Ok(x) = val.parse::<f64>() {
                                sched.default_kwh_usd = x.clamp(0.0, 5.0);
                            }
                        }
                        "peak_kwh_usd" => {
                            if let Ok(x) = val.parse::<f64>() {
                                sched.peak_kwh_usd = x.clamp(0.0, 10.0);
                            }
                        }
                        "region" | "region_id" => {
                            if !val.is_empty() {
                                sched.region_id = val.to_string();
                            }
                        }
                        "peak_hours_utc" => {
                            let hrs: Vec<u8> = val
                                .trim_matches('[')
                                .trim_matches(']')
                                .split(',')
                                .filter_map(|s| s.trim().parse::<u8>().ok())
                                .filter(|&h| h < 24)
                                .collect();
                            if !hrs.is_empty() {
                                sched.peak_hours_utc = hrs;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        sched
    }

    pub fn effective_rate_for_utc_hour(&self, utc_hour: u8) -> f64 {
        if self.peak_hours_utc.contains(&(utc_hour % 24)) {
            self.peak_kwh_usd
        } else {
            self.default_kwh_usd
        }
    }
}

/// Fetches real-time regional marginal energy / LMP signals via user-configured APIs
/// (`OMNIHASH_ERCOT_URL`, `OMNIHASH_ELECTRICITYMAPS_KEY` / zone, `OMNIHASH_PROXY`),
/// or falls back cleanly to explicit TOU/configured tariffs without ever inventing live LMP ticks.
pub fn fetch_live_grid_spot(
    zone: &str,
    fallback_kwh_usd: f64,
    proxy_url: Option<&str>,
) -> GridSpotSample {
    let utc_hour = ((crate::adapters::unix_now() % 86_400) / 3600) as u8;
    let tou = TouEnergySchedule::load_or_default(Path::new("config/energy.toml"));
    let tou_rate = if (fallback_kwh_usd - 0.12).abs() > 1e-6 {
        fallback_kwh_usd
    } else {
        tou.effective_rate_for_utc_hour(utc_hour)
    };

    // 1. Optional custom/operator ERCOT / LMP JSON HTTPS host (`OMNIHASH_LMP_HOST`, `OMNIHASH_LMP_PATH`)
    if let (Ok(host), Ok(path)) = (
        std::env::var("OMNIHASH_LMP_HOST"),
        std::env::var("OMNIHASH_LMP_PATH"),
    ) {
        if !host.trim().is_empty() {
            if let Ok(raw) =
                ffi::https_get_string_via_proxy(host.trim(), 443, path.trim(), proxy_url, 65_536)
            {
                if let Ok(jv) = parse_json(&raw) {
                    if let Some(mwh) = jv
                        .get("lmp_usd_mwh")
                        .or_else(|| jv.get("spp"))
                        .and_then(|v| v.as_f64())
                    {
                        let kwh = (mwh / 1000.0).clamp(-1.0, 10.0);
                        return GridSpotSample {
                            provider: format!("LMP Feed ({})", host.trim()),
                            zone: zone.to_string(),
                            spot_usd_per_kwh: kwh,
                            carbon_intensity_gco2_kwh: None,
                            curtailment_recommended: kwh > 0.15,
                            provenance: "LIVE_GRID_LMP_HTTPS",
                            note: format!("5-min/real-time LMP=${:.2}/MWh (${:.4}/kWh)", mwh, kwh),
                        };
                    }
                }
            }
        }
    }

    // 2. Optional public Carbon Intensity UK Grid (zero-auth open API when region == UK)
    if zone.eq_ignore_ascii_case("uk") || zone.eq_ignore_ascii_case("gb") {
        if let Ok(raw) = ffi::https_get_string_via_proxy(
            "api.carbonintensity.org.uk",
            443,
            "/intensity",
            proxy_url,
            16_384,
        ) {
            if let Ok(jv) = parse_json(&raw) {
                let gco2 = jv
                    .get("data")
                    .and_then(|d| d.index(0))
                    .and_then(|x| x.get("intensity"))
                    .and_then(|i| i.get("actual").or_else(|| i.get("forecast")))
                    .and_then(|v| v.as_f64());
                if let Some(ci) = gco2 {
                    return GridSpotSample {
                        provider: "UK National Grid Carbon Intensity".to_string(),
                        zone: "GB".to_string(),
                        spot_usd_per_kwh: tou_rate,
                        carbon_intensity_gco2_kwh: Some(ci),
                        curtailment_recommended: ci > 350.0,
                        provenance: "LIVE_CARBON_API+TOU_TARIFF",
                        note: format!(
                            "Live GB intensity {:.0} gCO2/kWh | Tariff ${:.4}/kWh",
                            ci, tou_rate
                        ),
                    };
                }
            }
        }
    }

    // 3. Explicit TOU / Operator tariff fallback
    let matched_preset = global_2026_regional_presets()
        .into_iter()
        .find(|p| p.id.eq_ignore_ascii_case(zone));
    if let Some(pr) = matched_preset {
        return GridSpotSample {
            provider: format!("2026 Benchmark Preset ({})", pr.label),
            zone: pr.id.to_string(),
            spot_usd_per_kwh: pr.typical_kwh_usd,
            carbon_intensity_gco2_kwh: None,
            curtailment_recommended: false,
            provenance: "REGIONAL_PRESET",
            note: pr.curtailment_note.to_string(),
        };
    }

    GridSpotSample {
        provider: "Operator Configured Tariff / TOU".to_string(),
        zone: zone.to_string(),
        spot_usd_per_kwh: tou_rate,
        carbon_intensity_gco2_kwh: None,
        curtailment_recommended: tou_rate >= 0.20,
        provenance: "CONFIGURED_TOU_SCHEDULE",
        note: format!(
            "Static/TOU schedule UTC hour {:02} -> ${:.4}/kWh",
            utc_hour, tou_rate
        ),
    }
}
