#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::adapters::json::parse_json;
use crate::platform::power::validate_lan_or_loopback;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsicVendor {
    BraiinsOsPlus,
    LuxOs,
    AntminerCgminer,
    WhatsminerBtminer,
    Sealminer,
}

impl AsicVendor {
    pub fn label(self) -> &'static str {
        match self {
            Self::BraiinsOsPlus => "Braiins OS+",
            Self::LuxOs => "LuxOS",
            Self::AntminerCgminer => "Antminer CGMiner",
            Self::WhatsminerBtminer => "Whatsminer BTMiner",
            Self::Sealminer => "Bitdeer Sealminer",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AsicTelemetry {
    pub unit_id: String,
    pub endpoint: SocketAddr,
    pub vendor: AsicVendor,
    pub hashrate_ths: f64,
    pub power_watts: f64,
    pub j_per_th: f64,
    pub max_chip_temp_c: f64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub online: bool,
    pub status_note: String,
}

/// Pure-std CGMiner / LuxOS / Whatsminer BTMiner TCP JSON API poller (`port 4028` / loopback/RFC1918 LAN).
pub fn poll_cgminer_asic(
    unit_id: &str,
    endpoint: SocketAddr,
    vendor: AsicVendor,
    timeout: Duration,
) -> Result<AsicTelemetry, String> {
    validate_lan_or_loopback(&endpoint)?;
    let mut sock = TcpStream::connect_timeout(&endpoint, timeout)
        .map_err(|e| format!("ASIC connect {}: {}", endpoint, e))?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let cmd = match vendor {
        AsicVendor::WhatsminerBtminer => "{\"cmd\":\"summary\"}\n",
        _ => "{\"command\":\"summary\"}\n",
    };
    sock.write_all(cmd.as_bytes())
        .map_err(|e| format!("ASIC write: {}", e))?;

    let mut raw = String::new();
    sock.take(64 * 1024)
        .read_to_string(&mut raw)
        .map_err(|e| format!("ASIC read: {}", e))?;
    let cleaned = raw.trim_end_matches('\0').trim();
    let jv = parse_json(cleaned)?;

    let summary_obj = jv
        .get("SUMMARY")
        .and_then(|s| s.index(0))
        .or_else(|| jv.get("Msg"))
        .unwrap_or(&jv);

    let hashrate_ths = if let Some(mhs) = summary_obj
        .get("MHS 5s")
        .or_else(|| summary_obj.get("MHS av"))
        .or_else(|| summary_obj.get("HS RT"))
        .and_then(|v| v.as_f64())
    {
        mhs / 1_000_000.0
    } else if let Some(ghs) = summary_obj.get("GHS av").and_then(|v| v.as_f64()) {
        ghs / 1_000.0
    } else {
        0.0
    };
    let power_watts = summary_obj
        .get("Power")
        .or_else(|| summary_obj.get("Power_W"))
        .and_then(|v| v.as_f64())
        .unwrap_or(3200.0);
    let temp_c = summary_obj
        .get("Temperature")
        .or_else(|| summary_obj.get("Temp"))
        .or_else(|| summary_obj.get("Temp max"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let accepted = summary_obj
        .get("Accepted")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let rejected = summary_obj
        .get("Rejected")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let j_per_th = if hashrate_ths > 0.0 {
        power_watts / hashrate_ths
    } else {
        0.0
    };

    Ok(AsicTelemetry {
        unit_id: unit_id.to_string(),
        endpoint,
        vendor,
        hashrate_ths,
        power_watts,
        j_per_th,
        max_chip_temp_c: temp_c,
        accepted_shares: accepted,
        rejected_shares: rejected,
        online: true,
        status_note: format!(
            "{} online ({:.2} TH/s, {:.0}W, {:.1} J/TH)",
            vendor.label(),
            hashrate_ths,
            power_watts,
            j_per_th
        ),
    })
}

/// Issues a Braiins OS+ REST/HTTP power-target adjustment or pause/resume call on RFC1918/loopback LAN,
/// strictly gated behind `explicit_control_authorized` and safe wattage bounds.
pub fn send_braiins_power_target(
    endpoint: SocketAddr,
    target_watts: u32,
    explicit_control_authorized: bool,
    timeout: Duration,
) -> Result<String, String> {
    if !explicit_control_authorized {
        return Err(
            "FLEET CONTROL BLOCKED: Explicit `--authorize-curtailment` required to scale ASIC power"
                .to_string(),
        );
    }
    if !(500..=15_000).contains(&target_watts) {
        return Err(format!(
            "ASIC target_watts {} outside safe industrial bounds [500..15000]",
            target_watts
        ));
    }
    validate_lan_or_loopback(&endpoint)?;

    let mut sock = TcpStream::connect_timeout(&endpoint, timeout)
        .map_err(|e| format!("Braiins API connect: {}", e))?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let payload = format!("{{\"power_target_watts\":{}}}", target_watts);
    let req = format!(
        "PUT /api/v1/tuner/power-target HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        endpoint,
        payload.len(),
        payload
    );
    sock.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    sock.take(16 * 1024)
        .read_to_string(&mut resp)
        .map_err(|e| e.to_string())?;
    if resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.0 200") || resp.contains("204")
    {
        Ok(format!(
            "Braiins OS+ {} power target scaled cleanly -> {} W",
            endpoint, target_watts
        ))
    } else {
        Err(format!(
            "Braiins OS+ {} rejected power target update",
            endpoint
        ))
    }
}

#[derive(Debug, Clone)]
pub struct NodeConfigSnapshot {
    pub revision: u64,
    pub sha256_hex: String,
    pub allowed_algos: Vec<String>,
    pub max_gpu_temp_c: f32,
    pub max_wall_watts: f64,
}

#[derive(Debug, Clone)]
pub struct FleetNodeState {
    pub node_id: String,
    pub active_revision: u64,
    pub previous_revision: Option<NodeConfigSnapshot>,
    pub last_heartbeat_unix_ms: u64,
    pub healthy: bool,
}

pub struct FleetRegistry {
    pub nodes: BTreeMap<String, FleetNodeState>,
    pub history: BTreeMap<u64, NodeConfigSnapshot>,
    pub asics: BTreeMap<String, AsicTelemetry>,
}

impl FleetRegistry {
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            history: BTreeMap::new(),
            asics: BTreeMap::new(),
        }
    }

    pub fn register_node(&mut self, node: FleetNodeState, initial_cfg: NodeConfigSnapshot) {
        self.history.insert(initial_cfg.revision, initial_cfg);
        self.nodes.insert(node.node_id.clone(), node);
    }

    pub fn update_asic(&mut self, telemetry: AsicTelemetry) {
        self.asics.insert(telemetry.unit_id.clone(), telemetry);
    }

    pub fn aggregate_asic_metrics(&self) -> (f64, f64, f64, f64) {
        let mut total_ths = 0.0;
        let mut total_w = 0.0;
        let mut max_temp = 0.0f64;
        for a in self.asics.values().filter(|a| a.online) {
            total_ths += a.hashrate_ths;
            total_w += a.power_watts;
            if a.max_chip_temp_c > max_temp {
                max_temp = a.max_chip_temp_c;
            }
        }
        let fleet_j_th = if total_ths > 0.0 {
            total_w / total_ths
        } else {
            0.0
        };
        (total_ths, total_w, fleet_j_th, max_temp)
    }

    pub fn stage_batch_update(
        &mut self,
        node_ids: &[String],
        next_cfg: NodeConfigSnapshot,
    ) -> Result<Vec<String>, String> {
        if next_cfg.max_gpu_temp_c > 90.0 || next_cfg.max_wall_watts <= 0.0 {
            return Err(
                "Rejected unsafe fleet config outside deterministic hardware envelope".to_string(),
            );
        }
        let rev = next_cfg.revision;
        self.history.insert(rev, next_cfg);

        let mut updated = Vec::new();
        for id in node_ids {
            if let Some(node) = self.nodes.get_mut(id) {
                if let Some(prev) = self.history.get(&node.active_revision).cloned() {
                    node.previous_revision = Some(prev);
                }
                node.active_revision = rev;
                updated.push(id.clone());
            }
        }
        Ok(updated)
    }

    pub fn rollback_if_unhealthy(&mut self, node_id: &str) -> Option<NodeConfigSnapshot> {
        let node = self.nodes.get_mut(node_id)?;
        if !node.healthy {
            if let Some(prev) = node.previous_revision.take() {
                node.active_revision = prev.revision;
                return Some(prev);
            }
        }
        None
    }
}
