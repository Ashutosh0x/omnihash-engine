#![allow(dead_code)]

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum WorkloadKind {
    MineSha256d,
    MineScrypt,
    MineRandomX,
    AiInference { model_id: String },
    IdleCurtailment,
}

#[derive(Debug, Clone)]
pub struct ImmutableSafetyPolicy {
    pub hard_max_gpu_temp_c: f32,
    pub hard_max_cpu_temp_c: f32,
    pub hard_max_wall_watts: f64,
    pub approved_pool_hosts: HashSet<String>,
    pub approved_watch_addresses: HashSet<String>,
    pub min_dwell_time: Duration,
    pub min_switch_gain_pct: f64,
}

#[derive(Debug, Clone)]
pub struct WorkloadCandidate {
    pub kind: WorkloadKind,
    pub target_host: Option<String>,
    pub payout_address: Option<String>,
    pub expected_gross_usd_per_hr: f64,
    pub expected_wall_watts: f64,
    pub wear_penalty_usd_hr: f64,
    pub forecast_confidence: f64,
    pub source: &'static str,
}

#[derive(Debug, Clone)]
pub struct ExplainableDecision {
    pub chosen: WorkloadKind,
    pub net_usd_per_hr: f64,
    pub spot_kwh_usd: f64,
    pub reason: String,
    pub safety_overrides_applied: Vec<String>,
}

/// Optional read-only probe checking if a local AI inference daemon (e.g. `llama.cpp` server on RFC1918/loopback)
/// is healthy and eligible to join `WorkloadGovernor`'s hybrid PoW <-> AI/HPC auction (`P5`).
pub fn probe_local_ai_inference_slot(addr: SocketAddr, timeout: Duration) -> bool {
    if !addr.ip().is_loopback()
        && match addr.ip() {
            std::net::IpAddr::V4(ip) => !ip.is_private(),
            std::net::IpAddr::V6(_) => true,
        }
    {
        return false;
    }
    let Ok(mut s) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let req = format!(
        "GET /health HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
        addr
    );
    if s.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut resp = String::new();
    if s.take(4096).read_to_string(&mut resp).is_err() {
        return false;
    }
    resp.contains("200")
}

pub struct WorkloadGovernor {
    policy: ImmutableSafetyPolicy,
    current_workload: WorkloadKind,
    last_switch_at: Instant,
}

impl WorkloadGovernor {
    pub fn new(policy: ImmutableSafetyPolicy) -> Self {
        Self {
            policy,
            current_workload: WorkloadKind::IdleCurtailment,
            last_switch_at: Instant::now() - Duration::from_secs(3600),
        }
    }

    pub fn decide(
        &mut self,
        gpu_temp_c: f32,
        cpu_temp_c: f32,
        spot_kwh_usd: f64,
        candidates: &[WorkloadCandidate],
    ) -> ExplainableDecision {
        let mut overrides = Vec::new();

        if gpu_temp_c >= self.policy.hard_max_gpu_temp_c
            || cpu_temp_c >= self.policy.hard_max_cpu_temp_c
        {
            overrides.push(format!(
                "THERMAL_CUTOFF(gpu={:.1}C/{:.1}C, cpu={:.1}C/{:.1}C)",
                gpu_temp_c,
                self.policy.hard_max_gpu_temp_c,
                cpu_temp_c,
                self.policy.hard_max_cpu_temp_c
            ));
            self.current_workload = WorkloadKind::IdleCurtailment;
            self.last_switch_at = Instant::now();
            return ExplainableDecision {
                chosen: WorkloadKind::IdleCurtailment,
                net_usd_per_hr: 0.0,
                spot_kwh_usd,
                reason: "Deterministic thermal safety limit triggered curtailment".to_string(),
                safety_overrides_applied: overrides,
            };
        }

        let mut valid_scored: Vec<(&WorkloadCandidate, f64)> = Vec::new();
        for c in candidates {
            if c.expected_wall_watts > self.policy.hard_max_wall_watts {
                overrides.push(format!("REJECTED_{:?}_POWER_CAP", c.kind));
                continue;
            }
            if let Some(host) = &c.target_host {
                if !self.policy.approved_pool_hosts.contains(host) {
                    overrides.push(format!("BLOCKED_UNAPPROVED_POOL:{}", host));
                    continue;
                }
            }
            if let Some(addr) = &c.payout_address {
                if !self.policy.approved_watch_addresses.contains(addr) {
                    overrides.push("BLOCKED_UNAPPROVED_PAYOUT_ADDRESS".to_string());
                    continue;
                }
            }
            if c.source == "AI_FORECAST" && c.forecast_confidence < 0.40 {
                overrides.push("FALLBACK_LOW_AI_CONFIDENCE".to_string());
                continue;
            }

            let elec_usd_hr = (c.expected_wall_watts / 1000.0) * spot_kwh_usd;
            let net_usd_hr = c.expected_gross_usd_per_hr - elec_usd_hr - c.wear_penalty_usd_hr;
            valid_scored.push((c, net_usd_hr));
        }

        valid_scored.sort_by(|a, b| b.1.total_cmp(&a.1));

        let Some((best, best_net)) = valid_scored.first().copied() else {
            return ExplainableDecision {
                chosen: WorkloadKind::IdleCurtailment,
                net_usd_per_hr: 0.0,
                spot_kwh_usd,
                reason: "No candidate passed deterministic safety policy; curtailing".to_string(),
                safety_overrides_applied: overrides,
            };
        };

        if best_net <= 0.0 {
            self.current_workload = WorkloadKind::IdleCurtailment;
            return ExplainableDecision {
                chosen: WorkloadKind::IdleCurtailment,
                net_usd_per_hr: 0.0,
                spot_kwh_usd,
                reason: format!(
                    "Net $/hr negative ({:.5}) at ${:.4}/kWh; curtailing",
                    best_net, spot_kwh_usd
                ),
                safety_overrides_applied: overrides,
            };
        }

        let current_net = valid_scored
            .iter()
            .find(|(c, _)| c.kind == self.current_workload)
            .map(|(_, net)| *net)
            .unwrap_or(0.0);

        let dwell_elapsed = self.last_switch_at.elapsed() >= self.policy.min_dwell_time;
        let switch_gain_ok = current_net <= 0.0
            || ((best_net - current_net) / current_net.abs()) * 100.0
                >= self.policy.min_switch_gain_pct;

        if best.kind != self.current_workload && (!dwell_elapsed || !switch_gain_ok) {
            return ExplainableDecision {
                chosen: self.current_workload.clone(),
                net_usd_per_hr: current_net,
                spot_kwh_usd,
                reason: format!(
                    "Holding {:?} due to hysteresis (dwell_ok={}, gain_ok={})",
                    self.current_workload, dwell_elapsed, switch_gain_ok
                ),
                safety_overrides_applied: overrides,
            };
        }

        if best.kind != self.current_workload {
            self.current_workload = best.kind.clone();
            self.last_switch_at = Instant::now();
        }

        ExplainableDecision {
            chosen: best.kind.clone(),
            net_usd_per_hr: best_net,
            spot_kwh_usd,
            reason: format!(
                "Selected {:?} via {} (net=${:.5}/hr, spot=${:.4}/kWh)",
                best.kind, best.source, best_net, spot_kwh_usd
            ),
            safety_overrides_applied: overrides,
        }
    }
}
