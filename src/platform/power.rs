use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerSourceKind {
    NvmlSensor,
    CpuRaplMsr,
    OsTdpEstimate,
    SmartPduWallMeter,
    CalibratedComposite,
}

impl PowerSourceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::NvmlSensor => "NVML_SENSOR",
            Self::CpuRaplMsr => "CPU_RAPL_MSR",
            Self::OsTdpEstimate => "OS_TDP_ESTIMATE",
            Self::SmartPduWallMeter => "SMART_PDU_WALL",
            Self::CalibratedComposite => "CALIBRATED_PSU_MODEL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PowerSample {
    pub gpu_watts: f64,
    pub cpu_watts: f64,
    pub cpu_source: PowerSourceKind,
    pub wall_watts: f64,
    pub wall_source: PowerSourceKind,
    pub psu_efficiency_assumed: f64,
    pub sampled_at: Instant,
}

impl PowerSample {
    pub fn hourly_electricity_cost(&self, usd_per_kwh: f64) -> f64 {
        (self.wall_watts / 1000.0) * usd_per_kwh.max(0.0)
    }

    pub fn build(
        gpu_watts: f64,
        cpu_watts: f64,
        cpu_source: PowerSourceKind,
        pdu_wall_watts: Option<f64>,
        platform_idle_watts: f64,
        psu_efficiency: f64,
    ) -> Self {
        let eff = psu_efficiency.clamp(0.70, 0.96);
        let (wall_watts, wall_source) = match pdu_wall_watts {
            Some(w) if w.is_finite() && w > 0.0 => (w, PowerSourceKind::SmartPduWallMeter),
            _ => (
                (gpu_watts + cpu_watts + platform_idle_watts.max(0.0)) / eff,
                PowerSourceKind::CalibratedComposite,
            ),
        };
        Self {
            gpu_watts,
            cpu_watts,
            cpu_source,
            wall_watts,
            wall_source,
            psu_efficiency_assumed: eff,
            sampled_at: Instant::now(),
        }
    }
}

pub fn poll_local_smart_pdu_watts(
    addr: SocketAddr,
    path: &str,
    timeout: Duration,
) -> Result<f64, String> {
    if !addr.ip().is_loopback() && !is_rfc1918_private(&addr) {
        return Err(
            "Security policy: Smart PDU endpoint must be loopback or RFC1918 LAN".to_string(),
        );
    }
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("PDU connect: {}", e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, addr
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("PDU write: {}", e))?;

    let mut buf = String::with_capacity(2048);
    stream
        .take(16 * 1024)
        .read_to_string(&mut buf)
        .map_err(|e| format!("PDU read: {}", e))?;

    let body = buf
        .split("\r\n\r\n")
        .nth(1)
        .ok_or_else(|| "Malformed HTTP response from Smart PDU".to_string())?;
    extract_watts_from_pdu_json(body)
}

fn is_rfc1918_private(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback(),
    }
}

pub fn extract_watts_from_pdu_json(body: &str) -> Result<f64, String> {
    for key in ["\"apower\":", "\"power\":", "\"Power\":"] {
        if let Some(pos) = body.find(key) {
            let rest = body[pos + key.len()..].trim_start();
            let num_str: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
                .collect();
            if let Ok(val) = num_str.parse::<f64>() {
                return Ok(val);
            }
        }
    }
    Err("Power watt field not found in Smart PDU payload".to_string())
}
