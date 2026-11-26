use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerSourceKind {
    NvmlSensor,
    CpuRaplMsr,
    LhmPawnIoBridge,
    OsTdpEstimate,
    SmartPduWallMeter,
    ModbusTcpPdu,
    CalibratedComposite,
}

impl PowerSourceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::NvmlSensor => "NVML_SENSOR",
            Self::CpuRaplMsr => "CPU_RAPL_MSR",
            Self::LhmPawnIoBridge => "PAWNIO_LHM_SENSOR",
            Self::OsTdpEstimate => "OS_TDP_ESTIMATE",
            Self::SmartPduWallMeter => "SMART_PDU_WALL",
            Self::ModbusTcpPdu => "MODBUS_TCP_PDU",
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

pub fn validate_lan_or_loopback(addr: &SocketAddr) -> Result<(), String> {
    if !addr.ip().is_loopback() && !is_rfc1918_private(addr) {
        return Err(
            "Security policy: Local hardware bridge / PDU endpoint must be loopback or RFC1918 LAN"
                .to_string(),
        );
    }
    Ok(())
}

pub fn poll_local_smart_pdu_watts(
    addr: SocketAddr,
    path: &str,
    timeout: Duration,
) -> Result<f64, String> {
    validate_lan_or_loopback(&addr)?;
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
        .take(32 * 1024)
        .read_to_string(&mut buf)
        .map_err(|e| format!("PDU read: {}", e))?;

    let body = buf
        .split("\r\n\r\n")
        .nth(1)
        .ok_or_else(|| "Malformed HTTP response from Smart PDU".to_string())?;
    extract_watts_from_pdu_json(body)
}

#[derive(Debug, Clone)]
pub struct LhmCpuBridgeReading {
    pub cpu_package_watts: Option<f64>,
    pub cpu_temp_c: Option<f64>,
    pub source_label: &'static str,
}

/// Optional read-only LibreHardwareMonitor / PawnIO JSON web-bridge reader (`http://127.0.0.1:8085/data.json`),
/// never using unsafe `WinRing0` drivers.
pub fn poll_lhm_cpu_bridge(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<LhmCpuBridgeReading, String> {
    validate_lan_or_loopback(&addr)?;
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("LHM connect: {}", e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "GET /data.json HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
        addr
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("LHM write: {}", e))?;
    let mut raw = String::new();
    stream
        .take(256 * 1024)
        .read_to_string(&mut raw)
        .map_err(|e| format!("LHM read: {}", e))?;
    let body = raw
        .split("\r\n\r\n")
        .nth(1)
        .ok_or_else(|| "Invalid LHM HTTP response".to_string())?;

    let cpu_w = extract_named_metric_value(body, &["\"cpu_package_watts\":", "\"PackagePowerW\":"])
        .or_else(|| extract_lhm_node_value(body, &["\"CPU Package\"", "\"Package\""]))
        .or_else(|| extract_watts_from_pdu_json(body).ok());
    let cpu_c =
        extract_named_metric_value(body, &["\"cpu_temp_c\":", "\"TctlTempC\":"]).or_else(|| {
            extract_lhm_node_value(
                body,
                &["\"Core Average\"", "\"CPU Package\"", "\"Tctl/Tdie\""],
            )
        });
    if cpu_w.is_none() && cpu_c.is_none() {
        return Err("LHM bridge JSON did not report CPU watts or temp".to_string());
    }
    Ok(LhmCpuBridgeReading {
        cpu_package_watts: cpu_w,
        cpu_temp_c: cpu_c,
        source_label: "PAWNIO_LHM_SENSOR",
    })
}

fn extract_lhm_node_value(body: &str, labels: &[&str]) -> Option<f64> {
    for lbl in labels {
        if let Some(pos) = body.find(lbl) {
            let slice = &body[pos + lbl.len()..];
            if let Some(vpos) = slice.find("\"Value\"") {
                let after = slice[vpos + 7..].trim_start();
                if let Some(q) = after.find('"') {
                    let num: String = after[q + 1..]
                        .chars()
                        .skip_while(|c| !c.is_ascii_digit() && *c != '-')
                        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
                        .collect();
                    if let Ok(v) = num.parse::<f64>() {
                        if v.is_finite() {
                            return Some(v);
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_named_metric_value(body: &str, keys: &[&str]) -> Option<f64> {
    for key in keys {
        if let Some(pos) = body.find(key) {
            let rest = body[pos + key.len()..].trim_start();
            let num_str: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
                .collect();
            if let Ok(v) = num_str.parse::<f64>() {
                if v.is_finite() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Pure-`std` Modbus-TCP (`MBAP` Function Code `0x03`) single-register power reader (`deci-Watts` / `Watts`)
/// strictly gated to loopback or RFC1918 LAN PDUs (`P4`).
pub fn modbus_tcp_read_holding_u16(
    addr: SocketAddr,
    unit_id: u8,
    register: u16,
    timeout: Duration,
) -> Result<u16, String> {
    validate_lan_or_loopback(&addr)?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Modbus-TCP connect: {}", e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut frame = [0u8; 12];
    frame[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Transaction ID
    frame[2..4].copy_from_slice(&0x0000u16.to_be_bytes()); // Protocol ID = 0 (Modbus)
    frame[4..6].copy_from_slice(&6u16.to_be_bytes()); // Length
    frame[6] = unit_id;
    frame[7] = 0x03; // Read Holding Registers
    frame[8..10].copy_from_slice(&register.to_be_bytes());
    frame[10..12].copy_from_slice(&1u16.to_be_bytes()); // Quantity = 1 register

    stream
        .write_all(&frame)
        .map_err(|e| format!("Modbus write: {}", e))?;
    let mut hdr = [0u8; 9];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("Modbus read header: {}", e))?;
    if hdr[7] == 0x83 {
        return Err(format!("Modbus exception code {}", hdr[8]));
    }
    if hdr[7] != 0x03 || hdr[8] < 2 {
        return Err("Unexpected Modbus-TCP response framing".to_string());
    }
    let mut val = [0u8; 2];
    stream
        .read_exact(&mut val)
        .map_err(|e| format!("Modbus read value: {}", e))?;
    Ok(u16::from_be_bytes(val))
}

/// Pure-`std` Modbus-TCP coil switch (`0x05`) for Smart-PDU curtailment, gated behind explicit authorization.
pub fn modbus_tcp_write_coil_authorized(
    addr: SocketAddr,
    unit_id: u8,
    coil: u16,
    turn_on: bool,
    explicit_curtailment_authorized: bool,
    timeout: Duration,
) -> Result<(), String> {
    if !explicit_curtailment_authorized {
        return Err(
            "CURTAILMENT BLOCKED: Explicit `--authorize-curtailment` permission required for Modbus-TCP coil write"
                .to_string(),
        );
    }
    validate_lan_or_loopback(&addr)?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Modbus-TCP connect: {}", e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut frame = [0u8; 12];
    frame[0..2].copy_from_slice(&0x0002u16.to_be_bytes());
    frame[4..6].copy_from_slice(&6u16.to_be_bytes());
    frame[6] = unit_id;
    frame[7] = 0x05; // Write Single Coil
    frame[8..10].copy_from_slice(&coil.to_be_bytes());
    frame[10..12].copy_from_slice(&(if turn_on { 0xFF00u16 } else { 0x0000u16 }).to_be_bytes());
    stream.write_all(&frame).map_err(|e| e.to_string())?;

    let mut echo = [0u8; 12];
    stream.read_exact(&mut echo).map_err(|e| e.to_string())?;
    if echo[7] != 0x05 {
        return Err("Modbus coil write echo mismatch".to_string());
    }
    Ok(())
}

fn is_rfc1918_private(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback(),
    }
}

pub fn extract_watts_from_pdu_json(body: &str) -> Result<f64, String> {
    extract_named_metric_value(body, &["\"apower\":", "\"power\":", "\"Power\":"])
        .ok_or_else(|| "Power watt field not found in Smart PDU payload".to_string())
}
