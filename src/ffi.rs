use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};

pub const OMNI_ALGO_SHA256D: u32 = 0;
pub const OMNI_ALGO_BLAKE2B: u32 = 1;
pub const OMNI_ALGO_SCRATCHPAD: u32 = 2;
pub const OMNI_ALGO_SCRYPT: u32 = 3;

pub const OMNI_CPU_AUTO: u32 = 0;
pub const OMNI_CPU_FORCE_SCALAR: u32 = 1;
pub const OMNI_CPU_FORCE_SHANI: u32 = 2;
pub const OMNI_CPU_FORCE_AVX2: u32 = 3;

pub const OMNI_WORK_FAST_BENCH: u32 = 1 << 0;
pub const OMNI_WORK_SKIP_LAST_HASH: u32 = 1 << 1;
pub const OMNI_WORK_GPU_YIELD: u32 = 1 << 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OmniHashHardwareInfo {
    pub cpu_brand: [c_char; 64],
    pub cpu_logical_cores: u32,
    pub cpu_physical_cores: u32,
    pub system_ram_bytes: u64,
    pub system_ram_free_bytes: u64,

    pub has_sha_ni: bool,
    pub has_avx2: bool,
    pub has_avx512f: bool,
    pub has_armv8_crypto: bool,
    pub has_rapl: bool,
    pub has_msr_write: bool,

    pub has_nvml: bool,
    pub gpu_name: [c_char; 64],
    pub gpu_vram_bytes: u64,
    pub gpu_default_power_mw: u32,
    pub gpu_min_power_mw: u32,
    pub gpu_max_power_mw: u32,

    pub has_opencl_gpu: bool,
    pub opencl_device_name: [c_char; 64],
    pub opencl_compute_units: u32,
    pub opencl_max_alloc_bytes: u64,

    pub has_cuda_compiled: bool,
    pub os_version: [c_char; 64],
}

impl Default for OmniHashHardwareInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OmniHashTelemetrySnapshot {
    pub timestamp_ns: u64,

    pub cpu_energy_uj: u64,
    pub cpu_energy_measured: bool,
    pub cpu_power_watts: f64,
    pub cpu_util_pct: f64,
    pub cpu_temp_c: f64,
    pub cpu_temp_measured: bool,
    pub cpu_freq_mhz: u32,
    pub cpu_max_freq_mhz: u32,
    pub ram_used_pct: f64,
    pub cpu_power_source: [c_char; 24],

    pub gpu_telemetry_live: bool,
    pub gpu_power_watts: f64,
    pub gpu_temp_c: f64,
    pub gpu_core_clock_mhz: u32,
    pub gpu_mem_clock_mhz: u32,
    pub gpu_fan_pct: u32,
    pub gpu_util_pct: u32,
    pub gpu_mem_util_pct: u32,
    pub gpu_vram_used_bytes: u64,
    pub gpu_vram_free_bytes: u64,
    pub gpu_power_source: [c_char; 24],
}

impl Default for OmniHashTelemetrySnapshot {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct OmniHashWorkPayload {
    pub algorithm: u32,
    pub cpu_mode: u32,
    pub midstate: [u32; 8],
    pub chunk2_tail: [u32; 3],
    pub start_nonce: u32,
    pub max_nonces: u32,
    pub target_be: [u32; 8],
    pub scratchpad_kb: u32,
    pub flags: u32,
    pub gpu_local_size: u32,
    pub gpu_stride_k: u32,
    pub reserved: [u32; 5],
}

impl Default for OmniHashWorkPayload {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct OmniHashResult {
    pub ok: bool,
    pub target_found: bool,
    pub _pad0: u16,
    pub winning_nonce: u32,
    pub last_hash: [u8; 32],
    pub hashes_completed: u64,
    pub elapsed_ns: u64,
    pub cpu_energy_uj: u64,
    pub gpu_energy_uj: u64,
    pub cpu_energy_measured: bool,
    pub gpu_energy_measured: bool,
    pub _pad1: [u8; 6],
    pub cpu_watts: f64,
    pub gpu_watts: f64,
    pub gpu_temp_c: f64,
    pub hashes_per_joule: f64,
    pub joules_per_terahash: f64,
    pub error_code: i32,
    pub backend_used: [c_char; 32],
    pub error_message: [c_char; 96],
    pub _pad_tail: u32,
}

const _: () = {
    assert!(std::mem::size_of::<OmniHashWorkPayload>() == 128);
    assert!(std::mem::align_of::<OmniHashWorkPayload>() == 64);
    assert!(std::mem::offset_of!(OmniHashWorkPayload, flags) == 96);
    assert!(std::mem::size_of::<OmniHashResult>() == 256);
    assert!(std::mem::align_of::<OmniHashResult>() == 64);
    assert!(std::mem::offset_of!(OmniHashResult, hashes_completed) == 40);
    assert!(std::mem::offset_of!(OmniHashResult, cpu_watts) == 80);
    assert!(std::mem::offset_of!(OmniHashResult, error_message) == 156);
};

impl Default for OmniHashResult {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

pub const OMNIHASH_TELEMETRY_ABI_VERSION: u32 = 2;
pub const OMNIHASH_MAX_LOGICAL_CORES: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OmniHashDetailedTelemetry {
    pub abi_version: u32,
    pub core_count: u32,
    pub per_core_util_pct: [f64; OMNIHASH_MAX_LOGICAL_CORES],
    pub per_core_freq_mhz: [u32; OMNIHASH_MAX_LOGICAL_CORES],
    pub per_core_max_freq_mhz: [u32; OMNIHASH_MAX_LOGICAL_CORES],
    pub ram_total_bytes: u64,
    pub ram_avail_bytes: u64,
    pub commit_total_bytes: u64,
    pub commit_avail_bytes: u64,
    pub ram_used_pct: f64,
    pub gpu_throttle_reasons: u64,
    pub gpu_throttle_supported: bool,
    pub gpu_throttle_label: [c_char; 48],
    pub os_telemetry_backend: [c_char; 32],
    pub process_rss_bytes: u64,
    pub process_private_bytes: u64,
    pub cpu_sensor_status: [c_char; 64],
    pub gpu_sensor_status: [c_char; 64],
}

impl Default for OmniHashDetailedTelemetry {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

extern "C" {
    pub fn omnihash_init_hardware(out_info: *mut OmniHashHardwareInfo) -> bool;
    pub fn omnihash_get_telemetry(out_snap: *mut OmniHashTelemetrySnapshot);
    pub fn omnihash_get_detailed_telemetry(
        out_det: *mut OmniHashDetailedTelemetry,
        abi_version: u32,
    ) -> bool;
    pub fn omnihash_cleanup();
    pub fn omnihash_pin_current_thread(logical_core_index: u32) -> bool;
    pub fn omnihash_sha256d_header_mode(header80: *const u8, cpu_mode: u32, out_hash32: *mut u8);
    pub fn omnihash_blake2b_block64(msg: *const u8, msg_len: u32, out_hash32: *mut u8);
    pub fn omnihash_scrypt_kdf(
        pw: *const u8,
        pw_len: u32,
        salt: *const u8,
        salt_len: u32,
        n_cost: u32,
        r_param: u32,
        p_param: u32,
        out: *mut u8,
        dk_len: u32,
    );
    pub fn omnihash_scrypt_ltc_header(header80: *const u8, out_hash32: *mut u8);
    pub fn omnihash_compute_midstate(
        chunk1_64: *const u8,
        out_midstate: *mut u32,
        tail12_words: *mut u32,
        tail12: *const u8,
    );
    pub fn omnihash_execute_cpu_batch(
        work: *const OmniHashWorkPayload,
        result: *mut OmniHashResult,
    );
    pub fn omnihash_execute_gpu_batch(
        work: *const OmniHashWorkPayload,
        result: *mut OmniHashResult,
    ) -> bool;
    pub fn omnihash_execute_cuda_sha256d_batch(
        work: *const OmniHashWorkPayload,
        result: *mut OmniHashResult,
    ) -> bool;
    pub fn omnihash_execute_cpu_scrypt_batch(
        header80: *const u8,
        start_nonce: u32,
        max_nonces: u32,
        target_be: *const u32,
        flags: u32,
        result: *mut OmniHashResult,
    );
    pub fn omnihash_execute_gpu_scrypt_batch(
        header80: *const u8,
        start_nonce: u32,
        max_nonces: u32,
        target_be: *const u32,
        gpu_local_size: u32,
        flags: u32,
        result: *mut OmniHashResult,
    ) -> bool;
    pub fn omnihash_tune_gpu(power_limit_watts: u32, out_clamped: *mut bool) -> bool;
    pub fn omnihash_check_vram_dag_fit(required_dag_bytes: u64, out_free_vram: *mut u64) -> bool;
    pub fn omnihash_query_gpu_kernel_caps(
        out_max_wg: *mut u32,
        out_pref_mult: *mut u32,
        out_kern_wg: *mut u32,
        out_clock_mhz: *mut u32,
    ) -> bool;

    #[allow(dead_code)]
    pub fn omnihash_https_get(
        host: *const c_char,
        port: u16,
        path: *const c_char,
        out_buf: *mut c_char,
        out_cap: u32,
        out_len: *mut u32,
        out_status: *mut i32,
    ) -> bool;
    pub fn omnihash_https_get_with_proxy(
        host: *const c_char,
        port: u16,
        path: *const c_char,
        proxy_url: *const c_char,
        out_buf: *mut c_char,
        out_cap: u32,
        out_len: *mut u32,
        out_status: *mut i32,
    ) -> bool;

    pub fn omnihash_tls_connect(
        host: *const c_char,
        port: u16,
        out_err: *mut i32,
        err_buf: *mut c_char,
        err_cap: u32,
    ) -> *mut c_void;
    pub fn omnihash_tls_poll_readable(handle: *mut c_void, timeout_ms: u32) -> i32;
    pub fn omnihash_tls_send(handle: *mut c_void, data: *const u8, len: u32) -> i32;
    pub fn omnihash_tls_recv(handle: *mut c_void, out_buf: *mut u8, cap: u32) -> i32;
    pub fn omnihash_tls_close(handle: *mut c_void);

    pub fn omnihash_register_ctrl_handler() -> bool;
    pub fn omnihash_ctrl_c_requested() -> bool;
    pub fn omnihash_clear_ctrl_c_requested();
    pub fn omnihash_is_pid_alive(pid: u32) -> bool;
    pub fn omnihash_set_execution_state(keep_awake: bool) -> bool;
}

pub fn cstr_to_string(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).trim().to_string()
}

pub fn cstr_from_ptr(buf: &[c_char]) -> String {
    unsafe {
        CStr::from_ptr(buf.as_ptr())
            .to_string_lossy()
            .trim()
            .to_string()
    }
}

pub fn https_get_string(host: &str, port: u16, path: &str) -> Result<String, String> {
    https_get_string_via_proxy(host, port, path, None, 65_536)
}

pub fn https_get_string_with_cap(
    host: &str,
    port: u16,
    path: &str,
    cap_bytes: usize,
) -> Result<String, String> {
    https_get_string_via_proxy(host, port, path, None, cap_bytes)
}

pub fn https_get_string_via_proxy(
    host: &str,
    port: u16,
    path: &str,
    proxy_url: Option<&str>,
    cap_bytes: usize,
) -> Result<String, String> {
    let c_host = CString::new(host).map_err(|e| e.to_string())?;
    let c_path = CString::new(path).map_err(|e| e.to_string())?;
    let c_proxy = proxy_url
        .filter(|s| !s.trim().is_empty())
        .map(CString::new)
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0i8; cap_bytes.max(4096)];
    let mut out_len = 0u32;
    let mut status = 0i32;

    let ok = unsafe {
        omnihash_https_get_with_proxy(
            c_host.as_ptr(),
            port,
            c_path.as_ptr(),
            c_proxy
                .as_ref()
                .map(|p| p.as_ptr())
                .unwrap_or(std::ptr::null()),
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut out_len,
            &mut status,
        )
    };
    if !ok {
        return Err(format!(
            "HTTPS GET https://{}{} failed (status={})",
            host, path, status
        ));
    }
    let slice = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, out_len as usize) };
    Ok(String::from_utf8_lossy(slice).trim().to_string())
}

pub fn nbits_to_target_be(nbits: u32) -> [u32; 8] {
    let exponent = (nbits >> 24) as usize;
    let mantissa = nbits & 0x007f_ffff;
    let mut target_bytes = [0u8; 32];
    if exponent <= 3 {
        let shifted = mantissa >> (8 * (3 - exponent));
        target_bytes[29] = ((shifted >> 16) & 0xff) as u8;
        target_bytes[30] = ((shifted >> 8) & 0xff) as u8;
        target_bytes[31] = (shifted & 0xff) as u8;
    } else if exponent <= 32 {
        let start = 32 - exponent;
        if start < 32 {
            target_bytes[start] = ((mantissa >> 16) & 0xff) as u8;
        }
        if start + 1 < 32 {
            target_bytes[start + 1] = ((mantissa >> 8) & 0xff) as u8;
        }
        if start + 2 < 32 {
            target_bytes[start + 2] = (mantissa & 0xff) as u8;
        }
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = u32::from_be_bytes([
            target_bytes[i * 4],
            target_bytes[i * 4 + 1],
            target_bytes[i * 4 + 2],
            target_bytes[i * 4 + 3],
        ]);
    }
    out
}

pub fn difficulty_to_target_be(difficulty: f64) -> [u32; 8] {
    if difficulty <= 0.0 || !difficulty.is_finite() {
        return nbits_to_target_be(0x1d00_ffff);
    }
    let diff1_top = (0x0000_0000_ffff_0000u64) as f64;
    let scaled = (diff1_top / difficulty).clamp(1.0, (u64::MAX - 1) as f64);
    let top_u64 = scaled as u64;
    [
        (top_u64 >> 32) as u32,
        (top_u64 & 0xffff_ffff) as u32,
        0xffff_ffff,
        0xffff_ffff,
        0xffff_ffff,
        0xffff_ffff,
        0xffff_ffff,
        0xffff_ffff,
    ]
}

/// Converts Scrypt Stratum share difficulty (`diff = 1.0 => 0x0000ffff_00000000...`)
/// into a 256-bit big-endian target word array compatible with `omnihash_execute_*_scrypt_batch`.
pub fn scrypt_difficulty_to_target_be(difficulty: f64) -> [u32; 8] {
    if difficulty <= 0.0 || !difficulty.is_finite() {
        return nbits_to_target_be(0x1e0f_fff0);
    }
    let diff1_top = (0x0000_ffff_0000_0000u64) as f64;
    let scaled = (diff1_top / difficulty).clamp(1.0, (u64::MAX - 1) as f64);
    let top_u64 = scaled as u64;
    [
        (top_u64 >> 32) as u32,
        (top_u64 & 0xffff_ffff) as u32,
        0xffff_ffff,
        0xffff_ffff,
        0xffff_ffff,
        0xffff_ffff,
        0xffff_ffff,
        0xffff_ffff,
    ]
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn hex_encode_reversed(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes.iter().rev() {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("Odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|e| format!("Invalid hex at {}: {}", i, e))?;
        out.push(byte);
    }
    Ok(out)
}

pub fn genesis_block_header80() -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&1u32.to_le_bytes());
    let merkle_rev =
        hex_decode("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b").unwrap();
    for i in 0..32 {
        h[36 + i] = merkle_rev[31 - i];
    }
    h[68..72].copy_from_slice(&1231006505u32.to_le_bytes());
    h[72..76].copy_from_slice(&0x1d00ffffu32.to_le_bytes());
    h[76..80].copy_from_slice(&2083236893u32.to_le_bytes());
    h
}

pub fn build_work_from_header80(
    algo: u32,
    cpu_mode: u32,
    header80: &[u8; 80],
    start_nonce: u32,
    max_nonces: u32,
    target_be: [u32; 8],
) -> OmniHashWorkPayload {
    let mut work = OmniHashWorkPayload {
        algorithm: algo,
        cpu_mode,
        start_nonce,
        max_nonces,
        target_be,
        scratchpad_kb: 2048,
        ..Default::default()
    };
    unsafe {
        omnihash_compute_midstate(
            header80.as_ptr(),
            work.midstate.as_mut_ptr(),
            work.chunk2_tail.as_mut_ptr(),
            header80[64..76].as_ptr(),
        );
    }
    work
}
