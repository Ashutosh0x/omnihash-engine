use std::ffi::CStr;
use std::os::raw::c_char;
use std::ptr;
use std::sync::atomic::AtomicU32;
use std::sync::Arc;

use super::config::{RandomXAesMode, RandomXExecMode, RandomXMemoryMode};

pub const OMNIHASH_RANDOMX_ABI_VERSION: u32 = 1;

pub const OMNI_RX_MEM_AUTO: u32 = 0;
pub const OMNI_RX_MEM_LIGHT: u32 = 1;
pub const OMNI_RX_MEM_FAST: u32 = 2;

pub const OMNI_RX_EXEC_AUTO: u32 = 0;
pub const OMNI_RX_EXEC_JIT: u32 = 1;
pub const OMNI_RX_EXEC_INTERPRETER: u32 = 2;

pub const OMNI_RX_AES_AUTO: u32 = 0;
pub const OMNI_RX_AES_HARD: u32 = 1;
pub const OMNI_RX_AES_SOFT: u32 = 2;

#[repr(C)]
pub struct OmniRxContextRaw {
    _private: [u8; 0],
}

#[repr(C)]
pub struct OmniRxVmRaw {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OmniRxHardwareCaps {
    pub abi_version: u32,
    pub has_aes_ni: bool,
    pub has_ssse3: bool,
    pub has_avx2: bool,
    pub has_jit: bool,
    pub has_hard_aes: bool,
    pub has_argon2_ssse3: bool,
    pub has_argon2_avx2: bool,
    pub huge_pages_supported: bool,
    pub huge_pages_privilege: bool,
    pub huge_page_size_bytes: u64,
    pub numa_nodes: u32,
    pub physical_cores: u32,
    pub logical_cores: u32,
    pub total_phys_bytes: u64,
    pub avail_phys_bytes: u64,
    pub avail_commit_bytes: u64,
    pub light_cache_bytes: u64,
    pub fast_dataset_bytes: u64,
    pub recommended_mem_mode: u32,
    pub cpu_summary: [c_char; 96],
    pub huge_page_note: [c_char; 128],
}

impl Default for OmniRxHardwareCaps {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OmniRxContextConfigRaw {
    pub abi_version: u32,
    pub mem_mode: u32,
    pub exec_mode: u32,
    pub aes_mode: u32,
    pub use_large_pages: bool,
    pub use_secure_jit: bool,
    pub allow_fallback: bool,
    pub init_threads: u32,
    pub key: *const u8,
    pub key_len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OmniRxInitReport {
    pub status_code: i32,
    pub requested_mem_mode: u32,
    pub actual_mem_mode: u32,
    pub actual_exec_mode: u32,
    pub actual_aes_mode: u32,
    pub resolved_flags: u32,
    pub large_pages_active: bool,
    pub secure_jit_active: bool,
    pub fallback_used: bool,
    pub requested_bytes: u64,
    pub allocated_bytes: u64,
    pub cache_init_ms: f64,
    pub dataset_init_ms: f64,
    pub fallback_reason: [c_char; 192],
    pub error_message: [c_char; 192],
}

impl Default for OmniRxInitReport {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OmniRxBatchResult {
    pub ok: bool,
    pub share_found: bool,
    pub winning_nonce: u32,
    pub hashes_completed: u64,
    pub elapsed_ms: f64,
    pub winning_hash: [u8; 32],
    pub error_message: [c_char; 160],
}

impl Default for OmniRxBatchResult {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OmniRxVerifyReport {
    pub passed_vectors: u32,
    pub total_vectors: u32,
    pub light_jit_ok: bool,
    pub light_interp_ok: bool,
    pub fast_mode_tested: bool,
    pub fast_mode_ok: bool,
    pub soft_aes_ok: bool,
    pub commitment_ok: bool,
    pub details: [c_char; 256],
}

impl Default for OmniRxVerifyReport {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

extern "C" {
    fn omni_rx_probe_hardware(out_caps: *mut OmniRxHardwareCaps, abi_version: u32) -> bool;
    fn omni_rx_context_create(
        cfg: *const OmniRxContextConfigRaw,
        out_ctx: *mut *mut OmniRxContextRaw,
        out_report: *mut OmniRxInitReport,
    ) -> i32;
    fn omni_rx_context_destroy(ctx: *mut OmniRxContextRaw);
    fn omni_rx_vm_create(
        ctx: *mut OmniRxContextRaw,
        aes_override: u32,
        out_vm: *mut *mut OmniRxVmRaw,
        err_buf: *mut c_char,
        err_cap: u32,
    ) -> i32;
    fn omni_rx_vm_destroy(vm: *mut OmniRxVmRaw);
    fn omni_rx_hash_single(
        vm: *mut OmniRxVmRaw,
        input: *const u8,
        input_len: usize,
        out_hash: *mut u8,
    ) -> bool;
    #[cfg(test)]
    fn omni_rx_commitment(
        input: *const u8,
        input_len: usize,
        hash_in: *const u8,
        out_com: *mut u8,
    ) -> bool;
    fn omni_rx_mine_batch(
        vm: *mut OmniRxVmRaw,
        blob_template: *const u8,
        blob_len: usize,
        nonce_offset: u32,
        start_nonce: u32,
        count: u32,
        target64: u64,
        stop_flag: *const u32,
        out_res: *mut OmniRxBatchResult,
    ) -> bool;
    fn omni_rx_verify_vectors(
        test_fast_if_available: bool,
        out_report: *mut OmniRxVerifyReport,
    ) -> i32;
    fn omni_rx_check_or_grant_hugepages(
        attempt_grant: bool,
        out_msg: *mut c_char,
        msg_cap: u32,
    ) -> i32;
}

pub fn check_or_grant_hugepages(attempt_grant: bool) -> (i32, String) {
    let mut buf = [0i8; 256];
    let rc = unsafe { omni_rx_check_or_grant_hugepages(attempt_grant, buf.as_mut_ptr(), 256) };
    (rc, cbuf_to_string(&buf))
}

pub fn cbuf_to_string(buf: &[c_char]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() }
}

pub fn probe_hardware() -> Result<OmniRxHardwareCaps, String> {
    let mut caps = OmniRxHardwareCaps::default();
    let ok = unsafe { omni_rx_probe_hardware(&mut caps, OMNIHASH_RANDOMX_ABI_VERSION) };
    if ok {
        Ok(caps)
    } else {
        Err("RandomX C ABI hardware probe failed (ABI version mismatch)".to_string())
    }
}

pub fn verify_reference_vectors(
    test_fast_if_available: bool,
) -> Result<OmniRxVerifyReport, String> {
    let mut rep = OmniRxVerifyReport::default();
    let rc = unsafe { omni_rx_verify_vectors(test_fast_if_available, &mut rep) };
    if rc == 0 {
        Ok(rep)
    } else {
        Err(format!(
            "RandomX consensus verification failed (rc={}): {}",
            rc,
            cbuf_to_string(&rep.details)
        ))
    }
}

/// Safe RAII owner around an immutable-after-init RandomX Epoch Context (`cache` + optional `dataset`).
/// Held behind `Arc<RandomXContext>` by every `RandomXVm` so backing memory strictly outlives all VMs.
pub struct RandomXContext {
    raw: *mut OmniRxContextRaw,
    pub report: OmniRxInitReport,
    pub seed_key: Vec<u8>,
}

// SAFETY: After `omni_rx_context_create` completes, the C++ `randomx_cache` and `randomx_dataset`
// backing `OmniRxContextRaw` are strictly read-only across concurrent `randomx_vm` threads, and this
// Rust wrapper never exposes mutable access to rekey while shared via `Arc`.
unsafe impl Send for RandomXContext {}
unsafe impl Sync for RandomXContext {}

impl Drop for RandomXContext {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                omni_rx_context_destroy(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

pub struct RandomXContextOptions<'a> {
    pub key: &'a [u8],
    pub mem_mode: RandomXMemoryMode,
    pub exec_mode: RandomXExecMode,
    pub aes_mode: RandomXAesMode,
    pub use_large_pages: bool,
    pub use_secure_jit: bool,
    pub allow_fallback: bool,
    pub init_threads: u32,
}

impl RandomXContext {
    pub fn new(opts: &RandomXContextOptions<'_>) -> Result<Arc<Self>, String> {
        let mut raw: *mut OmniRxContextRaw = ptr::null_mut();
        let mut report = OmniRxInitReport::default();

        let cfg = OmniRxContextConfigRaw {
            abi_version: OMNIHASH_RANDOMX_ABI_VERSION,
            mem_mode: match opts.mem_mode {
                RandomXMemoryMode::Auto => OMNI_RX_MEM_AUTO,
                RandomXMemoryMode::Light => OMNI_RX_MEM_LIGHT,
                RandomXMemoryMode::Fast => OMNI_RX_MEM_FAST,
            },
            exec_mode: match opts.exec_mode {
                RandomXExecMode::Auto => OMNI_RX_EXEC_AUTO,
                RandomXExecMode::Jit => OMNI_RX_EXEC_JIT,
                RandomXExecMode::Interpreter => OMNI_RX_EXEC_INTERPRETER,
            },
            aes_mode: match opts.aes_mode {
                RandomXAesMode::Auto => OMNI_RX_AES_AUTO,
                RandomXAesMode::Hard => OMNI_RX_AES_HARD,
                RandomXAesMode::Soft => OMNI_RX_AES_SOFT,
            },
            use_large_pages: opts.use_large_pages,
            use_secure_jit: opts.use_secure_jit,
            allow_fallback: opts.allow_fallback,
            init_threads: opts.init_threads,
            key: if opts.key.is_empty() {
                ptr::null()
            } else {
                opts.key.as_ptr()
            },
            key_len: u32::try_from(opts.key.len())
                .map_err(|_| "RandomX key too large".to_string())?,
        };

        let rc = unsafe { omni_rx_context_create(&cfg, &mut raw, &mut report) };
        if rc != 0 || raw.is_null() {
            return Err(format!(
                "RandomX context creation failed (rc={}): {}",
                rc,
                cbuf_to_string(&report.error_message)
            ));
        }

        Ok(Arc::new(Self {
            raw,
            report,
            seed_key: opts.key.to_vec(),
        }))
    }

    pub fn actual_mode_label(&self) -> &'static str {
        if self.report.actual_mem_mode == OMNI_RX_MEM_FAST {
            "Fast (2080 MiB Dataset)"
        } else {
            "Light (256 MiB Cache)"
        }
    }

    pub fn actual_exec_label(&self) -> &'static str {
        if self.report.actual_exec_mode == OMNI_RX_EXEC_JIT {
            "JIT"
        } else {
            "Interpreter"
        }
    }

    pub fn actual_aes_label(&self) -> &'static str {
        if self.report.actual_aes_mode == OMNI_RX_AES_HARD {
            "Hard-AES"
        } else {
            "Soft-AES"
        }
    }
}

/// Thread-local RAII handle to a `randomx_vm`. Holds `Arc<RandomXContext>` so the cache/dataset
/// stays valid for the lifetime of this VM. Intentionally `!Sync`.
pub struct RandomXVm {
    raw: *mut OmniRxVmRaw,
    _ctx: Arc<RandomXContext>,
}

// A RandomXVm may be constructed and sent to its dedicated worker thread,
// though it must never be shared concurrently across threads (`!Sync`).
unsafe impl Send for RandomXVm {}

impl Drop for RandomXVm {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                omni_rx_vm_destroy(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

impl RandomXVm {
    pub fn create(ctx: Arc<RandomXContext>, aes_mode: RandomXAesMode) -> Result<Self, String> {
        let mut raw_vm: *mut OmniRxVmRaw = ptr::null_mut();
        let mut err = [0 as c_char; 160];
        let aes_u32 = match aes_mode {
            RandomXAesMode::Auto => OMNI_RX_AES_AUTO,
            RandomXAesMode::Hard => OMNI_RX_AES_HARD,
            RandomXAesMode::Soft => OMNI_RX_AES_SOFT,
        };

        let rc = unsafe {
            omni_rx_vm_create(
                ctx.raw,
                aes_u32,
                &mut raw_vm,
                err.as_mut_ptr(),
                err.len() as u32,
            )
        };
        if rc != 0 || raw_vm.is_null() {
            return Err(format!(
                "RandomX VM creation failed (rc={}): {}",
                rc,
                cbuf_to_string(&err)
            ));
        }

        Ok(Self {
            raw: raw_vm,
            _ctx: ctx,
        })
    }

    pub fn hash_single(&mut self, input: &[u8]) -> Result<[u8; 32], String> {
        let mut out = [0u8; 32];
        let ptr = if input.is_empty() {
            ptr::null()
        } else {
            input.as_ptr()
        };
        let ok = unsafe { omni_rx_hash_single(self.raw, ptr, input.len(), out.as_mut_ptr()) };
        if ok {
            Ok(out)
        } else {
            Err("omni_rx_hash_single failed".to_string())
        }
    }

    pub fn mine_batch(
        &mut self,
        blob_template: &[u8],
        nonce_offset: u32,
        start_nonce: u32,
        count: u32,
        target64: u64,
        stop_flag: &AtomicU32,
    ) -> Result<OmniRxBatchResult, String> {
        let mut res = OmniRxBatchResult::default();
        let stop_ptr = stop_flag.as_ptr() as *const u32;
        let ok = unsafe {
            omni_rx_mine_batch(
                self.raw,
                blob_template.as_ptr(),
                blob_template.len(),
                nonce_offset,
                start_nonce,
                count,
                target64,
                stop_ptr,
                &mut res,
            )
        };
        if ok && res.ok {
            Ok(res)
        } else {
            Err(format!(
                "RandomX batch error: {}",
                cbuf_to_string(&res.error_message)
            ))
        }
    }
}

#[cfg(test)]
pub fn calculate_commitment(input: &[u8], hash: &[u8; 32]) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    let ptr = if input.is_empty() {
        ptr::null()
    } else {
        input.as_ptr()
    };
    let ok = unsafe { omni_rx_commitment(ptr, input.len(), hash.as_ptr(), out.as_mut_ptr()) };
    if ok {
        Ok(out)
    } else {
        Err("omni_rx_commitment failed".to_string())
    }
}
