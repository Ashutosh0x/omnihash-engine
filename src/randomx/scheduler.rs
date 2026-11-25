use crate::ffi;

use super::engine::OmniRxHardwareCaps;

#[derive(Debug, Clone)]
pub struct ThreadPlan {
    pub requested_threads: usize,
    pub active_threads: usize,
    pub physical_cores: usize,
    pub logical_cores: usize,
    pub physical_workers: usize,
    pub smt_workers: usize,
    pub scratchpad_total_mib: usize,
    pub numa_nodes: u32,
    pub smt_contention_note: String,
}

/// Resolves safe worker thread count (defaulting to physical cores only to avoid
/// 2 MiB L3 scratchpad thrashing and SMT ALU contention on Ryzen 5 4600H).
pub fn build_thread_plan(requested: usize, caps: &OmniRxHardwareCaps) -> ThreadPlan {
    let phys = (caps.physical_cores.max(1)) as usize;
    let logical = (caps.logical_cores.max(caps.physical_cores).max(1)) as usize;

    let active = if requested == 0 {
        phys
    } else {
        requested.clamp(1, logical)
    };

    let phys_workers = active.min(phys);
    let smt_workers = active.saturating_sub(phys);
    let scratchpad_total_mib = active * 2;

    let note = if smt_workers > 0 {
        format!(
            "Using {} physical + {} SMT siblings ({} MiB scratchpads; exceeds 8 MiB Ryzen L3 & shares core pipelines)",
            phys_workers, smt_workers, scratchpad_total_mib
        )
    } else if scratchpad_total_mib > 8 {
        format!(
            "Using {} dedicated physical core(s) with zero SMT sharing ({} MiB scratchpads > 8 MiB L3)",
            phys_workers, scratchpad_total_mib
        )
    } else {
        format!(
            "Using {} dedicated physical core(s) fitting comfortably within L3 budget ({} MiB scratchpads)",
            phys_workers, scratchpad_total_mib
        )
    };

    ThreadPlan {
        requested_threads: requested,
        active_threads: active,
        physical_cores: phys,
        logical_cores: logical,
        physical_workers: phys_workers,
        smt_workers,
        scratchpad_total_mib,
        numa_nodes: caps.numa_nodes.max(1),
        smt_contention_note: note,
    }
}

/// Pins the current worker thread using OmniHash's physical-first core map (`telemetry.cpp`),
/// so indices `0..physical_cores-1` never share a physical core.
pub fn pin_worker_physical_first(worker_index: usize) -> bool {
    unsafe { ffi::omnihash_pin_current_thread(worker_index as u32) }
}
