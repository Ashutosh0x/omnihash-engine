#![allow(dead_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgorithmId {
    Sha256d,
    Scrypt1024,
    RandomX,
    Blake2b256,
    Etchash,
    Autolykos2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputeBackend {
    CpuScalar,
    CpuSimdAvx2,
    CpuShaNi,
    CpuRandomXJit,
    OpenClGpu,
    CudaGpu,
}

#[derive(Debug, Clone)]
pub struct DeviceCapabilities {
    pub device_id: String,
    pub free_vram_bytes: u64,
    pub total_vram_bytes: u64,
    pub has_sha_ni: bool,
    pub has_avx2: bool,
    pub has_aes_ni: bool,
    pub physical_cores: usize,
    pub is_cuda_capable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightStatus {
    Ready,
    BlockedInsufficientVram {
        required_bytes: u64,
        free_bytes: u64,
    },
    MissingCpuInstruction(&'static str),
    KernelNotImplemented,
}

pub struct MiningJob<'a> {
    pub job_id: &'a str,
    pub header_bytes: &'a [u8],
    pub seed_or_epoch: u64,
    pub dag_size_bytes: u64,
    pub target_256: [u8; 32],
}

pub struct ShareCandidate {
    pub nonce: u64,
    pub digest: [u8; 32],
}

pub trait MiningAlgorithm: Send + Sync {
    fn id(&self) -> AlgorithmId;
    fn coin_ticker(&self) -> &'static str;
    fn required_memory_bytes(&self, epoch_or_height: u64) -> u64;
    fn preflight(&self, dev: &DeviceCapabilities, epoch_or_height: u64) -> PreflightStatus;
    fn verify_consensus_vectors(&self) -> Result<(), String>;
    fn mine_batch(
        &self,
        backend: ComputeBackend,
        job: &MiningJob<'_>,
        start_nonce: u64,
        batch_len: u32,
    ) -> Result<Option<ShareCandidate>, String>;
}

/// Ergo Autolykos2 DAG preflight model (~2.15–2.8 GiB growth vs free VRAM + 256 MiB OS margin).
/// Kernel execution remains explicitly guarded until a verified GPU solver lands.
pub struct Autolykos2Plugin;

impl Autolykos2Plugin {
    const INITIAL_N_BASE: u64 = 1u64 << 26;
    const ELEMENT_SIZE: u64 = 32;
    const OS_VRAM_HEADROOM: u64 = 256 * 1024 * 1024;

    pub fn estimate_dag_bytes(height: u64) -> u64 {
        let mut n = Self::INITIAL_N_BASE;
        let epochs = height.saturating_sub(614_400) / 51_200;
        for _ in 0..epochs.min(128) {
            n = (n / 100) * 105;
        }
        n * Self::ELEMENT_SIZE
    }
}

impl MiningAlgorithm for Autolykos2Plugin {
    fn id(&self) -> AlgorithmId {
        AlgorithmId::Autolykos2
    }

    fn coin_ticker(&self) -> &'static str {
        "ERG"
    }

    fn required_memory_bytes(&self, height: u64) -> u64 {
        Self::estimate_dag_bytes(height)
    }

    fn preflight(&self, dev: &DeviceCapabilities, height: u64) -> PreflightStatus {
        let req = self
            .required_memory_bytes(height)
            .saturating_add(Self::OS_VRAM_HEADROOM);
        if dev.free_vram_bytes < req {
            PreflightStatus::BlockedInsufficientVram {
                required_bytes: req,
                free_bytes: dev.free_vram_bytes,
            }
        } else {
            PreflightStatus::KernelNotImplemented
        }
    }

    fn verify_consensus_vectors(&self) -> Result<(), String> {
        Err("Autolykos2 consensus GPU kernel not yet implemented".to_string())
    }

    fn mine_batch(
        &self,
        _backend: ComputeBackend,
        _job: &MiningJob<'_>,
        _start_nonce: u64,
        _batch_len: u32,
    ) -> Result<Option<ShareCandidate>, String> {
        Err("Autolykos2 GPU mining kernel is not implemented yet".to_string())
    }
}
