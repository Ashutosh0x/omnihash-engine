#ifndef OMNIHASH_BRIDGE_H
#define OMNIHASH_BRIDGE_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Cryptographic workload backends supported by OmniHash.
 * NOTE: Unsupported PoW consensus algorithms (RandomX, Autolykos2) are
 * strictly marked NOT IMPLEMENTED in the algorithm registry rather than aliased.
 */
typedef enum {
    OMNI_ALGO_SHA256D    = 0,  // Bitcoin Double-SHA-256 (FIPS 180-4 + Midstate)
    OMNI_ALGO_BLAKE2B    = 1,  // RFC 7693 Blake2b-256 primitive
    OMNI_ALGO_SCRATCHPAD = 2,  // Synthetic 2-MiB L3 memory-hard benchmark (NOT RandomX)
    OMNI_ALGO_SCRYPT     = 3   // Consensus Litecoin Scrypt-1024-1-1 (RFC 7914)
} OmniHashAlgorithm;

/**
 * Explicit CPU dispatch mode for differential testing and Scalar vs SHA-NI benchmarking.
 */
typedef enum {
    OMNI_CPU_AUTO         = 0,
    OMNI_CPU_FORCE_SCALAR = 1,
    OMNI_CPU_FORCE_SHANI  = 2,
    OMNI_CPU_FORCE_AVX2   = 3
} OmniHashCpuMode;

/**
 * Execution control flags packed in OmniHashWorkPayload::flags.
 */
#define OMNI_WORK_FAST_BENCH     (1u << 0)
#define OMNI_WORK_SKIP_LAST_HASH (1u << 1)
#define OMNI_WORK_GPU_YIELD      (1u << 2)

/**
 * Hardware capabilities & static specification detected dynamically at boot.
 */
typedef struct {
    char     cpu_brand[64];
    uint32_t cpu_logical_cores;
    uint32_t cpu_physical_cores;
    uint64_t system_ram_bytes;
    uint64_t system_ram_free_bytes;

    bool     has_sha_ni;
    bool     has_avx2;
    bool     has_avx512f;
    bool     has_armv8_crypto;
    bool     has_rapl;
    bool     has_msr_write;

    bool     has_nvml;
    char     gpu_name[64];
    uint64_t gpu_vram_bytes;
    uint32_t gpu_default_power_mw;
    uint32_t gpu_min_power_mw;
    uint32_t gpu_max_power_mw;

    bool     has_opencl_gpu;
    char     opencl_device_name[64];
    uint32_t opencl_compute_units;
    uint64_t opencl_max_alloc_bytes;

    bool     has_cuda_compiled;
    char     os_version[64];
} OmniHashHardwareInfo;

/**
 * Live sensor snapshot for CPU + GPU power, utilization, clocks, and thermals.
 */
typedef struct {
    uint64_t timestamp_ns;

    uint64_t cpu_energy_uj;
    bool     cpu_energy_measured;  // True only when real RAPL/hwmon hardware sensor reads uJ
    double   cpu_power_watts;
    double   cpu_util_pct;
    double   cpu_temp_c;           // 0.0 when unavailable
    bool     cpu_temp_measured;
    uint32_t cpu_freq_mhz;
    uint32_t cpu_max_freq_mhz;
    double   ram_used_pct;
    char     cpu_power_source[24]; // "RAPL_MSR" or "OS_TDP_ESTIMATE"

    bool     gpu_telemetry_live;
    double   gpu_power_watts;
    double   gpu_temp_c;
    uint32_t gpu_core_clock_mhz;
    uint32_t gpu_mem_clock_mhz;
    uint32_t gpu_fan_pct;
    uint32_t gpu_util_pct;
    uint32_t gpu_mem_util_pct;
    uint64_t gpu_vram_used_bytes;
    uint64_t gpu_vram_free_bytes;
    char     gpu_power_source[24]; // "NVML_SENSOR" or "UNAVAILABLE"
} OmniHashTelemetrySnapshot;

/**
 * Cache-line aligned work payload (exact 128 bytes, zero implicit padding)
 * passed zero-copy from Rust to C++/OpenCL/CUDA.
 */
#if defined(_MSC_VER)
__declspec(align(64))
#endif
typedef struct OmniHashWorkPayload {
    uint32_t algorithm;           // OmniHashAlgorithm (offset 0)
    uint32_t cpu_mode;            // OmniHashCpuMode (offset 4)
    uint32_t midstate[8];         // Precomputed Chunk 1 state (offset 8)
    uint32_t chunk2_tail[3];      // Block header bytes 64..75 (offset 40)
    uint32_t start_nonce;         // First 32-bit LE nonce to evaluate (offset 52)
    uint32_t max_nonces;          // Batch nonce count (offset 56)
    uint32_t target_be[8];        // 256-bit target in big-endian uint32 words (offset 60)
    uint32_t scratchpad_kb;       // Scratchpad size for OMNI_ALGO_SCRATCHPAD (offset 92)
    uint32_t flags;               // OMNI_WORK_* control bitmask (offset 96)
    uint32_t gpu_local_size;      // Explicit OpenCL work-group size, 0 = auto (offset 100)
    uint32_t gpu_stride_k;        // Nonces per GPU work-item, 0 = auto (offset 104)
    uint32_t reserved[5];         // Explicit cache-line completion to 128 bytes (offset 108..128)
}
#if defined(__GNUC__) || defined(__clang__)
__attribute__((aligned(64)))
#endif
OmniHashWorkPayload;

/**
 * Execution batch result & energy metrics (exact 256 bytes, zero implicit padding)
 * returned zero-copy back to Rust.
 */
#if defined(_MSC_VER)
__declspec(align(64))
#endif
typedef struct OmniHashResult {
    bool     ok;                  // offset 0
    bool     target_found;        // offset 1
    uint16_t _pad0;               // offset 2 (explicit alignment padding)
    uint32_t winning_nonce;       // offset 4
    uint8_t  last_hash[32];       // offset 8
    uint64_t hashes_completed;    // offset 40
    uint64_t elapsed_ns;          // offset 48
    uint64_t cpu_energy_uj;       // offset 56
    uint64_t gpu_energy_uj;       // offset 64
    bool     cpu_energy_measured; // offset 72
    bool     gpu_energy_measured; // offset 73
    uint8_t  _pad1[6];            // offset 74 (explicit alignment padding to 80)
    double   cpu_watts;           // offset 80
    double   gpu_watts;           // offset 88
    double   gpu_temp_c;          // offset 96
    double   hashes_per_joule;    // offset 104
    double   joules_per_terahash; // offset 112
    int32_t  error_code;          // offset 120
    char     backend_used[32];    // offset 124
    char     error_message[96];   // offset 156
    uint32_t _pad_tail;           // offset 252 (exact completion to 256 bytes)
}
#if defined(__GNUC__) || defined(__clang__)
__attribute__((aligned(64)))
#endif
OmniHashResult;

#define OMNIHASH_TELEMETRY_ABI_VERSION 2u
#define OMNIHASH_MAX_LOGICAL_CORES 64u

typedef struct {
    uint32_t abi_version;
    uint32_t core_count;
    double   per_core_util_pct[OMNIHASH_MAX_LOGICAL_CORES];
    uint32_t per_core_freq_mhz[OMNIHASH_MAX_LOGICAL_CORES];
    uint32_t per_core_max_freq_mhz[OMNIHASH_MAX_LOGICAL_CORES];
    uint64_t ram_total_bytes;
    uint64_t ram_avail_bytes;
    uint64_t commit_total_bytes;
    uint64_t commit_avail_bytes;
    double   ram_used_pct;
    uint64_t gpu_throttle_reasons;
    bool     gpu_throttle_supported;
    char     gpu_throttle_label[48];
    char     os_telemetry_backend[32];
    uint64_t process_rss_bytes;
    uint64_t process_private_bytes;
    char     cpu_sensor_status[64];
    char     gpu_sensor_status[64];
} OmniHashDetailedTelemetry;

// Lifecycle & Introspection
bool omnihash_init_hardware(OmniHashHardwareInfo* out_info);
void omnihash_get_telemetry(OmniHashTelemetrySnapshot* out_snap);
bool omnihash_get_detailed_telemetry(OmniHashDetailedTelemetry* out_det, uint32_t abi_version);
void omnihash_cleanup(void);
bool omnihash_pin_current_thread(uint32_t logical_core_index);

// Cryptographic Utility & Verification
void omnihash_sha256d_header(const uint8_t header80[80], uint8_t out_hash32[32]);
void omnihash_sha256d_header_mode(const uint8_t header80[80], uint32_t cpu_mode, uint8_t out_hash32[32]);
void omnihash_blake2b_block64(const uint8_t msg[64], uint32_t msg_len, uint8_t out_hash32[32]);
void omnihash_scrypt_kdf(const uint8_t* pw, uint32_t pw_len, const uint8_t* salt, uint32_t salt_len, uint32_t n_cost, uint32_t r_param, uint32_t p_param, uint8_t* out, uint32_t dk_len);
void omnihash_scrypt_ltc_header(const uint8_t header80[80], uint8_t out_hash32[32]);
void omnihash_compute_midstate(const uint8_t chunk1_64[64], uint32_t out_midstate[8], uint32_t tail12_words[3], const uint8_t tail12[12]);

// Compute Execution
void omnihash_execute_cpu_batch(const OmniHashWorkPayload* work, OmniHashResult* result);
bool omnihash_execute_gpu_batch(const OmniHashWorkPayload* work, OmniHashResult* result);
bool omnihash_execute_cuda_sha256d_batch(const OmniHashWorkPayload* work, OmniHashResult* result);
void omnihash_execute_cpu_scrypt_batch(const uint8_t header80[80], uint32_t start_nonce, uint32_t max_nonces, const uint32_t target_be[8], uint32_t flags, OmniHashResult* result);
bool omnihash_execute_gpu_scrypt_batch(const uint8_t header80[80], uint32_t start_nonce, uint32_t max_nonces, const uint32_t target_be[8], uint32_t gpu_local_size, uint32_t flags, OmniHashResult* result);

// Hardware Tuning & DAG Validation
bool omnihash_tune_gpu(uint32_t power_limit_watts, bool* out_clamped);
bool omnihash_check_vram_dag_fit(uint64_t required_dag_bytes, uint64_t* out_free_vram);
bool omnihash_query_gpu_kernel_caps(uint32_t* out_max_wg, uint32_t* out_pref_mult, uint32_t* out_kern_wg, uint32_t* out_clock_mhz);

// OS-Verified HTTPS Client (WinHTTP on Windows with strict TLS cert validation + optional proxy)
bool omnihash_https_get(const char* host, uint16_t port, const char* path, char* out_buf, uint32_t out_cap, uint32_t* out_len, int32_t* out_status);
bool omnihash_https_get_with_proxy(const char* host, uint16_t port, const char* path, const char* proxy_url, char* out_buf, uint32_t out_cap, uint32_t* out_len, int32_t* out_status);

// OS-Verified SChannel TCP+TLS Stream (for Stratum --tls on Windows)
void*   omnihash_tls_connect(const char* host, uint16_t port, int32_t* out_err, char* err_buf, uint32_t err_cap);
int32_t omnihash_tls_poll_readable(void* handle, uint32_t timeout_ms);
int32_t omnihash_tls_send(void* handle, const uint8_t* data, uint32_t len);
int32_t omnihash_tls_recv(void* handle, uint8_t* out_buf, uint32_t cap);
void    omnihash_tls_close(void* handle);

// OS Ctrl+C / SIGINT Signal Handling & Execution State Guard
bool    omnihash_register_ctrl_handler(void);
bool    omnihash_ctrl_c_requested(void);
void    omnihash_clear_ctrl_c_requested(void);
bool    omnihash_is_pid_alive(uint32_t pid);
bool    omnihash_set_execution_state(bool keep_awake);

#ifdef __cplusplus
}
#endif

#endif // OMNIHASH_BRIDGE_H
