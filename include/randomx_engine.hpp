#ifndef OMNIHASH_RANDOMX_ENGINE_HPP
#define OMNIHASH_RANDOMX_ENGINE_HPP

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OMNIHASH_RANDOMX_ABI_VERSION 1u

typedef enum {
    OMNI_RX_MEM_AUTO  = 0,
    OMNI_RX_MEM_LIGHT = 1,
    OMNI_RX_MEM_FAST  = 2
} OmniRxMemMode;

typedef enum {
    OMNI_RX_EXEC_AUTO        = 0,
    OMNI_RX_EXEC_JIT         = 1,
    OMNI_RX_EXEC_INTERPRETER = 2
} OmniRxExecMode;

typedef enum {
    OMNI_RX_AES_AUTO = 0,
    OMNI_RX_AES_HARD = 1,
    OMNI_RX_AES_SOFT = 2
} OmniRxAesMode;

typedef struct OmniRxContext OmniRxContext;
typedef struct OmniRxVm OmniRxVm;

typedef struct {
    uint32_t abi_version;
    bool     has_aes_ni;
    bool     has_ssse3;
    bool     has_avx2;
    bool     has_jit;
    bool     has_hard_aes;
    bool     has_argon2_ssse3;
    bool     has_argon2_avx2;
    bool     huge_pages_supported;
    bool     huge_pages_privilege;
    uint64_t huge_page_size_bytes;
    uint32_t numa_nodes;
    uint32_t physical_cores;
    uint32_t logical_cores;
    uint64_t total_phys_bytes;
    uint64_t avail_phys_bytes;
    uint64_t avail_commit_bytes;
    uint64_t light_cache_bytes;
    uint64_t fast_dataset_bytes;
    uint32_t recommended_mem_mode;
    char     cpu_summary[96];
    char     huge_page_note[128];
} OmniRxHardwareCaps;

typedef struct {
    uint32_t       abi_version;
    uint32_t       mem_mode;
    uint32_t       exec_mode;
    uint32_t       aes_mode;
    bool           use_large_pages;
    bool           use_secure_jit;
    bool           allow_fallback;
    uint32_t       init_threads;
    const uint8_t* key;
    uint32_t       key_len;
} OmniRxContextConfig;

typedef struct {
    int32_t  status_code;
    uint32_t requested_mem_mode;
    uint32_t actual_mem_mode;
    uint32_t actual_exec_mode;
    uint32_t actual_aes_mode;
    uint32_t resolved_flags;
    bool     large_pages_active;
    bool     secure_jit_active;
    bool     fallback_used;
    uint64_t requested_bytes;
    uint64_t allocated_bytes;
    double   cache_init_ms;
    double   dataset_init_ms;
    char     fallback_reason[192];
    char     error_message[192];
} OmniRxInitReport;

typedef struct {
    bool     ok;
    bool     share_found;
    uint32_t winning_nonce;
    uint64_t hashes_completed;
    double   elapsed_ms;
    uint8_t  winning_hash[32];
    char     error_message[160];
} OmniRxBatchResult;

typedef struct {
    uint32_t passed_vectors;
    uint32_t total_vectors;
    bool     light_jit_ok;
    bool     light_interp_ok;
    bool     fast_mode_tested;
    bool     fast_mode_ok;
    bool     soft_aes_ok;
    bool     commitment_ok;
    char     details[256];
} OmniRxVerifyReport;

bool omni_rx_probe_hardware(OmniRxHardwareCaps* out_caps, uint32_t abi_version);

int32_t omni_rx_context_create(
    const OmniRxContextConfig* cfg,
    OmniRxContext** out_ctx,
    OmniRxInitReport* out_report
);

int32_t omni_rx_context_rekey(
    OmniRxContext* ctx,
    const uint8_t* key,
    uint32_t key_len,
    uint32_t init_threads,
    OmniRxInitReport* out_report
);

void omni_rx_context_get_report(const OmniRxContext* ctx, OmniRxInitReport* out_report);

void omni_rx_context_destroy(OmniRxContext* ctx);

int32_t omni_rx_vm_create(
    OmniRxContext* ctx,
    uint32_t aes_override,
    OmniRxVm** out_vm,
    char* err_buf,
    uint32_t err_cap
);

bool omni_rx_vm_rebind(OmniRxVm* vm, OmniRxContext* ctx);

void omni_rx_vm_destroy(OmniRxVm* vm);

bool omni_rx_hash_single(
    OmniRxVm* vm,
    const void* input,
    size_t input_len,
    uint8_t out_hash[32]
);

bool omni_rx_commitment(
    const void* input,
    size_t input_len,
    const uint8_t hash_in[32],
    uint8_t out_com[32]
);

bool omni_rx_mine_batch(
    OmniRxVm* vm,
    const uint8_t* blob_template,
    size_t blob_len,
    uint32_t nonce_offset,
    uint32_t start_nonce,
    uint32_t count,
    uint64_t target64,
    const uint32_t* stop_flag,
    OmniRxBatchResult* out_res
);

int32_t omni_rx_verify_vectors(bool test_fast_if_available, OmniRxVerifyReport* out_report);
int32_t omni_rx_check_or_grant_hugepages(bool attempt_grant, char* out_msg, uint32_t msg_cap);

#ifdef __cplusplus
}
#endif

#endif
