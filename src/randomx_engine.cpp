#include "randomx_engine.hpp"
#include "randomx.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #include <windows.h>
  #include <ntsecapi.h>
  #include <intrin.h>
#else
  #include <unistd.h>
  #if defined(__x86_64__) || defined(__i386__)
    #include <cpuid.h>
  #endif
#endif

struct OmniRxContext {
    randomx_cache* cache = nullptr;
    randomx_dataset* dataset = nullptr;
    randomx_flags base_flags = RANDOMX_FLAG_DEFAULT;
    std::vector<uint8_t> current_key;
    OmniRxInitReport report{};
    std::mutex mu;
};

struct OmniRxVm {
    randomx_vm* vm = nullptr;
    bool uses_dataset = false;
};

namespace {

constexpr uint64_t RX_LIGHT_CACHE_BYTES = 256ULL * 1024ULL * 1024ULL;
constexpr uint64_t RX_FAST_DATASET_MARGIN_BYTES = 1536ULL * 1024ULL * 1024ULL;
constexpr double   RX_MAX_POST_ALLOC_RAM_PCT = 86.0;

inline bool fast_dataset_fits_memory_budget(
    uint64_t total_phys,
    uint64_t avail_phys,
    uint64_t avail_commit,
    uint64_t dataset_bytes,
    bool cache_already_allocated,
    uint64_t light_cache_bytes
) noexcept {
    if (avail_phys == 0 || total_phys == 0 || dataset_bytes == 0) return false;
    const uint64_t extra_bytes = dataset_bytes + (cache_already_allocated ? 0ULL : light_cache_bytes);
    if (avail_phys < extra_bytes + RX_FAST_DATASET_MARGIN_BYTES) return false;
    if (avail_commit > 0 && avail_commit < extra_bytes + (1024ULL * 1024ULL * 1024ULL)) return false;
    const uint64_t cur_used = total_phys > avail_phys ? (total_phys - avail_phys) : 0ULL;
    const double post_pct = (static_cast<double>(cur_used + extra_bytes) * 100.0) / static_cast<double>(total_phys);
    return post_pct <= RX_MAX_POST_ALLOC_RAM_PCT;
}

void copy_str(char* dst, size_t cap, const char* src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    std::snprintf(dst, cap, "%s", src);
}

void append_reason(char* dst, size_t cap, const char* msg) {
    if (!dst || cap == 0 || !msg || msg[0] == '\0') return;
    std::string cur(dst);
    if (!cur.empty()) cur += "; ";
    cur += msg;
    std::snprintf(dst, cap, "%s", cur.c_str());
}

uint32_t detect_physical_cores() {
#ifdef _WIN32
    DWORD len = 0;
    GetLogicalProcessorInformation(nullptr, &len);
    if (len == 0) return 1;
    std::vector<SYSTEM_LOGICAL_PROCESSOR_INFORMATION> buf(
        len / sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION)
    );
    if (!GetLogicalProcessorInformation(buf.data(), &len)) return 1;
    uint32_t cores = 0;
    for (const auto& entry : buf) {
        if (entry.Relationship == RelationProcessorCore) ++cores;
    }
    return cores > 0 ? cores : 1;
#else
    unsigned int hc = std::thread::hardware_concurrency();
    return hc > 0 ? hc : 1;
#endif
}

bool probe_windows_huge_pages(uint64_t* out_page_size, bool* out_priv, char* out_note, size_t note_cap) {
    if (out_page_size) *out_page_size = 0;
    if (out_priv) *out_priv = false;
#ifdef _WIN32
    SIZE_T min_lp = GetLargePageMinimum();
    if (min_lp == 0) {
        copy_str(out_note, note_cap, "OS returned GetLargePageMinimum() == 0");
        return false;
    }
    if (out_page_size) *out_page_size = static_cast<uint64_t>(min_lp);

    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        copy_str(out_note, note_cap, "OpenProcessToken failed; standard 4KiB pages active");
        return false;
    }

    LUID luid{};
    bool ok_lookup = LookupPrivilegeValueA(nullptr, SE_LOCK_MEMORY_NAME, &luid) != 0;
    if (!ok_lookup) {
        CloseHandle(token);
        copy_str(out_note, note_cap, "LookupPrivilegeValueA(SeLockMemoryPrivilege) failed");
        return false;
    }

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL adj_ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    DWORD adj_err = GetLastError();
    CloseHandle(token);

    if (!adj_ok || adj_err == ERROR_NOT_ALL_ASSIGNED) {
        copy_str(
            out_note,
            note_cap,
            "SeLockMemoryPrivilege not granted to account; enable Lock Pages in Memory (secpol.msc)"
        );
        return false;
    }

    void* probe = VirtualAlloc(
        nullptr,
        min_lp,
        MEM_COMMIT | MEM_RESERVE | MEM_LARGE_PAGES,
        PAGE_READWRITE
    );
    if (!probe) {
        copy_str(
            out_note,
            note_cap,
            "SeLockMemoryPrivilege present but VirtualAlloc(MEM_LARGE_PAGES) failed (fragmented RAM or policy)"
        );
        return false;
    }
    VirtualFree(probe, 0, MEM_RELEASE);
    if (out_priv) *out_priv = true;
    copy_str(out_note, note_cap, "2 MiB Large Pages active (SeLockMemoryPrivilege verified)");
    return true;
#elif defined(__linux__)
    uint64_t hp_total = 0;
    uint64_t hp_free = 0;
    uint64_t hp_size_kb = 0;
    FILE* f = std::fopen("/proc/meminfo", "r");
    if (f) {
        char key[64]{};
        uint64_t val = 0;
        while (std::fscanf(f, "%63s %llu", key, reinterpret_cast<unsigned long long*>(&val)) == 2) {
            if (std::strcmp(key, "HugePages_Total:") == 0) hp_total = val;
            else if (std::strcmp(key, "HugePages_Free:") == 0) hp_free = val;
            else if (std::strcmp(key, "Hugepagesize:") == 0) hp_size_kb = val;
            int ch = 0;
            while ((ch = std::fgetc(f)) != '\n' && ch != EOF) {}
        }
        std::fclose(f);
    }
    uint64_t gib_pages = 0;
    FILE* fg = std::fopen("/sys/kernel/mm/hugepages/hugepages-1048576kB/free_hugepages", "r");
    if (fg) {
        if (std::fscanf(fg, "%llu", reinterpret_cast<unsigned long long*>(&gib_pages)) != 1) {
            gib_pages = 0;
        }
        std::fclose(fg);
    }
    if (gib_pages > 0) {
        if (out_page_size) *out_page_size = 1024ULL * 1024ULL * 1024ULL;
        if (out_priv) *out_priv = true;
        copy_str(out_note, note_cap, "Linux 1 GiB HugePages active");
        return true;
    }
    if (hp_free > 0 || hp_total > 0) {
        if (out_page_size) *out_page_size = hp_size_kb > 0 ? hp_size_kb * 1024ULL : (2ULL * 1024ULL * 1024ULL);
        if (out_priv) *out_priv = (hp_free > 0);
        char msg[256]{};
        std::snprintf(
            msg,
            sizeof(msg),
            "Linux HugePages detected (%llu free / %llu total @ %llu KiB)",
            static_cast<unsigned long long>(hp_free),
            static_cast<unsigned long long>(hp_total),
            static_cast<unsigned long long>(hp_size_kb)
        );
        copy_str(out_note, note_cap, msg);
        return hp_free > 0;
    }
    copy_str(out_note, note_cap, "No Linux HugePages reserved (sudo sysctl -w vm.nr_hugepages=1280 for +15-20% H/s)");
    return false;
#else
    copy_str(out_note, note_cap, "Huge page auto-probe unsupported on this OS");
    return false;
#endif
}

void detect_rx_cpuid(OmniRxHardwareCaps* caps) {
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
    int regs[4] = {0};
    __cpuid(regs, 0);
    int max_leaf = regs[0];
    if (max_leaf >= 1) {
        __cpuid(regs, 1);
        caps->has_ssse3 = (regs[2] & (1 << 9)) != 0;
        caps->has_aes_ni = (regs[2] & (1 << 25)) != 0;
    }
    if (max_leaf >= 7) {
        __cpuidex(regs, 7, 0);
        caps->has_avx2 = (regs[1] & (1 << 5)) != 0;
    }
    int ext[4] = {0};
    __cpuid(ext, 0x80000000);
    if (static_cast<unsigned int>(ext[0]) >= 0x80000004u) {
        char brand[64] = {0};
        __cpuid(reinterpret_cast<int*>(brand), 0x80000002);
        __cpuid(reinterpret_cast<int*>(brand + 16), 0x80000003);
        __cpuid(reinterpret_cast<int*>(brand + 32), 0x80000004);
        const char* p = brand;
        while (*p == ' ') ++p;
        copy_str(caps->cpu_summary, sizeof(caps->cpu_summary), p);
    }
#elif defined(__x86_64__) || defined(__i386__)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        caps->has_ssse3 = (ecx & (1u << 9)) != 0;
        caps->has_aes_ni = (ecx & (1u << 25)) != 0;
    }
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        caps->has_avx2 = (ebx & (1u << 5)) != 0;
    }
    copy_str(caps->cpu_summary, sizeof(caps->cpu_summary), "x86_64 POSIX CPU");
#else
    copy_str(caps->cpu_summary, sizeof(caps->cpu_summary), "Generic Non-x86 CPU");
#endif
}

void init_dataset_parallel(randomx_dataset* dataset, randomx_cache* cache, uint32_t threads) {
    unsigned long total_items = randomx_dataset_item_count();
    if (threads <= 1 || total_items == 0) {
        randomx_init_dataset(dataset, cache, 0, total_items);
        return;
    }

    uint32_t n_threads = std::min<uint32_t>(threads, 64u);
    std::vector<std::thread> workers;
    workers.reserve(n_threads);

    unsigned long base = total_items / n_threads;
    unsigned long rem = total_items % n_threads;
    unsigned long offset = 0;

    for (uint32_t i = 0; i < n_threads; ++i) {
        unsigned long count = base + (i < rem ? 1ul : 0ul);
        workers.emplace_back([dataset, cache, offset, count]() {
            if (count > 0) {
                randomx_init_dataset(dataset, cache, offset, count);
            }
        });
        offset += count;
    }
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }
}

uint64_t read_u64_le(const uint8_t* p) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void write_u32_le(uint8_t* p, uint32_t v) {
    std::memcpy(p, &v, sizeof(v));
}

bool hex_to_bytes_32(const char* hex, uint8_t out[32]) {
    if (!hex || std::strlen(hex) != 64) return false;
    for (int i = 0; i < 32; ++i) {
        char buf[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
        char* endp = nullptr;
        unsigned long val = std::strtoul(buf, &endp, 16);
        if (endp != buf + 2) return false;
        out[i] = static_cast<uint8_t>(val & 0xFFul);
    }
    return true;
}

bool hex_to_vec(const char* hex, std::vector<uint8_t>& out) {
    if (!hex) return false;
    size_t n = std::strlen(hex);
    if ((n % 2) != 0) return false;
    out.clear();
    out.reserve(n / 2);
    for (size_t i = 0; i < n; i += 2) {
        char buf[3] = { hex[i], hex[i + 1], '\0' };
        char* endp = nullptr;
        unsigned long val = std::strtoul(buf, &endp, 16);
        if (endp != buf + 2) return false;
        out.push_back(static_cast<uint8_t>(val & 0xFFul));
    }
    return true;
}

bool check_vector_case(
    randomx_vm* vm,
    const void* input,
    size_t input_len,
    const char* expected_hex
) {
    uint8_t expected[32]{};
    uint8_t actual[32]{};
    if (!hex_to_bytes_32(expected_hex, expected)) return false;
    randomx_calculate_hash(vm, input, input_len, actual);
    return std::memcmp(actual, expected, 32) == 0;
}

} // namespace

extern "C" bool omni_rx_probe_hardware(OmniRxHardwareCaps* out_caps, uint32_t abi_version) {
    if (!out_caps || abi_version != OMNIHASH_RANDOMX_ABI_VERSION) {
        return false;
    }

    OmniRxHardwareCaps caps{};
    caps.abi_version = OMNIHASH_RANDOMX_ABI_VERSION;
    detect_rx_cpuid(&caps);

    randomx_flags recommended = randomx_get_flags();
    caps.has_jit = (recommended & RANDOMX_FLAG_JIT) != 0;
    caps.has_hard_aes = (recommended & RANDOMX_FLAG_HARD_AES) != 0;
    caps.has_argon2_ssse3 = (recommended & RANDOMX_FLAG_ARGON2_SSSE3) != 0;
    caps.has_argon2_avx2 = (recommended & RANDOMX_FLAG_ARGON2_AVX2) != 0;

    caps.physical_cores = detect_physical_cores();
    unsigned int lc = std::thread::hardware_concurrency();
    caps.logical_cores = lc > 0 ? static_cast<uint32_t>(lc) : caps.physical_cores;

    caps.light_cache_bytes = RX_LIGHT_CACHE_BYTES;
    caps.fast_dataset_bytes = static_cast<uint64_t>(randomx_dataset_item_count()) * 64ULL;

#ifdef _WIN32
    MEMORYSTATUSEX mst{};
    mst.dwLength = sizeof(mst);
    if (GlobalMemoryStatusEx(&mst)) {
        caps.total_phys_bytes = static_cast<uint64_t>(mst.ullTotalPhys);
        caps.avail_phys_bytes = static_cast<uint64_t>(mst.ullAvailPhys);
        caps.avail_commit_bytes = static_cast<uint64_t>(mst.ullAvailPageFile);
    }

    ULONG highest_node = 0;
    if (GetNumaHighestNodeNumber(&highest_node)) {
        caps.numa_nodes = static_cast<uint32_t>(highest_node + 1);
    } else {
        caps.numa_nodes = 1;
    }
#elif defined(__linux__)
    {
        FILE* f = std::fopen("/proc/meminfo", "r");
        if (f) {
            char key[64]{};
            uint64_t kb = 0;
            while (std::fscanf(f, "%63s %llu", key, reinterpret_cast<unsigned long long*>(&kb)) == 2) {
                if (std::strcmp(key, "MemTotal:") == 0) caps.total_phys_bytes = kb * 1024ULL;
                else if (std::strcmp(key, "MemAvailable:") == 0) caps.avail_phys_bytes = kb * 1024ULL;
                int ch = 0;
                while ((ch = std::fgetc(f)) != '\n' && ch != EOF) {}
            }
            std::fclose(f);
            caps.avail_commit_bytes = caps.avail_phys_bytes;
        }
    }
    caps.numa_nodes = 1;
#else
    caps.numa_nodes = 1;
#endif

    caps.huge_pages_supported = probe_windows_huge_pages(
        &caps.huge_page_size_bytes,
        &caps.huge_pages_privilege,
        caps.huge_page_note,
        sizeof(caps.huge_page_note)
    );

    bool fits_budget = fast_dataset_fits_memory_budget(
        caps.total_phys_bytes,
        caps.avail_phys_bytes,
        caps.avail_commit_bytes,
        caps.fast_dataset_bytes,
        false,
        caps.light_cache_bytes
    );
    caps.recommended_mem_mode = fits_budget
        ? OMNI_RX_MEM_FAST
        : OMNI_RX_MEM_LIGHT;

    *out_caps = caps;
    return true;
}

extern "C" int32_t omni_rx_context_create(
    const OmniRxContextConfig* cfg,
    OmniRxContext** out_ctx,
    OmniRxInitReport* out_report
) {
    OmniRxInitReport rep{};
    if (!cfg || !out_ctx || cfg->abi_version != OMNIHASH_RANDOMX_ABI_VERSION) {
        rep.status_code = -1;
        copy_str(rep.error_message, sizeof(rep.error_message), "Invalid ABI version or null pointer");
        if (out_report) *out_report = rep;
        return rep.status_code;
    }
    if (!cfg->key && cfg->key_len > 0) {
        rep.status_code = -2;
        copy_str(rep.error_message, sizeof(rep.error_message), "Null key pointer with non-zero length");
        if (out_report) *out_report = rep;
        return rep.status_code;
    }

    *out_ctx = nullptr;
    OmniRxHardwareCaps caps{};
    omni_rx_probe_hardware(&caps, OMNIHASH_RANDOMX_ABI_VERSION);

    uint32_t req_mem = cfg->mem_mode;
    if (req_mem == OMNI_RX_MEM_AUTO) {
        req_mem = caps.recommended_mem_mode;
    }
    rep.requested_mem_mode = req_mem;

    randomx_flags flags = RANDOMX_FLAG_DEFAULT;
    randomx_flags auto_flags = randomx_get_flags();
    flags = static_cast<randomx_flags>(
        auto_flags & (RANDOMX_FLAG_ARGON2_SSSE3 | RANDOMX_FLAG_ARGON2_AVX2)
    );

    if (cfg->exec_mode == OMNI_RX_EXEC_JIT || (cfg->exec_mode == OMNI_RX_EXEC_AUTO && caps.has_jit)) {
        flags = static_cast<randomx_flags>(flags | RANDOMX_FLAG_JIT);
        rep.actual_exec_mode = OMNI_RX_EXEC_JIT;
    } else {
        rep.actual_exec_mode = OMNI_RX_EXEC_INTERPRETER;
        if (cfg->exec_mode == OMNI_RX_EXEC_JIT && !caps.has_jit) {
            if (!cfg->allow_fallback) {
                rep.status_code = -3;
                copy_str(rep.error_message, sizeof(rep.error_message), "JIT requested but unsupported on host CPU");
                if (out_report) *out_report = rep;
                return rep.status_code;
            }
            rep.fallback_used = true;
            append_reason(rep.fallback_reason, sizeof(rep.fallback_reason), "JIT unavailable; using Interpreter");
        }
    }

    if (cfg->aes_mode == OMNI_RX_AES_HARD || (cfg->aes_mode == OMNI_RX_AES_AUTO && caps.has_hard_aes)) {
        if (caps.has_hard_aes) {
            flags = static_cast<randomx_flags>(flags | RANDOMX_FLAG_HARD_AES);
            rep.actual_aes_mode = OMNI_RX_AES_HARD;
        } else if (cfg->allow_fallback) {
            rep.actual_aes_mode = OMNI_RX_AES_SOFT;
            rep.fallback_used = true;
            append_reason(rep.fallback_reason, sizeof(rep.fallback_reason), "Hardware AES unavailable; using Soft-AES");
        } else {
            rep.status_code = -4;
            copy_str(rep.error_message, sizeof(rep.error_message), "Hard-AES requested without CPU support");
            if (out_report) *out_report = rep;
            return rep.status_code;
        }
    } else {
        rep.actual_aes_mode = OMNI_RX_AES_SOFT;
    }

    bool try_lp = cfg->use_large_pages && caps.huge_pages_supported;
    if (cfg->use_large_pages && !caps.huge_pages_supported) {
        rep.fallback_used = true;
        append_reason(rep.fallback_reason, sizeof(rep.fallback_reason), "Large pages unavailable; using 4 KiB pages");
    }
    if (try_lp) {
        flags = static_cast<randomx_flags>(flags | RANDOMX_FLAG_LARGE_PAGES);
    }
    if (cfg->use_secure_jit && (flags & RANDOMX_FLAG_JIT)) {
        flags = static_cast<randomx_flags>(flags | RANDOMX_FLAG_SECURE);
        rep.secure_jit_active = true;
    }

    auto* ctx = new (std::nothrow) OmniRxContext();
    if (!ctx) {
        rep.status_code = -5;
        copy_str(rep.error_message, sizeof(rep.error_message), "C++ context allocation failed");
        if (out_report) *out_report = rep;
        return rep.status_code;
    }

    if (cfg->key && cfg->key_len > 0) {
        ctx->current_key.assign(cfg->key, cfg->key + cfg->key_len);
    }

    // Allocate Light Cache first (try large pages, fallback to 4 KiB pages if rejected)
    ctx->cache = randomx_alloc_cache(flags);
    if (!ctx->cache && (flags & RANDOMX_FLAG_LARGE_PAGES)) {
        flags = static_cast<randomx_flags>(flags & ~RANDOMX_FLAG_LARGE_PAGES);
        rep.fallback_used = true;
        append_reason(rep.fallback_reason, sizeof(rep.fallback_reason), "randomx_alloc_cache large pages failed; fell back to standard pages");
        ctx->cache = randomx_alloc_cache(flags);
    }
    if (!ctx->cache) {
        delete ctx;
        rep.status_code = -6;
        copy_str(rep.error_message, sizeof(rep.error_message), "randomx_alloc_cache failed (256 MiB unavailable)");
        if (out_report) *out_report = rep;
        return rep.status_code;
    }

    auto t0 = std::chrono::steady_clock::now();
    const void* key_ptr = ctx->current_key.empty() ? static_cast<const void*>("") : ctx->current_key.data();
    randomx_init_cache(ctx->cache, key_ptr, ctx->current_key.size());
    auto t1 = std::chrono::steady_clock::now();
    rep.cache_init_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    rep.requested_bytes = (req_mem == OMNI_RX_MEM_FAST)
        ? (caps.fast_dataset_bytes + caps.light_cache_bytes)
        : caps.light_cache_bytes;
    rep.allocated_bytes = caps.light_cache_bytes;
    rep.actual_mem_mode = OMNI_RX_MEM_LIGHT;

    // Optional Fast Dataset allocation & parallel initialization (guarded by OS memory budget)
    if (req_mem == OMNI_RX_MEM_FAST) {
        OmniRxHardwareCaps live_mem{};
        omni_rx_probe_hardware(&live_mem, OMNIHASH_RANDOMX_ABI_VERSION);
        const bool safe_budget = fast_dataset_fits_memory_budget(
            live_mem.total_phys_bytes,
            live_mem.avail_phys_bytes,
            live_mem.avail_commit_bytes,
            live_mem.fast_dataset_bytes,
            true,
            live_mem.light_cache_bytes
        );
        if (!safe_budget) {
            if (cfg->allow_fallback) {
                rep.fallback_used = true;
                append_reason(
                    rep.fallback_reason,
                    sizeof(rep.fallback_reason),
                    "Memory budget guard: skipped 2080 MiB Fast dataset (low free RAM / >86% ceiling); using 256 MiB Light Cache"
                );
            } else {
                randomx_release_cache(ctx->cache);
                delete ctx;
                rep.status_code = -7;
                copy_str(
                    rep.error_message,
                    sizeof(rep.error_message),
                    "Memory budget guard refused 2080 MiB Fast dataset (>86% RAM or <1.5 GiB headroom)"
                );
                if (out_report) *out_report = rep;
                return rep.status_code;
            }
        } else {
            randomx_flags ds_flags = static_cast<randomx_flags>(flags | RANDOMX_FLAG_FULL_MEM);
            ctx->dataset = randomx_alloc_dataset(ds_flags);
            if (!ctx->dataset && (ds_flags & RANDOMX_FLAG_LARGE_PAGES)) {
                ds_flags = static_cast<randomx_flags>(ds_flags & ~RANDOMX_FLAG_LARGE_PAGES);
                flags = static_cast<randomx_flags>(flags & ~RANDOMX_FLAG_LARGE_PAGES);
                rep.fallback_used = true;
                append_reason(rep.fallback_reason, sizeof(rep.fallback_reason), "2080 MiB dataset large-page alloc failed; retrying 4 KiB pages");
                ctx->dataset = randomx_alloc_dataset(ds_flags);
            }

            if (ctx->dataset) {
                flags = ds_flags;
                rep.actual_mem_mode = OMNI_RX_MEM_FAST;
                rep.allocated_bytes += caps.fast_dataset_bytes;
                uint32_t init_t = cfg->init_threads > 0 ? cfg->init_threads : caps.physical_cores;
                auto d0 = std::chrono::steady_clock::now();
                init_dataset_parallel(ctx->dataset, ctx->cache, init_t);
                auto d1 = std::chrono::steady_clock::now();
                rep.dataset_init_ms = std::chrono::duration<double, std::milli>(d1 - d0).count();
            } else if (cfg->allow_fallback) {
                rep.fallback_used = true;
                append_reason(
                    rep.fallback_reason,
                    sizeof(rep.fallback_reason),
                    "Insufficient physical/commit RAM for 2080 MiB Fast dataset; fell back to 256 MiB Light mode"
                );
            } else {
                randomx_release_cache(ctx->cache);
                delete ctx;
                rep.status_code = -7;
                copy_str(
                    rep.error_message,
                    sizeof(rep.error_message),
                    "2080 MiB Fast dataset allocation failed and fallback disabled"
                );
                if (out_report) *out_report = rep;
                return rep.status_code;
            }
        }
    }

    // Smoke-test VM creation if JIT was enabled (W^X environments may deny RWX JIT pages)
    if (flags & RANDOMX_FLAG_JIT) {
        randomx_vm* probe_vm = randomx_create_vm(flags, ctx->cache, ctx->dataset);
        if (!probe_vm && (flags & RANDOMX_FLAG_LARGE_PAGES)) {
            flags = static_cast<randomx_flags>(flags & ~RANDOMX_FLAG_LARGE_PAGES);
            rep.fallback_used = true;
            append_reason(rep.fallback_reason, sizeof(rep.fallback_reason), "VM large-page alloc failed; disabled large pages");
            probe_vm = randomx_create_vm(flags, ctx->cache, ctx->dataset);
        }
        if (!probe_vm) {
            if (cfg->allow_fallback) {
                flags = static_cast<randomx_flags>(flags & ~(RANDOMX_FLAG_JIT | RANDOMX_FLAG_SECURE));
                rep.actual_exec_mode = OMNI_RX_EXEC_INTERPRETER;
                rep.secure_jit_active = false;
                rep.fallback_used = true;
                append_reason(rep.fallback_reason, sizeof(rep.fallback_reason), "JIT VM creation blocked by OS/memory policy; fell back to Interpreter");
            } else {
                if (ctx->dataset) randomx_release_dataset(ctx->dataset);
                if (ctx->cache) randomx_release_cache(ctx->cache);
                delete ctx;
                rep.status_code = -8;
                copy_str(rep.error_message, sizeof(rep.error_message), "randomx_create_vm failed for JIT flags");
                if (out_report) *out_report = rep;
                return rep.status_code;
            }
        } else {
            randomx_destroy_vm(probe_vm);
        }
    }

    rep.large_pages_active = (flags & RANDOMX_FLAG_LARGE_PAGES) != 0;
    rep.resolved_flags = static_cast<uint32_t>(flags);
    rep.status_code = 0;

    ctx->base_flags = flags;
    ctx->report = rep;
    *out_ctx = ctx;
    if (out_report) *out_report = rep;
    return 0;
}

extern "C" int32_t omni_rx_context_rekey(
    OmniRxContext* ctx,
    const uint8_t* key,
    uint32_t key_len,
    uint32_t init_threads,
    OmniRxInitReport* out_report
) {
    if (!ctx || (!key && key_len > 0)) return -1;
    std::lock_guard<std::mutex> lock(ctx->mu);

    std::vector<uint8_t> new_key;
    if (key && key_len > 0) new_key.assign(key, key + key_len);
    if (new_key == ctx->current_key) {
        if (out_report) *out_report = ctx->report;
        return 0;
    }

    ctx->current_key.swap(new_key);
    const void* key_ptr = ctx->current_key.empty() ? static_cast<const void*>("") : ctx->current_key.data();

    auto t0 = std::chrono::steady_clock::now();
    randomx_init_cache(ctx->cache, key_ptr, ctx->current_key.size());
    auto t1 = std::chrono::steady_clock::now();
    ctx->report.cache_init_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    if (ctx->dataset) {
        uint32_t t = init_threads > 0 ? init_threads : detect_physical_cores();
        auto d0 = std::chrono::steady_clock::now();
        init_dataset_parallel(ctx->dataset, ctx->cache, t);
        auto d1 = std::chrono::steady_clock::now();
        ctx->report.dataset_init_ms = std::chrono::duration<double, std::milli>(d1 - d0).count();
    }
    if (out_report) *out_report = ctx->report;
    return 0;
}

extern "C" void omni_rx_context_get_report(const OmniRxContext* ctx, OmniRxInitReport* out_report) {
    if (!ctx || !out_report) return;
    *out_report = ctx->report;
}

extern "C" void omni_rx_context_destroy(OmniRxContext* ctx) {
    if (!ctx) return;
    if (ctx->dataset) {
        randomx_release_dataset(ctx->dataset);
        ctx->dataset = nullptr;
    }
    if (ctx->cache) {
        randomx_release_cache(ctx->cache);
        ctx->cache = nullptr;
    }
    delete ctx;
}

extern "C" int32_t omni_rx_vm_create(
    OmniRxContext* ctx,
    uint32_t aes_override,
    OmniRxVm** out_vm,
    char* err_buf,
    uint32_t err_cap
) {
    if (!ctx || !out_vm) {
        copy_str(err_buf, err_cap, "Null context or output VM pointer");
        return -1;
    }
    *out_vm = nullptr;

    randomx_flags flags = ctx->base_flags;
    if (aes_override == OMNI_RX_AES_SOFT) {
        flags = static_cast<randomx_flags>(flags & ~RANDOMX_FLAG_HARD_AES);
    } else if (aes_override == OMNI_RX_AES_HARD) {
        flags = static_cast<randomx_flags>(flags | RANDOMX_FLAG_HARD_AES);
    }

    randomx_vm* vm = randomx_create_vm(flags, ctx->cache, ctx->dataset);
    if (!vm) {
        copy_str(err_buf, err_cap, "randomx_create_vm returned NULL");
        return -2;
    }

    auto* wrapper = new (std::nothrow) OmniRxVm();
    if (!wrapper) {
        randomx_destroy_vm(vm);
        copy_str(err_buf, err_cap, "OmniRxVm allocation failed");
        return -3;
    }
    wrapper->vm = vm;
    wrapper->uses_dataset = (ctx->dataset != nullptr);
    *out_vm = wrapper;
    return 0;
}

extern "C" bool omni_rx_vm_rebind(OmniRxVm* vm, OmniRxContext* ctx) {
    if (!vm || !vm->vm || !ctx) return false;
    bool ctx_fast = (ctx->dataset != nullptr);
    if (vm->uses_dataset != ctx_fast) return false;
    if (ctx_fast) {
        randomx_vm_set_dataset(vm->vm, ctx->dataset);
    } else {
        randomx_vm_set_cache(vm->vm, ctx->cache);
    }
    return true;
}

extern "C" void omni_rx_vm_destroy(OmniRxVm* vm) {
    if (!vm) return;
    if (vm->vm) {
        randomx_destroy_vm(vm->vm);
        vm->vm = nullptr;
    }
    delete vm;
}

extern "C" bool omni_rx_hash_single(
    OmniRxVm* vm,
    const void* input,
    size_t input_len,
    uint8_t out_hash[32]
) {
    if (!vm || !vm->vm || !out_hash || (!input && input_len > 0)) return false;
    const void* ptr = input ? input : static_cast<const void*>("");
    randomx_calculate_hash(vm->vm, ptr, input_len, out_hash);
    return true;
}

extern "C" bool omni_rx_commitment(
    const void* input,
    size_t input_len,
    const uint8_t hash_in[32],
    uint8_t out_com[32]
) {
    if (!hash_in || !out_com || (!input && input_len > 0)) return false;
    const void* ptr = input ? input : static_cast<const void*>("");
    randomx_calculate_commitment(ptr, input_len, hash_in, out_com);
    return true;
}

extern "C" bool omni_rx_mine_batch(
    OmniRxVm* vm,
    const uint8_t* blob_template,
    size_t blob_len,
    uint32_t nonce_offset,
    uint32_t start_nonce,
    uint32_t count,
    uint64_t target64,
    const uint32_t* stop_flag,
    OmniRxBatchResult* out_res
) {
    if (!out_res) return false;
    OmniRxBatchResult res{};
    if (!vm || !vm->vm || !blob_template || blob_len < 43 ||
        static_cast<size_t>(nonce_offset) + 4 > blob_len || blob_len > 1024 || count == 0) {
        copy_str(res.error_message, sizeof(res.error_message), "Invalid blob length, nonce offset, or VM");
        *out_res = res;
        return false;
    }

    auto t0 = std::chrono::steady_clock::now();
    std::vector<uint8_t> work(blob_template, blob_template + blob_len);
    uint8_t hash[32]{};
    const auto* stop_atomic = reinterpret_cast<const std::atomic<uint32_t>*>(stop_flag);

    if (count == 1) {
        write_u32_le(work.data() + nonce_offset, start_nonce);
        randomx_calculate_hash(vm->vm, work.data(), work.size(), hash);
        res.hashes_completed = 1;
        if (target64 > 0 && read_u64_le(hash + 24) < target64) {
            res.share_found = true;
            res.winning_nonce = start_nonce;
            std::memcpy(res.winning_hash, hash, 32);
        }
    } else {
        std::vector<uint8_t> next_work = work;
        uint32_t cur_nonce = start_nonce;
        write_u32_le(work.data() + nonce_offset, cur_nonce);
        randomx_calculate_hash_first(vm->vm, work.data(), work.size());

        uint64_t done = 0;
        for (uint32_t i = 1; i < count; ++i) {
            if (stop_atomic && stop_atomic->load(std::memory_order_relaxed) != 0) {
                break;
            }
            uint32_t next_nonce = start_nonce + i;
            write_u32_le(next_work.data() + nonce_offset, next_nonce);
            randomx_calculate_hash_next(vm->vm, next_work.data(), next_work.size(), hash);
            ++done;

            if (target64 > 0 && read_u64_le(hash + 24) < target64) {
                res.share_found = true;
                res.winning_nonce = cur_nonce;
                std::memcpy(res.winning_hash, hash, 32);
                cur_nonce = next_nonce;
                break;
            }
            cur_nonce = next_nonce;
        }

        if (!res.share_found) {
            randomx_calculate_hash_last(vm->vm, hash);
            ++done;
            if (target64 > 0 && read_u64_le(hash + 24) < target64) {
                res.share_found = true;
                res.winning_nonce = cur_nonce;
                std::memcpy(res.winning_hash, hash, 32);
            }
        }
        res.hashes_completed = done;
    }

    auto t1 = std::chrono::steady_clock::now();
    res.elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    res.ok = true;
    *out_res = res;
    return true;
}

extern "C" int32_t omni_rx_verify_vectors(bool test_fast_if_available, OmniRxVerifyReport* out_report) {
    if (!out_report) return -1;
    OmniRxVerifyReport rep{};

    static const char* kTestKey0 = "test key 000";
    static const char* kTestKey1 = "test key 001";
    static const char* kMsgA = "This is a test";
    static const char* kExpA = "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f";
    static const char* kMsgB = "Lorem ipsum dolor sit amet";
    static const char* kExpB = "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969";
    static const char* kMsgC = "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua";
    static const char* kExpC = "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8";
    static const char* kExpD = "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc";
    static const char* kHexF =
        "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416";
    static const char* kExpF = "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1";
    static const char* kExpCommitA = "133be717399046b03ae82ce8ddd9d1ee4d3ea7fca03a50dec09b6848cbb98e18";

    std::vector<uint8_t> vec_f;
    if (!hex_to_vec(kHexF, vec_f)) {
        copy_str(rep.details, sizeof(rep.details), "Failed decoding vector F hex");
        *out_report = rep;
        return -2;
    }

    auto run_key_suite = [&](uint32_t exec_mode, uint32_t aes_mode, bool& ok_flag) {
        ok_flag = false;
        OmniRxContextConfig cfg{};
        cfg.abi_version = OMNIHASH_RANDOMX_ABI_VERSION;
        cfg.mem_mode = OMNI_RX_MEM_LIGHT;
        cfg.exec_mode = exec_mode;
        cfg.aes_mode = aes_mode;
        cfg.use_large_pages = false;
        cfg.use_secure_jit = false;
        cfg.allow_fallback = (exec_mode == OMNI_RX_EXEC_AUTO);
        cfg.init_threads = 1;
        cfg.key = reinterpret_cast<const uint8_t*>(kTestKey0);
        cfg.key_len = static_cast<uint32_t>(std::strlen(kTestKey0));

        OmniRxContext* ctx = nullptr;
        OmniRxInitReport ir{};
        if (omni_rx_context_create(&cfg, &ctx, &ir) != 0 || !ctx) return;

        OmniRxVm* vm = nullptr;
        char err[128]{};
        if (omni_rx_vm_create(ctx, aes_mode, &vm, err, sizeof(err)) != 0 || !vm) {
            omni_rx_context_destroy(ctx);
            return;
        }

        bool p1 = check_vector_case(vm->vm, kMsgA, std::strlen(kMsgA), kExpA);
        bool p2 = check_vector_case(vm->vm, kMsgB, std::strlen(kMsgB), kExpB);
        bool p3 = check_vector_case(vm->vm, kMsgC, std::strlen(kMsgC), kExpC);
        rep.passed_vectors += (p1 ? 1u : 0u) + (p2 ? 1u : 0u) + (p3 ? 1u : 0u);
        rep.total_vectors += 3u;

        // Rekey to "test key 001" for vectors D and F
        omni_rx_context_rekey(
            ctx,
            reinterpret_cast<const uint8_t*>(kTestKey1),
            static_cast<uint32_t>(std::strlen(kTestKey1)),
            1,
            nullptr
        );
        omni_rx_vm_rebind(vm, ctx);

        bool p4 = check_vector_case(vm->vm, kMsgC, std::strlen(kMsgC), kExpD);
        bool p5 = check_vector_case(vm->vm, vec_f.data(), vec_f.size(), kExpF);
        rep.passed_vectors += (p4 ? 1u : 0u) + (p5 ? 1u : 0u);
        rep.total_vectors += 2u;

        ok_flag = p1 && p2 && p3 && p4 && p5;
        omni_rx_vm_destroy(vm);
        omni_rx_context_destroy(ctx);
    };

    // 1. Light + Interpreter (reference baseline on all targets)
    run_key_suite(OMNI_RX_EXEC_INTERPRETER, OMNI_RX_AES_AUTO, rep.light_interp_ok);

    // 2. Light + JIT (Hard-AES if supported)
    OmniRxHardwareCaps caps{};
    omni_rx_probe_hardware(&caps, OMNIHASH_RANDOMX_ABI_VERSION);
    if (caps.has_jit) {
        run_key_suite(OMNI_RX_EXEC_JIT, OMNI_RX_AES_AUTO, rep.light_jit_ok);
    } else {
        rep.light_jit_ok = true;
    }

    // 3. Soft-AES parity check (JIT or Interpreter with forced Soft-AES)
    run_key_suite(
        caps.has_jit ? OMNI_RX_EXEC_JIT : OMNI_RX_EXEC_INTERPRETER,
        OMNI_RX_AES_SOFT,
        rep.soft_aes_ok
    );

    // 4. Official tevador/RandomX commitment test vector (uses RANDOMX_FLAG_V2 as in tests.cpp)
    {
        randomx_cache* v2_cache = randomx_alloc_cache(RANDOMX_FLAG_DEFAULT);
        if (v2_cache) {
            randomx_init_cache(v2_cache, kTestKey0, std::strlen(kTestKey0));
            randomx_vm* v2_vm = randomx_create_vm(RANDOMX_FLAG_V2, v2_cache, nullptr);
            if (v2_vm) {
                uint8_t h_v2[32]{};
                uint8_t com_v2[32]{};
                uint8_t exp_com[32]{};
                randomx_calculate_hash(v2_vm, kMsgA, std::strlen(kMsgA), h_v2);
                randomx_calculate_commitment(kMsgA, std::strlen(kMsgA), h_v2, com_v2);
                if (hex_to_bytes_32(kExpCommitA, exp_com) && std::memcmp(com_v2, exp_com, 32) == 0) {
                    rep.commitment_ok = true;
                    rep.passed_vectors += 1u;
                }
                randomx_destroy_vm(v2_vm);
            }
            randomx_release_cache(v2_cache);
        }
        rep.total_vectors += 1u;
    }

    // 4. Optional Fast Mode (2,080 MiB dataset) verification when host RAM allows
    if (test_fast_if_available) {
        OmniRxContextConfig fcfg{};
        fcfg.abi_version = OMNIHASH_RANDOMX_ABI_VERSION;
        fcfg.mem_mode = OMNI_RX_MEM_FAST;
        fcfg.exec_mode = OMNI_RX_EXEC_AUTO;
        fcfg.aes_mode = OMNI_RX_AES_AUTO;
        fcfg.use_large_pages = false;
        fcfg.allow_fallback = true;
        fcfg.init_threads = caps.physical_cores;
        fcfg.key = reinterpret_cast<const uint8_t*>(kTestKey0);
        fcfg.key_len = static_cast<uint32_t>(std::strlen(kTestKey0));

        OmniRxContext* fctx = nullptr;
        OmniRxInitReport fir{};
        if (omni_rx_context_create(&fcfg, &fctx, &fir) == 0 && fctx) {
            if (fir.actual_mem_mode == OMNI_RX_MEM_FAST) {
                rep.fast_mode_tested = true;
                OmniRxVm* fvm = nullptr;
                char ferr[128]{};
                if (omni_rx_vm_create(fctx, OMNI_RX_AES_AUTO, &fvm, ferr, sizeof(ferr)) == 0 && fvm) {
                    bool fa = check_vector_case(fvm->vm, kMsgA, std::strlen(kMsgA), kExpA);
                    bool fb = check_vector_case(fvm->vm, kMsgB, std::strlen(kMsgB), kExpB);
                    bool fc = check_vector_case(fvm->vm, kMsgC, std::strlen(kMsgC), kExpC);
                    rep.passed_vectors += (fa ? 1u : 0u) + (fb ? 1u : 0u) + (fc ? 1u : 0u);
                    rep.total_vectors += 3u;
                    rep.fast_mode_ok = fa && fb && fc;
                    omni_rx_vm_destroy(fvm);
                }
            } else {
                copy_str(rep.details, sizeof(rep.details), fir.fallback_reason);
            }
            omni_rx_context_destroy(fctx);
        }
    }

    if (rep.details[0] == '\0') {
        std::snprintf(
            rep.details,
            sizeof(rep.details),
            "Vectors %u/%u (Interp=%s, JIT=%s, SoftAES=%s, Commit=%s, FastTested=%s)",
            rep.passed_vectors,
            rep.total_vectors,
            rep.light_interp_ok ? "PASS" : "FAIL",
            rep.light_jit_ok ? "PASS" : "FAIL",
            rep.soft_aes_ok ? "PASS" : "FAIL",
            rep.commitment_ok ? "PASS" : "FAIL",
            !test_fast_if_available ? "SKIPPED_OPT_OUT" : (rep.fast_mode_tested ? (rep.fast_mode_ok ? "PASS" : "FAIL") : "SKIPPED_LOW_RAM")
        );
    }

    *out_report = rep;
    bool all_ok = rep.light_interp_ok && rep.light_jit_ok && rep.soft_aes_ok && rep.commitment_ok &&
                  (!rep.fast_mode_tested || rep.fast_mode_ok);
    return all_ok ? 0 : -10;
}

extern "C" int32_t omni_rx_check_or_grant_hugepages(
    bool attempt_grant,
    char* out_msg,
    uint32_t msg_cap
) {
    uint64_t ps = 0;
    bool priv = false;
    char note[256]{};
    if (probe_windows_huge_pages(&ps, &priv, note, sizeof(note))) {
        copy_str(out_msg, msg_cap, note);
        return 0;
    }

#ifdef _WIN32
    if (!attempt_grant) {
        copy_str(out_msg, msg_cap, note);
        return -1;
    }

    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        copy_str(out_msg, msg_cap, "Failed opening process token to inspect current user SID");
        return -1;
    }
    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        CloseHandle(tok);
        copy_str(out_msg, msg_cap, "Failed querying process TokenUser buffer length");
        return -1;
    }
    std::vector<uint8_t> buf(needed);
    if (!GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed)) {
        CloseHandle(tok);
        copy_str(out_msg, msg_cap, "GetTokenInformation(TokenUser) failed");
        return -1;
    }
    CloseHandle(tok);
    auto* user_tok = reinterpret_cast<TOKEN_USER*>(buf.data());

    LSA_OBJECT_ATTRIBUTES obj_attr{};
    LSA_HANDLE policy = nullptr;
    NTSTATUS st = LsaOpenPolicy(
        nullptr,
        &obj_attr,
        POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT,
        &policy
    );
    if (st != 0) {
        ULONG win_err = LsaNtStatusToWinError(st);
        char m[256]{};
        std::snprintf(
            m,
            sizeof(m),
            "SeLockMemoryPrivilege unavailable (%s). Run terminal as Administrator once to execute `LsaAddAccountRights(SeLockMemoryPrivilege)` (WinErr=%lu).",
            note,
            static_cast<unsigned long>(win_err)
        );
        copy_str(out_msg, msg_cap, m);
        return -1;
    }

    const wchar_t* priv_name = L"SeLockMemoryPrivilege";
    LSA_UNICODE_STRING right{};
    right.Buffer = const_cast<wchar_t*>(priv_name);
    right.Length = static_cast<USHORT>(wcslen(priv_name) * sizeof(wchar_t));
    right.MaximumLength = right.Length + sizeof(wchar_t);

    st = LsaAddAccountRights(policy, user_tok->User.Sid, &right, 1);
    LsaClose(policy);
    if (st == 0) {
        copy_str(
            out_msg,
            msg_cap,
            "Granted SeLockMemoryPrivilege (2 MiB Large Pages) to current Windows account. Sign out/in once or open a fresh terminal so the new token applies."
        );
        return 1;
    }

    ULONG win_err = LsaNtStatusToWinError(st);
    char m[256]{};
    std::snprintf(
        m,
        sizeof(m),
        "LsaAddAccountRights denied (WinErr=%lu). Re-run from an elevated Administrator terminal or grant Lock Pages in Memory via secpol.msc.",
        static_cast<unsigned long>(win_err)
    );
    copy_str(out_msg, msg_cap, m);
    return -1;
#else
    (void)attempt_grant;
    copy_str(out_msg, msg_cap, note);
    return -1;
#endif
}
