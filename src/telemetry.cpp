#include "omnihash_bridge.h"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

static_assert(sizeof(OmniHashWorkPayload) == 128, "OmniHashWorkPayload must be exactly 128 bytes");
static_assert(alignof(OmniHashWorkPayload) == 64, "OmniHashWorkPayload must be 64-byte aligned");
static_assert(offsetof(OmniHashWorkPayload, flags) == 96, "OmniHashWorkPayload::flags offset mismatch");
static_assert(sizeof(OmniHashResult) == 256, "OmniHashResult must be exactly 256 bytes");
static_assert(alignof(OmniHashResult) == 64, "OmniHashResult must be 64-byte aligned");
static_assert(offsetof(OmniHashResult, hashes_completed) == 40, "OmniHashResult::hashes_completed offset mismatch");
static_assert(offsetof(OmniHashResult, cpu_watts) == 80, "OmniHashResult::cpu_watts offset mismatch");
static_assert(offsetof(OmniHashResult, error_message) == 156, "OmniHashResult::error_message offset mismatch");

#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #include <windows.h>
  #include <intrin.h>
#else
  #include <dlfcn.h>
  #include <fcntl.h>
  #include <pthread.h>
  #include <sched.h>
  #include <signal.h>
  #include <unistd.h>
  #if defined(__x86_64__) || defined(__i386__)
    #include <cpuid.h>
  #endif
#endif

namespace {

using nvmlReturn_t = int;
using nvmlDevice_t = void*;
constexpr nvmlReturn_t NVML_OK = 0;

struct nvmlMemory_t {
    unsigned long long total;
    unsigned long long free;
    unsigned long long used;
};

struct nvmlUtilization_t {
    unsigned int gpu;
    unsigned int memory;
};

constexpr unsigned int NVML_TEMPERATURE_GPU = 0;
constexpr unsigned int NVML_CLOCK_GRAPHICS  = 0;
constexpr unsigned int NVML_CLOCK_MEM       = 2;

using fn_nvmlInit_v2                 = nvmlReturn_t (*)();
using fn_nvmlShutdown                = nvmlReturn_t (*)();
using fn_nvmlDeviceGetHandleByIndex  = nvmlReturn_t (*)(unsigned int, nvmlDevice_t*);
using fn_nvmlDeviceGetName           = nvmlReturn_t (*)(nvmlDevice_t, char*, unsigned int);
using fn_nvmlDeviceGetMemoryInfo     = nvmlReturn_t (*)(nvmlDevice_t, nvmlMemory_t*);
using fn_nvmlDeviceGetPowerUsage     = nvmlReturn_t (*)(nvmlDevice_t, unsigned int*);
using fn_nvmlDeviceGetPowerDefault   = nvmlReturn_t (*)(nvmlDevice_t, unsigned int*);
using fn_nvmlDeviceGetPowerConstraints = nvmlReturn_t (*)(nvmlDevice_t, unsigned int*, unsigned int*);
using fn_nvmlDeviceSetPowerLimit     = nvmlReturn_t (*)(nvmlDevice_t, unsigned int);
using fn_nvmlDeviceGetTemperature    = nvmlReturn_t (*)(nvmlDevice_t, unsigned int, unsigned int*);
using fn_nvmlDeviceGetClockInfo      = nvmlReturn_t (*)(nvmlDevice_t, unsigned int, unsigned int*);
using fn_nvmlDeviceGetFanSpeed       = nvmlReturn_t (*)(nvmlDevice_t, unsigned int*);
using fn_nvmlDeviceGetUtilization    = nvmlReturn_t (*)(nvmlDevice_t, nvmlUtilization_t*);
using fn_nvmlDeviceGetThrottle       = nvmlReturn_t (*)(nvmlDevice_t, unsigned long long*);

struct NVMLState {
#ifdef _WIN32
    HMODULE lib = nullptr;
#else
    void* lib = nullptr;
#endif
    bool loaded = false;
    nvmlDevice_t dev = nullptr;
    fn_nvmlInit_v2 pInit = nullptr;
    fn_nvmlShutdown pShutdown = nullptr;
    fn_nvmlDeviceGetHandleByIndex pGetHandle = nullptr;
    fn_nvmlDeviceGetName pGetName = nullptr;
    fn_nvmlDeviceGetMemoryInfo pGetMem = nullptr;
    fn_nvmlDeviceGetPowerUsage pGetPower = nullptr;
    fn_nvmlDeviceGetPowerDefault pGetPowerDefault = nullptr;
    fn_nvmlDeviceGetPowerConstraints pGetPowerConstraints = nullptr;
    fn_nvmlDeviceSetPowerLimit pSetPowerLimit = nullptr;
    fn_nvmlDeviceGetTemperature pGetTemp = nullptr;
    fn_nvmlDeviceGetClockInfo pGetClock = nullptr;
    fn_nvmlDeviceGetFanSpeed pGetFan = nullptr;
    fn_nvmlDeviceGetUtilization pGetUtil = nullptr;
    fn_nvmlDeviceGetThrottle pGetThrottle = nullptr;
} g_nvml;

template <typename Fn>
Fn load_sym(void* lib, const char* name) {
#ifdef _WIN32
    return reinterpret_cast<Fn>(GetProcAddress(static_cast<HMODULE>(lib), name));
#else
    return reinterpret_cast<Fn>(dlsym(lib, name));
#endif
}

bool init_nvml() {
    if (g_nvml.loaded) return true;
#ifdef _WIN32
    g_nvml.lib = LoadLibraryA("nvml.dll");
    if (!g_nvml.lib) {
        g_nvml.lib = LoadLibraryA("C:\\Windows\\System32\\nvml.dll");
    }
#else
    g_nvml.lib = dlopen("libnvidia-ml.so.1", RTLD_LAZY);
    if (!g_nvml.lib) g_nvml.lib = dlopen("libnvidia-ml.so", RTLD_LAZY);
#endif
    if (!g_nvml.lib) return false;

    void* lib = static_cast<void*>(g_nvml.lib);
    g_nvml.pInit        = load_sym<fn_nvmlInit_v2>(lib, "nvmlInit_v2");
    g_nvml.pShutdown    = load_sym<fn_nvmlShutdown>(lib, "nvmlShutdown");
    g_nvml.pGetHandle   = load_sym<fn_nvmlDeviceGetHandleByIndex>(lib, "nvmlDeviceGetHandleByIndex_v2");
    g_nvml.pGetName     = load_sym<fn_nvmlDeviceGetName>(lib, "nvmlDeviceGetName");
    g_nvml.pGetMem      = load_sym<fn_nvmlDeviceGetMemoryInfo>(lib, "nvmlDeviceGetMemoryInfo");
    g_nvml.pGetPower    = load_sym<fn_nvmlDeviceGetPowerUsage>(lib, "nvmlDeviceGetPowerUsage");
    g_nvml.pGetPowerDefault = load_sym<fn_nvmlDeviceGetPowerDefault>(lib, "nvmlDeviceGetPowerManagementDefaultLimit");
    g_nvml.pGetPowerConstraints = load_sym<fn_nvmlDeviceGetPowerConstraints>(lib, "nvmlDeviceGetPowerManagementLimitConstraints");
    g_nvml.pSetPowerLimit = load_sym<fn_nvmlDeviceSetPowerLimit>(lib, "nvmlDeviceSetPowerManagementLimit");
    g_nvml.pGetTemp     = load_sym<fn_nvmlDeviceGetTemperature>(lib, "nvmlDeviceGetTemperature");
    g_nvml.pGetClock    = load_sym<fn_nvmlDeviceGetClockInfo>(lib, "nvmlDeviceGetClockInfo");
    g_nvml.pGetFan      = load_sym<fn_nvmlDeviceGetFanSpeed>(lib, "nvmlDeviceGetFanSpeed");
    g_nvml.pGetUtil     = load_sym<fn_nvmlDeviceGetUtilization>(lib, "nvmlDeviceGetUtilizationRates");
    g_nvml.pGetThrottle = load_sym<fn_nvmlDeviceGetThrottle>(lib, "nvmlDeviceGetCurrentClocksThrottleReasons");

    if (!g_nvml.pInit || !g_nvml.pGetHandle) return false;
    if (g_nvml.pInit() != NVML_OK) return false;
    if (g_nvml.pGetHandle(0, &g_nvml.dev) != NVML_OK) return false;

    g_nvml.loaded = true;
    return true;
}

#ifdef _WIN32
struct PROCESSOR_POWER_INFORMATION_COMPAT {
    ULONG Number;
    ULONG MaxMhz;
    ULONG CurrentMhz;
    ULONG MhzLimit;
    ULONG MaxIdleState;
    ULONG CurrentIdleState;
};

using fn_CallNtPowerInformation = LONG (WINAPI*)(int, PVOID, ULONG, PVOID, ULONG);
static fn_CallNtPowerInformation g_callNtPowerInfo = nullptr;
static HMODULE g_powrprof = nullptr;

static uint64_t g_prev_idle = 0, g_prev_kernel = 0, g_prev_user = 0;
static double   g_cached_util_pct = 0.0;
static std::mutex g_cpu_stat_mutex;

uint64_t filetime_to_u64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

double sample_windows_cpu_util_pct() {
    std::lock_guard<std::mutex> lock(g_cpu_stat_mutex);
    FILETIME ft_idle{}, ft_kernel{}, ft_user{};
    if (!GetSystemTimes(&ft_idle, &ft_kernel, &ft_user)) return g_cached_util_pct;

    uint64_t idle = filetime_to_u64(ft_idle);
    uint64_t kern = filetime_to_u64(ft_kernel);
    uint64_t user = filetime_to_u64(ft_user);

    uint64_t d_idle = idle - g_prev_idle;
    uint64_t d_tot  = (kern - g_prev_kernel) + (user - g_prev_user);
    if (g_prev_kernel == 0 || d_tot >= 800000ULL) {
        g_prev_idle = idle;
        g_prev_kernel = kern;
        g_prev_user = user;
        if (d_tot > 0 && d_idle <= d_tot) {
            double util = 100.0 * (1.0 - static_cast<double>(d_idle) / static_cast<double>(d_tot));
            g_cached_util_pct = util < 0.0 ? 0.0 : (util > 100.0 ? 100.0 : util);
        }
    }
    return g_cached_util_pct;
}

void query_windows_cpu_mhz(uint32_t logical_cores, uint32_t* out_cur, uint32_t* out_max) {
    if (!g_powrprof) {
        g_powrprof = LoadLibraryA("powrprof.dll");
        if (g_powrprof) {
            g_callNtPowerInfo = reinterpret_cast<fn_CallNtPowerInformation>(
                GetProcAddress(g_powrprof, "CallNtPowerInformation")
            );
        }
    }
    if (!g_callNtPowerInfo || logical_cores == 0) return;

    constexpr int ProcessorInformationLevel = 11;
    uint32_t count = logical_cores > 64 ? 64 : logical_cores;
    PROCESSOR_POWER_INFORMATION_COMPAT info[64]{};
    LONG status = g_callNtPowerInfo(
        ProcessorInformationLevel,
        nullptr, 0,
        info, sizeof(PROCESSOR_POWER_INFORMATION_COMPAT) * count
    );
    if (status == 0) {
        uint64_t sum_cur = 0, sum_max = 0;
        for (uint32_t i = 0; i < count; ++i) {
            sum_cur += info[i].CurrentMhz;
            sum_max += info[i].MaxMhz;
        }
        if (out_cur) *out_cur = static_cast<uint32_t>(sum_cur / count);
        if (out_max) *out_max = static_cast<uint32_t>(sum_max / count);
    }
}

uint32_t count_windows_physical_cores() {
    DWORD len = 0;
    GetLogicalProcessorInformation(nullptr, &len);
    if (len == 0) return 0;
    std::vector<SYSTEM_LOGICAL_PROCESSOR_INFORMATION> buf(len / sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION));
    if (!GetLogicalProcessorInformation(buf.data(), &len)) return 0;
    uint32_t cores = 0;
    for (const auto& entry : buf) {
        if (entry.Relationship == RelationProcessorCore) ++cores;
    }
    return cores;
}

std::vector<uint32_t> build_windows_physical_first_map() {
    std::vector<uint32_t> order;
    DWORD len = 0;
    GetLogicalProcessorInformation(nullptr, &len);
    if (len == 0) return order;
    std::vector<SYSTEM_LOGICAL_PROCESSOR_INFORMATION> buf(len / sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION));
    if (!GetLogicalProcessorInformation(buf.data(), &len)) return order;

    // Pass 1: primary logical processor of each distinct physical core (zero SMT contention)
    std::vector<uint32_t> smt_siblings;
    for (const auto& entry : buf) {
        if (entry.Relationship != RelationProcessorCore) continue;
        ULONG_PTR mask = entry.ProcessorMask;
        bool picked_primary = false;
        for (uint32_t bit = 0; bit < static_cast<uint32_t>(sizeof(ULONG_PTR) * 8); ++bit) {
            if ((mask & (static_cast<ULONG_PTR>(1) << bit)) != 0) {
                if (!picked_primary) {
                    order.push_back(bit);
                    picked_primary = true;
                } else {
                    smt_siblings.push_back(bit);
                }
            }
        }
    }
    // Pass 2: secondary SMT siblings appended after all physical cores
    order.insert(order.end(), smt_siblings.begin(), smt_siblings.end());
    return order;
}
#endif

static std::string g_rapl_path;
static uint32_t g_logical_cores = 1;
static double g_estimated_tdp_watts = 45.0;
static bool g_cpu_has_rapl = false;

void detect_cpuid_features(OmniHashHardwareInfo* info) {
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
    int regs[4] = {0};
    __cpuid(regs, 0);
    int max_leaf = regs[0];

    int ext[4] = {0};
    __cpuid(ext, 0x80000000);
    unsigned int max_ext = static_cast<unsigned int>(ext[0]);
    if (max_ext >= 0x80000004u) {
        char brand[64] = {0};
        __cpuid(reinterpret_cast<int*>(brand), 0x80000002);
        __cpuid(reinterpret_cast<int*>(brand + 16), 0x80000003);
        __cpuid(reinterpret_cast<int*>(brand + 32), 0x80000004);
        const char* p = brand;
        while (*p == ' ') ++p;
        std::snprintf(info->cpu_brand, sizeof(info->cpu_brand), "%s", p);
    }

    if (max_leaf >= 7) {
        __cpuidex(regs, 7, 0);
        info->has_avx2    = (regs[1] & (1 << 5)) != 0;
        info->has_avx512f = (regs[1] & (1 << 16)) != 0;
        info->has_sha_ni  = (regs[1] & (1 << 29)) != 0;
    }
#elif defined(__x86_64__) || defined(__i386__)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    unsigned int max_ext = __get_cpuid_max(0x80000000u, nullptr);
    if (max_ext >= 0x80000004u) {
        char brand[64] = {0};
        __cpuid(0x80000002u, *reinterpret_cast<unsigned int*>(brand),
                *reinterpret_cast<unsigned int*>(brand + 4),
                *reinterpret_cast<unsigned int*>(brand + 8),
                *reinterpret_cast<unsigned int*>(brand + 12));
        __cpuid(0x80000003u, *reinterpret_cast<unsigned int*>(brand + 16),
                *reinterpret_cast<unsigned int*>(brand + 20),
                *reinterpret_cast<unsigned int*>(brand + 24),
                *reinterpret_cast<unsigned int*>(brand + 28));
        __cpuid(0x80000004u, *reinterpret_cast<unsigned int*>(brand + 32),
                *reinterpret_cast<unsigned int*>(brand + 36),
                *reinterpret_cast<unsigned int*>(brand + 40),
                *reinterpret_cast<unsigned int*>(brand + 44));
        const char* p = brand;
        while (*p == ' ') ++p;
        std::snprintf(info->cpu_brand, sizeof(info->cpu_brand), "%s", p);
    }
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        info->has_avx2    = (ebx & (1u << 5)) != 0;
        info->has_avx512f = (ebx & (1u << 16)) != 0;
        info->has_sha_ni  = (ebx & (1u << 29)) != 0;
    }
#elif defined(__aarch64__)
    std::snprintf(info->cpu_brand, sizeof(info->cpu_brand), "ARMv8-A AArch64 Processor");
  #if defined(__ARM_FEATURE_CRYPTO)
    info->has_armv8_crypto = true;
  #endif
#endif
}

bool probe_linux_rapl() {
#ifdef __linux__
    const char* candidates[] = {
        "/sys/class/powercap/intel-rapl/intel-rapl:0/energy_uj",
        "/sys/class/powercap/intel-rapl:0/energy_uj",
        "/sys/class/hwmon/hwmon0/energy1_input"
    };
    for (const char* path : candidates) {
        std::ifstream f(path);
        uint64_t val = 0;
        if (f.is_open() && (f >> val)) {
            g_rapl_path = path;
            return true;
        }
    }
#endif
    return false;
}

uint64_t read_linux_rapl_uj() {
#ifdef __linux__
    if (!g_rapl_path.empty()) {
        std::ifstream f(g_rapl_path);
        uint64_t val = 0;
        if (f >> val) return val;
    }
#endif
    return 0;
}

double sample_linux_rapl_watts(uint64_t now_ns, uint64_t energy_uj) {
    static std::mutex mu;
    static uint64_t prev_ns = 0;
    static uint64_t prev_uj = 0;
    static double last_watts = 0.0;
    std::lock_guard<std::mutex> lk(mu);
    if (prev_ns > 0 && now_ns > prev_ns && energy_uj >= prev_uj) {
        uint64_t dt_ns = now_ns - prev_ns;
        if (dt_ns >= 50000000ULL) {
            double watts = static_cast<double>(energy_uj - prev_uj) /
                           (static_cast<double>(dt_ns) / 1000.0);
            if (watts >= 0.0 && watts <= 1000.0) {
                last_watts = watts;
            }
            prev_ns = now_ns;
            prev_uj = energy_uj;
        }
    } else {
        prev_ns = now_ns;
        prev_uj = energy_uj;
    }
    return last_watts;
}

} // namespace

extern bool omnihash_probe_opencl(OmniHashHardwareInfo* info);
extern void omnihash_shutdown_opencl();

extern "C" bool omnihash_pin_current_thread(uint32_t logical_core_index) {
#ifdef _WIN32
    static std::vector<uint32_t> physical_first_order = build_windows_physical_first_map();
    uint32_t target_lp = logical_core_index;
    if (!physical_first_order.empty()) {
        target_lp = physical_first_order[logical_core_index % physical_first_order.size()];
    }
    if (target_lp >= 64) return false;
    DWORD_PTR mask = (static_cast<DWORD_PTR>(1) << target_lp);
    return SetThreadAffinityMask(GetCurrentThread(), mask) != 0;
#elif defined(__linux__)
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(logical_core_index, &cpuset);
    return pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset) == 0;
#else
    (void)logical_core_index;
    return false;
#endif
}

namespace omnihash_detail {
    std::mutex g_hw_mu;
    int g_hw_refcount = 0;
    OmniHashHardwareInfo g_cached_info{};
}

extern "C" bool omnihash_init_hardware(OmniHashHardwareInfo* out_info) {
    std::lock_guard<std::mutex> lock(omnihash_detail::g_hw_mu);
    int& refcount = omnihash_detail::g_hw_refcount;
    OmniHashHardwareInfo& cached = omnihash_detail::g_cached_info;
    if (refcount > 0) {
        ++refcount;
        if (out_info) {
            *out_info = cached;
        }
        return true;
    }

    OmniHashHardwareInfo info{};
#ifdef _WIN32
    SYSTEM_INFO sysinfo{};
    GetSystemInfo(&sysinfo);
    g_logical_cores = sysinfo.dwNumberOfProcessors;
    info.cpu_physical_cores = count_windows_physical_cores();
    if (info.cpu_physical_cores == 0) info.cpu_physical_cores = g_logical_cores / 2;

    MEMORYSTATUSEX mem_st{};
    mem_st.dwLength = sizeof(mem_st);
    if (GlobalMemoryStatusEx(&mem_st)) {
        info.system_ram_bytes = static_cast<uint64_t>(mem_st.ullTotalPhys);
        info.system_ram_free_bytes = static_cast<uint64_t>(mem_st.ullAvailPhys);
    }
    std::snprintf(info.os_version, sizeof(info.os_version), "Windows x86_64");
    sample_windows_cpu_util_pct();
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    g_logical_cores = n > 0 ? static_cast<uint32_t>(n) : 1;
    info.cpu_physical_cores = g_logical_cores;
    long pages = sysconf(_SC_PHYS_PAGES);
    long psize = sysconf(_SC_PAGE_SIZE);
    if (pages > 0 && psize > 0) {
        info.system_ram_bytes = static_cast<uint64_t>(pages) * static_cast<uint64_t>(psize);
    }
    std::snprintf(info.os_version, sizeof(info.os_version), "POSIX");
#endif
    info.cpu_logical_cores = g_logical_cores;
    detect_cpuid_features(&info);

    if (std::strstr(info.cpu_brand, "Ryzen") && !std::strstr(info.cpu_brand, "H") && !std::strstr(info.cpu_brand, "U")) {
        g_estimated_tdp_watts = 65.0;
    }

    g_cpu_has_rapl = probe_linux_rapl();
    info.has_rapl = g_cpu_has_rapl;

#ifdef __linux__
    int msr_fd = open("/dev/cpu/0/msr", O_RDWR);
    if (msr_fd >= 0) {
        info.has_msr_write = true;
        close(msr_fd);
    }
#endif

    if (init_nvml()) {
        info.has_nvml = true;
        g_nvml.pGetName(g_nvml.dev, info.gpu_name, sizeof(info.gpu_name));
        nvmlMemory_t mem{};
        if (g_nvml.pGetMem && g_nvml.pGetMem(g_nvml.dev, &mem) == NVML_OK) {
            info.gpu_vram_bytes = mem.total;
        }
        unsigned int def_mw = 0, min_mw = 0, max_mw = 0;
        if (g_nvml.pGetPowerDefault && g_nvml.pGetPowerDefault(g_nvml.dev, &def_mw) == NVML_OK) {
            info.gpu_default_power_mw = def_mw;
        }
        if (g_nvml.pGetPowerConstraints && g_nvml.pGetPowerConstraints(g_nvml.dev, &min_mw, &max_mw) == NVML_OK) {
            info.gpu_min_power_mw = min_mw;
            info.gpu_max_power_mw = max_mw;
        }
    }

    omnihash_probe_opencl(&info);

#if defined(OMNIHASH_HAS_CUDA) && OMNIHASH_HAS_CUDA == 1
    info.has_cuda_compiled = true;
#else
    info.has_cuda_compiled = false;
#endif

    cached = info;
    refcount = 1;
    if (out_info) {
        *out_info = info;
    }
    return true;
}

extern "C" void omnihash_get_telemetry(OmniHashTelemetrySnapshot* out_snap) {
    if (!out_snap) return;
    OmniHashTelemetrySnapshot snap{};

    auto now = std::chrono::steady_clock::now().time_since_epoch();
    snap.timestamp_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()
    );

#ifdef _WIN32
    MEMORYSTATUSEX mem_st{};
    mem_st.dwLength = sizeof(mem_st);
    if (GlobalMemoryStatusEx(&mem_st)) {
        snap.ram_used_pct = static_cast<double>(mem_st.dwMemoryLoad);
    }
#endif

    if (g_cpu_has_rapl) {
        snap.cpu_energy_measured = true;
        snap.cpu_energy_uj = read_linux_rapl_uj();
        snap.cpu_power_watts = sample_linux_rapl_watts(snap.timestamp_ns, snap.cpu_energy_uj);
        std::snprintf(snap.cpu_power_source, sizeof(snap.cpu_power_source), "RAPL_MSR");
    } else {
        snap.cpu_energy_measured = false;
        std::snprintf(snap.cpu_power_source, sizeof(snap.cpu_power_source), "OS_TDP_ESTIMATE");
#ifdef _WIN32
        query_windows_cpu_mhz(g_logical_cores, &snap.cpu_freq_mhz, &snap.cpu_max_freq_mhz);
        snap.cpu_util_pct = sample_windows_cpu_util_pct();
        snap.cpu_power_watts = 6.0 + (g_estimated_tdp_watts - 6.0) * (snap.cpu_util_pct / 100.0);
#endif
    }

    // CPU package temperature is not exposed safely via unprivileged Win32 APIs
    snap.cpu_temp_c = 0.0;
    snap.cpu_temp_measured = false;

#ifdef __linux__
    std::ifstream freq_f("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq");
    uint32_t khz = 0;
    if (freq_f >> khz) snap.cpu_freq_mhz = khz / 1000u;
    std::ifstream temp_f("/sys/class/thermal/thermal_zone0/temp");
    int millic = 0;
    if (temp_f >> millic && millic > 0) {
        snap.cpu_temp_c = static_cast<double>(millic) / 1000.0;
        snap.cpu_temp_measured = true;
    }
#endif

    if (g_nvml.loaded) {
        snap.gpu_telemetry_live = true;
        std::snprintf(snap.gpu_power_source, sizeof(snap.gpu_power_source), "NVML_SENSOR");
        unsigned int mw = 0, temp = 0, gfx = 0, memclk = 0, fan = 0;
        nvmlUtilization_t util{};
        nvmlMemory_t mem{};
        if (g_nvml.pGetPower && g_nvml.pGetPower(g_nvml.dev, &mw) == NVML_OK) {
            snap.gpu_power_watts = static_cast<double>(mw) / 1000.0;
        }
        if (g_nvml.pGetTemp && g_nvml.pGetTemp(g_nvml.dev, NVML_TEMPERATURE_GPU, &temp) == NVML_OK) {
            snap.gpu_temp_c = static_cast<double>(temp);
        }
        if (g_nvml.pGetClock && g_nvml.pGetClock(g_nvml.dev, NVML_CLOCK_GRAPHICS, &gfx) == NVML_OK) {
            snap.gpu_core_clock_mhz = gfx;
        }
        if (g_nvml.pGetClock && g_nvml.pGetClock(g_nvml.dev, NVML_CLOCK_MEM, &memclk) == NVML_OK) {
            snap.gpu_mem_clock_mhz = memclk;
        }
        if (g_nvml.pGetFan && g_nvml.pGetFan(g_nvml.dev, &fan) == NVML_OK) {
            snap.gpu_fan_pct = fan;
        }
        if (g_nvml.pGetUtil && g_nvml.pGetUtil(g_nvml.dev, &util) == NVML_OK) {
            snap.gpu_util_pct = util.gpu;
            snap.gpu_mem_util_pct = util.memory;
        }
        if (g_nvml.pGetMem && g_nvml.pGetMem(g_nvml.dev, &mem) == NVML_OK) {
            snap.gpu_vram_used_bytes = mem.used;
            snap.gpu_vram_free_bytes = mem.free;
        }
    } else {
        std::snprintf(snap.gpu_power_source, sizeof(snap.gpu_power_source), "UNAVAILABLE");
    }

    *out_snap = snap;
}

#ifdef _WIN32
namespace {
struct PROCESS_MEMORY_COUNTERS_COMPAT {
    DWORD  cb;
    DWORD  PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
};
using fn_K32GetProcessMemoryInfo = BOOL (WINAPI*)(HANDLE, PROCESS_MEMORY_COUNTERS_COMPAT*, DWORD);
static fn_K32GetProcessMemoryInfo g_k32GetProcMem = nullptr;

struct SYS_PROC_PERF_INFO_COMPAT {
    LARGE_INTEGER IdleTime;
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER DpcTime;
    LARGE_INTEGER InterruptTime;
    ULONG InterruptCount;
};
using fn_NtQuerySystemInformation = LONG (WINAPI*)(ULONG, PVOID, ULONG, PULONG);
static fn_NtQuerySystemInformation g_ntQuerySysInfo = nullptr;
static std::mutex g_percore_mutex;
static uint64_t g_prev_core_idle[OMNIHASH_MAX_LOGICAL_CORES]{};
static uint64_t g_prev_core_total[OMNIHASH_MAX_LOGICAL_CORES]{};
static double   g_cached_core_util[OMNIHASH_MAX_LOGICAL_CORES]{};
static bool     g_percore_primed = false;
}
#endif

extern "C" bool omnihash_get_detailed_telemetry(OmniHashDetailedTelemetry* out_det, uint32_t abi_version) {
    if (!out_det || abi_version != OMNIHASH_TELEMETRY_ABI_VERSION) return false;
    OmniHashDetailedTelemetry det{};
    det.abi_version = OMNIHASH_TELEMETRY_ABI_VERSION;
    uint32_t n_cores = g_logical_cores > 0 ? g_logical_cores : 1u;
    if (n_cores > OMNIHASH_MAX_LOGICAL_CORES) n_cores = OMNIHASH_MAX_LOGICAL_CORES;
    det.core_count = n_cores;

#ifdef _WIN32
    std::snprintf(det.os_telemetry_backend, sizeof(det.os_telemetry_backend), "Win32_NtQuery_CallNtPower");
    std::snprintf(det.cpu_sensor_status, sizeof(det.cpu_sensor_status), "POWER:OS_TDP_ESTIMATE|TEMP:UNAVAILABLE_NO_RING0_MSR");
    MEMORYSTATUSEX mem_st{};
    mem_st.dwLength = sizeof(mem_st);
    if (GlobalMemoryStatusEx(&mem_st)) {
        det.ram_total_bytes = static_cast<uint64_t>(mem_st.ullTotalPhys);
        det.ram_avail_bytes = static_cast<uint64_t>(mem_st.ullAvailPhys);
        det.commit_total_bytes = static_cast<uint64_t>(mem_st.ullTotalPageFile);
        det.commit_avail_bytes = static_cast<uint64_t>(mem_st.ullAvailPageFile);
        det.ram_used_pct = static_cast<double>(mem_st.dwMemoryLoad);
    }
    if (!g_k32GetProcMem) {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32) {
            g_k32GetProcMem = reinterpret_cast<fn_K32GetProcessMemoryInfo>(
                GetProcAddress(k32, "K32GetProcessMemoryInfo")
            );
        }
    }
    if (g_k32GetProcMem) {
        PROCESS_MEMORY_COUNTERS_COMPAT pmc{};
        pmc.cb = sizeof(pmc);
        if (g_k32GetProcMem(GetCurrentProcess(), &pmc, sizeof(pmc))) {
            det.process_rss_bytes = static_cast<uint64_t>(pmc.WorkingSetSize);
            det.process_private_bytes = static_cast<uint64_t>(pmc.PagefileUsage);
        }
    }

    if (!g_powrprof) {
        g_powrprof = LoadLibraryA("powrprof.dll");
        if (g_powrprof) {
            g_callNtPowerInfo = reinterpret_cast<fn_CallNtPowerInformation>(
                GetProcAddress(g_powrprof, "CallNtPowerInformation")
            );
        }
    }
    if (g_callNtPowerInfo) {
        PROCESSOR_POWER_INFORMATION_COMPAT pinfo[OMNIHASH_MAX_LOGICAL_CORES]{};
        LONG st = g_callNtPowerInfo(11, nullptr, 0, pinfo, static_cast<ULONG>(sizeof(PROCESSOR_POWER_INFORMATION_COMPAT) * n_cores));
        if (st == 0) {
            for (uint32_t i = 0; i < n_cores; ++i) {
                det.per_core_freq_mhz[i] = pinfo[i].CurrentMhz;
                det.per_core_max_freq_mhz[i] = pinfo[i].MaxMhz;
            }
        }
    }

    if (!g_ntQuerySysInfo) {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        if (ntdll) {
            g_ntQuerySysInfo = reinterpret_cast<fn_NtQuerySystemInformation>(
                GetProcAddress(ntdll, "NtQuerySystemInformation")
            );
        }
    }
    if (g_ntQuerySysInfo) {
        std::lock_guard<std::mutex> lock(g_percore_mutex);
        SYS_PROC_PERF_INFO_COMPAT perf[OMNIHASH_MAX_LOGICAL_CORES]{};
        ULONG ret_len = 0;
        constexpr ULONG SystemProcessorPerformanceInformation = 8;
        LONG st = g_ntQuerySysInfo(
            SystemProcessorPerformanceInformation,
            perf,
            static_cast<ULONG>(sizeof(SYS_PROC_PERF_INFO_COMPAT) * n_cores),
            &ret_len
        );
        if (st >= 0 && ret_len >= sizeof(SYS_PROC_PERF_INFO_COMPAT)) {
            uint32_t actual = static_cast<uint32_t>(ret_len / sizeof(SYS_PROC_PERF_INFO_COMPAT));
            if (actual > n_cores) actual = n_cores;
            for (uint32_t i = 0; i < actual; ++i) {
                uint64_t idle = static_cast<uint64_t>(perf[i].IdleTime.QuadPart);
                uint64_t kern = static_cast<uint64_t>(perf[i].KernelTime.QuadPart);
                uint64_t user = static_cast<uint64_t>(perf[i].UserTime.QuadPart);
                uint64_t total = kern + user;
                if (g_percore_primed && total > g_prev_core_total[i]) {
                    uint64_t d_tot = total - g_prev_core_total[i];
                    uint64_t d_idle = idle >= g_prev_core_idle[i] ? (idle - g_prev_core_idle[i]) : 0ULL;
                    if (d_tot >= 200000ULL) {
                        double util = 100.0 * (1.0 - static_cast<double>(d_idle) / static_cast<double>(d_tot));
                        if (util < 0.0) util = 0.0;
                        if (util > 100.0) util = 100.0;
                        g_cached_core_util[i] = util;
                        g_prev_core_idle[i] = idle;
                        g_prev_core_total[i] = total;
                    }
                } else {
                    g_prev_core_idle[i] = idle;
                    g_prev_core_total[i] = total;
                }
                det.per_core_util_pct[i] = g_cached_core_util[i];
            }
            g_percore_primed = true;
        }
    }
#elif defined(__linux__)
    std::snprintf(det.os_telemetry_backend, sizeof(det.os_telemetry_backend), "Linux_ProcFS_SysFS");
    std::snprintf(
        det.cpu_sensor_status,
        sizeof(det.cpu_sensor_status),
        g_cpu_has_rapl ? "POWER:RAPL_MSR|TEMP:SYSFS_THERMAL" : "POWER:OS_TDP_ESTIMATE|TEMP:SYSFS_THERMAL"
    );
    {
        std::ifstream minfo("/proc/meminfo");
        std::string key, unit;
        uint64_t kb = 0;
        while (minfo >> key >> kb) {
            if (key == "MemTotal:") det.ram_total_bytes = kb * 1024ULL;
            else if (key == "MemAvailable:") det.ram_avail_bytes = kb * 1024ULL;
            std::getline(minfo, unit);
        }
        if (det.ram_total_bytes > 0) {
            double used = static_cast<double>(det.ram_total_bytes - std::min(det.ram_total_bytes, det.ram_avail_bytes));
            det.ram_used_pct = (used * 100.0) / static_cast<double>(det.ram_total_bytes);
        }
        std::ifstream statm("/proc/self/statm");
        uint64_t sz_pg = 0, rss_pg = 0;
        if (statm >> sz_pg >> rss_pg) {
            long psize = sysconf(_SC_PAGE_SIZE);
            uint64_t ps = psize > 0 ? static_cast<uint64_t>(psize) : 4096ULL;
            det.process_rss_bytes = rss_pg * ps;
            det.process_private_bytes = sz_pg * ps;
        }
    }
    for (uint32_t i = 0; i < n_cores; ++i) {
        char path[96]{};
        std::snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/cpufreq/scaling_cur_freq", i);
        std::ifstream f(path);
        uint32_t khz = 0;
        if (f >> khz) det.per_core_freq_mhz[i] = khz / 1000u;
    }
#else
    std::snprintf(det.os_telemetry_backend, sizeof(det.os_telemetry_backend), "Generic_Fallback");
    std::snprintf(det.cpu_sensor_status, sizeof(det.cpu_sensor_status), "POWER:OS_TDP_ESTIMATE|TEMP:UNAVAILABLE");
#endif

    if (g_nvml.loaded) {
        std::snprintf(det.gpu_sensor_status, sizeof(det.gpu_sensor_status), "NVML_LIVE");
    } else {
        std::snprintf(det.gpu_sensor_status, sizeof(det.gpu_sensor_status), "NVML_UNAVAILABLE");
    }

    if (g_nvml.loaded && g_nvml.pGetThrottle) {
        unsigned long long reasons = 0ULL;
        if (g_nvml.pGetThrottle(g_nvml.dev, &reasons) == NVML_OK) {
            det.gpu_throttle_supported = true;
            det.gpu_throttle_reasons = static_cast<uint64_t>(reasons);
            // Ignore benign GpuIdle bit (0x01) and ApplicationsClocksSetting (0x02)
            uint64_t active_limit = reasons & ~0x03ULL;
            if (active_limit == 0ULL) {
                std::snprintf(det.gpu_throttle_label, sizeof(det.gpu_throttle_label), "NONE");
            } else if ((reasons & 0x60ULL) != 0ULL) {
                std::snprintf(det.gpu_throttle_label, sizeof(det.gpu_throttle_label), "THERMAL_SLOWDOWN");
            } else if ((reasons & 0x04ULL) != 0ULL) {
                std::snprintf(det.gpu_throttle_label, sizeof(det.gpu_throttle_label), "SW_POWER_CAP");
            } else if ((reasons & 0x08ULL) != 0ULL) {
                std::snprintf(det.gpu_throttle_label, sizeof(det.gpu_throttle_label), "HW_SLOWDOWN");
            } else {
                std::snprintf(det.gpu_throttle_label, sizeof(det.gpu_throttle_label), "CLOCK_CAP_ACTIVE");
            }
        }
    } else {
        std::snprintf(det.gpu_throttle_label, sizeof(det.gpu_throttle_label), "UNAVAILABLE");
    }

    *out_det = det;
    return true;
}

extern "C" bool omnihash_tune_gpu(uint32_t power_limit_watts, bool* out_clamped) {
    if (out_clamped) *out_clamped = false;
    if (!g_nvml.loaded || !g_nvml.pSetPowerLimit) return false;

    unsigned int min_mw = 0, max_mw = 0;
    if (g_nvml.pGetPowerConstraints && g_nvml.pGetPowerConstraints(g_nvml.dev, &min_mw, &max_mw) == NVML_OK && max_mw > 0) {
        unsigned int req_mw = power_limit_watts * 1000u;
        if (req_mw < min_mw) req_mw = min_mw;
        if (req_mw > max_mw) req_mw = max_mw;
        if (g_nvml.pSetPowerLimit(g_nvml.dev, req_mw) == NVML_OK) {
            if (out_clamped) *out_clamped = true;
            return true;
        }
    }
    return false;
}

extern "C" bool omnihash_check_vram_dag_fit(uint64_t required_dag_bytes, uint64_t* out_free_vram) {
    if (!g_nvml.loaded || !g_nvml.pGetMem) {
        if (out_free_vram) *out_free_vram = 0;
        return false;
    }
    nvmlMemory_t mem{};
    if (g_nvml.pGetMem(g_nvml.dev, &mem) != NVML_OK) {
        if (out_free_vram) *out_free_vram = 0;
        return false;
    }
    uint64_t usable_free = mem.free > (256ULL * 1024ULL * 1024ULL) ? (mem.free - 256ULL * 1024ULL * 1024ULL) : 0;
    if (out_free_vram) *out_free_vram = usable_free;
    return required_dag_bytes <= usable_free;
}

extern "C" void omnihash_cleanup(void) {
    std::lock_guard<std::mutex> lock(omnihash_detail::g_hw_mu);
    if (omnihash_detail::g_hw_refcount > 0) {
        --omnihash_detail::g_hw_refcount;
    }
    if (omnihash_detail::g_hw_refcount > 0) {
        return;
    }
    omnihash_shutdown_opencl();
    if (g_nvml.loaded && g_nvml.pShutdown) {
        g_nvml.pShutdown();
        g_nvml.loaded = false;
    }
#ifdef _WIN32
    if (g_nvml.lib) { FreeLibrary(g_nvml.lib); g_nvml.lib = nullptr; }
    if (g_powrprof) { FreeLibrary(g_powrprof); g_powrprof = nullptr; }
#else
    if (g_nvml.lib) { dlclose(g_nvml.lib); g_nvml.lib = nullptr; }
#endif
}

namespace {

std::atomic<bool> g_ctrl_c_requested{false};
std::atomic<bool> g_ctrl_handler_installed{false};

#ifdef _WIN32
BOOL WINAPI omnihash_win32_ctrl_handler(DWORD ctrl_type) {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
        case CTRL_LOGOFF_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            g_ctrl_c_requested.store(true, std::memory_order_release);
            return TRUE;
        default:
            return FALSE;
    }
}
#else
void omnihash_posix_sig_handler(int sig) {
    (void)sig;
    g_ctrl_c_requested.store(true, std::memory_order_release);
}
#endif

} // namespace

extern "C" bool omnihash_register_ctrl_handler(void) {
    bool expected = false;
    if (!g_ctrl_handler_installed.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return true;
    }
#ifdef _WIN32
    return SetConsoleCtrlHandler(omnihash_win32_ctrl_handler, TRUE) != FALSE;
#else
    std::signal(SIGINT, omnihash_posix_sig_handler);
    std::signal(SIGTERM, omnihash_posix_sig_handler);
    return true;
#endif
}

extern "C" bool omnihash_ctrl_c_requested(void) {
    return g_ctrl_c_requested.load(std::memory_order_acquire);
}

extern "C" void omnihash_clear_ctrl_c_requested(void) {
    g_ctrl_c_requested.store(false, std::memory_order_release);
}

extern "C" bool omnihash_is_pid_alive(uint32_t pid) {
    if (pid == 0) {
        return false;
    }
#ifdef _WIN32
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
    if (!h) {
        // ERROR_ACCESS_DENIED means the process exists under higher privilege
        return GetLastError() == ERROR_ACCESS_DENIED;
    }
    DWORD exit_code = 0;
    bool alive = (GetExitCodeProcess(h, &exit_code) != FALSE) && (exit_code == STILL_ACTIVE);
    CloseHandle(h);
    return alive;
#else
    if (kill(static_cast<pid_t>(pid), 0) == 0) {
        return true;
    }
    return errno == EPERM;
#endif
}

extern "C" bool omnihash_set_execution_state(bool keep_awake) {
#ifdef _WIN32
    EXECUTION_STATE flags = keep_awake ? (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) : ES_CONTINUOUS;
    return SetThreadExecutionState(flags) != 0;
#else
    (void)keep_awake;
    return true;
#endif
}

#if !defined(OMNIHASH_HAS_CUDA) || OMNIHASH_HAS_CUDA == 0
extern "C" bool omnihash_execute_cuda_sha256d_batch(
    const OmniHashWorkPayload* work,
    OmniHashResult* result
) {
    (void)work;
    if (result) {
        std::memset(result, 0, sizeof(*result));
        std::snprintf(
            result->error_message,
            sizeof(result->error_message),
            "CUDA toolkit (nvcc) not compiled in this binary"
        );
    }
    return false;
}
#endif
