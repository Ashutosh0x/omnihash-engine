#include "omnihash_bridge.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #include <windows.h>
  #define CL_API_CALL __stdcall
#else
  #include <dlfcn.h>
  #define CL_API_CALL
#endif

namespace {

using cl_int           = int32_t;
using cl_uint          = uint32_t;
using cl_ulong         = uint64_t;
using cl_bitfield      = uint64_t;
using cl_platform_id   = void*;
using cl_device_id     = void*;
using cl_context       = void*;
using cl_command_queue = void*;
using cl_program       = void*;
using cl_kernel        = void*;
using cl_mem           = void*;
using cl_device_type   = cl_bitfield;
using cl_mem_flags     = cl_bitfield;

constexpr cl_int CL_SUCCESS                                = 0;
constexpr cl_device_type CL_DEVICE_TYPE_GPU                = (1ULL << 2);
constexpr cl_uint CL_DEVICE_MAX_COMPUTE_UNITS              = 0x1002;
constexpr cl_uint CL_DEVICE_MAX_WORK_GROUP_SIZE            = 0x1004;
constexpr cl_uint CL_DEVICE_MAX_CLOCK_FREQUENCY            = 0x100C;
constexpr cl_uint CL_DEVICE_MAX_MEM_ALLOC_SIZE             = 0x1010;
constexpr cl_uint CL_DEVICE_NAME                           = 0x102B;
constexpr cl_uint CL_DEVICE_VENDOR                         = 0x102C;
constexpr cl_uint CL_KERNEL_WORK_GROUP_SIZE                = 0x11B0;
constexpr cl_uint CL_KERNEL_PREFERRED_WORK_GROUP_SIZE_MULT = 0x11B3;
constexpr cl_mem_flags CL_MEM_READ_WRITE                   = (1ULL << 0);
constexpr cl_mem_flags CL_MEM_WRITE_ONLY                   = (1ULL << 1);
constexpr cl_mem_flags CL_MEM_READ_ONLY                    = (1ULL << 2);

using fn_clGetPlatformIDs          = cl_int (CL_API_CALL*)(cl_uint, cl_platform_id*, cl_uint*);
using fn_clGetDeviceIDs            = cl_int (CL_API_CALL*)(cl_platform_id, cl_device_type, cl_uint, cl_device_id*, cl_uint*);
using fn_clGetDeviceInfo           = cl_int (CL_API_CALL*)(cl_device_id, cl_uint, size_t, void*, size_t*);
using fn_clGetKernelWorkGroupInfo  = cl_int (CL_API_CALL*)(cl_kernel, cl_device_id, cl_uint, size_t, void*, size_t*);
using fn_clCreateContext           = cl_context (CL_API_CALL*)(const intptr_t*, cl_uint, const cl_device_id*, void*, void*, cl_int*);
using fn_clCreateCommandQueue      = cl_command_queue (CL_API_CALL*)(cl_context, cl_device_id, cl_bitfield, cl_int*);
using fn_clCreateProgramWithSource = cl_program (CL_API_CALL*)(cl_context, cl_uint, const char**, const size_t*, cl_int*);
using fn_clBuildProgram            = cl_int (CL_API_CALL*)(cl_program, cl_uint, const cl_device_id*, const char*, void*, void*);
using fn_clCreateKernel            = cl_kernel (CL_API_CALL*)(cl_program, const char*, cl_int*);
using fn_clCreateBuffer            = cl_mem (CL_API_CALL*)(cl_context, cl_mem_flags, size_t, void*, cl_int*);
using fn_clSetKernelArg            = cl_int (CL_API_CALL*)(cl_kernel, cl_uint, size_t, const void*);
using fn_clEnqueueNDRangeKernel    = cl_int (CL_API_CALL*)(cl_command_queue, cl_kernel, cl_uint, const size_t*, const size_t*, const size_t*, cl_uint, const void*, void*);
using fn_clEnqueueReadBuffer       = cl_int (CL_API_CALL*)(cl_command_queue, cl_mem, cl_uint, size_t, size_t, void*, cl_uint, const void*, void*);
using fn_clEnqueueWriteBuffer      = cl_int (CL_API_CALL*)(cl_command_queue, cl_mem, cl_uint, size_t, size_t, const void*, cl_uint, const void*, void*);
using fn_clFlush                   = cl_int (CL_API_CALL*)(cl_command_queue);
using fn_clFinish                  = cl_int (CL_API_CALL*)(cl_command_queue);
using fn_clReleaseMemObject        = cl_int (CL_API_CALL*)(cl_mem);
using fn_clReleaseKernel           = cl_int (CL_API_CALL*)(cl_kernel);
using fn_clReleaseProgram          = cl_int (CL_API_CALL*)(cl_program);
using fn_clReleaseCommandQueue     = cl_int (CL_API_CALL*)(cl_command_queue);
using fn_clReleaseContext          = cl_int (CL_API_CALL*)(cl_context);

struct OpenCLState {
#ifdef _WIN32
    HMODULE lib = nullptr;
#else
    void* lib = nullptr;
#endif
    bool ready = false;
    cl_device_id device = nullptr;
    cl_context ctx = nullptr;
    cl_command_queue queue = nullptr;
    cl_program prog = nullptr;
    cl_kernel kern_sha256d = nullptr;
    cl_kernel kern_blake2b = nullptr;
    cl_kernel kern_scrypt = nullptr;

    // Consolidated persistent device buffers to minimize PCIe transfers & allocations
    // d_params packs up to 29 uints (SHA256d) or 28 uints (Scrypt hdr+target)
    // d_res    packs  2 uints: [found_flag, winning_nonce]
    cl_mem d_params = nullptr;
    cl_mem d_res    = nullptr;
    cl_mem d_last   = nullptr;
    cl_mem d_scrypt_v = nullptr;
    uint32_t scrypt_v_items = 0;
    double avg_sha256d_ns_per_nonce = 0.0;

    char device_name[64]{};
    cl_uint compute_units = 0;
    cl_ulong max_alloc_bytes = 0;
    size_t max_wg_size = 256;
    size_t kern_wg_size = 256;
    size_t pref_wg_mult = 32;
    cl_uint max_clock_mhz = 0;

    fn_clGetPlatformIDs pGetPlatforms = nullptr;
    fn_clGetDeviceIDs pGetDevices = nullptr;
    fn_clGetDeviceInfo pGetDevInfo = nullptr;
    fn_clGetKernelWorkGroupInfo pGetKernWGInfo = nullptr;
    fn_clCreateContext pCreateContext = nullptr;
    fn_clCreateCommandQueue pCreateQueue = nullptr;
    fn_clCreateProgramWithSource pCreateProg = nullptr;
    fn_clBuildProgram pBuildProg = nullptr;
    fn_clCreateKernel pCreateKernel = nullptr;
    fn_clCreateBuffer pCreateBuf = nullptr;
    fn_clSetKernelArg pSetArg = nullptr;
    fn_clEnqueueNDRangeKernel pEnqueueND = nullptr;
    fn_clEnqueueReadBuffer pReadBuf = nullptr;
    fn_clEnqueueWriteBuffer pWriteBuf = nullptr;
    fn_clFlush pFlush = nullptr;
    fn_clFinish pFinish = nullptr;
    fn_clReleaseMemObject pRelMem = nullptr;
    fn_clReleaseKernel pRelKern = nullptr;
    fn_clReleaseProgram pRelProg = nullptr;
    fn_clReleaseCommandQueue pRelQueue = nullptr;
    fn_clReleaseContext pRelCtx = nullptr;
} g_cl;

std::mutex g_cl_mutex;

template <typename Fn>
Fn load_cl_sym(void* lib, const char* name) {
#ifdef _WIN32
    return reinterpret_cast<Fn>(GetProcAddress(static_cast<HMODULE>(lib), name));
#else
    return reinterpret_cast<Fn>(dlsym(lib, name));
#endif
}

const char* OMNIHASH_CL_SHA256D_A = R"CLC(
inline uint bswap32(uint v) {
    return ((v & 0x000000ffu) << 24) |
           ((v & 0x0000ff00u) << 8)  |
           ((v & 0x00ff0000u) >> 8)  |
           ((v & 0xff000000u) >> 24);
}

#define RND(a, b, c, d, e, f, g, h, wt, k) do {                     \
    uint S1 = rotate(e, 26u) ^ rotate(e, 21u) ^ rotate(e, 7u);      \
    uint ch = bitselect(g, f, e);                                   \
    uint t1 = h + S1 + ch + (k) + (wt);                             \
    uint S0 = rotate(a, 30u) ^ rotate(a, 19u) ^ rotate(a, 10u);     \
    uint maj = bitselect(a, c, a ^ b);                              \
    d += t1;                                                        \
    h = t1 + S0 + maj;                                              \
} while (0)

#define W_EXP(w0, w1, w9, w14)                                      \
    ((w0) + (rotate((w1), 25u) ^ rotate((w1), 14u) ^ ((w1) >> 3))   \
          + (w9) + (rotate((w14), 15u) ^ rotate((w14), 13u) ^ ((w14) >> 10)))

#define RND_E(a, b, c, d, e, f, g, h, w0, w1, w9, w14, k) do {      \
    w0 = W_EXP(w0, w1, w9, w14);                                    \
    RND(a, b, c, d, e, f, g, h, w0, k);                             \
} while (0)

// params layout: [0..7]=midstate, [8..10]=tail12, [11..18]=target_be,
//                [19..26]=pass1_state_after_r2, [27]=c16, [28]=c17
// out_res layout: [0]=found_flag, [1]=winning_nonce
__kernel void sha256d_gpu_kernel(
    __constant const uint* params,
    const uint start_nonce,
    const uint max_nonces,
    const uint stride_k,
    const uint write_last_hash,
    __global uint* out_res,
    __global uint* out_last_state
) {
    uint gid = get_global_id(0);
    uint base = gid * stride_k;
    if (base >= max_nonces) return;

    const uint mid0 = params[0], mid1 = params[1], mid2 = params[2], mid3 = params[3];
    const uint mid4 = params[4], mid5 = params[5], mid6 = params[6], mid7 = params[7];
    const uint t0   = params[8], t1   = params[9], t2   = params[10];
    const uint tgt0 = params[11];
    const uint r3_a = params[19], r3_b = params[20], r3_c = params[21], r3_d = params[22];
    const uint r3_e = params[23], r3_f = params[24], r3_g = params[25], r3_h = params[26];
    const uint c16  = params[27], c17  = params[28];

    for (uint lane = 0; lane < stride_k; ++lane) {
        uint idx = base + lane;
        if (idx >= max_nonces) break;

        uint host_nonce = start_nonce + idx;
        uint n_be = bswap32(host_nonce);

        // Pass 1 (Chunk 2): resume at Round 3 using exact post-Round-2 variables (a..h)
        uint w0=t0, w1=t1, w2=t2, w3=n_be, w4=0x80000000u;
        uint w5=0u, w6=0u, w7=0u, w8=0u, w9=0u, w10=0u, w11=0u, w12=0u, w13=0u, w14=0u, w15=0x00000280u;
        uint a=r3_a, b=r3_b, c=r3_c, d=r3_d, e=r3_e, f=r3_f, g=r3_g, h=r3_h;
        RND(f,g,h,a,b,c,d,e, w3,  0xe9b5dba5u);
        RND(e,f,g,h,a,b,c,d, w4,  0x3956c25bu);
        RND(d,e,f,g,h,a,b,c, 0u,  0x59f111f1u);
        RND(c,d,e,f,g,h,a,b, 0u,  0x923f82a4u);
        RND(b,c,d,e,f,g,h,a, 0u,  0xab1c5ed5u);
        RND(a,b,c,d,e,f,g,h, 0u,  0xd807aa98u);
        RND(h,a,b,c,d,e,f,g, 0u,  0x12835b01u);
        RND(g,h,a,b,c,d,e,f, 0u,  0x243185beu);
        RND(f,g,h,a,b,c,d,e, 0u,  0x550c7dc3u);
        RND(e,f,g,h,a,b,c,d, 0u,  0x72be5d74u);
        RND(d,e,f,g,h,a,b,c, 0u,  0x80deb1feu);
        RND(c,d,e,f,g,h,a,b, 0u,  0x9bdc06a7u);
        RND(b,c,d,e,f,g,h,a, w15, 0xc19bf174u);
        w0 = c16; RND(a,b,c,d,e,f,g,h, w0, 0xe49b69c1u);
        w1 = c17; RND(h,a,b,c,d,e,f,g, w1, 0xefbe4786u);
        RND_E(g,h,a,b,c,d,e,f, w2, w3, w11,w0,  0x0fc19dc6u);
        RND_E(f,g,h,a,b,c,d,e, w3, w4, w12,w1,  0x240ca1ccu);
        RND_E(e,f,g,h,a,b,c,d, w4, w5, w13,w2,  0x2de92c6fu);
        RND_E(d,e,f,g,h,a,b,c, w5, w6, w14,w3,  0x4a7484aau);
        RND_E(c,d,e,f,g,h,a,b, w6, w7, w15,w4,  0x5cb0a9dcu);
        RND_E(b,c,d,e,f,g,h,a, w7, w8, w0, w5,  0x76f988dau);
        RND_E(a,b,c,d,e,f,g,h, w8, w9, w1, w6,  0x983e5152u);
        RND_E(h,a,b,c,d,e,f,g, w9, w10,w2, w7,  0xa831c66du);
        RND_E(g,h,a,b,c,d,e,f, w10,w11,w3, w8,  0xb00327c8u);
        RND_E(f,g,h,a,b,c,d,e, w11,w12,w4, w9,  0xbf597fc7u);
        RND_E(e,f,g,h,a,b,c,d, w12,w13,w5, w10, 0xc6e00bf3u);
        RND_E(d,e,f,g,h,a,b,c, w13,w14,w6, w11, 0xd5a79147u);
        RND_E(c,d,e,f,g,h,a,b, w14,w15,w7, w12, 0x06ca6351u);
        RND_E(b,c,d,e,f,g,h,a, w15,w0, w8, w13, 0x14292967u);
        RND_E(a,b,c,d,e,f,g,h, w0, w1, w9, w14, 0x27b70a85u);
        RND_E(h,a,b,c,d,e,f,g, w1, w2, w10,w15, 0x2e1b2138u);
        RND_E(g,h,a,b,c,d,e,f, w2, w3, w11,w0,  0x4d2c6dfcu);
        RND_E(f,g,h,a,b,c,d,e, w3, w4, w12,w1,  0x53380d13u);
        RND_E(e,f,g,h,a,b,c,d, w4, w5, w13,w2,  0x650a7354u);
        RND_E(d,e,f,g,h,a,b,c, w5, w6, w14,w3,  0x766a0abbu);
        RND_E(c,d,e,f,g,h,a,b, w6, w7, w15,w4,  0x81c2c92eu);
        RND_E(b,c,d,e,f,g,h,a, w7, w8, w0, w5,  0x92722c85u);
        RND_E(a,b,c,d,e,f,g,h, w8, w9, w1, w6,  0xa2bfe8a1u);
        RND_E(h,a,b,c,d,e,f,g, w9, w10,w2, w7,  0xa81a664bu);
        RND_E(g,h,a,b,c,d,e,f, w10,w11,w3, w8,  0xc24b8b70u);
        RND_E(f,g,h,a,b,c,d,e, w11,w12,w4, w9,  0xc76c51a3u);
        RND_E(e,f,g,h,a,b,c,d, w12,w13,w5, w10, 0xd192e819u);
        RND_E(d,e,f,g,h,a,b,c, w13,w14,w6, w11, 0xd6990624u);
        RND_E(c,d,e,f,g,h,a,b, w14,w15,w7, w12, 0xf40e3585u);
        RND_E(b,c,d,e,f,g,h,a, w15,w0, w8, w13, 0x106aa070u);
        RND_E(a,b,c,d,e,f,g,h, w0, w1, w9, w14, 0x19a4c116u);
        RND_E(h,a,b,c,d,e,f,g, w1, w2, w10,w15, 0x1e376c08u);
        RND_E(g,h,a,b,c,d,e,f, w2, w3, w11,w0,  0x2748774cu);
        RND_E(f,g,h,a,b,c,d,e, w3, w4, w12,w1,  0x34b0bcb5u);
        RND_E(e,f,g,h,a,b,c,d, w4, w5, w13,w2,  0x391c0cb3u);
        RND_E(d,e,f,g,h,a,b,c, w5, w6, w14,w3,  0x4ed8aa4au);
        RND_E(c,d,e,f,g,h,a,b, w6, w7, w15,w4,  0x5b9cca4fu);
        RND_E(b,c,d,e,f,g,h,a, w7, w8, w0, w5,  0x682e6ff3u);
        RND_E(a,b,c,d,e,f,g,h, w8, w9, w1, w6,  0x748f82eeu);
        RND_E(h,a,b,c,d,e,f,g, w9, w10,w2, w7,  0x78a5636fu);
        RND_E(g,h,a,b,c,d,e,f, w10,w11,w3, w8,  0x84c87814u);
        RND_E(f,g,h,a,b,c,d,e, w11,w12,w4, w9,  0x8cc70208u);
        RND_E(e,f,g,h,a,b,c,d, w12,w13,w5, w10, 0x90befffau);
        RND_E(d,e,f,g,h,a,b,c, w13,w14,w6, w11, 0xa4506cebu);
        RND_E(c,d,e,f,g,h,a,b, w14,w15,w7, w12, 0xbef9a3f7u);
        RND_E(b,c,d,e,f,g,h,a, w15,w0, w8, w13, 0xc67178f2u);

        // Pass 2 (outer SHA-256) with Round-60 early-out on final MSW f7
)CLC";

const char* OMNIHASH_CL_SHA256D_B = R"CLC(
        w0 = mid0 + a; w1 = mid1 + b; w2 = mid2 + c; w3 = mid3 + d;
        w4 = mid4 + e; w5 = mid5 + f; w6 = mid6 + g; w7 = mid7 + h;
        w8 = 0x80000000u; w9 = 0u; w10 = 0u; w11 = 0u; w12 = 0u; w13 = 0u; w14 = 0u; w15 = 0x00000100u;
        a=0x6a09e667u; b=0xbb67ae85u; c=0x3c6ef372u; d=0xa54ff53au;
        e=0x510e527fu; f=0x9b05688cu; g=0x1f83d9abu; h=0x5be0cd19u;
        RND(a,b,c,d,e,f,g,h, w0,  0x428a2f98u);
        RND(h,a,b,c,d,e,f,g, w1,  0x71374491u);
        RND(g,h,a,b,c,d,e,f, w2,  0xb5c0fbcfu);
        RND(f,g,h,a,b,c,d,e, w3,  0xe9b5dba5u);
        RND(e,f,g,h,a,b,c,d, w4,  0x3956c25bu);
        RND(d,e,f,g,h,a,b,c, w5,  0x59f111f1u);
        RND(c,d,e,f,g,h,a,b, w6,  0x923f82a4u);
        RND(b,c,d,e,f,g,h,a, w7,  0xab1c5ed5u);
        RND(a,b,c,d,e,f,g,h, w8,  0xd807aa98u);
        RND(h,a,b,c,d,e,f,g, 0u,  0x12835b01u);
        RND(g,h,a,b,c,d,e,f, 0u,  0x243185beu);
        RND(f,g,h,a,b,c,d,e, 0u,  0x550c7dc3u);
        RND(e,f,g,h,a,b,c,d, 0u,  0x72be5d74u);
        RND(d,e,f,g,h,a,b,c, 0u,  0x80deb1feu);
        RND(c,d,e,f,g,h,a,b, 0u,  0x9bdc06a7u);
        RND(b,c,d,e,f,g,h,a, w15, 0xc19bf174u);
        RND_E(a,b,c,d,e,f,g,h, w0, w1, w9, w14, 0xe49b69c1u);
        RND_E(h,a,b,c,d,e,f,g, w1, w2, w10,w15, 0xefbe4786u);
        RND_E(g,h,a,b,c,d,e,f, w2, w3, w11,w0,  0x0fc19dc6u);
        RND_E(f,g,h,a,b,c,d,e, w3, w4, w12,w1,  0x240ca1ccu);
        RND_E(e,f,g,h,a,b,c,d, w4, w5, w13,w2,  0x2de92c6fu);
        RND_E(d,e,f,g,h,a,b,c, w5, w6, w14,w3,  0x4a7484aau);
        RND_E(c,d,e,f,g,h,a,b, w6, w7, w15,w4,  0x5cb0a9dcu);
        RND_E(b,c,d,e,f,g,h,a, w7, w8, w0, w5,  0x76f988dau);
        RND_E(a,b,c,d,e,f,g,h, w8, w9, w1, w6,  0x983e5152u);
        RND_E(h,a,b,c,d,e,f,g, w9, w10,w2, w7,  0xa831c66du);
        RND_E(g,h,a,b,c,d,e,f, w10,w11,w3, w8,  0xb00327c8u);
        RND_E(f,g,h,a,b,c,d,e, w11,w12,w4, w9,  0xbf597fc7u);
        RND_E(e,f,g,h,a,b,c,d, w12,w13,w5, w10, 0xc6e00bf3u);
        RND_E(d,e,f,g,h,a,b,c, w13,w14,w6, w11, 0xd5a79147u);
        RND_E(c,d,e,f,g,h,a,b, w14,w15,w7, w12, 0x06ca6351u);
        RND_E(b,c,d,e,f,g,h,a, w15,w0, w8, w13, 0x14292967u);
        RND_E(a,b,c,d,e,f,g,h, w0, w1, w9, w14, 0x27b70a85u);
        RND_E(h,a,b,c,d,e,f,g, w1, w2, w10,w15, 0x2e1b2138u);
        RND_E(g,h,a,b,c,d,e,f, w2, w3, w11,w0,  0x4d2c6dfcu);
        RND_E(f,g,h,a,b,c,d,e, w3, w4, w12,w1,  0x53380d13u);
        RND_E(e,f,g,h,a,b,c,d, w4, w5, w13,w2,  0x650a7354u);
        RND_E(d,e,f,g,h,a,b,c, w5, w6, w14,w3,  0x766a0abbu);
        RND_E(c,d,e,f,g,h,a,b, w6, w7, w15,w4,  0x81c2c92eu);
        RND_E(b,c,d,e,f,g,h,a, w7, w8, w0, w5,  0x92722c85u);
        RND_E(a,b,c,d,e,f,g,h, w8, w9, w1, w6,  0xa2bfe8a1u);
        RND_E(h,a,b,c,d,e,f,g, w9, w10,w2, w7,  0xa81a664bu);
        RND_E(g,h,a,b,c,d,e,f, w10,w11,w3, w8,  0xc24b8b70u);
        RND_E(f,g,h,a,b,c,d,e, w11,w12,w4, w9,  0xc76c51a3u);
        RND_E(e,f,g,h,a,b,c,d, w12,w13,w5, w10, 0xd192e819u);
        RND_E(d,e,f,g,h,a,b,c, w13,w14,w6, w11, 0xd6990624u);
        RND_E(c,d,e,f,g,h,a,b, w14,w15,w7, w12, 0xf40e3585u);
        RND_E(b,c,d,e,f,g,h,a, w15,w0, w8, w13, 0x106aa070u);
        RND_E(a,b,c,d,e,f,g,h, w0, w1, w9, w14, 0x19a4c116u);
        RND_E(h,a,b,c,d,e,f,g, w1, w2, w10,w15, 0x1e376c08u);
        RND_E(g,h,a,b,c,d,e,f, w2, w3, w11,w0,  0x2748774cu);
        RND_E(f,g,h,a,b,c,d,e, w3, w4, w12,w1,  0x34b0bcb5u);
        RND_E(e,f,g,h,a,b,c,d, w4, w5, w13,w2,  0x391c0cb3u);
        RND_E(d,e,f,g,h,a,b,c, w5, w6, w14,w3,  0x4ed8aa4au);
        RND_E(c,d,e,f,g,h,a,b, w6, w7, w15,w4,  0x5b9cca4fu);
        RND_E(b,c,d,e,f,g,h,a, w7, w8, w0, w5,  0x682e6ff3u);
        RND_E(a,b,c,d,e,f,g,h, w8, w9, w1, w6,  0x748f82eeu);
        RND_E(h,a,b,c,d,e,f,g, w9, w10,w2, w7,  0x78a5636fu);
        RND_E(g,h,a,b,c,d,e,f, w10,w11,w3, w8,  0x84c87814u);
        RND_E(f,g,h,a,b,c,d,e, w11,w12,w4, w9,  0x8cc70208u);
        RND_E(e,f,g,h,a,b,c,d, w12,w13,w5, w10, 0x90befffau);

        // Round 60 already locked final h -> f7 = 0x5be0cd19u + h
        uint hw0 = bswap32(0x5be0cd19u + h);
        if (write_last_hash != 0u || hw0 <= tgt0) {
            RND_E(d,e,f,g,h,a,b,c, w13,w14,w6, w11, 0xa4506cebu);
            RND_E(c,d,e,f,g,h,a,b, w14,w15,w7, w12, 0xbef9a3f7u);
            RND_E(b,c,d,e,f,g,h,a, w15,w0, w8, w13, 0xc67178f2u);
            uint f0 = 0x6a09e667u + a, f1 = 0xbb67ae85u + b, f2 = 0x3c6ef372u + c, f3 = 0xa54ff53au + d;
            uint f4 = 0x510e527fu + e, f5 = 0x9b05688cu + f, f6 = 0x1f83d9abu + g, f7 = 0x5be0cd19u + h;

            if (hw0 <= tgt0) {
                bool meets = (hw0 < tgt0);
                if (!meets) {
                    uint dwords[8] = { f0, f1, f2, f3, f4, f5, f6, f7 };
                    meets = true;
                    for (int i = 1; i < 8; ++i) {
                        uint hw = bswap32(dwords[7 - i]);
                        uint tw = params[11 + i];
                        if (hw < tw) { meets = true; break; }
                        if (hw > tw) { meets = false; break; }
                    }
                }
                if (meets) {
                    if (atomic_cmpxchg(&out_res[0], 0u, 1u) == 0u) {
                        out_res[1] = host_nonce;
                        out_last_state[0]=f0; out_last_state[1]=f1; out_last_state[2]=f2; out_last_state[3]=f3;
                        out_last_state[4]=f4; out_last_state[5]=f5; out_last_state[6]=f6; out_last_state[7]=f7;
                    }
                }
            }
            if (write_last_hash != 0u && idx == max_nonces - 1u && out_res[0] == 0u) {
                out_last_state[0]=f0; out_last_state[1]=f1; out_last_state[2]=f2; out_last_state[3]=f3;
                out_last_state[4]=f4; out_last_state[5]=f5; out_last_state[6]=f6; out_last_state[7]=f7;
            }
        }
    }
}
)CLC";

const char* OMNIHASH_CL_BLAKE2B = R"CLC(
__constant ulong BLAKE2B_IV[8] = {
    0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL,
    0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
    0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL,
    0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL
};

__constant uchar BLAKE2B_SIGMA[12][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 },
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 }
};

inline void b2_g(ulong v[16], int a, int b, int c, int d, ulong x, ulong y) {
    v[a] = v[a] + v[b] + x;
    v[d] = rotate(v[d] ^ v[a], 32UL);
    v[c] = v[c] + v[d];
    v[b] = rotate(v[b] ^ v[c], 40UL);
    v[a] = v[a] + v[b] + y;
    v[d] = rotate(v[d] ^ v[a], 48UL);
    v[c] = v[c] + v[d];
    v[b] = rotate(v[b] ^ v[c], 1UL);
}

__kernel void blake2b_gpu_kernel(
    __constant const uint* params,
    const uint start_nonce,
    const uint max_nonces,
    const uint write_last_hash,
    __global uint* out_res,
    __global uint* out_last_state
) {
    uint gid = get_global_id(0);
    if (gid >= max_nonces) return;

    ulong m[16];
    for (int i = 0; i < 8; ++i) m[i] = (ulong)params[i];
    m[8] = (ulong)(start_nonce + gid);
    for (int i = 9; i < 16; ++i) m[i] = 0UL;

    ulong h[8];
    ulong v[16];
    for (int i = 0; i < 8; ++i) {
        h[i] = BLAKE2B_IV[i];
        if (i == 0) h[0] ^= 0x01010020UL;
        v[i] = h[i];
        v[i + 8] = BLAKE2B_IV[i];
    }
    v[12] ^= 80UL;
    v[14] = ~v[14];

    for (int r = 0; r < 12; ++r) {
        b2_g(v, 0, 4,  8, 12, m[BLAKE2B_SIGMA[r][ 0]], m[BLAKE2B_SIGMA[r][ 1]]);
        b2_g(v, 1, 5,  9, 13, m[BLAKE2B_SIGMA[r][ 2]], m[BLAKE2B_SIGMA[r][ 3]]);
        b2_g(v, 2, 6, 10, 14, m[BLAKE2B_SIGMA[r][ 4]], m[BLAKE2B_SIGMA[r][ 5]]);
        b2_g(v, 3, 7, 11, 15, m[BLAKE2B_SIGMA[r][ 6]], m[BLAKE2B_SIGMA[r][ 7]]);
        b2_g(v, 0, 5, 10, 15, m[BLAKE2B_SIGMA[r][ 8]], m[BLAKE2B_SIGMA[r][ 9]]);
        b2_g(v, 1, 6, 11, 12, m[BLAKE2B_SIGMA[r][10]], m[BLAKE2B_SIGMA[r][11]]);
        b2_g(v, 2, 7,  8, 13, m[BLAKE2B_SIGMA[r][12]], m[BLAKE2B_SIGMA[r][13]]);
        b2_g(v, 3, 4,  9, 14, m[BLAKE2B_SIGMA[r][14]], m[BLAKE2B_SIGMA[r][15]]);
    }

    ulong out3 = h[3] ^ v[3] ^ v[11];
    uint top_be = bswap32((uint)(out3 >> 32));
    if (top_be < params[11]) {
        if (atomic_cmpxchg(&out_res[0], 0u, 1u) == 0u) {
            out_res[1] = start_nonce + gid;
        }
    } else if (write_last_hash && gid == max_nonces - 1u && out_res[0] == 0u) {
        for (int i = 0; i < 4; ++i) {
            ulong w = h[i] ^ v[i] ^ v[i + 8];
            out_last_state[i * 2]     = (uint)(w & 0xffffffffUL);
            out_last_state[i * 2 + 1] = (uint)(w >> 32);
        }
    }
}
)CLC";

const char* OMNIHASH_CL_SCRYPT = R"CLC(
__constant uint SC_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

inline void sc_sha256_init(uint s[8]) {
    s[0]=0x6a09e667u; s[1]=0xbb67ae85u; s[2]=0x3c6ef372u; s[3]=0xa54ff53au;
    s[4]=0x510e527fu; s[5]=0x9b05688cu; s[6]=0x1f83d9abu; s[7]=0x5be0cd19u;
}

inline void sc_sha256_block(uint s[8], const uint w_in[16]) {
    uint w[16];
    for (int i = 0; i < 16; ++i) w[i] = w_in[i];
    uint a=s[0], b=s[1], c=s[2], d=s[3], e=s[4], f=s[5], g=s[6], h=s[7];
    for (int t = 0; t < 64; ++t) {
        int idx = t & 15;
        if (t >= 16) {
            uint w1 = w[(idx + 1) & 15], w9 = w[(idx + 9) & 15], w14 = w[(idx + 14) & 15];
            w[idx] = w[idx] + (rotate(w1,25u)^rotate(w1,14u)^(w1>>3)) + w9 + (rotate(w14,15u)^rotate(w14,13u)^(w14>>10));
        }
        RND(a, b, c, d, e, f, g, h, w[idx], SC_K[t]);
        uint tmp = h; h=g; g=f; f=e; e=d; d=c; c=b; b=a; a=tmp;
    }
    s[0]+=a; s[1]+=b; s[2]+=c; s[3]+=d; s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;
}

inline void sc_salsa8(uint B[16]) {
    uint x[16];
    for (int i = 0; i < 16; ++i) x[i] = B[i];
    for (int r = 0; r < 4; ++r) {
        x[ 4] ^= rotate(x[ 0]+x[12],  7u); x[ 8] ^= rotate(x[ 4]+x[ 0],  9u); x[12] ^= rotate(x[ 8]+x[ 4], 13u); x[ 0] ^= rotate(x[12]+x[ 8], 18u);
        x[ 9] ^= rotate(x[ 5]+x[ 1],  7u); x[13] ^= rotate(x[ 9]+x[ 5],  9u); x[ 1] ^= rotate(x[13]+x[ 9], 13u); x[ 5] ^= rotate(x[ 1]+x[13], 18u);
        x[14] ^= rotate(x[10]+x[ 6],  7u); x[ 2] ^= rotate(x[14]+x[10],  9u); x[ 6] ^= rotate(x[ 2]+x[14], 13u); x[10] ^= rotate(x[ 6]+x[ 2], 18u);
        x[ 3] ^= rotate(x[15]+x[11],  7u); x[ 7] ^= rotate(x[ 3]+x[15],  9u); x[11] ^= rotate(x[ 7]+x[ 3], 13u); x[15] ^= rotate(x[11]+x[ 7], 18u);
        x[ 1] ^= rotate(x[ 0]+x[ 3],  7u); x[ 2] ^= rotate(x[ 1]+x[ 0],  9u); x[ 3] ^= rotate(x[ 2]+x[ 1], 13u); x[ 0] ^= rotate(x[ 3]+x[ 2], 18u);
        x[ 6] ^= rotate(x[ 5]+x[ 4],  7u); x[ 7] ^= rotate(x[ 6]+x[ 5],  9u); x[ 4] ^= rotate(x[ 7]+x[ 6], 13u); x[ 5] ^= rotate(x[ 4]+x[ 7], 18u);
        x[11] ^= rotate(x[10]+x[ 9],  7u); x[ 8] ^= rotate(x[11]+x[10],  9u); x[ 9] ^= rotate(x[ 8]+x[11], 13u); x[10] ^= rotate(x[ 9]+x[ 8], 18u);
        x[12] ^= rotate(x[15]+x[14],  7u); x[13] ^= rotate(x[12]+x[15],  9u); x[14] ^= rotate(x[13]+x[12], 13u); x[15] ^= rotate(x[14]+x[13], 18u);
    }
    for (int i = 0; i < 16; ++i) B[i] += x[i];
}

__kernel void scrypt_ltc_gpu_kernel(
    __constant const uint* hdr_target,
    const uint start_nonce,
    const uint chunk_nonces,
    const uint v_stride_slots,
    const uint write_last_hash,
    __global uint* V_pool,
    __global uint* out_res,
    __global uint* out_last_state
) {
    uint gid = get_global_id(0);
    if (gid >= chunk_nonces) return;
    uint nonce = start_nonce + gid;

    uint hdr_be[20];
    for (int i = 0; i < 19; ++i) hdr_be[i] = bswap32(hdr_target[i]);
    hdr_be[19] = bswap32(nonce);

    // Key derivation: K_32 = SHA256(header80) because key_len=80 > 64
    uint ks[8]; sc_sha256_init(ks);
    sc_sha256_block(ks, hdr_be);
    uint b2[16];
    for (int i=0;i<4;++i) b2[i] = hdr_be[16+i];
    b2[4]=0x80000000u; for (int i=5;i<15;++i) b2[i]=0u; b2[15]=0x00000280u;
    sc_sha256_block(ks, b2);

    uint ipad[16], opad[16];
    for (int i=0;i<8;++i) { ipad[i]=ks[i]^0x36363636u; opad[i]=ks[i]^0x5c5c5c5cu; }
    for (int i=8;i<16;++i) { ipad[i]=0x36363636u; opad[i]=0x5c5c5c5cu; }
    uint imid[8], omid[8];
    sc_sha256_init(imid); sc_sha256_block(imid, ipad);
    sc_sha256_init(omid); sc_sha256_block(omid, opad);

    uint B[32];
    for (uint bi = 1u; bi <= 4u; ++bi) {
        uint sin[8]; for (int k=0;k<8;++k) sin[k]=imid[k];
        sc_sha256_block(sin, hdr_be);
        uint tail[16];
        for (int k=0;k<4;++k) tail[k]=hdr_be[16+k];
        tail[4]=bi; tail[5]=0x80000000u; for (int k=6;k<15;++k) tail[k]=0u; tail[15]=0x000004A0u;
        sc_sha256_block(sin, tail);

        uint sout[8]; for (int k=0;k<8;++k) sout[k]=omid[k];
        uint ob[16]; for (int k=0;k<8;++k) ob[k]=sin[k];
        ob[8]=0x80000000u; for (int k=9;k<15;++k) ob[k]=0u; ob[15]=0x00000300u;
        sc_sha256_block(sout, ob);
        for (int k=0;k<8;++k) B[(bi - 1u) * 8u + (uint)k] = bswap32(sout[k]);
    }

    uint X[16], Y[32];
    for (uint step = 0u; step < 1024u; ++step) {
        uint base_off = (step << 5);
        for (uint k=0u; k<32u; ++k) V_pool[(base_off + k) * v_stride_slots + gid] = B[k];
        for (int k=0;k<16;++k) X[k] = B[16+k] ^ B[k];
        sc_salsa8(X); for (int k=0;k<16;++k) Y[k]=X[k];
        for (int k=0;k<16;++k) X[k] ^= B[16+k];
        sc_salsa8(X); for (int k=0;k<16;++k) Y[16+k]=X[k];
        for (int k=0;k<32;++k) B[k]=Y[k];
    }
    for (uint step = 0u; step < 1024u; ++step) {
        uint j = B[16] & 1023u;
        uint base_off = (j << 5);
        for (uint k=0u; k<32u; ++k) B[k] ^= V_pool[(base_off + k) * v_stride_slots + gid];
        for (int k=0;k<16;++k) X[k] = B[16+k] ^ B[k];
        sc_salsa8(X); for (int k=0;k<16;++k) Y[k]=X[k];
        for (int k=0;k<16;++k) X[k] ^= B[16+k];
        sc_salsa8(X); for (int k=0;k<16;++k) Y[16+k]=X[k];
        for (int k=0;k<32;++k) B[k]=Y[k];
    }

    uint sin[8]; for (int k=0;k<8;++k) sin[k]=imid[k];
    uint blk[16];
    for (int k=0;k<16;++k) blk[k]=bswap32(B[k]);
    sc_sha256_block(sin, blk);
    for (int k=0;k<16;++k) blk[k]=bswap32(B[16+k]);
    sc_sha256_block(sin, blk);
    blk[0]=1u; blk[1]=0x80000000u; for (int k=2;k<15;++k) blk[k]=0u; blk[15]=0x00000620u;
    sc_sha256_block(sin, blk);

    uint sout[8]; for (int k=0;k<8;++k) sout[k]=omid[k];
    for (int k=0;k<8;++k) blk[k]=sin[k];
    blk[8]=0x80000000u; for (int k=9;k<15;++k) blk[k]=0u; blk[15]=0x00000300u;
    sc_sha256_block(sout, blk);

    bool meets = true;
    for (int i = 0; i < 8; ++i) {
        uint hw = bswap32(sout[7 - i]);
        uint tw = hdr_target[20 + i];
        if (hw < tw) { meets = true; break; }
        if (hw > tw) { meets = false; break; }
    }
    if (meets && atomic_cmpxchg(&out_res[0], 0u, 1u) == 0u) {
        out_res[1] = nonce;
        for (int k=0;k<8;++k) out_last_state[k] = sout[k];
    } else if (write_last_hash && gid == chunk_nonces - 1u && out_res[0] == 0u) {
        for (int k=0;k<8;++k) out_last_state[k] = sout[k];
    }
}
)CLC";

void release_persistent_buffers() {
    if (!g_cl.pRelMem) return;
    if (g_cl.d_params) { g_cl.pRelMem(g_cl.d_params); g_cl.d_params = nullptr; }
    if (g_cl.d_res)    { g_cl.pRelMem(g_cl.d_res);    g_cl.d_res    = nullptr; }
    if (g_cl.d_last)   { g_cl.pRelMem(g_cl.d_last);   g_cl.d_last   = nullptr; }
    if (g_cl.d_scrypt_v) { g_cl.pRelMem(g_cl.d_scrypt_v); g_cl.d_scrypt_v = nullptr; g_cl.scrypt_v_items = 0; }
}

bool ensure_persistent_buffers() {
    if (g_cl.d_params && g_cl.d_res && g_cl.d_last) {
        return true;
    }
    cl_int err = 0;
    // params layout (29 uints = 116 bytes):
    // [0..7]=midstate, [8..10]=tail12, [11..18]=target_be,
    // [19..26]=pass1_state_after_r2(a..h -> s5,s6,s7,s0,s1,s2,s3,s4), [27]=c16, [28]=c17
    g_cl.d_params = g_cl.pCreateBuf(g_cl.ctx, CL_MEM_READ_ONLY,  29 * sizeof(uint32_t), nullptr, &err);
    g_cl.d_res    = g_cl.pCreateBuf(g_cl.ctx, CL_MEM_READ_WRITE,  2 * sizeof(cl_uint),  nullptr, &err);
    g_cl.d_last   = g_cl.pCreateBuf(g_cl.ctx, CL_MEM_WRITE_ONLY,  8 * sizeof(uint32_t), nullptr, &err);
    if (!g_cl.d_params || !g_cl.d_res || !g_cl.d_last) {
        release_persistent_buffers();
        return false;
    }
    return true;
}

inline uint32_t host_rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

inline void host_rnd(
    uint32_t a, uint32_t b, uint32_t c, uint32_t& d,
    uint32_t e, uint32_t f, uint32_t g, uint32_t& h,
    uint32_t wt, uint32_t k
) noexcept {
    uint32_t s1 = host_rotr32(e, 6u) ^ host_rotr32(e, 11u) ^ host_rotr32(e, 25u);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t t1 = h + s1 + ch + k + wt;
    uint32_t s0 = host_rotr32(a, 2u) ^ host_rotr32(a, 13u) ^ host_rotr32(a, 22u);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    d += t1;
    h = t1 + s0 + maj;
}

} // namespace

bool omnihash_probe_opencl(OmniHashHardwareInfo* info) {
    if (g_cl.ready) {
        if (info) {
            info->has_opencl_gpu = true;
            std::snprintf(info->opencl_device_name, sizeof(info->opencl_device_name), "%s", g_cl.device_name);
            info->opencl_compute_units = g_cl.compute_units;
            info->opencl_max_alloc_bytes = g_cl.max_alloc_bytes;
        }
        return true;
    }

#ifdef _WIN32
    g_cl.lib = LoadLibraryA("OpenCL.dll");
#else
    g_cl.lib = dlopen("libOpenCL.so.1", RTLD_LAZY);
    if (!g_cl.lib) g_cl.lib = dlopen("libOpenCL.so", RTLD_LAZY);
#endif
    if (!g_cl.lib) return false;

    void* lib = static_cast<void*>(g_cl.lib);
    g_cl.pGetPlatforms  = load_cl_sym<fn_clGetPlatformIDs>(lib, "clGetPlatformIDs");
    g_cl.pGetDevices    = load_cl_sym<fn_clGetDeviceIDs>(lib, "clGetDeviceIDs");
    g_cl.pGetDevInfo    = load_cl_sym<fn_clGetDeviceInfo>(lib, "clGetDeviceInfo");
    g_cl.pGetKernWGInfo = load_cl_sym<fn_clGetKernelWorkGroupInfo>(lib, "clGetKernelWorkGroupInfo");
    g_cl.pCreateContext = load_cl_sym<fn_clCreateContext>(lib, "clCreateContext");
    g_cl.pCreateQueue   = load_cl_sym<fn_clCreateCommandQueue>(lib, "clCreateCommandQueue");
    g_cl.pCreateProg    = load_cl_sym<fn_clCreateProgramWithSource>(lib, "clCreateProgramWithSource");
    g_cl.pBuildProg     = load_cl_sym<fn_clBuildProgram>(lib, "clBuildProgram");
    g_cl.pCreateKernel  = load_cl_sym<fn_clCreateKernel>(lib, "clCreateKernel");
    g_cl.pCreateBuf     = load_cl_sym<fn_clCreateBuffer>(lib, "clCreateBuffer");
    g_cl.pSetArg        = load_cl_sym<fn_clSetKernelArg>(lib, "clSetKernelArg");
    g_cl.pEnqueueND     = load_cl_sym<fn_clEnqueueNDRangeKernel>(lib, "clEnqueueNDRangeKernel");
    g_cl.pReadBuf       = load_cl_sym<fn_clEnqueueReadBuffer>(lib, "clEnqueueReadBuffer");
    g_cl.pWriteBuf      = load_cl_sym<fn_clEnqueueWriteBuffer>(lib, "clEnqueueWriteBuffer");
    g_cl.pFlush         = load_cl_sym<fn_clFlush>(lib, "clFlush");
    g_cl.pFinish        = load_cl_sym<fn_clFinish>(lib, "clFinish");
    g_cl.pRelMem        = load_cl_sym<fn_clReleaseMemObject>(lib, "clReleaseMemObject");
    g_cl.pRelKern       = load_cl_sym<fn_clReleaseKernel>(lib, "clReleaseKernel");
    g_cl.pRelProg       = load_cl_sym<fn_clReleaseProgram>(lib, "clReleaseProgram");
    g_cl.pRelQueue      = load_cl_sym<fn_clReleaseCommandQueue>(lib, "clReleaseCommandQueue");
    g_cl.pRelCtx        = load_cl_sym<fn_clReleaseContext>(lib, "clReleaseContext");

    if (!g_cl.pGetPlatforms || !g_cl.pGetDevices || !g_cl.pCreateContext || !g_cl.pCreateProg || !g_cl.pWriteBuf) {
        return false;
    }

    cl_uint num_plat = 0;
    if (g_cl.pGetPlatforms(0, nullptr, &num_plat) != CL_SUCCESS || num_plat == 0) return false;

    std::vector<cl_platform_id> plats(num_plat);
    if (g_cl.pGetPlatforms(num_plat, plats.data(), nullptr) != CL_SUCCESS) return false;

    cl_device_id best_dev = nullptr;
    int best_score = -1;
    char best_name[64]{};
    cl_uint best_cu = 0;
    cl_ulong best_alloc = 0;
    size_t best_max_wg = 256;
    cl_uint best_clock = 0;

    for (cl_platform_id plat : plats) {
        cl_uint num_dev = 0;
        if (g_cl.pGetDevices(plat, CL_DEVICE_TYPE_GPU, 0, nullptr, &num_dev) != CL_SUCCESS || num_dev == 0) {
            continue;
        }
        std::vector<cl_device_id> devs(num_dev);
        if (g_cl.pGetDevices(plat, CL_DEVICE_TYPE_GPU, num_dev, devs.data(), nullptr) != CL_SUCCESS) {
            continue;
        }
        for (cl_device_id dev : devs) {
            char name[64]{};
            char vendor[64]{};
            cl_uint cu = 0;
            cl_ulong alloc_sz = 0;
            size_t max_wg = 256;
            cl_uint max_clk = 0;
            g_cl.pGetDevInfo(dev, CL_DEVICE_NAME, sizeof(name), name, nullptr);
            g_cl.pGetDevInfo(dev, CL_DEVICE_VENDOR, sizeof(vendor), vendor, nullptr);
            g_cl.pGetDevInfo(dev, CL_DEVICE_MAX_COMPUTE_UNITS, sizeof(cu), &cu, nullptr);
            g_cl.pGetDevInfo(dev, CL_DEVICE_MAX_MEM_ALLOC_SIZE, sizeof(alloc_sz), &alloc_sz, nullptr);
            g_cl.pGetDevInfo(dev, CL_DEVICE_MAX_WORK_GROUP_SIZE, sizeof(max_wg), &max_wg, nullptr);
            g_cl.pGetDevInfo(dev, CL_DEVICE_MAX_CLOCK_FREQUENCY, sizeof(max_clk), &max_clk, nullptr);

            int score = static_cast<int>(cu);
            if (std::strstr(vendor, "NVIDIA") || std::strstr(name, "NVIDIA") ||
                std::strstr(name, "GTX") || std::strstr(name, "RTX")) {
                score += 10000;
            }
            if (score > best_score) {
                best_score = score;
                best_dev = dev;
                std::snprintf(best_name, sizeof(best_name), "%s", name);
                best_cu = cu;
                best_alloc = alloc_sz;
                best_max_wg = max_wg;
                best_clock = max_clk;
            }
        }
    }

    if (!best_dev) return false;

    cl_int err = 0;
    g_cl.device = best_dev;
    g_cl.ctx = g_cl.pCreateContext(nullptr, 1, &g_cl.device, nullptr, nullptr, &err);
    if (!g_cl.ctx || err != CL_SUCCESS) return false;

    g_cl.queue = g_cl.pCreateQueue(g_cl.ctx, g_cl.device, 0, &err);
    if (!g_cl.queue || err != CL_SUCCESS) return false;

    const char* cl_sources[4] = { OMNIHASH_CL_SHA256D_A, OMNIHASH_CL_SHA256D_B, OMNIHASH_CL_BLAKE2B, OMNIHASH_CL_SCRYPT };
    const size_t cl_lengths[4] = {
        std::strlen(OMNIHASH_CL_SHA256D_A),
        std::strlen(OMNIHASH_CL_SHA256D_B),
        std::strlen(OMNIHASH_CL_BLAKE2B),
        std::strlen(OMNIHASH_CL_SCRYPT)
    };
    g_cl.prog = g_cl.pCreateProg(g_cl.ctx, 4, cl_sources, cl_lengths, &err);
    if (!g_cl.prog || err != CL_SUCCESS) return false;

    if (g_cl.pBuildProg(g_cl.prog, 1, &g_cl.device, "-cl-mad-enable", nullptr, nullptr) != CL_SUCCESS) {
        return false;
    }

    g_cl.kern_sha256d = g_cl.pCreateKernel(g_cl.prog, "sha256d_gpu_kernel", &err);
    g_cl.kern_blake2b = g_cl.pCreateKernel(g_cl.prog, "blake2b_gpu_kernel", &err);
    g_cl.kern_scrypt  = g_cl.pCreateKernel(g_cl.prog, "scrypt_ltc_gpu_kernel", &err);
    if (!g_cl.kern_sha256d || !ensure_persistent_buffers()) return false;

    g_cl.max_wg_size = best_max_wg;
    g_cl.max_clock_mhz = best_clock;
    g_cl.kern_wg_size = best_max_wg;
    g_cl.pref_wg_mult = 32;
    if (g_cl.pGetKernWGInfo) {
        size_t kwg = 0, mult = 0;
        if (g_cl.pGetKernWGInfo(g_cl.kern_sha256d, g_cl.device, CL_KERNEL_WORK_GROUP_SIZE, sizeof(kwg), &kwg, nullptr) == CL_SUCCESS && kwg > 0) {
            g_cl.kern_wg_size = kwg;
        }
        if (g_cl.pGetKernWGInfo(g_cl.kern_sha256d, g_cl.device, CL_KERNEL_PREFERRED_WORK_GROUP_SIZE_MULT, sizeof(mult), &mult, nullptr) == CL_SUCCESS && mult > 0) {
            g_cl.pref_wg_mult = mult;
        }
    }

    g_cl.ready = true;
    std::snprintf(g_cl.device_name, sizeof(g_cl.device_name), "%s", best_name);
    g_cl.compute_units = best_cu;
    g_cl.max_alloc_bytes = best_alloc;

    if (info) {
        info->has_opencl_gpu = true;
        std::snprintf(info->opencl_device_name, sizeof(info->opencl_device_name), "%s", best_name);
        info->opencl_compute_units = best_cu;
        info->opencl_max_alloc_bytes = best_alloc;
    }
    return true;
}

void omnihash_shutdown_opencl() {
    std::lock_guard<std::mutex> lock(g_cl_mutex);
    if (!g_cl.ready) return;
    release_persistent_buffers();
    if (g_cl.kern_sha256d && g_cl.pRelKern) g_cl.pRelKern(g_cl.kern_sha256d);
    if (g_cl.kern_blake2b && g_cl.pRelKern) g_cl.pRelKern(g_cl.kern_blake2b);
    if (g_cl.kern_scrypt  && g_cl.pRelKern) g_cl.pRelKern(g_cl.kern_scrypt);
    g_cl.kern_sha256d = nullptr;
    g_cl.kern_blake2b = nullptr;
    g_cl.kern_scrypt = nullptr;
    g_cl.avg_sha256d_ns_per_nonce = 0.0;
    if (g_cl.prog && g_cl.pRelProg) g_cl.pRelProg(g_cl.prog);
    if (g_cl.queue && g_cl.pRelQueue) g_cl.pRelQueue(g_cl.queue);
    if (g_cl.ctx && g_cl.pRelCtx) g_cl.pRelCtx(g_cl.ctx);
    g_cl.ready = false;
#ifdef _WIN32
    if (g_cl.lib) { FreeLibrary(g_cl.lib); g_cl.lib = nullptr; }
#else
    if (g_cl.lib) { dlclose(g_cl.lib); g_cl.lib = nullptr; }
#endif
}

extern "C" bool omnihash_query_gpu_kernel_caps(
    uint32_t* out_max_wg,
    uint32_t* out_pref_mult,
    uint32_t* out_kern_wg,
    uint32_t* out_clock_mhz
) {
    if (!g_cl.ready && !omnihash_probe_opencl(nullptr)) return false;
    if (out_max_wg)    *out_max_wg    = static_cast<uint32_t>(g_cl.max_wg_size);
    if (out_pref_mult) *out_pref_mult = static_cast<uint32_t>(g_cl.pref_wg_mult);
    if (out_kern_wg)   *out_kern_wg   = static_cast<uint32_t>(g_cl.kern_wg_size);
    if (out_clock_mhz) *out_clock_mhz = g_cl.max_clock_mhz;
    return true;
}

extern "C" bool omnihash_execute_gpu_batch(const OmniHashWorkPayload* work, OmniHashResult* result) {
    if (!work || !result) return false;
    std::memset(result, 0, sizeof(*result));
    if (work->max_nonces == 0) {
        result->error_code = -1;
        std::snprintf(result->error_message, sizeof(result->error_message), "max_nonces must be > 0");
        return false;
    }
    if (work->algorithm == OMNI_ALGO_SCRATCHPAD) {
        result->error_code = -2;
        std::snprintf(result->error_message, sizeof(result->error_message), "SCRATCHPAD algorithm unsupported on OpenCL GPU");
        return false;
    }

    if (!g_cl.ready && !omnihash_probe_opencl(nullptr)) {
        result->error_code = -3;
        std::snprintf(result->error_message, sizeof(result->error_message), "No OpenCL GPU runtime available");
        return false;
    }

    const bool fast_bench = (work->flags & OMNI_WORK_FAST_BENCH) != 0;
    const bool skip_last  = (work->flags & OMNI_WORK_SKIP_LAST_HASH) != 0;

    std::lock_guard<std::mutex> lock(g_cl_mutex);
    if (!ensure_persistent_buffers()) {
        result->error_code = -4;
        std::snprintf(result->error_message, sizeof(result->error_message), "OpenCL persistent buffer allocation failed");
        return false;
    }

    OmniHashTelemetrySnapshot snap_start{};
    if (!fast_bench) {
        omnihash_get_telemetry(&snap_start);
    }
    auto t_start = std::chrono::steady_clock::now();

    uint32_t params[29]{};
    for (int i = 0; i < 8; ++i) params[i] = work->midstate[i];
    for (int i = 0; i < 3; ++i) params[8 + i] = work->chunk2_tail[i];
    for (int i = 0; i < 8; ++i) params[11 + i] = work->target_be[i];

    // Precompute Pass-1 Rounds 0..2 and constant schedule words W[16]/W[17] once per batch
    uint32_t pa = work->midstate[0], pb = work->midstate[1], pc = work->midstate[2], pd = work->midstate[3];
    uint32_t pe = work->midstate[4], pf = work->midstate[5], pg = work->midstate[6], ph = work->midstate[7];
    const uint32_t t0 = work->chunk2_tail[0], t1 = work->chunk2_tail[1], t2 = work->chunk2_tail[2];
    host_rnd(pa, pb, pc, pd, pe, pf, pg, ph, t0, 0x428a2f98u);
    host_rnd(ph, pa, pb, pc, pd, pe, pf, pg, t1, 0x71374491u);
    host_rnd(pg, ph, pa, pb, pc, pd, pe, pf, t2, 0xb5c0fbcfu);
    params[19] = pa; params[20] = pb; params[21] = pc; params[22] = pd;
    params[23] = pe; params[24] = pf; params[25] = pg; params[26] = ph;
    params[27] = t0 + (host_rotr32(t1, 7u) ^ host_rotr32(t1, 18u) ^ (t1 >> 3u));
    const uint32_t s1_280 = host_rotr32(0x00000280u, 17u) ^ host_rotr32(0x00000280u, 19u) ^ (0x00000280u >> 10u);
    params[28] = t1 + (host_rotr32(t2, 7u) ^ host_rotr32(t2, 18u) ^ (t2 >> 3u)) + s1_280;

    cl_uint zero_res[2] = { 0u, 0u };

    cl_int err = CL_SUCCESS;
    err |= g_cl.pWriteBuf(g_cl.queue, g_cl.d_params, 0, 0, sizeof(params),   params,   0, nullptr, nullptr);
    err |= g_cl.pWriteBuf(g_cl.queue, g_cl.d_res,    0, 0, sizeof(zero_res), zero_res, 0, nullptr, nullptr);
    if (err != CL_SUCCESS) {
        result->error_code = err;
        std::snprintf(result->error_message, sizeof(result->error_message), "clEnqueueWriteBuffer error (%d)", err);
        return false;
    }

    size_t req_wg = work->gpu_local_size > 0 ? static_cast<size_t>(work->gpu_local_size) : (g_cl.pref_wg_mult <= 32 ? 32u : 64u);
    size_t cap_wg = g_cl.kern_wg_size > 0 ? g_cl.kern_wg_size : 256u;
    if (req_wg > cap_wg) req_wg = cap_wg;
    if (req_wg < 32u) req_wg = 32u;
    size_t local_sz = req_wg;

    cl_uint stride_k = work->gpu_stride_k > 0 ? work->gpu_stride_k : 1u;
    cl_uint write_last = skip_last ? 0u : 1u;
    const bool gpu_yield = (work->flags & OMNI_WORK_GPU_YIELD) != 0;

    if (work->algorithm == OMNI_ALGO_BLAKE2B && g_cl.kern_blake2b) {
        size_t global_sz = ((work->max_nonces + local_sz - 1) / local_sz) * local_sz;
        std::snprintf(result->backend_used, sizeof(result->backend_used), "GPU OpenCL Blake2b");
        err |= g_cl.pSetArg(g_cl.kern_blake2b, 0, sizeof(cl_mem), &g_cl.d_params);
        err |= g_cl.pSetArg(g_cl.kern_blake2b, 1, sizeof(uint32_t), &work->start_nonce);
        err |= g_cl.pSetArg(g_cl.kern_blake2b, 2, sizeof(uint32_t), &work->max_nonces);
        err |= g_cl.pSetArg(g_cl.kern_blake2b, 3, sizeof(uint32_t), &write_last);
        err |= g_cl.pSetArg(g_cl.kern_blake2b, 4, sizeof(cl_mem), &g_cl.d_res);
        err |= g_cl.pSetArg(g_cl.kern_blake2b, 5, sizeof(cl_mem), &g_cl.d_last);
        err |= g_cl.pEnqueueND(g_cl.queue, g_cl.kern_blake2b, 1, nullptr, &global_sz, &local_sz, 0, nullptr, nullptr);
        err |= g_cl.pFinish(g_cl.queue);
    } else {
        size_t num_threads = (static_cast<size_t>(work->max_nonces) + stride_k - 1) / stride_k;
        size_t global_sz = ((num_threads + local_sz - 1) / local_sz) * local_sz;
        std::snprintf(result->backend_used, sizeof(result->backend_used), "GPU OpenCL SHA256d W16");
        err |= g_cl.pSetArg(g_cl.kern_sha256d, 0, sizeof(cl_mem), &g_cl.d_params);
        err |= g_cl.pSetArg(g_cl.kern_sha256d, 1, sizeof(uint32_t), &work->start_nonce);
        err |= g_cl.pSetArg(g_cl.kern_sha256d, 2, sizeof(uint32_t), &work->max_nonces);
        err |= g_cl.pSetArg(g_cl.kern_sha256d, 3, sizeof(uint32_t), &stride_k);
        err |= g_cl.pSetArg(g_cl.kern_sha256d, 4, sizeof(uint32_t), &write_last);
        err |= g_cl.pSetArg(g_cl.kern_sha256d, 5, sizeof(cl_mem), &g_cl.d_res);
        err |= g_cl.pSetArg(g_cl.kern_sha256d, 6, sizeof(cl_mem), &g_cl.d_last);
        err |= g_cl.pEnqueueND(g_cl.queue, g_cl.kern_sha256d, 1, nullptr, &global_sz, &local_sz, 0, nullptr, nullptr);

        // Adaptive sleep scaled to current batch size prevents NVIDIA driver CPU spin-wait without oversleeping smaller batches
        const double est_batch_us =
            (g_cl.avg_sha256d_ns_per_nonce * static_cast<double>(work->max_nonces)) / 1000.0;
        if (gpu_yield && g_cl.pFlush && est_batch_us > 4000.0) {
            err |= g_cl.pFlush(g_cl.queue);
            double sleep_us = est_batch_us * 0.60;
            if (sleep_us > 35000.0) sleep_us = 35000.0;
            if (sleep_us >= 1500.0) {
                std::this_thread::sleep_for(std::chrono::microseconds(static_cast<int64_t>(sleep_us)));
            }
        }
        err |= g_cl.pFinish(g_cl.queue);
    }

    if (err != CL_SUCCESS) {
        result->error_code = err;
        std::snprintf(result->error_message, sizeof(result->error_message), "OpenCL kernel execution error (%d)", err);
        return false;
    }

    auto t_end = std::chrono::steady_clock::now();
    if (work->algorithm == OMNI_ALGO_SHA256D && work->max_nonces >= 1000000u) {
        double meas_ns_per_nonce = static_cast<double>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(t_end - t_start).count()
        ) / static_cast<double>(work->max_nonces);
        g_cl.avg_sha256d_ns_per_nonce = (g_cl.avg_sha256d_ns_per_nonce <= 0.0)
            ? meas_ns_per_nonce
            : (0.8 * g_cl.avg_sha256d_ns_per_nonce + 0.2 * meas_ns_per_nonce);
    }

    cl_uint h_res[2] = { 0u, 0u };
    err |= g_cl.pReadBuf(g_cl.queue, g_cl.d_res, 1, 0, sizeof(h_res), h_res, 0, nullptr, nullptr);

    uint32_t last_state[8]{};
    if (!skip_last || h_res[0] != 0u) {
        err |= g_cl.pReadBuf(g_cl.queue, g_cl.d_last, 1, 0, sizeof(last_state), last_state, 0, nullptr, nullptr);
    }
    if (err != CL_SUCCESS) {
        result->error_code = err;
        std::snprintf(result->error_message, sizeof(result->error_message), "clEnqueueReadBuffer error (%d)", err);
        return false;
    }

    uint64_t ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t_end - t_start).count()
    );
    if (ns == 0) ns = 1;
    double secs = static_cast<double>(ns) / 1e9;

    result->ok = true;
    result->target_found = (h_res[0] != 0);
    result->winning_nonce = h_res[1];
    result->hashes_completed = work->max_nonces;
    result->elapsed_ns = ns;

    if (!skip_last || result->target_found) {
        if (work->algorithm != OMNI_ALGO_BLAKE2B) {
            for (int i = 0; i < 8; ++i) {
                uint32_t v = last_state[i];
                result->last_hash[i * 4 + 0] = static_cast<uint8_t>((v >> 24) & 0xffu);
                result->last_hash[i * 4 + 1] = static_cast<uint8_t>((v >> 16) & 0xffu);
                result->last_hash[i * 4 + 2] = static_cast<uint8_t>((v >> 8)  & 0xffu);
                result->last_hash[i * 4 + 3] = static_cast<uint8_t>(v & 0xffu);
            }
        } else {
            std::memcpy(result->last_hash, last_state, 32);
        }
    }

    if (!fast_bench) {
        OmniHashTelemetrySnapshot snap_end{};
        omnihash_get_telemetry(&snap_end);
        if (snap_end.gpu_telemetry_live) {
            result->gpu_energy_measured = true;
            double avg_w = snap_end.gpu_power_watts > snap_start.gpu_power_watts
                         ? (0.3 * snap_start.gpu_power_watts + 0.7 * snap_end.gpu_power_watts)
                         : 0.5 * (snap_start.gpu_power_watts + snap_end.gpu_power_watts);
            result->gpu_watts = avg_w;
            result->gpu_temp_c = snap_end.gpu_temp_c;
            double joules = avg_w * secs;
            result->gpu_energy_uj = static_cast<uint64_t>(joules * 1e6);
            if (joules > 0.0) {
                result->hashes_per_joule = static_cast<double>(result->hashes_completed) / joules;
                result->joules_per_terahash = (joules / static_cast<double>(result->hashes_completed)) * 1e12;
            }
        }
    }

    return true;
}

extern "C" bool omnihash_execute_gpu_scrypt_batch(
    const uint8_t header80[80],
    uint32_t start_nonce,
    uint32_t max_nonces,
    const uint32_t target_be[8],
    uint32_t gpu_local_size,
    uint32_t flags,
    OmniHashResult* result
) {
    if (!header80 || !result) return false;
    std::memset(result, 0, sizeof(*result));
    if (max_nonces == 0) {
        result->error_code = -1;
        std::snprintf(result->error_message, sizeof(result->error_message), "max_nonces must be > 0");
        return false;
    }
    if (!g_cl.ready && !omnihash_probe_opencl(nullptr)) {
        result->error_code = -3;
        std::snprintf(result->error_message, sizeof(result->error_message), "No OpenCL GPU runtime available");
        return false;
    }
    if (!g_cl.kern_scrypt) {
        result->error_code = -5;
        std::snprintf(result->error_message, sizeof(result->error_message), "OpenCL Scrypt kernel unavailable");
        return false;
    }

    const bool fast_bench = (flags & OMNI_WORK_FAST_BENCH) != 0;
    const bool skip_last  = (flags & OMNI_WORK_SKIP_LAST_HASH) != 0;

    std::lock_guard<std::mutex> lock(g_cl_mutex);
    if (!ensure_persistent_buffers()) return false;

    const uint32_t max_slots = 4096u; // 4096 * 128 KiB = 512 MiB VRAM (safely within GTX 1650 Ti 1023 MiB MaxAlloc)
    if (!g_cl.d_scrypt_v || g_cl.scrypt_v_items != max_slots) {
        if (g_cl.d_scrypt_v && g_cl.pRelMem) {
            g_cl.pRelMem(g_cl.d_scrypt_v);
            g_cl.d_scrypt_v = nullptr;
        }
        cl_int berr = 0;
        const size_t bytes_needed = static_cast<size_t>(max_slots) * 1024u * 32u * sizeof(uint32_t);
        g_cl.d_scrypt_v = g_cl.pCreateBuf(g_cl.ctx, CL_MEM_READ_WRITE, bytes_needed, nullptr, &berr);
        if (!g_cl.d_scrypt_v || berr != CL_SUCCESS) {
            result->error_code = berr;
            std::snprintf(result->error_message, sizeof(result->error_message), "Scrypt VRAM scratchpad alloc failed (%d)", berr);
            return false;
        }
        g_cl.scrypt_v_items = max_slots;
    }

    OmniHashTelemetrySnapshot snap_start{};
    if (!fast_bench) omnihash_get_telemetry(&snap_start);
    auto t_start = std::chrono::steady_clock::now();

    uint32_t hdr_target[28]{};
    for (int i = 0; i < 20; ++i) {
        const uint8_t* p = header80 + static_cast<size_t>(i) * 4u;
        hdr_target[i] = static_cast<uint32_t>(p[0]) |
                        (static_cast<uint32_t>(p[1]) << 8) |
                        (static_cast<uint32_t>(p[2]) << 16) |
                        (static_cast<uint32_t>(p[3]) << 24);
    }
    if (target_be) {
        for (int i = 0; i < 8; ++i) hdr_target[20 + i] = target_be[i];
    }

    cl_uint zero_res[2] = { 0u, 0u };
    cl_int err = CL_SUCCESS;
    err |= g_cl.pWriteBuf(g_cl.queue, g_cl.d_params, 0, 0, sizeof(hdr_target), hdr_target, 0, nullptr, nullptr);
    err |= g_cl.pWriteBuf(g_cl.queue, g_cl.d_res,    0, 0, sizeof(zero_res),   zero_res,   0, nullptr, nullptr);
    if (err != CL_SUCCESS) return false;

    size_t local_sz = gpu_local_size > 0 ? static_cast<size_t>(gpu_local_size) : 32u;
    if (local_sz < 32u) local_sz = 32u;
    if (local_sz > 256u) local_sz = 256u;

    uint32_t remaining = max_nonces;
    uint32_t cur_nonce = start_nonce;
    uint64_t done = 0;
    cl_uint h_res[2] = { 0u, 0u };
    cl_uint write_last = skip_last ? 0u : 1u;

    while (remaining > 0) {
        uint32_t chunk = remaining < max_slots ? remaining : max_slots;
        size_t global_sz = ((static_cast<size_t>(chunk) + local_sz - 1u) / local_sz) * local_sz;
        err |= g_cl.pSetArg(g_cl.kern_scrypt, 0, sizeof(cl_mem), &g_cl.d_params);
        err |= g_cl.pSetArg(g_cl.kern_scrypt, 1, sizeof(uint32_t), &cur_nonce);
        err |= g_cl.pSetArg(g_cl.kern_scrypt, 2, sizeof(uint32_t), &chunk);
        err |= g_cl.pSetArg(g_cl.kern_scrypt, 3, sizeof(uint32_t), &max_slots);
        err |= g_cl.pSetArg(g_cl.kern_scrypt, 4, sizeof(uint32_t), &write_last);
        err |= g_cl.pSetArg(g_cl.kern_scrypt, 5, sizeof(cl_mem), &g_cl.d_scrypt_v);
        err |= g_cl.pSetArg(g_cl.kern_scrypt, 6, sizeof(cl_mem), &g_cl.d_res);
        err |= g_cl.pSetArg(g_cl.kern_scrypt, 7, sizeof(cl_mem), &g_cl.d_last);
        err |= g_cl.pEnqueueND(g_cl.queue, g_cl.kern_scrypt, 1, nullptr, &global_sz, &local_sz, 0, nullptr, nullptr);
        err |= g_cl.pFinish(g_cl.queue);
        err |= g_cl.pReadBuf(g_cl.queue, g_cl.d_res, 1, 0, sizeof(h_res), h_res, 0, nullptr, nullptr);
        if (err != CL_SUCCESS) {
            result->error_code = err;
            std::snprintf(result->error_message, sizeof(result->error_message), "OpenCL Scrypt kernel error (%d)", err);
            return false;
        }
        done += chunk;
        if (h_res[0] != 0u) break;
        cur_nonce += chunk;
        remaining -= chunk;
    }

    uint32_t last_state[8]{};
    if (!skip_last || h_res[0] != 0u) {
        err |= g_cl.pReadBuf(g_cl.queue, g_cl.d_last, 1, 0, sizeof(last_state), last_state, 0, nullptr, nullptr);
    }

    auto t_end = std::chrono::steady_clock::now();
    uint64_t ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t_end - t_start).count()
    );
    if (ns == 0) ns = 1;
    double secs = static_cast<double>(ns) / 1e9;

    result->ok = true;
    std::snprintf(result->backend_used, sizeof(result->backend_used), "GPU OpenCL Scrypt-1024");
    result->target_found = (h_res[0] != 0u);
    result->winning_nonce = h_res[1];
    result->hashes_completed = done;
    result->elapsed_ns = ns;

    if (!skip_last || result->target_found) {
        for (int i = 0; i < 8; ++i) {
            uint32_t v = last_state[i];
            result->last_hash[i * 4 + 0] = static_cast<uint8_t>((v >> 24) & 0xffu);
            result->last_hash[i * 4 + 1] = static_cast<uint8_t>((v >> 16) & 0xffu);
            result->last_hash[i * 4 + 2] = static_cast<uint8_t>((v >> 8)  & 0xffu);
            result->last_hash[i * 4 + 3] = static_cast<uint8_t>(v & 0xffu);
        }
    }

    if (!fast_bench) {
        OmniHashTelemetrySnapshot snap_end{};
        omnihash_get_telemetry(&snap_end);
        if (snap_end.gpu_telemetry_live) {
            result->gpu_energy_measured = true;
            double avg_w = 0.5 * (snap_start.gpu_power_watts + snap_end.gpu_power_watts);
            result->gpu_watts = avg_w;
            result->gpu_temp_c = snap_end.gpu_temp_c;
            double joules = avg_w * secs;
            result->gpu_energy_uj = static_cast<uint64_t>(joules * 1e6);
            if (joules > 0.0) {
                result->hashes_per_joule = static_cast<double>(done) / joules;
                result->joules_per_terahash = (joules / static_cast<double>(done)) * 1e12;
            }
        }
    }
    return true;
}
