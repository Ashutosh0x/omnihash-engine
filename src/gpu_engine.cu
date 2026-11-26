/**
 * OmniHash Optional Native CUDA C++ Acceleration Kernel
 * Compiled automatically by CMake when NVIDIA CUDA Toolkit (nvcc) is installed.
 */

#include "omnihash_bridge.h"
#include <cuda_runtime.h>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>

__constant__ static const uint32_t CU_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

__device__ __forceinline__ uint32_t cu_rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

__device__ __forceinline__ uint32_t cu_bswap32(uint32_t v) {
    return ((v & 0x000000ffu) << 24) |
           ((v & 0x0000ff00u) << 8)  |
           ((v & 0x00ff0000u) >> 8)  |
           ((v & 0xff000000u) >> 24);
}

__device__ void cu_sha256_transform(uint32_t state[8], const uint32_t w_in[16]) {
    uint32_t W[64];
    #pragma unroll
    for (int i = 0; i < 16; ++i) W[i] = w_in[i];
    for (int t = 16; t < 64; ++t) {
        uint32_t s0 = cu_rotr(W[t - 15], 7) ^ cu_rotr(W[t - 15], 18) ^ (W[t - 15] >> 3);
        uint32_t s1 = cu_rotr(W[t - 2], 17) ^ cu_rotr(W[t - 2], 19) ^ (W[t - 2] >> 10);
        W[t] = W[t - 16] + s0 + W[t - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    #pragma unroll 64
    for (int t = 0; t < 64; ++t) {
        uint32_t S1 = cu_rotr(e, 6) ^ cu_rotr(e, 11) ^ cu_rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + CU_SHA256_K[t] + W[t];
        uint32_t S0 = cu_rotr(a, 2) ^ cu_rotr(a, 13) ^ cu_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

__global__ void omnihash_cuda_sha256d_kernel(
    const uint32_t* __restrict__ midstate,
    const uint32_t* __restrict__ tail12,
    uint32_t start_nonce,
    uint32_t max_nonces,
    const uint32_t* __restrict__ target_be,
    uint32_t* __restrict__ found_flag,
    uint32_t* __restrict__ winning_nonce_out
) {
    uint32_t tid = blockDim.x * blockIdx.x + threadIdx.x;
    if (tid >= max_nonces) return;

    uint32_t host_nonce = start_nonce + tid;
    uint32_t s1[8];
    #pragma unroll
    for (int i = 0; i < 8; ++i) s1[i] = midstate[i];

    uint32_t w2[16] = {
        tail12[0], tail12[1], tail12[2], cu_bswap32(host_nonce),
        0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x00000280u
    };
    cu_sha256_transform(s1, w2);

    uint32_t s2[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint32_t wf[16] = {
        s1[0], s1[1], s1[2], s1[3], s1[4], s1[5], s1[6], s1[7],
        0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 0x00000100u
    };
    cu_sha256_transform(s2, wf);

    bool meets = true;
    for (int i = 0; i < 8; ++i) {
        uint32_t hw = cu_bswap32(s2[7 - i]);
        if (hw < target_be[i]) { meets = true; break; }
        if (hw > target_be[i]) { meets = false; break; }
    }
    if (meets && atomicCAS(found_flag, 0u, 1u) == 0u) {
        *winning_nonce_out = host_nonce;
    }
}

extern "C" bool omnihash_execute_cuda_sha256d_batch(
    const OmniHashWorkPayload* work,
    OmniHashResult* result
) {
    if (!work || !result) return false;
    std::memset(result, 0, sizeof(*result));
    std::snprintf(result->backend_used, sizeof(result->backend_used), "CUDA_GPU_SHA256D");
    if (work->max_nonces == 0) {
        std::snprintf(result->error_message, sizeof(result->error_message), "max_nonces == 0");
        return false;
    }

    int dev_count = 0;
    if (cudaGetDeviceCount(&dev_count) != cudaSuccess || dev_count <= 0) {
        std::snprintf(result->error_message, sizeof(result->error_message), "No CUDA device available");
        return false;
    }

    uint32_t* d_mid = nullptr;
    uint32_t* d_tail = nullptr;
    uint32_t* d_tgt = nullptr;
    uint32_t* d_found = nullptr;
    uint32_t* d_win = nullptr;

    auto cleanup = [&]() {
        if (d_mid) cudaFree(d_mid);
        if (d_tail) cudaFree(d_tail);
        if (d_tgt) cudaFree(d_tgt);
        if (d_found) cudaFree(d_found);
        if (d_win) cudaFree(d_win);
    };

    if (cudaMalloc(&d_mid, 8 * sizeof(uint32_t)) != cudaSuccess ||
        cudaMalloc(&d_tail, 3 * sizeof(uint32_t)) != cudaSuccess ||
        cudaMalloc(&d_tgt, 8 * sizeof(uint32_t)) != cudaSuccess ||
        cudaMalloc(&d_found, sizeof(uint32_t)) != cudaSuccess ||
        cudaMalloc(&d_win, sizeof(uint32_t)) != cudaSuccess) {
        cleanup();
        std::snprintf(result->error_message, sizeof(result->error_message), "cudaMalloc failed");
        return false;
    }

    cudaMemcpy(d_mid, work->midstate, 8 * sizeof(uint32_t), cudaMemcpyHostToDevice);
    cudaMemcpy(d_tail, work->tail12_words, 3 * sizeof(uint32_t), cudaMemcpyHostToDevice);
    cudaMemcpy(d_tgt, work->target_be, 8 * sizeof(uint32_t), cudaMemcpyHostToDevice);
    cudaMemset(d_found, 0, sizeof(uint32_t));
    cudaMemset(d_win, 0, sizeof(uint32_t));

    const uint32_t block = work->gpu_local_size >= 64 ? work->gpu_local_size : 256u;
    const uint32_t grid = (work->max_nonces + block - 1u) / block;

    auto t0 = std::chrono::steady_clock::now();
    omnihash_cuda_sha256d_kernel<<<grid, block>>>(
        d_mid, d_tail, work->start_nonce, work->max_nonces, d_tgt, d_found, d_win
    );
    cudaError_t sync_err = cudaDeviceSynchronize();
    auto t1 = std::chrono::steady_clock::now();
    if (sync_err != cudaSuccess) {
        cleanup();
        std::snprintf(result->error_message, sizeof(result->error_message), "%s", cudaGetErrorString(sync_err));
        return false;
    }

    uint32_t h_found = 0;
    uint32_t h_win = 0;
    cudaMemcpy(&h_found, d_found, sizeof(uint32_t), cudaMemcpyDeviceToHost);
    cudaMemcpy(&h_win, d_win, sizeof(uint32_t), cudaMemcpyDeviceToHost);
    cleanup();

    result->ok = true;
    result->hashes_completed = work->max_nonces;
    result->elapsed_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()
    );
    result->target_found = (h_found != 0u);
    result->winning_nonce = h_win;
    return true;
}
