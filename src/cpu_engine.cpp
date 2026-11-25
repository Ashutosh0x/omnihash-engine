#include "omnihash_bridge.h"
#include "sha256_scalar.hpp"
#include "scrypt.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <utility>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64)
  #include <immintrin.h>
  #ifndef _WIN32
    #include <cpuid.h>
  #else
    #include <intrin.h>
  #endif
#elif defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)
  #include <arm_neon.h>
#endif

namespace {

void query_x86_features(bool* out_shani, bool* out_avx2) {
    bool shani = false;
    bool avx2 = false;
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
    int regs[4] = {0};
    __cpuid(regs, 0);
    if (regs[0] >= 7) {
        __cpuidex(regs, 7, 0);
        avx2  = (regs[1] & (1 << 5)) != 0;
        shani = (regs[1] & (1 << 29)) != 0;
    }
#elif defined(__x86_64__)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        avx2  = (ebx & (1u << 5)) != 0;
        shani = (ebx & (1u << 29)) != 0;
    }
#endif
    if (out_shani) *out_shani = shani;
    if (out_avx2)  *out_avx2  = avx2;
}

static bool g_has_sha_ni = false;
static bool g_has_avx2   = false;
static bool g_cpu_checked = false;

void ensure_cpu_features() {
    if (!g_cpu_checked) {
        query_x86_features(&g_has_sha_ni, &g_has_avx2);
        g_cpu_checked = true;
    }
}

bool is_sha_ni_enabled() {
    ensure_cpu_features();
    return g_has_sha_ni;
}

bool is_avx2_enabled() {
    ensure_cpu_features();
    return g_has_avx2;
}

#if defined(__x86_64__) || defined(_M_X64)

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("sha,sse4.1")))
#endif
inline void sha256_transform_shani(uint32_t state[8], const uint32_t w_in[16]) noexcept {
    const __m128i init_abcd = _mm_set_epi32(state[3], state[2], state[1], state[0]);
    const __m128i init_efgh = _mm_set_epi32(state[7], state[6], state[5], state[4]);

    __m128i ABEF = _mm_set_epi32(state[0], state[1], state[4], state[5]);
    __m128i CDGH = _mm_set_epi32(state[2], state[3], state[6], state[7]);

    __m128i MSG0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(w_in + 0));
    __m128i MSG1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(w_in + 4));
    __m128i MSG2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(w_in + 8));
    __m128i MSG3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(w_in + 12));

    auto do_4_rounds = [&](__m128i msg, int k_offset) {
        const __m128i K = _mm_loadu_si128(reinterpret_cast<const __m128i*>(omnihash::SHA256_K + k_offset));
        __m128i wk = _mm_add_epi32(msg, K);
        CDGH = _mm_sha256rnds2_epu32(CDGH, ABEF, wk);
        wk = _mm_shuffle_epi32(wk, 0x0E);
        ABEF = _mm_sha256rnds2_epu32(ABEF, CDGH, wk);
    };

    do_4_rounds(MSG0, 0);

    for (int r = 4; r < 52; r += 16) {
        MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);
        do_4_rounds(MSG1, r);
        MSG0 = _mm_add_epi32(MSG0, _mm_alignr_epi8(MSG3, MSG2, 4));
        MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);

        MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);
        do_4_rounds(MSG2, r + 4);
        MSG1 = _mm_add_epi32(MSG1, _mm_alignr_epi8(MSG0, MSG3, 4));
        MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);

        MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);
        do_4_rounds(MSG3, r + 8);
        MSG2 = _mm_add_epi32(MSG2, _mm_alignr_epi8(MSG1, MSG0, 4));
        MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);

        MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);
        do_4_rounds(MSG0, r + 12);
        MSG3 = _mm_add_epi32(MSG3, _mm_alignr_epi8(MSG2, MSG1, 4));
        MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);

        if (r + 16 >= 52) {
            do_4_rounds(MSG1, 52);
            do_4_rounds(MSG2, 56);
            do_4_rounds(MSG3, 60);
            break;
        }
    }

    __m128i abcd = _mm_shuffle_epi32(_mm_unpackhi_epi64(CDGH, ABEF), 0x1B);
    __m128i efgh = _mm_shuffle_epi32(_mm_unpacklo_epi64(CDGH, ABEF), 0x1B);

    abcd = _mm_add_epi32(abcd, init_abcd);
    efgh = _mm_add_epi32(efgh, init_efgh);

    _mm_storeu_si128(reinterpret_cast<__m128i*>(state + 0), abcd);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(state + 4), efgh);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("sha,sse4.1")))
#endif
inline void sha256d_from_midstate_shani(
    const uint32_t midstate[8],
    const uint32_t tail12_words[3],
    uint32_t nonce_wire_be,
    uint32_t out_state[8]
) noexcept {
    uint32_t s1[8];
    for (int i = 0; i < 8; ++i) s1[i] = midstate[i];

    const uint32_t w2[16] = {
        tail12_words[0], tail12_words[1], tail12_words[2], nonce_wire_be,
        0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x00000280u
    };
    sha256_transform_shani(s1, w2);

    for (int i = 0; i < 8; ++i) out_state[i] = omnihash::SHA256_IV[i];
    const uint32_t w_final[16] = {
        s1[0], s1[1], s1[2], s1[3], s1[4], s1[5], s1[6], s1[7],
        0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 0x00000100u
    };
    sha256_transform_shani(out_state, w_final);
}

/**
 * 2-way interleaved register-resident SHA-256d kernel (x86 SHA-NI):
 * Hides sha256rnds2 dependency chain latency (~4 cycles on Zen 2) by interleaving
 * 2 independent nonces side-by-side and passing Chunk-2 digests straight into Pass-2
 * XMM registers without stack round-trips.
 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("sha,sse4.1")))
#endif
void sha256d_batch_shani_x2(
    const uint32_t midstate[8],
    const uint32_t tail12[3],
    uint32_t start_nonce,
    uint32_t max_nonces,
    const uint32_t target_be[8],
    bool skip_last_hash,
    uint64_t* out_done,
    bool* out_found,
    uint32_t* out_win_nonce,
    uint32_t last_state[8]
) noexcept {
    const __m128i mid_abcd = _mm_set_epi32(midstate[3], midstate[2], midstate[1], midstate[0]);
    const __m128i mid_efgh = _mm_set_epi32(midstate[7], midstate[6], midstate[5], midstate[4]);
    const __m128i mid_ABEF = _mm_set_epi32(midstate[0], midstate[1], midstate[4], midstate[5]);
    const __m128i mid_CDGH = _mm_set_epi32(midstate[2], midstate[3], midstate[6], midstate[7]);

    const __m128i iv_abcd = _mm_set_epi32(
        omnihash::SHA256_IV[3], omnihash::SHA256_IV[2], omnihash::SHA256_IV[1], omnihash::SHA256_IV[0]
    );
    const __m128i iv_efgh = _mm_set_epi32(
        omnihash::SHA256_IV[7], omnihash::SHA256_IV[6], omnihash::SHA256_IV[5], omnihash::SHA256_IV[4]
    );
    const __m128i iv_ABEF = _mm_set_epi32(
        omnihash::SHA256_IV[0], omnihash::SHA256_IV[1], omnihash::SHA256_IV[4], omnihash::SHA256_IV[5]
    );
    const __m128i iv_CDGH = _mm_set_epi32(
        omnihash::SHA256_IV[2], omnihash::SHA256_IV[3], omnihash::SHA256_IV[6], omnihash::SHA256_IV[7]
    );

    const __m128i m1_c2 = _mm_set_epi32(0u, 0u, 0u, 0x80000000u);
    const __m128i m2_c2 = _mm_setzero_si128();
    const __m128i m3_c2 = _mm_set_epi32(0x00000280u, 0u, 0u, 0u);
    const __m128i m3_p2 = _mm_set_epi32(0x00000100u, 0u, 0u, 0u);

    const uint32_t t0 = tail12[0], t1 = tail12[1], t2 = tail12[2];
    const uint32_t tgt_msw = target_be[0];
    const __m128i k0_c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(omnihash::SHA256_K + 0));
    const __m128i k4_c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(omnihash::SHA256_K + 4));
    const __m128i k8_c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(omnihash::SHA256_K + 8));
    const __m128i k12_c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(omnihash::SHA256_K + 12));

    // Precompute Chunk-2 Rounds 0..1 and invariant schedule transforms once per batch
    const __m128i m0_base = _mm_set_epi32(0u, t2, t1, t0);
    const __m128i wk0_base = _mm_add_epi32(m0_base, k0_c);
    const __m128i pre_cdgh_r1 = _mm_sha256rnds2_epu32(mid_CDGH, mid_ABEF, wk0_base);
    const __m128i wk_r4_c2 = _mm_add_epi32(m1_c2, k4_c);
    const __m128i wk_r4_c2_hi = _mm_shuffle_epi32(wk_r4_c2, 0x0E);
    const __m128i wk_r8_c2_hi = _mm_shuffle_epi32(k8_c, 0x0E);
    const __m128i pre_m1_c2 = _mm_sha256msg1_epu32(m1_c2, m2_c2);
    const __m128i pre_m2_c2 = _mm_sha256msg1_epu32(m2_c2, m3_c2);

    uint64_t done = 0;

    uint32_t i = 0;
    for (; i + 1 < max_nonces; i += 2) {
        const uint32_t nA = start_nonce + i;
        const uint32_t nB = nA + 1u;

        __m128i m0A = _mm_set_epi32(omnihash::bswap32(nA), t2, t1, t0);
        __m128i m0B = _mm_set_epi32(omnihash::bswap32(nB), t2, t1, t0);

        __m128i cdghA = pre_cdgh_r1;
        __m128i cdghB = pre_cdgh_r1;
        __m128i wkA = _mm_shuffle_epi32(_mm_add_epi32(m0A, k0_c), 0x0E);
        __m128i wkB = _mm_shuffle_epi32(_mm_add_epi32(m0B, k0_c), 0x0E);
        __m128i abefA = _mm_sha256rnds2_epu32(mid_ABEF, cdghA, wkA);
        __m128i abefB = _mm_sha256rnds2_epu32(mid_ABEF, cdghB, wkB);

        auto r4_x2 = [&](__m128i msgA, __m128i msgB, int k_off) {
            const __m128i K = _mm_loadu_si128(reinterpret_cast<const __m128i*>(omnihash::SHA256_K + k_off));
            __m128i wA = _mm_add_epi32(msgA, K);
            __m128i wB = _mm_add_epi32(msgB, K);
            cdghA = _mm_sha256rnds2_epu32(cdghA, abefA, wA);
            cdghB = _mm_sha256rnds2_epu32(cdghB, abefB, wB);
            wA = _mm_shuffle_epi32(wA, 0x0E);
            wB = _mm_shuffle_epi32(wB, 0x0E);
            abefA = _mm_sha256rnds2_epu32(abefA, cdghA, wA);
            abefB = _mm_sha256rnds2_epu32(abefB, cdghB, wB);
        };

        // Pass 1 (Chunk 2): Iteration r = 4 with precomputed constants & zero skips
        m0A = _mm_sha256msg1_epu32(m0A, m1_c2);
        m0B = _mm_sha256msg1_epu32(m0B, m1_c2);
        cdghA = _mm_sha256rnds2_epu32(cdghA, abefA, wk_r4_c2);
        cdghB = _mm_sha256rnds2_epu32(cdghB, abefB, wk_r4_c2);
        abefA = _mm_sha256rnds2_epu32(abefA, cdghA, wk_r4_c2_hi);
        abefB = _mm_sha256rnds2_epu32(abefB, cdghB, wk_r4_c2_hi);
        m0A = _mm_sha256msg2_epu32(m0A, m3_c2);
        m0B = _mm_sha256msg2_epu32(m0B, m3_c2);

        cdghA = _mm_sha256rnds2_epu32(cdghA, abefA, k8_c);
        cdghB = _mm_sha256rnds2_epu32(cdghB, abefB, k8_c);
        abefA = _mm_sha256rnds2_epu32(abefA, cdghA, wk_r8_c2_hi);
        abefB = _mm_sha256rnds2_epu32(abefB, cdghB, wk_r8_c2_hi);
        __m128i m1A = _mm_add_epi32(pre_m1_c2, _mm_alignr_epi8(m0A, m3_c2, 4));
        __m128i m1B = _mm_add_epi32(pre_m1_c2, _mm_alignr_epi8(m0B, m3_c2, 4));
        m1A = _mm_sha256msg2_epu32(m1A, m0A);
        m1B = _mm_sha256msg2_epu32(m1B, m0B);

        r4_x2(m3_c2, m3_c2, 12);
        __m128i m2A = _mm_add_epi32(pre_m2_c2, _mm_alignr_epi8(m1A, m0A, 4));
        __m128i m2B = _mm_add_epi32(pre_m2_c2, _mm_alignr_epi8(m1B, m0B, 4));
        m2A = _mm_sha256msg2_epu32(m2A, m1A);
        m2B = _mm_sha256msg2_epu32(m2B, m1B);

        __m128i m3A = _mm_sha256msg1_epu32(m3_c2, m0A);
        __m128i m3B = _mm_sha256msg1_epu32(m3_c2, m0B);
        r4_x2(m0A, m0B, 16);
        m3A = _mm_add_epi32(m3A, _mm_alignr_epi8(m2A, m1A, 4));
        m3B = _mm_add_epi32(m3B, _mm_alignr_epi8(m2B, m1B, 4));
        m3A = _mm_sha256msg2_epu32(m3A, m2A);
        m3B = _mm_sha256msg2_epu32(m3B, m2B);

        // Pass 1 (Chunk 2): Iterations r = 20, 36 + final rounds 52..63
        (void)k12_c;
        for (int r = 20; r < 52; r += 16) {
            m0A = _mm_sha256msg1_epu32(m0A, m1A);
            m0B = _mm_sha256msg1_epu32(m0B, m1B);
            r4_x2(m1A, m1B, r);
            m0A = _mm_add_epi32(m0A, _mm_alignr_epi8(m3A, m2A, 4));
            m0B = _mm_add_epi32(m0B, _mm_alignr_epi8(m3B, m2B, 4));
            m0A = _mm_sha256msg2_epu32(m0A, m3A);
            m0B = _mm_sha256msg2_epu32(m0B, m3B);

            m1A = _mm_sha256msg1_epu32(m1A, m2A);
            m1B = _mm_sha256msg1_epu32(m1B, m2B);
            r4_x2(m2A, m2B, r + 4);
            m1A = _mm_add_epi32(m1A, _mm_alignr_epi8(m0A, m3A, 4));
            m1B = _mm_add_epi32(m1B, _mm_alignr_epi8(m0B, m3B, 4));
            m1A = _mm_sha256msg2_epu32(m1A, m0A);
            m1B = _mm_sha256msg2_epu32(m1B, m0B);

            m2A = _mm_sha256msg1_epu32(m2A, m3A);
            m2B = _mm_sha256msg1_epu32(m2B, m3B);
            r4_x2(m3A, m3B, r + 8);
            m2A = _mm_add_epi32(m2A, _mm_alignr_epi8(m1A, m0A, 4));
            m2B = _mm_add_epi32(m2B, _mm_alignr_epi8(m1B, m0B, 4));
            m2A = _mm_sha256msg2_epu32(m2A, m1A);
            m2B = _mm_sha256msg2_epu32(m2B, m1B);

            m3A = _mm_sha256msg1_epu32(m3A, m0A);
            m3B = _mm_sha256msg1_epu32(m3B, m0B);
            r4_x2(m0A, m0B, r + 12);
            m3A = _mm_add_epi32(m3A, _mm_alignr_epi8(m2A, m1A, 4));
            m3B = _mm_add_epi32(m3B, _mm_alignr_epi8(m2B, m1B, 4));
            m3A = _mm_sha256msg2_epu32(m3A, m2A);
            m3B = _mm_sha256msg2_epu32(m3B, m2B);

            if (r + 16 >= 52) {
                r4_x2(m1A, m1B, 52);
                r4_x2(m2A, m2B, 56);
                r4_x2(m3A, m3B, 60);
                break;
            }
        }

        // Convert Chunk-2 output directly into Pass-2 message blocks in XMM registers
        m0A = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpackhi_epi64(cdghA, abefA), 0x1B), mid_abcd);
        m1A = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpacklo_epi64(cdghA, abefA), 0x1B), mid_efgh);
        m0B = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpackhi_epi64(cdghB, abefB), 0x1B), mid_abcd);
        m1B = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpacklo_epi64(cdghB, abefB), 0x1B), mid_efgh);

        m2A = m1_c2; m2B = m1_c2;
        m3A = m3_p2; m3B = m3_p2;
        abefA = iv_ABEF; cdghA = iv_CDGH;
        abefB = iv_ABEF; cdghB = iv_CDGH;

        // Pass 2 (outer hash): 64 rounds paired A/B
        r4_x2(m0A, m0B, 0);
        for (int r = 4; r < 52; r += 16) {
            m0A = _mm_sha256msg1_epu32(m0A, m1A);
            m0B = _mm_sha256msg1_epu32(m0B, m1B);
            r4_x2(m1A, m1B, r);
            m0A = _mm_add_epi32(m0A, _mm_alignr_epi8(m3A, m2A, 4));
            m0B = _mm_add_epi32(m0B, _mm_alignr_epi8(m3B, m2B, 4));
            m0A = _mm_sha256msg2_epu32(m0A, m3A);
            m0B = _mm_sha256msg2_epu32(m0B, m3B);

            m1A = _mm_sha256msg1_epu32(m1A, m2A);
            m1B = _mm_sha256msg1_epu32(m1B, m2B);
            r4_x2(m2A, m2B, r + 4);
            m1A = _mm_add_epi32(m1A, _mm_alignr_epi8(m0A, m3A, 4));
            m1B = _mm_add_epi32(m1B, _mm_alignr_epi8(m0B, m3B, 4));
            m1A = _mm_sha256msg2_epu32(m1A, m0A);
            m1B = _mm_sha256msg2_epu32(m1B, m0B);

            m2A = _mm_sha256msg1_epu32(m2A, m3A);
            m2B = _mm_sha256msg1_epu32(m2B, m3B);
            r4_x2(m3A, m3B, r + 8);
            m2A = _mm_add_epi32(m2A, _mm_alignr_epi8(m1A, m0A, 4));
            m2B = _mm_add_epi32(m2B, _mm_alignr_epi8(m1B, m0B, 4));
            m2A = _mm_sha256msg2_epu32(m2A, m1A);
            m2B = _mm_sha256msg2_epu32(m2B, m1B);

            m3A = _mm_sha256msg1_epu32(m3A, m0A);
            m3B = _mm_sha256msg1_epu32(m3B, m0B);
            r4_x2(m0A, m0B, r + 12);
            m3A = _mm_add_epi32(m3A, _mm_alignr_epi8(m2A, m1A, 4));
            m3B = _mm_add_epi32(m3B, _mm_alignr_epi8(m2B, m1B, 4));
            m3A = _mm_sha256msg2_epu32(m3A, m2A);
            m3B = _mm_sha256msg2_epu32(m3B, m2B);

            if (r + 16 >= 52) {
                r4_x2(m1A, m1B, 52);
                r4_x2(m2A, m2B, 56);
                break;
            }
        }

        if (skip_last_hash) {
            const __m128i K60 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(omnihash::SHA256_K + 60));
            const __m128i w60A = _mm_add_epi32(m3A, K60);
            const __m128i w60B = _mm_add_epi32(m3B, K60);
            cdghA = _mm_sha256rnds2_epu32(cdghA, abefA, w60A);
            cdghB = _mm_sha256rnds2_epu32(cdghB, abefB, w60B);

            const uint32_t h7A = static_cast<uint32_t>(_mm_cvtsi128_si32(cdghA)) + omnihash::SHA256_IV[7];
            if (omnihash::bswap32(h7A) <= tgt_msw) {
                abefA = _mm_sha256rnds2_epu32(abefA, cdghA, _mm_shuffle_epi32(w60A, 0x0E));
                uint32_t stA[8];
                const __m128i abcdA = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpackhi_epi64(cdghA, abefA), 0x1B), iv_abcd);
                const __m128i efghA = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpacklo_epi64(cdghA, abefA), 0x1B), iv_efgh);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(stA + 0), abcdA);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(stA + 4), efghA);
                if (omnihash::hash_meets_target(stA, target_be)) {
                    done += 1;
                    *out_found = true;
                    *out_win_nonce = nA;
                    std::memcpy(last_state, stA, sizeof(stA));
                    *out_done = done;
                    return;
                }
            }

            const uint32_t h7B = static_cast<uint32_t>(_mm_cvtsi128_si32(cdghB)) + omnihash::SHA256_IV[7];
            if (omnihash::bswap32(h7B) <= tgt_msw) {
                abefB = _mm_sha256rnds2_epu32(abefB, cdghB, _mm_shuffle_epi32(w60B, 0x0E));
                uint32_t stB[8];
                const __m128i abcdB = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpackhi_epi64(cdghB, abefB), 0x1B), iv_abcd);
                const __m128i efghB = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpacklo_epi64(cdghB, abefB), 0x1B), iv_efgh);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(stB + 0), abcdB);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(stB + 4), efghB);
                if (omnihash::hash_meets_target(stB, target_be)) {
                    done += 2;
                    *out_found = true;
                    *out_win_nonce = nB;
                    std::memcpy(last_state, stB, sizeof(stB));
                    *out_done = done;
                    return;
                }
            }

            done += 2;
            continue;
        }

        r4_x2(m3A, m3B, 60);

        const __m128i efghA = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpacklo_epi64(cdghA, abefA), 0x1B), iv_efgh);
        const uint32_t mswA = omnihash::bswap32(static_cast<uint32_t>(_mm_extract_epi32(efghA, 3)));
        if (mswA <= tgt_msw) {
            uint32_t stA[8];
            const __m128i abcdA = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpackhi_epi64(cdghA, abefA), 0x1B), iv_abcd);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(stA + 0), abcdA);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(stA + 4), efghA);
            if (omnihash::hash_meets_target(stA, target_be)) {
                done += 1;
                *out_found = true;
                *out_win_nonce = nA;
                std::memcpy(last_state, stA, sizeof(stA));
                *out_done = done;
                return;
            }
        }

        const __m128i efghB = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpacklo_epi64(cdghB, abefB), 0x1B), iv_efgh);
        const uint32_t mswB = omnihash::bswap32(static_cast<uint32_t>(_mm_extract_epi32(efghB, 3)));
        if (mswB <= tgt_msw) {
            uint32_t stB[8];
            const __m128i abcdB = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpackhi_epi64(cdghB, abefB), 0x1B), iv_abcd);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(stB + 0), abcdB);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(stB + 4), efghB);
            if (omnihash::hash_meets_target(stB, target_be)) {
                done += 2;
                *out_found = true;
                *out_win_nonce = nB;
                std::memcpy(last_state, stB, sizeof(stB));
                *out_done = done;
                return;
            }
        }

        done += 2;
        if (!skip_last_hash && (i + 2 >= max_nonces)) {
            const __m128i abcdB = _mm_add_epi32(_mm_shuffle_epi32(_mm_unpackhi_epi64(cdghB, abefB), 0x1B), iv_abcd);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(last_state + 0), abcdB);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(last_state + 4), efghB);
        }
    }

    // Odd remainder nonce (or max_nonces == 1 verification)
    if (i < max_nonces) {
        const uint32_t host_nonce = start_nonce + i;
        sha256d_from_midstate_shani(midstate, tail12, omnihash::bswap32(host_nonce), last_state);
        ++done;
        if (omnihash::hash_meets_target(last_state, target_be)) {
            *out_found = true;
            *out_win_nonce = host_nonce;
        }
    }
    *out_done = done;
}

#if defined(__AVX2__) || !defined(_MSC_VER)
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx2")))
#endif
inline __m256i rotr32_avx2(__m256i v, int n) noexcept {
    return _mm256_or_si256(_mm256_srli_epi32(v, n), _mm256_slli_epi32(v, 32 - n));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx2")))
#endif
void sha256_transform_avx2_8x(__m256i state[8], const __m256i w_in[16]) noexcept {
    __m256i W[16];
    for (int i = 0; i < 16; ++i) W[i] = w_in[i];

    __m256i a = state[0], b = state[1], c = state[2], d = state[3];
    __m256i e = state[4], f = state[5], g = state[6], h = state[7];

    for (int t = 0; t < 64; ++t) {
        uint32_t idx = static_cast<uint32_t>(t) & 15u;
        if (t >= 16) {
            __m256i w15 = W[(idx + 1u) & 15u];
            __m256i w9  = W[(idx + 9u) & 15u];
            __m256i w2  = W[(idx + 14u) & 15u];
            __m256i s0  = _mm256_xor_si256(_mm256_xor_si256(rotr32_avx2(w15, 7), rotr32_avx2(w15, 18)), _mm256_srli_epi32(w15, 3));
            __m256i s1  = _mm256_xor_si256(_mm256_xor_si256(rotr32_avx2(w2, 17), rotr32_avx2(w2, 19)), _mm256_srli_epi32(w2, 10));
            W[idx] = _mm256_add_epi32(_mm256_add_epi32(W[idx], s0), _mm256_add_epi32(w9, s1));
        }

        __m256i S1 = _mm256_xor_si256(_mm256_xor_si256(rotr32_avx2(e, 6), rotr32_avx2(e, 11)), rotr32_avx2(e, 25));
        __m256i ch = _mm256_xor_si256(_mm256_and_si256(e, f), _mm256_andnot_si256(e, g));
        __m256i t1 = _mm256_add_epi32(_mm256_add_epi32(h, S1), _mm256_add_epi32(ch, _mm256_add_epi32(_mm256_set1_epi32(static_cast<int>(omnihash::SHA256_K[t])), W[idx])));
        __m256i S0 = _mm256_xor_si256(_mm256_xor_si256(rotr32_avx2(a, 2), rotr32_avx2(a, 13)), rotr32_avx2(a, 22));
        __m256i maj = _mm256_xor_si256(_mm256_xor_si256(_mm256_and_si256(a, b), _mm256_and_si256(a, c)), _mm256_and_si256(b, c));
        __m256i t2 = _mm256_add_epi32(S0, maj);

        h = g; g = f; f = e; e = _mm256_add_epi32(d, t1);
        d = c; c = b; b = a; a = _mm256_add_epi32(t1, t2);
    }

    state[0] = _mm256_add_epi32(state[0], a);
    state[1] = _mm256_add_epi32(state[1], b);
    state[2] = _mm256_add_epi32(state[2], c);
    state[3] = _mm256_add_epi32(state[3], d);
    state[4] = _mm256_add_epi32(state[4], e);
    state[5] = _mm256_add_epi32(state[5], f);
    state[6] = _mm256_add_epi32(state[6], g);
    state[7] = _mm256_add_epi32(state[7], h);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx2")))
#endif
void sha256d_batch_avx2_x8(
    const uint32_t midstate[8],
    const uint32_t tail12[3],
    uint32_t start_nonce,
    uint32_t max_nonces,
    const uint32_t target_be[8],
    uint64_t* out_done,
    bool* out_found,
    uint32_t* out_win_nonce,
    uint32_t last_state[8]
) noexcept {
    uint64_t done = 0;
    uint32_t i = 0;
    const __m256i bswap_mask = _mm256_set_epi8(
        12,13,14,15, 8,9,10,11, 4,5,6,7, 0,1,2,3,
        12,13,14,15, 8,9,10,11, 4,5,6,7, 0,1,2,3
    );

    for (; i + 7 < max_nonces; i += 8) {
        __m256i s1[8];
        for (int k = 0; k < 8; ++k) s1[k] = _mm256_set1_epi32(static_cast<int>(midstate[k]));

        __m256i nonces_le = _mm256_set_epi32(
            static_cast<int>(start_nonce + i + 7), static_cast<int>(start_nonce + i + 6),
            static_cast<int>(start_nonce + i + 5), static_cast<int>(start_nonce + i + 4),
            static_cast<int>(start_nonce + i + 3), static_cast<int>(start_nonce + i + 2),
            static_cast<int>(start_nonce + i + 1), static_cast<int>(start_nonce + i)
        );
        __m256i w2[16];
        w2[0] = _mm256_set1_epi32(static_cast<int>(tail12[0]));
        w2[1] = _mm256_set1_epi32(static_cast<int>(tail12[1]));
        w2[2] = _mm256_set1_epi32(static_cast<int>(tail12[2]));
        w2[3] = _mm256_shuffle_epi8(nonces_le, bswap_mask);
        w2[4] = _mm256_set1_epi32(static_cast<int>(0x80000000u));
        for (int k = 5; k < 15; ++k) w2[k] = _mm256_setzero_si256();
        w2[15] = _mm256_set1_epi32(0x00000280);
        sha256_transform_avx2_8x(s1, w2);

        __m256i s2[8];
        __m256i wf[16];
        for (int k = 0; k < 8; ++k) {
            s2[k] = _mm256_set1_epi32(static_cast<int>(omnihash::SHA256_IV[k]));
            wf[k] = s1[k];
        }
        wf[8] = _mm256_set1_epi32(static_cast<int>(0x80000000u));
        for (int k = 9; k < 15; ++k) wf[k] = _mm256_setzero_si256();
        wf[15] = _mm256_set1_epi32(0x00000100);
        sha256_transform_avx2_8x(s2, wf);

        alignas(32) uint32_t lane_words[8][8];
        for (int k = 0; k < 8; ++k) {
            _mm256_store_si256(reinterpret_cast<__m256i*>(lane_words[k]), s2[k]);
        }
        for (int lane = 0; lane < 8; ++lane) {
            uint32_t st[8];
            for (int k = 0; k < 8; ++k) st[k] = lane_words[k][lane];
            ++done;
            if (omnihash::hash_meets_target(st, target_be)) {
                *out_found = true;
                *out_win_nonce = start_nonce + i + static_cast<uint32_t>(lane);
                std::memcpy(last_state, st, sizeof(st));
                *out_done = done;
                return;
            }
            if (i + 8 >= max_nonces && lane == 7) {
                std::memcpy(last_state, st, sizeof(st));
            }
        }
    }

    for (; i < max_nonces; ++i) {
        uint32_t hn = start_nonce + i;
        omnihash::sha256d_from_midstate_scalar(midstate, tail12, omnihash::bswap32(hn), last_state);
        ++done;
        if (omnihash::hash_meets_target(last_state, target_be)) {
            *out_found = true;
            *out_win_nonce = hn;
            break;
        }
    }
    *out_done = done;
}
#endif // AVX2
#endif // x86_64

} // namespace

extern "C" void omnihash_compute_midstate(
    const uint8_t chunk1_64[64],
    uint32_t out_midstate[8],
    uint32_t tail12_words[3],
    const uint8_t tail12[12]
) {
    if (!chunk1_64 || !out_midstate) return;
    for (int i = 0; i < 8; ++i) out_midstate[i] = omnihash::SHA256_IV[i];
    uint32_t w1[16];
    for (int i = 0; i < 16; ++i) {
        w1[i] = omnihash::load_be32(chunk1_64 + i * 4);
    }
    omnihash::sha256_transform_words(out_midstate, w1);

    if (tail12_words && tail12) {
        for (int i = 0; i < 3; ++i) {
            tail12_words[i] = omnihash::load_be32(tail12 + i * 4);
        }
    }
}

extern "C" void omnihash_sha256d_header_mode(
    const uint8_t header80[80],
    uint32_t cpu_mode,
    uint8_t out_hash32[32]
) {
    if (!header80 || !out_hash32) return;
    uint32_t midstate[8];
    uint32_t tail12[3];
    omnihash_compute_midstate(header80, midstate, tail12, header80 + 64);

    uint32_t nonce_wire_be = omnihash::load_be32(header80 + 76);
    uint32_t out_state[8]{};

#if defined(__x86_64__) || defined(_M_X64)
    if (cpu_mode == OMNI_CPU_FORCE_AVX2 && is_avx2_enabled()) {
        uint64_t done = 0;
        bool found = false;
        uint32_t win = 0;
        uint32_t tgt[8]{};
        sha256d_batch_avx2_x8(midstate, tail12, omnihash::bswap32(nonce_wire_be), 1, tgt, &done, &found, &win, out_state);
    } else if ((cpu_mode == OMNI_CPU_AUTO || cpu_mode == OMNI_CPU_FORCE_SHANI) && is_sha_ni_enabled()) {
        sha256d_from_midstate_shani(midstate, tail12, nonce_wire_be, out_state);
    } else {
        omnihash::sha256d_from_midstate_scalar(midstate, tail12, nonce_wire_be, out_state);
    }
#else
    (void)cpu_mode;
    omnihash::sha256d_from_midstate_scalar(midstate, tail12, nonce_wire_be, out_state);
#endif

    for (int i = 0; i < 8; ++i) {
        omnihash::store_be32(out_hash32 + i * 4, out_state[i]);
    }
}

extern "C" void omnihash_sha256d_header(const uint8_t header80[80], uint8_t out_hash32[32]) {
    omnihash_sha256d_header_mode(header80, OMNI_CPU_AUTO, out_hash32);
}

extern "C" void omnihash_blake2b_block64(const uint8_t msg[64], uint32_t msg_len, uint8_t out_hash32[32]) {
    if (!out_hash32 || msg_len > 64) return;
    uint8_t padded[128]{};
    if (msg && msg_len > 0) {
        std::memcpy(padded, msg, msg_len);
    }
    uint64_t m[16]{};
    for (int i = 0; i < 16; ++i) {
        std::memcpy(&m[i], padded + i * 8, 8);
    }
    uint64_t out_h[4]{};
    omnihash::blake2b_256_block(m, static_cast<uint64_t>(msg_len), out_h);
    std::memcpy(out_hash32, out_h, 32);
}

extern "C" void omnihash_execute_cpu_batch(const OmniHashWorkPayload* work, OmniHashResult* result) {
    if (!work || !result) return;
    std::memset(result, 0, sizeof(*result));
    if (work->max_nonces == 0) {
        result->ok = false;
        result->error_code = -1;
        std::snprintf(result->error_message, sizeof(result->error_message), "max_nonces must be > 0");
        return;
    }

    const bool fast_bench = (work->flags & OMNI_WORK_FAST_BENCH) != 0;
    const bool skip_last  = (work->flags & OMNI_WORK_SKIP_LAST_HASH) != 0;

    OmniHashTelemetrySnapshot snap_start{};
    if (!fast_bench) {
        omnihash_get_telemetry(&snap_start);
    }
    auto t_start = std::chrono::steady_clock::now();

    uint32_t last_state[8]{};
    uint64_t done = 0;
    result->ok = true;

    if (work->algorithm == OMNI_ALGO_SHA256D) {
        uint32_t chosen_mode = work->cpu_mode;
        if (chosen_mode == OMNI_CPU_FORCE_SHANI && !is_sha_ni_enabled()) {
            result->ok = false;
            result->error_code = -2;
            std::snprintf(result->error_message, sizeof(result->error_message), "CPU SHA-NI not supported on this host");
            return;
        }
        if (chosen_mode == OMNI_CPU_FORCE_AVX2 && !is_avx2_enabled()) {
            result->ok = false;
            result->error_code = -3;
            std::snprintf(result->error_message, sizeof(result->error_message), "CPU AVX2 not supported on this host");
            return;
        }

#if defined(__x86_64__) || defined(_M_X64)
        const bool use_shani = (chosen_mode == OMNI_CPU_FORCE_SHANI) || (chosen_mode == OMNI_CPU_AUTO && is_sha_ni_enabled());
        const bool use_avx2  = !use_shani && ((chosen_mode == OMNI_CPU_FORCE_AVX2) || (chosen_mode == OMNI_CPU_AUTO && is_avx2_enabled()));

        if (use_shani) {
            std::snprintf(result->backend_used, sizeof(result->backend_used), "CPU x86 SHA-NI x2");
            bool found = false;
            uint32_t win = 0;
            sha256d_batch_shani_x2(
                work->midstate, work->chunk2_tail,
                work->start_nonce, work->max_nonces, work->target_be,
                skip_last, &done, &found, &win, last_state
            );
            result->target_found = found;
            result->winning_nonce = win;
        } else if (use_avx2) {
            std::snprintf(result->backend_used, sizeof(result->backend_used), "CPU AVX2 8-Way");
            bool found = false;
            uint32_t win = 0;
            sha256d_batch_avx2_x8(
                work->midstate, work->chunk2_tail,
                work->start_nonce, work->max_nonces, work->target_be,
                &done, &found, &win, last_state
            );
            result->target_found = found;
            result->winning_nonce = win;
        } else {
            std::snprintf(result->backend_used, sizeof(result->backend_used), "CPU C++20 Scalar");
            for (uint32_t i = 0; i < work->max_nonces; ++i) {
                uint32_t host_nonce = work->start_nonce + i;
                omnihash::sha256d_from_midstate_scalar(work->midstate, work->chunk2_tail, omnihash::bswap32(host_nonce), last_state);
                ++done;
                if (omnihash::hash_meets_target(last_state, work->target_be)) {
                    result->target_found = true;
                    result->winning_nonce = host_nonce;
                    break;
                }
            }
        }
#else
        std::snprintf(result->backend_used, sizeof(result->backend_used), "CPU C++20 Scalar");
        for (uint32_t i = 0; i < work->max_nonces; ++i) {
            uint32_t host_nonce = work->start_nonce + i;
            omnihash::sha256d_from_midstate_scalar(work->midstate, work->chunk2_tail, omnihash::bswap32(host_nonce), last_state);
            ++done;
            if (omnihash::hash_meets_target(last_state, work->target_be)) {
                result->target_found = true;
                result->winning_nonce = host_nonce;
                break;
            }
        }
#endif
        for (int i = 0; i < 8; ++i) {
            omnihash::store_be32(result->last_hash + i * 4, last_state[i]);
        }
    } else if (work->algorithm == OMNI_ALGO_BLAKE2B) {
        std::snprintf(result->backend_used, sizeof(result->backend_used), "CPU Blake2b-256");
        uint64_t m[16]{};
        for (int i = 0; i < 8; ++i) m[i] = work->midstate[i];
        uint64_t out_h[4]{};

        for (uint32_t i = 0; i < work->max_nonces; ++i) {
            uint32_t nonce = work->start_nonce + i;
            m[8] = nonce;
            omnihash::blake2b_256_block(m, 80, out_h);
            ++done;
            uint32_t top_be = omnihash::bswap32(static_cast<uint32_t>(out_h[3] >> 32));
            if (top_be < work->target_be[0]) {
                result->target_found = true;
                result->winning_nonce = nonce;
                break;
            }
        }
        std::memcpy(result->last_hash, out_h, 32);
    } else {
        std::snprintf(result->backend_used, sizeof(result->backend_used), "CPU Scratchpad-2M");
        uint32_t kb = work->scratchpad_kb >= 64 ? work->scratchpad_kb : 2048u;
        size_t words = (static_cast<size_t>(kb) * 1024u) / sizeof(uint64_t);
        thread_local std::vector<uint64_t> scratch;
        if (scratch.size() != words) {
            scratch.resize(words);
        }

        uint64_t seed_m[16]{};
        for (int i = 0; i < 8; ++i) seed_m[i] = work->midstate[i];
        uint64_t tmp[4]{};
        for (size_t idx = 0; idx < words; idx += 4) {
            seed_m[15] = idx;
            omnihash::blake2b_256_block(seed_m, 128, tmp);
            for (int k = 0; k < 4 && (idx + k) < words; ++k) scratch[idx + k] = tmp[k];
        }

        const size_t mask = words - 1;
        for (uint32_t i = 0; i < work->max_nonces; ++i) {
            uint64_t acc0 = static_cast<uint64_t>(work->start_nonce + i) ^ scratch[i & mask];
            uint64_t acc1 = scratch[(i * 7 + 3) & mask];
            for (int step = 0; step < 64; ++step) {
                size_t addr = static_cast<size_t>((acc0 ^ (acc1 >> 13)) * 0x9e3779b97f4a7c15ULL) & mask;
                uint64_t val = scratch[addr];
                acc0 = omnihash::rotr64(acc0 + val, 17) ^ acc1;
                acc1 = omnihash::rotr64(acc1 ^ (val * 0xbf58476d1ce4e5b9ULL), 29) + acc0;
                scratch[addr] = acc0;
            }
            ++done;
            uint32_t msb = static_cast<uint32_t>(acc0 >> 32);
            if (msb < work->target_be[0]) {
                result->target_found = true;
                result->winning_nonce = work->start_nonce + i;
                break;
            }
            std::memcpy(result->last_hash, &acc0, 8);
            std::memcpy(result->last_hash + 8, &acc1, 8);
        }
    }

    auto t_end = std::chrono::steady_clock::now();
    uint64_t ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t_end - t_start).count()
    );
    if (ns == 0) ns = 1;
    double secs = static_cast<double>(ns) / 1e9;

    result->hashes_completed = done;
    result->elapsed_ns = ns;

    if (!fast_bench) {
        OmniHashTelemetrySnapshot snap_end{};
        omnihash_get_telemetry(&snap_end);
        result->cpu_energy_measured = snap_start.cpu_energy_measured && snap_end.cpu_energy_measured;

        if (result->cpu_energy_measured && snap_end.cpu_energy_uj > snap_start.cpu_energy_uj) {
            result->cpu_energy_uj = snap_end.cpu_energy_uj - snap_start.cpu_energy_uj;
            double joules = static_cast<double>(result->cpu_energy_uj) / 1e6;
            result->cpu_watts = joules / secs;
        } else {
            double avg_w = 0.5 * (snap_start.cpu_power_watts + snap_end.cpu_power_watts);
            if (avg_w < 6.0) avg_w = 6.0;
            result->cpu_watts = avg_w;
            result->cpu_energy_uj = static_cast<uint64_t>(avg_w * secs * 1e6);
        }

        double joules = static_cast<double>(result->cpu_energy_uj) / 1e6;
        if (joules > 0.0 && done > 0) {
            result->hashes_per_joule = static_cast<double>(done) / joules;
            result->joules_per_terahash = (joules / static_cast<double>(done)) * 1e12;
        }
    }
}

extern "C" void omnihash_scrypt_kdf(
    const uint8_t* pw,
    uint32_t pw_len,
    const uint8_t* salt,
    uint32_t salt_len,
    uint32_t n_cost,
    uint32_t r_param,
    uint32_t p_param,
    uint8_t* out,
    uint32_t dk_len
) {
    if (!out || dk_len == 0 || n_cost < 2 || r_param == 0 || p_param == 0) return;
    omnihash::scrypt_generic_kdf(pw, pw_len, salt, salt_len, n_cost, r_param, p_param, out, dk_len);
}

extern "C" void omnihash_scrypt_ltc_header(const uint8_t header80[80], uint8_t out_hash32[32]) {
    if (!header80 || !out_hash32) return;
    thread_local std::vector<uint32_t> scratch(32768);
    if (scratch.size() < 32768) scratch.resize(32768);
    omnihash::scrypt_ltc_80(header80, scratch.data(), out_hash32);
}

extern "C" void omnihash_execute_cpu_scrypt_batch(
    const uint8_t header80[80],
    uint32_t start_nonce,
    uint32_t max_nonces,
    const uint32_t target_be[8],
    uint32_t flags,
    OmniHashResult* result
) {
    if (!header80 || !result) return;
    std::memset(result, 0, sizeof(*result));
    if (max_nonces == 0) {
        result->error_code = -1;
        std::snprintf(result->error_message, sizeof(result->error_message), "max_nonces must be > 0");
        return;
    }

    const bool fast_bench = (flags & OMNI_WORK_FAST_BENCH) != 0;
    OmniHashTelemetrySnapshot snap_start{};
    if (!fast_bench) omnihash_get_telemetry(&snap_start);
    auto t_start = std::chrono::steady_clock::now();

    thread_local std::vector<uint32_t> scratch(32768);
    if (scratch.size() < 32768) scratch.resize(32768);

    uint8_t hdr[80];
    std::memcpy(hdr, header80, 80);
    uint8_t digest[32]{};
    uint64_t done = 0;

    result->ok = true;
    std::snprintf(result->backend_used, sizeof(result->backend_used), "CPU Scrypt-1024-1-1");

    for (uint32_t i = 0; i < max_nonces; ++i) {
        uint32_t nonce = start_nonce + i;
        omnihash::store_le32(hdr + 76, nonce);
        omnihash::scrypt_ltc_80(hdr, scratch.data(), digest);
        ++done;
        if (target_be && omnihash::raw_le256_meets_target(digest, target_be)) {
            result->target_found = true;
            result->winning_nonce = nonce;
            break;
        }
    }
    std::memcpy(result->last_hash, digest, 32);

    auto t_end = std::chrono::steady_clock::now();
    uint64_t ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t_end - t_start).count()
    );
    if (ns == 0) ns = 1;
    double secs = static_cast<double>(ns) / 1e9;
    result->hashes_completed = done;
    result->elapsed_ns = ns;

    if (!fast_bench) {
        OmniHashTelemetrySnapshot snap_end{};
        omnihash_get_telemetry(&snap_end);
        double avg_w = 0.5 * (snap_start.cpu_power_watts + snap_end.cpu_power_watts);
        if (avg_w < 6.0) avg_w = 6.0;
        result->cpu_watts = avg_w;
        result->cpu_energy_uj = static_cast<uint64_t>(avg_w * secs * 1e6);
        double joules = static_cast<double>(result->cpu_energy_uj) / 1e6;
        if (joules > 0.0 && done > 0) {
            result->hashes_per_joule = static_cast<double>(done) / joules;
            result->joules_per_terahash = (joules / static_cast<double>(done)) * 1e12;
        }
    }
}
