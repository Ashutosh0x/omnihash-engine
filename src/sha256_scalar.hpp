#pragma once

#include <cstdint>
#include <cstring>

namespace omnihash {

// Standard FIPS 180-4 SHA-256 initial hash values
inline constexpr uint32_t SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

// Standard FIPS 180-4 SHA-256 round constants
inline constexpr uint32_t SHA256_K[64] = {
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

inline constexpr uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

inline constexpr uint64_t rotr64(uint64_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (64u - n));
}

inline uint32_t load_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
            static_cast<uint32_t>(p[3]);
}

inline void store_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 8)  & 0xffu);
    p[3] = static_cast<uint8_t>(v & 0xffu);
}

inline uint32_t bswap32(uint32_t v) noexcept {
    return ((v & 0x000000ffu) << 24) |
           ((v & 0x0000ff00u) << 8)  |
           ((v & 0x00ff0000u) >> 8)  |
           ((v & 0xff000000u) >> 24);
}

/**
 * Scalar SHA-256 block transform operating on 16 big-endian 32-bit words W[0..15].
 */
inline void sha256_transform_words(uint32_t state[8], const uint32_t w_in[16]) noexcept {
    uint32_t W[64];
    for (int i = 0; i < 16; ++i) {
        W[i] = w_in[i];
    }
    for (int t = 16; t < 64; ++t) {
        uint32_t s0 = rotr32(W[t - 15], 7) ^ rotr32(W[t - 15], 18) ^ (W[t - 15] >> 3);
        uint32_t s1 = rotr32(W[t - 2], 17) ^ rotr32(W[t - 2], 19) ^ (W[t - 2] >> 10);
        W[t] = W[t - 16] + s0 + W[t - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int t = 0; t < 64; ++t) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[t] + W[t];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/**
 * Computes Bitcoin Double-SHA-256 (Chunk 2 + Pass 2) starting from a cached Chunk 1 midstate.
 * tail12_words[0..2] hold header bytes [64..75] in big-endian word format.
 * nonce_wire_be is byteswap32(host_nonce) if nonce is treated as a standard LE uint32 header field.
 * Outputs 8 big-endian SHA-256 digest words in out_state[0..7].
 */
inline void sha256d_from_midstate_scalar(
    const uint32_t midstate[8],
    const uint32_t tail12_words[3],
    uint32_t nonce_wire_be,
    uint32_t out_state[8]
) noexcept {
    // Pass 1, Chunk 2: header bytes 64..79 + 0x80 padding + 640-bit length (0x280)
    uint32_t s1[8];
    for (int i = 0; i < 8; ++i) s1[i] = midstate[i];

    uint32_t w2[16] = {
        tail12_words[0],
        tail12_words[1],
        tail12_words[2],
        nonce_wire_be,
        0x80000000u,
        0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
        0x00000280u
    };
    sha256_transform_words(s1, w2);

    // Pass 2: SHA-256 over the 32-byte digest produced by Pass 1 + 256-bit length (0x100)
    for (int i = 0; i < 8; ++i) out_state[i] = SHA256_IV[i];

    uint32_t w_final[16] = {
        s1[0], s1[1], s1[2], s1[3],
        s1[4], s1[5], s1[6], s1[7],
        0x80000000u,
        0u, 0u, 0u, 0u, 0u, 0u,
        0x00000100u
    };
    sha256_transform_words(out_state, w_final);
}

/**
 * Bitcoin PoW target check.
 * Converts final big-endian digest words out_state[0..7] into Bitcoin's 256-bit LE numeric interpretation
 * (equivalent to reversing all 32 digest bytes) and compares MSB-first against target_be[0..7].
 */
inline bool hash_meets_target(const uint32_t out_state[8], const uint32_t target_be[8]) noexcept {
    for (int i = 0; i < 8; ++i) {
        uint32_t h_word_be = bswap32(out_state[7 - i]);
        if (h_word_be < target_be[i]) return true;
        if (h_word_be > target_be[i]) return false;
    }
    return true;
}

// ============================================================================
// RFC 7693 BLAKE2b-256 (Used in Autolykos2 / Equihash / Memory-Hard Modes)
// ============================================================================
inline constexpr uint64_t BLAKE2B_IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

inline constexpr uint8_t BLAKE2B_SIGMA[12][16] = {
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

inline void blake2b_g(uint64_t v[16], int a, int b, int c, int d, uint64_t x, uint64_t y) noexcept {
    v[a] = v[a] + v[b] + x;
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = v[c] + v[d];
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = v[a] + v[b] + y;
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d];
    v[b] = rotr64(v[b] ^ v[c], 63);
}

inline void blake2b_256_block(const uint64_t m[16], uint64_t input_bytes, uint64_t out_h[4]) noexcept {
    uint64_t h[8];
    for (int i = 0; i < 8; ++i) h[i] = BLAKE2B_IV[i];
    h[0] ^= 0x01010020ULL; // digest_len=32, key_len=0, fanout=1, depth=1

    uint64_t v[16];
    for (int i = 0; i < 8; ++i) {
        v[i] = h[i];
        v[i + 8] = BLAKE2B_IV[i];
    }
    v[12] ^= input_bytes;
    v[14] = ~v[14]; // final block flag

    for (int r = 0; r < 12; ++r) {
        const uint8_t* s = BLAKE2B_SIGMA[r];
        blake2b_g(v, 0, 4,  8, 12, m[s[ 0]], m[s[ 1]]);
        blake2b_g(v, 1, 5,  9, 13, m[s[ 2]], m[s[ 3]]);
        blake2b_g(v, 2, 6, 10, 14, m[s[ 4]], m[s[ 5]]);
        blake2b_g(v, 3, 7, 11, 15, m[s[ 6]], m[s[ 7]]);
        blake2b_g(v, 0, 5, 10, 15, m[s[ 8]], m[s[ 9]]);
        blake2b_g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2b_g(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
        blake2b_g(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
    }

    for (int i = 0; i < 4; ++i) {
        out_h[i] = h[i] ^ v[i] ^ v[i + 8];
    }
}

} // namespace omnihash
