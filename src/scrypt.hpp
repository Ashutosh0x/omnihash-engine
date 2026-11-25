#pragma once

#include "sha256_scalar.hpp"
#include <cstdint>
#include <cstring>
#include <vector>

namespace omnihash {

inline uint32_t load_le32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

inline uint32_t rotl32(uint32_t x, uint32_t n) noexcept {
    return (x << n) | (x >> (32u - n));
}

inline void sha256_bytes_scalar(const uint8_t* data, size_t len, uint8_t out[32]) noexcept {
    uint32_t state[8];
    for (int i = 0; i < 8; ++i) state[i] = SHA256_IV[i];

    uint8_t block[64];
    size_t off = 0;
    while (off + 64 <= len) {
        uint32_t w[16];
        for (int i = 0; i < 16; ++i) w[i] = load_be32(data + off + static_cast<size_t>(i) * 4);
        sha256_transform_words(state, w);
        off += 64;
    }

    size_t rem = len - off;
    std::memset(block, 0, sizeof(block));
    if (rem > 0) std::memcpy(block, data + off, rem);
    block[rem] = 0x80u;

    if (rem >= 56) {
        uint32_t w[16];
        for (int i = 0; i < 16; ++i) w[i] = load_be32(block + static_cast<size_t>(i) * 4);
        sha256_transform_words(state, w);
        std::memset(block, 0, sizeof(block));
    }

    const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    for (int i = 0; i < 8; ++i) {
        block[56 + i] = static_cast<uint8_t>((bit_len >> (56 - i * 8)) & 0xffu);
    }
    uint32_t w_last[16];
    for (int i = 0; i < 16; ++i) w_last[i] = load_be32(block + static_cast<size_t>(i) * 4);
    sha256_transform_words(state, w_last);

    for (int i = 0; i < 8; ++i) store_be32(out + static_cast<size_t>(i) * 4, state[i]);
}

inline void hmac_sha256_scalar(
    const uint8_t* key,
    size_t key_len,
    const uint8_t* msg,
    size_t msg_len,
    uint8_t out[32]
) noexcept {
    uint8_t k_pad[64]{};
    if (key_len > 64) {
        sha256_bytes_scalar(key, key_len, k_pad);
    } else if (key_len > 0) {
        std::memcpy(k_pad, key, key_len);
    }

    // Inner hash: H((K ^ ipad) || msg)
    uint32_t istate[8];
    for (int i = 0; i < 8; ++i) istate[i] = SHA256_IV[i];
    uint8_t ipad[64];
    for (int i = 0; i < 64; ++i) ipad[i] = static_cast<uint8_t>(k_pad[i] ^ 0x36u);
    uint32_t w_i[16];
    for (int i = 0; i < 16; ++i) w_i[i] = load_be32(ipad + static_cast<size_t>(i) * 4);
    sha256_transform_words(istate, w_i);

    size_t off = 0;
    while (off + 64 <= msg_len) {
        for (int i = 0; i < 16; ++i) w_i[i] = load_be32(msg + off + static_cast<size_t>(i) * 4);
        sha256_transform_words(istate, w_i);
        off += 64;
    }
    uint8_t rem_blk[64]{};
    size_t rem = msg_len - off;
    if (rem > 0) std::memcpy(rem_blk, msg + off, rem);
    rem_blk[rem] = 0x80u;
    if (rem >= 56) {
        for (int i = 0; i < 16; ++i) w_i[i] = load_be32(rem_blk + static_cast<size_t>(i) * 4);
        sha256_transform_words(istate, w_i);
        std::memset(rem_blk, 0, sizeof(rem_blk));
    }
    const uint64_t inner_bits = static_cast<uint64_t>(64 + msg_len) * 8ULL;
    for (int i = 0; i < 8; ++i) {
        rem_blk[56 + i] = static_cast<uint8_t>((inner_bits >> (56 - i * 8)) & 0xffu);
    }
    for (int i = 0; i < 16; ++i) w_i[i] = load_be32(rem_blk + static_cast<size_t>(i) * 4);
    sha256_transform_words(istate, w_i);

    uint8_t inner_hash[32];
    for (int i = 0; i < 8; ++i) store_be32(inner_hash + static_cast<size_t>(i) * 4, istate[i]);

    // Outer hash: H((K ^ opad) || inner_hash) -> always 64 + 32 = 96 bytes (2 blocks)
    uint32_t ostate[8];
    for (int i = 0; i < 8; ++i) ostate[i] = SHA256_IV[i];
    uint8_t opad[64];
    for (int i = 0; i < 64; ++i) opad[i] = static_cast<uint8_t>(k_pad[i] ^ 0x5cu);
    for (int i = 0; i < 16; ++i) w_i[i] = load_be32(opad + static_cast<size_t>(i) * 4);
    sha256_transform_words(ostate, w_i);

    uint8_t o_tail[64]{};
    std::memcpy(o_tail, inner_hash, 32);
    o_tail[32] = 0x80u;
    o_tail[62] = 0x03u; // (64 + 32) * 8 = 768 = 0x0300 bits
    o_tail[63] = 0x00u;
    for (int i = 0; i < 16; ++i) w_i[i] = load_be32(o_tail + static_cast<size_t>(i) * 4);
    sha256_transform_words(ostate, w_i);

    for (int i = 0; i < 8; ++i) store_be32(out + static_cast<size_t>(i) * 4, ostate[i]);
}

inline void pbkdf2_hmac_sha256_c1(
    const uint8_t* pw,
    size_t pw_len,
    const uint8_t* salt,
    size_t salt_len,
    uint8_t* out,
    size_t dk_len
) {
    // Scrypt always uses c = 1 PBKDF2 iteration
    std::vector<uint8_t> buf(salt_len + 4);
    if (salt_len > 0) std::memcpy(buf.data(), salt, salt_len);

    size_t generated = 0;
    uint32_t block_idx = 1;
    uint8_t digest[32];
    while (generated < dk_len) {
        store_be32(buf.data() + salt_len, block_idx);
        hmac_sha256_scalar(pw, pw_len, buf.data(), buf.size(), digest);
        size_t take = (dk_len - generated < 32) ? (dk_len - generated) : 32;
        std::memcpy(out + generated, digest, take);
        generated += take;
        ++block_idx;
    }
}

inline void salsa20_8_core(uint32_t B[16]) noexcept {
    uint32_t x[16];
    for (int i = 0; i < 16; ++i) x[i] = B[i];

    for (int r = 0; r < 4; ++r) {
        // Columns
        x[ 4] ^= rotl32(x[ 0] + x[12],  7); x[ 8] ^= rotl32(x[ 4] + x[ 0],  9);
        x[12] ^= rotl32(x[ 8] + x[ 4], 13); x[ 0] ^= rotl32(x[12] + x[ 8], 18);

        x[ 9] ^= rotl32(x[ 5] + x[ 1],  7); x[13] ^= rotl32(x[ 9] + x[ 5],  9);
        x[ 1] ^= rotl32(x[13] + x[ 9], 13); x[ 5] ^= rotl32(x[ 1] + x[13], 18);

        x[14] ^= rotl32(x[10] + x[ 6],  7); x[ 2] ^= rotl32(x[14] + x[10],  9);
        x[ 6] ^= rotl32(x[ 2] + x[14], 13); x[10] ^= rotl32(x[ 6] + x[ 2], 18);

        x[ 3] ^= rotl32(x[15] + x[11],  7); x[ 7] ^= rotl32(x[ 3] + x[15],  9);
        x[11] ^= rotl32(x[ 7] + x[ 3], 13); x[15] ^= rotl32(x[11] + x[ 7], 18);

        // Rows
        x[ 1] ^= rotl32(x[ 0] + x[ 3],  7); x[ 2] ^= rotl32(x[ 1] + x[ 0],  9);
        x[ 3] ^= rotl32(x[ 2] + x[ 1], 13); x[ 0] ^= rotl32(x[ 3] + x[ 2], 18);

        x[ 6] ^= rotl32(x[ 5] + x[ 4],  7); x[ 7] ^= rotl32(x[ 6] + x[ 5],  9);
        x[ 4] ^= rotl32(x[ 7] + x[ 6], 13); x[ 5] ^= rotl32(x[ 4] + x[ 7], 18);

        x[11] ^= rotl32(x[10] + x[ 9],  7); x[ 8] ^= rotl32(x[11] + x[10],  9);
        x[ 9] ^= rotl32(x[ 8] + x[11], 13); x[10] ^= rotl32(x[ 9] + x[ 8], 18);

        x[12] ^= rotl32(x[15] + x[14],  7); x[13] ^= rotl32(x[12] + x[15],  9);
        x[14] ^= rotl32(x[13] + x[12], 13); x[15] ^= rotl32(x[14] + x[13], 18);
    }

    for (int i = 0; i < 16; ++i) B[i] += x[i];
}

inline void scrypt_romix_r(uint32_t* B, uint32_t r, uint32_t N, uint32_t* V_scratch) noexcept {
    const size_t words_per_blk = static_cast<size_t>(r) * 32u;
    std::vector<uint32_t> Y(words_per_blk);
    uint32_t X[16];

    auto block_mix = [&]() {
        std::memcpy(X, B + (2u * r - 1u) * 16u, sizeof(X));
        for (uint32_t i = 0; i < 2u * r; ++i) {
            uint32_t* bi = B + static_cast<size_t>(i) * 16u;
            for (int k = 0; k < 16; ++k) X[k] ^= bi[k];
            salsa20_8_core(X);
            size_t out_slot = (i & 1u) ? (static_cast<size_t>(r) + (i >> 1)) : (i >> 1);
            std::memcpy(Y.data() + out_slot * 16u, X, sizeof(X));
        }
        std::memcpy(B, Y.data(), words_per_blk * sizeof(uint32_t));
    };

    for (uint32_t i = 0; i < N; ++i) {
        std::memcpy(V_scratch + static_cast<size_t>(i) * words_per_blk, B, words_per_blk * sizeof(uint32_t));
        block_mix();
    }

    const uint32_t mask = N - 1u;
    for (uint32_t i = 0; i < N; ++i) {
        uint32_t j = B[(2u * r - 1u) * 16u] & mask;
        const uint32_t* vj = V_scratch + static_cast<size_t>(j) * words_per_blk;
        for (size_t k = 0; k < words_per_blk; ++k) B[k] ^= vj[k];
        block_mix();
    }
}

/**
 * Ultra-fast stack/scratchpad specialized ROMix for Litecoin (N=1024, r=1, p=1).
 * V_scratch must contain at least 32768 uint32_t elements (128 KiB).
 */
inline void scrypt_romix_1024_r1(uint32_t B[32], uint32_t* V_scratch) noexcept {
    uint32_t X[16];
    uint32_t Y[32];

    for (uint32_t i = 0; i < 1024u; ++i) {
        std::memcpy(V_scratch + static_cast<size_t>(i) * 32u, B, 32u * sizeof(uint32_t));

        for (int k = 0; k < 16; ++k) X[k] = B[16 + k] ^ B[k];
        salsa20_8_core(X);
        std::memcpy(Y, X, 64);

        for (int k = 0; k < 16; ++k) X[k] ^= B[16 + k];
        salsa20_8_core(X);
        std::memcpy(Y + 16, X, 64);

        std::memcpy(B, Y, 128);
    }

    for (uint32_t i = 0; i < 1024u; ++i) {
        const uint32_t j = B[16] & 1023u;
        const uint32_t* vj = V_scratch + static_cast<size_t>(j) * 32u;
        for (int k = 0; k < 32; ++k) B[k] ^= vj[k];

        for (int k = 0; k < 16; ++k) X[k] = B[16 + k] ^ B[k];
        salsa20_8_core(X);
        std::memcpy(Y, X, 64);

        for (int k = 0; k < 16; ++k) X[k] ^= B[16 + k];
        salsa20_8_core(X);
        std::memcpy(Y + 16, X, 64);

        std::memcpy(B, Y, 128);
    }
}

/**
 * Consensus Litecoin Scrypt-1024-1-1 over an 80-byte block header.
 * scratch_32768_u32 is a caller-owned reusable 128 KiB buffer.
 */
inline void scrypt_ltc_80(const uint8_t header80[80], uint32_t* scratch_32768_u32, uint8_t out_hash32[32]) noexcept {
    uint8_t b_bytes[128];
    // Fast inline PBKDF2(pw=header80, salt=header80, c=1, dkLen=128) -> 4 HMAC-SHA256 calls
    uint8_t salt_be[84];
    std::memcpy(salt_be, header80, 80);
    for (uint32_t bi = 1; bi <= 4u; ++bi) {
        store_be32(salt_be + 80, bi);
        hmac_sha256_scalar(header80, 80, salt_be, 84, b_bytes + static_cast<size_t>(bi - 1u) * 32u);
    }

    uint32_t B[32];
    for (int i = 0; i < 32; ++i) B[i] = load_le32(b_bytes + static_cast<size_t>(i) * 4);
    scrypt_romix_1024_r1(B, scratch_32768_u32);
    for (int i = 0; i < 32; ++i) store_le32(b_bytes + static_cast<size_t>(i) * 4, B[i]);

    // Final PBKDF2(pw=header80, salt=B(128B), c=1, dkLen=32) -> 1 HMAC-SHA256 call
    uint8_t final_salt[132];
    std::memcpy(final_salt, b_bytes, 128);
    store_be32(final_salt + 128, 1u);
    hmac_sha256_scalar(header80, 80, final_salt, 132, out_hash32);
}

/**
 * Standard Bitcoin/Litecoin 256-bit target check over raw 32-byte little-endian PoW hash.
 */
inline bool raw_le256_meets_target(const uint8_t hash32[32], const uint32_t target_be[8]) noexcept {
    for (int i = 0; i < 8; ++i) {
        uint32_t h_word = load_le32(hash32 + (7 - i) * 4);
        if (h_word < target_be[i]) return true;
        if (h_word > target_be[i]) return false;
    }
    return true;
}

inline void scrypt_generic_kdf(
    const uint8_t* pw,
    size_t pw_len,
    const uint8_t* salt,
    size_t salt_len,
    uint32_t N,
    uint32_t r,
    uint32_t p,
    uint8_t* out,
    size_t dk_len
) {
    const size_t block_bytes = static_cast<size_t>(r) * 128u;
    const size_t total_bytes = static_cast<size_t>(p) * block_bytes;
    std::vector<uint8_t> B(total_bytes);
    pbkdf2_hmac_sha256_c1(pw, pw_len, salt, salt_len, B.data(), total_bytes);

    std::vector<uint32_t> V(static_cast<size_t>(N) * static_cast<size_t>(r) * 32u);
    std::vector<uint32_t> Bi(static_cast<size_t>(r) * 32u);
    for (uint32_t pi = 0; pi < p; ++pi) {
        const size_t byte_off = static_cast<size_t>(pi) * block_bytes;
        for (size_t k = 0; k < Bi.size(); ++k) {
            Bi[k] = load_le32(B.data() + byte_off + k * 4);
        }
        scrypt_romix_r(Bi.data(), r, N, V.data());
        for (size_t k = 0; k < Bi.size(); ++k) {
            store_le32(B.data() + byte_off + k * 4, Bi[k]);
        }
    }
    pbkdf2_hmac_sha256_c1(pw, pw_len, B.data(), B.size(), out, dk_len);
}

} // namespace omnihash
