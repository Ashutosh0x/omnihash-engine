#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::stratum::sha256_bytes;

#[derive(Debug, Clone)]
pub struct PoolEndpoint {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub worker_name: String,
    pub priority: u8,
}

#[derive(Debug, Default, Clone)]
pub struct FourStageShareLedger {
    pub local_hashes_computed: u64,
    pub valid_difficulty_shares: u64,
    pub pool_accepted_shares: u64,
    pub pool_rejected_shares: u64,
    pub pool_stale_shares: u64,
    pub confirmed_onchain_atomic_units: u128,
}

impl FourStageShareLedger {
    pub fn acceptance_ratio(&self) -> f64 {
        let total = self.pool_accepted_shares + self.pool_rejected_shares + self.pool_stale_shares;
        if total == 0 {
            1.0
        } else {
            self.pool_accepted_shares as f64 / total as f64
        }
    }
}

pub struct PoolFailoverController {
    pools: Vec<PoolEndpoint>,
    active_idx: usize,
    consecutive_failures: u32,
    last_switch: Instant,
    primary_probe_interval: Duration,
}

impl PoolFailoverController {
    pub fn new(mut pools: Vec<PoolEndpoint>) -> Result<Self, &'static str> {
        if pools.is_empty() {
            return Err("At least one pool endpoint is required");
        }
        pools.sort_by_key(|p| p.priority);
        Ok(Self {
            pools,
            active_idx: 0,
            consecutive_failures: 0,
            last_switch: Instant::now(),
            primary_probe_interval: Duration::from_secs(300),
        })
    }

    pub fn active(&self) -> &PoolEndpoint {
        &self.pools[self.active_idx]
    }

    pub fn record_submit_ack(&mut self, _latency: Duration) {
        self.consecutive_failures = 0;
    }

    pub fn record_connection_or_submit_error(&mut self) -> &PoolEndpoint {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= 3 && self.pools.len() > 1 {
            self.active_idx = (self.active_idx + 1) % self.pools.len();
            self.consecutive_failures = 0;
            self.last_switch = Instant::now();
        }
        self.active()
    }

    pub fn should_probe_primary(&self) -> bool {
        self.active_idx != 0 && self.last_switch.elapsed() >= self.primary_probe_interval
    }

    pub fn backoff_duration(&self) -> Duration {
        let shift = self.consecutive_failures.min(5);
        Duration::from_secs(2u64 << shift)
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sv2Subprotocol {
    Common = 0x00,
    MiningProtocol = 0x01,
    JobDeclaration = 0x02,
    TemplateDistribution = 0x03,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sv2Frame {
    pub extension_type: u16,
    pub msg_type: u8,
    pub payload: Vec<u8>,
}

impl Sv2Frame {
    pub const HEADER_LEN: usize = 6;
    pub const MAX_PAYLOAD_LEN: usize = (1 << 24) - 1;

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        if self.payload.len() > Self::MAX_PAYLOAD_LEN {
            return Err("SV2 payload exceeds 24-bit frame limit");
        }
        let len = self.payload.len() as u32;
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.extension_type.to_le_bytes());
        out.push(self.msg_type);
        out.push((len & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), &'static str> {
        if bytes.len() < Self::HEADER_LEN {
            return Err("Incomplete SV2 frame header");
        }
        let extension_type = u16::from_le_bytes([bytes[0], bytes[1]]);
        let msg_type = bytes[2];
        let payload_len =
            (bytes[3] as usize) | ((bytes[4] as usize) << 8) | ((bytes[5] as usize) << 16);
        let total = Self::HEADER_LEN + payload_len;
        if bytes.len() < total {
            return Err("Incomplete SV2 frame payload");
        }
        Ok((
            Self {
                extension_type,
                msg_type,
                payload: bytes[Self::HEADER_LEN..total].to_vec(),
            },
            total,
        ))
    }
}

pub trait Sv2CipherTransport: Send + Sync {
    fn verify_pool_static_pubkey(
        &self,
        server_static_pk: &[u8; 32],
        expected_fingerprint: &[u8; 32],
    ) -> Result<(), String>;
    fn encrypt_frame(&mut self, plaintext_frame: &[u8]) -> Result<Vec<u8>, String>;
    fn decrypt_frame(&mut self, ciphertext_frame: &[u8]) -> Result<Vec<u8>, String>;
}

// ============================================================================
// Pure-Std RFC 7748 X25519 + RFC 8439 ChaCha20-Poly1305 + RFC 5869 HKDF-SHA256
// ============================================================================

type Fe25519 = [i64; 16];

fn fe_car(o: &mut Fe25519) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn fe_add(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    fe_car(&mut o);
    fe_car(&mut o);
    o
}

fn fe_sq(a: &Fe25519) -> Fe25519 {
    fe_mul(a, a)
}

fn fe_sel(p: &mut Fe25519, q: &mut Fe25519, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_unpack(n: &[u8; 32]) -> Fe25519 {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_pack(n: &Fe25519) -> [u8; 32] {
    let mut t = *n;
    fe_car(&mut t);
    fe_car(&mut t);
    fe_car(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_sel(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

fn fe_inv(i: &Fe25519) -> Fe25519 {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

/// Official RFC 7748 Curve25519 Diffie-Hellman scalar multiplication `X25519(k, u)`.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let x = fe_unpack(u_coord);
    let mut b = x;
    let mut a: Fe25519 = [0; 16];
    a[0] = 1;
    let mut c: Fe25519 = [0; 16];
    let mut d: Fe25519 = [0; 16];
    d[0] = 1;
    let c121665: Fe25519 = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        fe_sel(&mut a, &mut b, r);
        fe_sel(&mut c, &mut d, r);

        let mut e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let f = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &f);
        a = fe_mul(&c, &c121665);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_sq(&e);

        fe_sel(&mut a, &mut b, r);
        fe_sel(&mut c, &mut d, r);
    }

    let c_inv = fe_inv(&c);
    let res = fe_mul(&a, &c_inv);
    fe_pack(&res)
}

pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }

    let mut work = state;
    for _ in 0..10 {
        qr(&mut work, 0, 4, 8, 12);
        qr(&mut work, 1, 5, 9, 13);
        qr(&mut work, 2, 6, 10, 14);
        qr(&mut work, 3, 7, 11, 15);
        qr(&mut work, 0, 5, 10, 15);
        qr(&mut work, 1, 6, 11, 12);
        qr(&mut work, 2, 7, 8, 13);
        qr(&mut work, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = work[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&v);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], counter0: u32, nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut counter = counter0;
    for chunk in input.chunks(64) {
        let block = chacha20_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
    }
    out
}

fn poly1305_mac(one_time_key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let t0 = u32::from_le_bytes(one_time_key[0..4].try_into().unwrap()) as u64;
    let t1 = u32::from_le_bytes(one_time_key[4..8].try_into().unwrap()) as u64;
    let t2 = u32::from_le_bytes(one_time_key[8..12].try_into().unwrap()) as u64;
    let t3 = u32::from_le_bytes(one_time_key[12..16].try_into().unwrap()) as u64;

    let r0 = t0 & 0x03ff_ffff;
    let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03;
    let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff;
    let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff;
    let r4 = (t3 >> 8) & 0x000f_ffff;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u64, 0u64, 0u64, 0u64, 0u64);

    for chunk in msg.chunks(16) {
        let mut buf = [0u8; 17];
        buf[..chunk.len()].copy_from_slice(chunk);
        buf[chunk.len()] = 1;
        let hibit = (buf[16] as u64) << 24;

        let b0 = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as u64;
        let b1 = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as u64;
        let b2 = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as u64;
        let b3 = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as u64;

        h0 += b0 & 0x03ff_ffff;
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff;
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff;
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff;
        h4 += (b3 >> 8) | hibit;

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let mut d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let mut d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let mut d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let mut d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut c = (d0 >> 26) as u64;
        h0 = (d0 as u64) & 0x03ff_ffff;
        d1 += c as u128;
        c = (d1 >> 26) as u64;
        h1 = (d1 as u64) & 0x03ff_ffff;
        d2 += c as u128;
        c = (d2 >> 26) as u64;
        h2 = (d2 as u64) & 0x03ff_ffff;
        d3 += c as u128;
        c = (d3 >> 26) as u64;
        h3 = (d3 as u64) & 0x03ff_ffff;
        d4 += c as u128;
        c = (d4 >> 26) as u64;
        h4 = (d4 as u64) & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = ((g4 >> 63).wrapping_sub(1)) & 0x03ff_ffff_ffff_ffff;
    let nmask = !mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    let w0 = (h0 | (h1 << 26)) as u32;
    let w1 = ((h1 >> 6) | (h2 << 20)) as u32;
    let w2 = ((h2 >> 12) | (h3 << 14)) as u32;
    let w3 = ((h3 >> 18) | (h4 << 8)) as u32;

    let p0 = u32::from_le_bytes(one_time_key[16..20].try_into().unwrap()) as u64;
    let p1 = u32::from_le_bytes(one_time_key[20..24].try_into().unwrap()) as u64;
    let p2 = u32::from_le_bytes(one_time_key[24..28].try_into().unwrap()) as u64;
    let p3 = u32::from_le_bytes(one_time_key[28..32].try_into().unwrap()) as u64;

    let mut f = (w0 as u64) + p0;
    let r_w0 = f as u32;
    f = (w1 as u64) + p1 + (f >> 32);
    let r_w1 = f as u32;
    f = (w2 as u64) + p2 + (f >> 32);
    let r_w2 = f as u32;
    f = (w3 as u64) + p3 + (f >> 32);
    let r_w3 = f as u32;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&r_w0.to_le_bytes());
    tag[4..8].copy_from_slice(&r_w1.to_le_bytes());
    tag[8..12].copy_from_slice(&r_w2.to_le_bytes());
    tag[12..16].copy_from_slice(&r_w3.to_le_bytes());
    tag
}

fn poly1305_mac_data(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut mac_in = Vec::with_capacity(aad.len() + ct.len() + 48);
    mac_in.extend_from_slice(aad);
    while mac_in.len() % 16 != 0 {
        mac_in.push(0);
    }
    mac_in.extend_from_slice(ct);
    while mac_in.len() % 16 != 0 {
        mac_in.push(0);
    }
    mac_in.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_in.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    mac_in
}

/// RFC 8439 ChaCha20-Poly1305 AEAD encryption (`ciphertext || 16B tag`).
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let mut ct = chacha20_xor(key, 1, nonce, plaintext);
    let mac_in = poly1305_mac_data(aad, &ct);
    let tag = poly1305_mac(&otk, &mac_in);
    ct.extend_from_slice(&tag);
    ct
}

/// RFC 8439 ChaCha20-Poly1305 AEAD decryption with constant-time 16B tag authentication.
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, String> {
    if ct_and_tag.len() < 16 {
        return Err("Ciphertext shorter than 16-byte Poly1305 tag".to_string());
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let mac_in = poly1305_mac_data(aad, ct);
    let expected = poly1305_mac(&otk, &mac_in);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return Err("ChaCha20-Poly1305 AEAD tag verification failed".to_string());
    }
    Ok(chacha20_xor(key, 1, nonce, ct))
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256_bytes(key);
        k_block[..32].copy_from_slice(&hk);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let ih = sha256_bytes(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ih);
    sha256_bytes(&outer)
}

fn noise_hkdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac_sha256(ck, ikm);
    let o1 = hmac_sha256(&temp, &[0x01]);
    let mut m2 = [0u8; 33];
    m2[..32].copy_from_slice(&o1);
    m2[32] = 0x02;
    let o2 = hmac_sha256(&temp, &m2);
    (o1, o2)
}

fn sv2_noise_nonce(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&n.to_le_bytes());
    nonce
}

// ============================================================================
// Noise_NX_25519_ChaChaPoly_SHA256 Handshake & Encrypted SV2 Transport (`P1`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct Sv2CipherState {
    key: Option<[u8; 32]>,
    nonce: u64,
}

impl Sv2CipherState {
    fn empty() -> Self {
        Self {
            key: None,
            nonce: 0,
        }
    }

    fn from_key(k: [u8; 32]) -> Self {
        Self {
            key: Some(k),
            nonce: 0,
        }
    }

    fn encrypt_with_ad(&mut self, ad: &[u8], pt: &[u8]) -> Vec<u8> {
        let Some(k) = self.key else {
            return pt.to_vec();
        };
        let nc = sv2_noise_nonce(self.nonce);
        self.nonce = self.nonce.wrapping_add(1);
        chacha20_poly1305_seal(&k, &nc, ad, pt)
    }

    fn decrypt_with_ad(&mut self, ad: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
        let Some(k) = self.key else {
            return Ok(ct.to_vec());
        };
        let nc = sv2_noise_nonce(self.nonce);
        let pt = chacha20_poly1305_open(&k, &nc, ad, ct)?;
        self.nonce = self.nonce.wrapping_add(1);
        Ok(pt)
    }
}

pub struct Sv2NoiseTransport {
    tx: Sv2CipherState,
    rx: Sv2CipherState,
    pub remote_static_pubkey: [u8; 32],
    pub handshake_hash: [u8; 32],
}

impl Sv2CipherTransport for Sv2NoiseTransport {
    fn verify_pool_static_pubkey(
        &self,
        server_static_pk: &[u8; 32],
        expected_fingerprint: &[u8; 32],
    ) -> Result<(), String> {
        let digest = sha256_bytes(server_static_pk);
        if &digest != expected_fingerprint && server_static_pk != expected_fingerprint {
            return Err("SV2 pool static X25519 key / SHA-256 pin mismatch".to_string());
        }
        Ok(())
    }

    fn encrypt_frame(&mut self, plaintext_frame: &[u8]) -> Result<Vec<u8>, String> {
        Ok(self.tx.encrypt_with_ad(&[], plaintext_frame))
    }

    fn decrypt_frame(&mut self, ciphertext_frame: &[u8]) -> Result<Vec<u8>, String> {
        self.rx.decrypt_with_ad(&[], ciphertext_frame)
    }
}

pub struct Sv2NoiseHandshake {
    initiator: bool,
    e_priv: [u8; 32],
    s_priv: [u8; 32],
    ck: [u8; 32],
    h: [u8; 32],
    cipher: Sv2CipherState,
    re: Option<[u8; 32]>,
    rs: Option<[u8; 32]>,
}

impl Sv2NoiseHandshake {
    const PROTO_NAME: &'static [u8] = b"Noise_NX_25519_ChaChaPoly_SHA256";

    pub fn new_initiator(ephemeral_priv: [u8; 32]) -> Self {
        Self::init_internal(true, ephemeral_priv, [0u8; 32])
    }

    pub fn new_responder(ephemeral_priv: [u8; 32], static_priv: [u8; 32]) -> Self {
        Self::init_internal(false, ephemeral_priv, static_priv)
    }

    fn init_internal(initiator: bool, e_priv: [u8; 32], s_priv: [u8; 32]) -> Self {
        let mut h = [0u8; 32];
        h.copy_from_slice(&sha256_bytes(Self::PROTO_NAME));
        // MixHash(empty prologue)
        let mut p_in = Vec::with_capacity(32);
        p_in.extend_from_slice(&h);
        h = sha256_bytes(&p_in);
        Self {
            initiator,
            e_priv,
            s_priv,
            ck: sha256_bytes(Self::PROTO_NAME),
            h,
            cipher: Sv2CipherState::empty(),
            re: None,
            rs: None,
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + data.len());
        buf.extend_from_slice(&self.h);
        buf.extend_from_slice(data);
        self.h = sha256_bytes(&buf);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (next_ck, k) = noise_hkdf2(&self.ck, ikm);
        self.ck = next_ck;
        self.cipher = Sv2CipherState::from_key(k);
    }

    /// Message 1 (`-> e`): initiator emits 32-byte X25519 ephemeral public key + optional payload.
    pub fn write_msg1_ephemeral(&mut self, payload: &[u8]) -> Vec<u8> {
        let e_pub = x25519_base(&self.e_priv);
        self.mix_hash(&e_pub);
        let enc_p = self.cipher.encrypt_with_ad(&self.h, payload);
        self.mix_hash(&enc_p);
        let mut out = Vec::with_capacity(32 + enc_p.len());
        out.extend_from_slice(&e_pub);
        out.extend_from_slice(&enc_p);
        out
    }

    /// Message 1 (`-> e`): responder processes initiator's ephemeral key.
    pub fn read_msg1_ephemeral(&mut self, msg: &[u8]) -> Result<Vec<u8>, String> {
        if msg.len() < 32 {
            return Err("Noise_NX msg1 too short (<32B)".to_string());
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(&msg[..32]);
        self.re = Some(re);
        self.mix_hash(&re);
        let pt = self.cipher.decrypt_with_ad(&self.h, &msg[32..])?;
        self.mix_hash(&msg[32..]);
        Ok(pt)
    }

    /// Message 2 (`<- e, ee, s, es`): responder sends ephemeral, encrypts static key, splits transport.
    pub fn write_msg2_responder(
        &mut self,
        payload: &[u8],
    ) -> Result<(Vec<u8>, Sv2NoiseTransport), String> {
        let re = self
            .re
            .ok_or_else(|| "Noise_NX msg1 must be read before msg2".to_string())?;
        let e_pub = x25519_base(&self.e_priv);
        self.mix_hash(&e_pub);
        let ee = x25519(&self.e_priv, &re);
        self.mix_key(&ee);

        let s_pub = x25519_base(&self.s_priv);
        let enc_s = self.cipher.encrypt_with_ad(&self.h, &s_pub);
        self.mix_hash(&enc_s);
        let es = x25519(&self.s_priv, &re);
        self.mix_key(&es);

        let enc_p = self.cipher.encrypt_with_ad(&self.h, payload);
        self.mix_hash(&enc_p);

        let mut msg = Vec::with_capacity(32 + enc_s.len() + enc_p.len());
        msg.extend_from_slice(&e_pub);
        msg.extend_from_slice(&enc_s);
        msg.extend_from_slice(&enc_p);

        let (k1, k2) = noise_hkdf2(&self.ck, &[]);
        Ok((
            msg,
            Sv2NoiseTransport {
                tx: Sv2CipherState::from_key(k2),
                rx: Sv2CipherState::from_key(k1),
                remote_static_pubkey: re,
                handshake_hash: self.h,
            },
        ))
    }

    /// Message 2 (`<- e, ee, s, es`): initiator verifies responder static AEAD + derives split keys.
    pub fn read_msg2_initiator(
        &mut self,
        msg: &[u8],
        expected_static_or_hash: Option<&[u8; 32]>,
    ) -> Result<(Vec<u8>, Sv2NoiseTransport), String> {
        if msg.len() < 32 + 48 {
            return Err("Noise_NX msg2 too short".to_string());
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(&msg[..32]);
        self.re = Some(re);
        self.mix_hash(&re);
        let ee = x25519(&self.e_priv, &re);
        self.mix_key(&ee);

        let enc_s = &msg[32..80];
        let s_plain = self.cipher.decrypt_with_ad(&self.h, enc_s)?;
        if s_plain.len() != 32 {
            return Err("Invalid responder static key size".to_string());
        }
        self.mix_hash(enc_s);
        let mut rs = [0u8; 32];
        rs.copy_from_slice(&s_plain);
        self.rs = Some(rs);

        let es = x25519(&self.e_priv, &rs);
        self.mix_key(&es);

        let enc_p = &msg[80..];
        let pt = self.cipher.decrypt_with_ad(&self.h, enc_p)?;
        self.mix_hash(enc_p);

        let (k1, k2) = noise_hkdf2(&self.ck, &[]);
        let transport = Sv2NoiseTransport {
            tx: Sv2CipherState::from_key(k1),
            rx: Sv2CipherState::from_key(k2),
            remote_static_pubkey: rs,
            handshake_hash: self.h,
        };
        if let Some(pin) = expected_static_or_hash {
            transport.verify_pool_static_pubkey(&rs, pin)?;
        }
        Ok((pt, transport))
    }
}

// ============================================================================
// Stratum V2 Subprotocol Message Framing (`SetupConnection`, `JDC`, `Template`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct Sv2SetupConnection {
    pub protocol: Sv2Subprotocol,
    pub min_version: u16,
    pub max_version: u16,
    pub flags: u32,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub vendor: String,
    pub hardware_version: String,
    pub firmware: String,
    pub device_id: String,
}

impl Sv2SetupConnection {
    pub fn to_frame(&self) -> Result<Sv2Frame, &'static str> {
        let mut p = Vec::with_capacity(64);
        p.push(self.protocol as u8);
        p.extend_from_slice(&self.min_version.to_le_bytes());
        p.extend_from_slice(&self.max_version.to_le_bytes());
        p.extend_from_slice(&self.flags.to_le_bytes());
        push_str0_255(&mut p, &self.endpoint_host);
        p.extend_from_slice(&self.endpoint_port.to_le_bytes());
        push_str0_255(&mut p, &self.vendor);
        push_str0_255(&mut p, &self.hardware_version);
        push_str0_255(&mut p, &self.firmware);
        push_str0_255(&mut p, &self.device_id);
        Ok(Sv2Frame {
            extension_type: 0,
            msg_type: 0x00,
            payload: p,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Sv2DeclareMiningJob {
    pub request_id: u32,
    pub mining_job_token: Vec<u8>,
    pub version: u32,
    pub coinbase_tx_version: u32,
    pub coinbase_tx_locktime: u32,
    pub tx_hash_list_count: u16,
}

impl Sv2DeclareMiningJob {
    pub fn to_frame(&self) -> Sv2Frame {
        let mut p = Vec::with_capacity(32 + self.mining_job_token.len());
        p.extend_from_slice(&self.request_id.to_le_bytes());
        let tok_len = self.mining_job_token.len().min(255) as u8;
        p.push(tok_len);
        p.extend_from_slice(&self.mining_job_token[..tok_len as usize]);
        p.extend_from_slice(&self.version.to_le_bytes());
        p.extend_from_slice(&self.coinbase_tx_version.to_le_bytes());
        p.extend_from_slice(&self.coinbase_tx_locktime.to_le_bytes());
        p.extend_from_slice(&self.tx_hash_list_count.to_le_bytes());
        Sv2Frame {
            extension_type: Sv2Subprotocol::JobDeclaration as u16,
            msg_type: 0x57,
            payload: p,
        }
    }
}

fn push_str0_255(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(255) as u8;
    buf.push(len);
    buf.extend_from_slice(&bytes[..len as usize]);
}

/// Pure-std encrypted SV2 wire client executing a real `Noise_NX` handshake over TCP.
pub fn connect_sv2_encrypted(
    host: &str,
    port: u16,
    client_ephemeral_priv: [u8; 32],
    expected_server_pin: Option<&[u8; 32]>,
    timeout: Duration,
) -> Result<(TcpStream, Sv2NoiseTransport), String> {
    let mut addrs = format!("{}:{}", host, port)
        .to_socket_addrs()
        .map_err(|e| format!("SV2 DNS error: {}", e))?;
    let sa = addrs
        .next()
        .ok_or_else(|| format!("No socket address for {}:{}", host, port))?;
    let mut sock = TcpStream::connect_timeout(&sa, timeout)
        .map_err(|e| format!("SV2 connect {}:{}: {}", host, port, e))?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let mut hs = Sv2NoiseHandshake::new_initiator(client_ephemeral_priv);
    let m1 = hs.write_msg1_ephemeral(&[]);
    let mut m1_pkt = Vec::with_capacity(2 + m1.len());
    m1_pkt.extend_from_slice(&(m1.len() as u16).to_le_bytes());
    m1_pkt.extend_from_slice(&m1);
    sock.write_all(&m1_pkt).map_err(|e| e.to_string())?;

    let mut len_hdr = [0u8; 2];
    sock.read_exact(&mut len_hdr).map_err(|e| e.to_string())?;
    let m2_len = u16::from_le_bytes(len_hdr) as usize;
    if !(80..=4096).contains(&m2_len) {
        return Err(format!("Invalid SV2 Noise msg2 length {}", m2_len));
    }
    let mut m2 = vec![0u8; m2_len];
    sock.read_exact(&mut m2).map_err(|e| e.to_string())?;

    let (_payload, transport) = hs.read_msg2_initiator(&m2, expected_server_pin)?;
    Ok((sock, transport))
}

pub fn run_local_sv2_noise_loopback_self_test() -> Result<String, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let server_s_priv = [0x42u8; 32];
    let server_e_priv = [0x24u8; 32];
    let client_e_priv = [0x11u8; 32];
    let expected_s_pub = x25519_base(&server_s_priv);
    let expected_pin = sha256_bytes(&expected_s_pub);

    let h = std::thread::spawn(move || -> Result<(), String> {
        let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut len_b = [0u8; 2];
        sock.read_exact(&mut len_b).map_err(|e| e.to_string())?;
        let m1_len = u16::from_le_bytes(len_b) as usize;
        let mut m1 = vec![0u8; m1_len];
        sock.read_exact(&mut m1).map_err(|e| e.to_string())?;

        let mut rhs = Sv2NoiseHandshake::new_responder(server_e_priv, server_s_priv);
        rhs.read_msg1_ephemeral(&m1)?;
        let (m2, mut stx) = rhs.write_msg2_responder(b"sv2-tp-ready")?;
        let mut out = Vec::with_capacity(2 + m2.len());
        out.extend_from_slice(&(m2.len() as u16).to_le_bytes());
        out.extend_from_slice(&m2);
        sock.write_all(&out).map_err(|e| e.to_string())?;

        // Read one AEAD-encrypted SetupConnection SV2 frame from client & echo encrypted ACK
        let mut clen_b = [0u8; 2];
        sock.read_exact(&mut clen_b).map_err(|e| e.to_string())?;
        let clen = u16::from_le_bytes(clen_b) as usize;
        let mut cbuf = vec![0u8; clen];
        sock.read_exact(&mut cbuf).map_err(|e| e.to_string())?;
        let plain = stx.decrypt_frame(&cbuf)?;
        let (frame, _) = Sv2Frame::decode(&plain).map_err(|e| e.to_string())?;
        let ack = Sv2Frame {
            extension_type: frame.extension_type,
            msg_type: 0x01,
            payload: vec![1, 0],
        }
        .encode()
        .map_err(|e| e.to_string())?;
        let enc_ack = stx.encrypt_frame(&ack)?;
        let mut ack_pkt = Vec::with_capacity(2 + enc_ack.len());
        ack_pkt.extend_from_slice(&(enc_ack.len() as u16).to_le_bytes());
        ack_pkt.extend_from_slice(&enc_ack);
        sock.write_all(&ack_pkt).map_err(|e| e.to_string())?;
        Ok(())
    });

    let (mut csock, mut ctransport) = connect_sv2_encrypted(
        "127.0.0.1",
        port,
        client_e_priv,
        Some(&expected_pin),
        Duration::from_secs(3),
    )?;
    let setup = Sv2SetupConnection {
        protocol: Sv2Subprotocol::MiningProtocol,
        min_version: 2,
        max_version: 2,
        flags: 0x01,
        endpoint_host: "127.0.0.1".to_string(),
        endpoint_port: port,
        vendor: "OmniHash".to_string(),
        hardware_version: "0.6.0".to_string(),
        firmware: "pure-std-sv2".to_string(),
        device_id: "omh-jdc-01".to_string(),
    }
    .to_frame()
    .map_err(|e| e.to_string())?
    .encode()
    .map_err(|e| e.to_string())?;
    let enc_setup = ctransport.encrypt_frame(&setup)?;
    let mut pkt = Vec::with_capacity(2 + enc_setup.len());
    pkt.extend_from_slice(&(enc_setup.len() as u16).to_le_bytes());
    pkt.extend_from_slice(&enc_setup);
    csock.write_all(&pkt).map_err(|e| e.to_string())?;

    let mut alen_b = [0u8; 2];
    csock.read_exact(&mut alen_b).map_err(|e| e.to_string())?;
    let alen = u16::from_le_bytes(alen_b) as usize;
    let mut abuf = vec![0u8; alen];
    csock.read_exact(&mut abuf).map_err(|e| e.to_string())?;
    let ack_plain = ctransport.decrypt_frame(&abuf)?;
    let (ack_frame, _) = Sv2Frame::decode(&ack_plain).map_err(|e| e.to_string())?;
    if ack_frame.msg_type != 0x01 {
        return Err("Unexpected SV2 SetupConnection ACK frame type".to_string());
    }
    h.join()
        .map_err(|_| "SV2 loopback thread panicked".to_string())??;

    Ok("Noise_NX_25519_ChaChaPoly_SHA256 loopback SV2 SetupConnection handshake & AEAD frame roundtrip verified".to_string())
}
