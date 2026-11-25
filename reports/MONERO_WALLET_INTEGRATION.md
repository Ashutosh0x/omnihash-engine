# Monero Watch-Only Wallet & RPC Integration (`v0.4.1`)

## 1. Non-Custodial Architecture

OmniHash-Engine (`src/monero_wallet.rs`, wired through `src/wallet.rs` and `src/main.rs`) implements **strictly non-custodial, watch-only Monero (`XMR`) wallet integration**. The mining engine only ever receives a **public Monero receiving address** (validated via Monero Base58 block decoding and Keccak-256 4-byte checksum verification across `mainnet`, `testnet`, `stagenet`, and `regtest`).

Optional balance and payout visibility is delegated to an external `monero-wallet-rpc` (and/or `monerod`) running in **read-only RPC mode**:

```
┌──────────────────────────────────────────────────────────────────────┐
│                   Monero RandomX CPU Mining Engine                   │
│   Sees ONLY: Public Address (`4...`/`8...`) + Pool Job + `seed_hash` │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ (no shared key state)
┌───────────────────────────────▼──────────────────────────────────────┐
│            Non-Custodial Accounting & Dashboard (`src/monero_wallet.rs`)
│  • omnihash_xmr_wallet.toml     (Public address, RPC URL, env-var name)
│  • omnihash_xmr_accounting.toml (Hashes, accepted shares, EST XMR)   │
│  • Local Estimates  !=  Confirmed Wallet RPC Balance (`piconero`)    │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ JSON-RPC 2.0 (RFC 2617 Digest / Basic Auth)
┌───────────────────────────────▼──────────────────────────────────────┐
│        External `monero-wallet-rpc` / `monerod` (Loopback Only)      │
│  Allowlist ONLY: `get_version`, `get_address`, `get_balance`,        │
│                  `get_transfers`, `get_height`, `get_info`           │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 2. Implemented Capabilities

1. **Address Validation (`src/wallet.rs`):**
   - Full Monero 8-byte block Base58 decoder (`monero_base58_decode`) + Keccak-256 (`0x01` domain separator) verification.
   - Network/type discrimination: Standard (`18 -> 4...`), Subaddress (`42 -> 8...`), Integrated (`19 -> 4...`), plus Testnet (`53`/`63`/`54`) and Stagenet (`24`/`36`/`25`).
2. **JSON-RPC 2.0 Client with RFC 2617 HTTP Digest Authentication (`src/monero_wallet.rs`):**
   - Official `monero-wallet-rpc --rpc-login user:pass` enforces HTTP Digest Authentication (`MD5`, `qop="auth"`). Implemented RFC 1321 MD5 (`md5_digest_hex`) in pure `std` Rust (maintaining zero external Cargo dependencies) alongside HTTP Basic fallback and unauthenticated local testing.
   - Exact 12-decimal fixed-point `piconero -> XMR` formatter (`format_piconero_xmr`, `1 XMR = 10^12 piconero`), preventing IEEE-754 float drift on atomic balances.
3. **CLI Command Surface (`src/main.rs`, `src/wallet.rs`, `src/randomx/mod.rs`):**
   - `wallet monero connect [--env ...] [--address <PUBLIC_XMR_ADDR>] [--wallet-rpc URL] [--daemon-rpc URL] [--rpc-user U] [--rpc-pass-env VAR] [--pool H:P] [--worker NAME] [--config PATH]`
   - `wallet monero status | address | balance | transactions | rewards | disconnect`
   - `randomx wallet | randomx pool --wallet-config PATH | randomx earnings | randomx payout-history`
   - `monero dashboard`
4. **Offline Safe Operation:**
   - When `monero-wallet-rpc` is unavailable or unconfigured, `wallet monero connect` saves the validated public address cleanly and `status` / `earnings` / `transactions` degrade gracefully with clear `[WALLET RPC UNAVAILABLE]` notices.
