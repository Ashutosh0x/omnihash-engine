# Monero Pool Share Accounting & Wallet Reconciliation (`v0.4.1`)

## 1. Accounting Integrity Principles

OmniHash-Engine enforces a **strict cryptographic boundary** between local mining work estimates and actual confirmed on-chain Monero (`XMR`) receipts:

1. **Pool Share Estimates (`ESTIMATED_POOL_WORK`):**
   - Computed solely as `accepted_share_diff / network_diff * 0.60 XMR`.
   - Subject to pool fee, PPLNS window luck, orphan blocks, and pool minimum withdrawal thresholds.
   - **Never** promoted to confirmed balance locally.
2. **Local Simulator Sessions (`SIMULATED_LOCAL`):**
   - Stored in `simulated_xmr_estimate` separately from `estimated_pool_xmr` so `--local-test` simulator runs never inflate real pool expectations.
3. **Confirmed Wallet State (`CONFIRMED_WALLET_RPC`):**
   - Fetched directly from read-only `monero-wallet-rpc` (`get_balance`, `get_transfers`) in atomic `piconero` (`1 XMR = 10^12 piconero`), formatting `balance` vs `unlocked_balance`, `blocks_to_unlock`, incoming confirmed height/confirmations, and mempool (`pool`) incoming transactions accurately.

---

## 2. Ledger File Format (`omnihash_xmr_accounting.toml`)

```toml
live_sessions = 0
sim_sessions = 0
total_hashes = 0
last_avg_hs = 0.0000
accepted_shares = 0
rejected_shares = 0
estimated_pool_xmr = 0.000000000000
simulated_xmr_estimate = 0.000000000000
last_pool = ""
updated_unix = 0
```

Tracked files (`omnihash_xmr_wallet.toml`, `omnihash_xmr_accounting.toml`, `omnihash_xmr_runtime.state`) are excluded in `.gitignore` so local operator pool configurations never leak into git commits.

---

## 3. Reconciliation Views

- `omnihash-engine randomx earnings` / `wallet monero rewards`: Prints Section `[A]` (`estimated_pool_xmr`, total hashes, last measured hashrate, accepted/rejected shares) strictly separated from Section `[B]` (`Confirmed Balance`, `Unlocked Spendable` from `monero-wallet-rpc`).
- `omnihash-engine randomx payout-history` / `wallet monero transactions`: Queries `get_transfers` (`in`, `pool`, `pending`) showing TXID, exact `XMR` amount to 12 decimals, block height, confirmations, timestamp, and `CONFIRMED_RPC` vs `MEMPOOL_UNCONFIRMED`.
- `omnihash-engine monero dashboard`: Unifies hardware capabilities, active worker state, watch-only RPC summary, and accounting reconciliation in one view.
