# Monero Wallet Security & Threat-Model Audit (`v0.4.1`)

## 1. Zero-Key-Material Guarantee

The core security invariant is that **private spend keys, private view keys, 25-word Monero mnemonic seeds, wallet files, and raw passwords never reside in memory, config files, logs, or CLI acceptance paths inside OmniHash-Engine**.

---

## 2. All 11 Threat-Model Mitigations & Verification Matrix

| # | Threat / Requirement | Enforced Code Control | Automated Proof |
| :--- | :--- | :--- | :--- |
| **1** | Private spend key supplied via CLI or config | `reject_monero_secret_text` + `--spend-key` immediate `exit(2)` + config key denylist (`spend_key`, `secret_spend_key`) | `test_monero_wallet_security_isolation_all_proofs` + `integration_cli_randomx_and_monero_security` (`[SECURITY BLOCK]`) |
| **2** | Private view key supplied via CLI or config | `reject_monero_secret_text` + `--view-key` immediate `exit(2)` + config key denylist (`view_key`, `secret_view_key`) | `test_monero_wallet_security_isolation_all_proofs` |
| **3** | 25-word / 12+ word mnemonic seed supplied via CLI or TOML | `reject_monero_secret_text` counts whitespace tokens (`>= 12`) + `--mnemonic`/`--seed` hard rejection | `test_monero_wallet_security_isolation_all_proofs` + `test_monero_stratum_protocol_and_security_filters` + CLI test |
| **4** | Outbound funds movement via RPC (`transfer`, `transfer_split`, `sweep_all`, `sweep_single`) | Allowlist-only firewall (`is_monero_readonly_method`) aborts BEFORE DNS/socket creation with `SECURITY BLOCK` | `test_monero_wallet_security_isolation_all_proofs` (`13` forbidden methods tested) |
| **5** | Signing / broadcasting via RPC (`sign_transfer`, `submit_transfer`) | Excluded from `ALLOWED_MONERO_READONLY_RPC_METHODS`; blocked before network I/O | `test_monero_wallet_security_isolation_all_proofs` |
| **6** | Secret extraction via RPC (`query_key`, `spend_key`, `view_key`, `mnemonic`, `export_key_images`) | Blocked BOTH by method allowlist AND parameter-level substring inspection (`"key_type"`, `"spend_key"`, `"view_key"`, `"mnemonic"`) | `test_monero_wallet_security_isolation_all_proofs` |
| **7** | Wallet lifecycle mutation (`create_wallet`, `restore_deterministic_wallet`, `open_wallet`) | Excluded from read-only allowlist | `test_monero_wallet_security_isolation_all_proofs` |
| **8** | Unencrypted remote HTTP RPC interception | `parse_loopback_or_https_url` blocks `http://` unless host is `127.0.0.1`, `localhost`, or `::1` | `test_monero_wallet_security_isolation_all_proofs` |
| **9** | Password storage & log leakage | `--rpc-pass` flag is rejected; config persists ONLY `rpc_pass_env` env var name; `omnihash_xmr_*` excluded in `.gitignore`; Digest challenge errors exclude password text | `test_monero_digest_auth_mock_wallet_rpc_roundtrip` verifies `WRONG_SECRET_TOKEN_XYZ` is absent from returned error |
| **10** | Wrong-password HTTP 401 handling | Challenges without valid creds or invalid pass return explicit `Monero RPC auth failed` / `HTTP 401` error without mutating state | `test_monero_digest_auth_mock_wallet_rpc_roundtrip` |
| **11** | Config comment self-block bug found & fixed during testing | Initial implementation scanned TOML comment headers with secret detector; refactored `MoneroWalletConfig::load` to skip `#` comments before validating keys/values | `test_monero_wallet_security_isolation_all_proofs` (`save()` -> `load()` roundtrip) + `integration_cli_randomx_and_monero_security` |

---

## 3. Audit Conclusion

No code path in `omnihash-engine` can generate, read, unlock, sign with, or transmit a Monero private key or spend authority.
