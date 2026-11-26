#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRejectionReason {
    ExtendedPrivateKey,
    BitcoinWif,
    HexPrivateKey64,
    MnemonicPhrase(usize),
    MoneroSecretKeyField,
}

/// Scans trimmed/normalized input for private spend keys, WIFs, xprvs, 64-hex keys,
/// or 12–25-word mnemonic seed phrases before any config/API boundary accepts it.
pub fn scan_for_prohibited_secret(raw_input: &str) -> Result<(), SecretRejectionReason> {
    let trimmed = raw_input.trim();
    let lower = trimmed.to_ascii_lowercase();

    for prefix in ["xprv", "yprv", "zprv", "tprv", "uprv", "vprv"] {
        if lower.starts_with(prefix) {
            return Err(SecretRejectionReason::ExtendedPrivateKey);
        }
    }
    for key in [
        "spend_key",
        "secret_spend_key",
        "view_key",
        "secret_view_key",
        "mnemonic",
        "seed_phrase",
    ] {
        if lower.contains(key) {
            return Err(SecretRejectionReason::MoneroSecretKeyField);
        }
    }

    if (trimmed.len() == 51 || trimmed.len() == 52)
        && matches!(
            trimmed.as_bytes().first(),
            Some(b'5' | b'K' | b'L' | b'9' | b'c')
        )
        && trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(SecretRejectionReason::BitcoinWif);
    }

    let hex_body = lower.strip_prefix("0x").unwrap_or(&lower);
    if hex_body.len() == 64 && hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SecretRejectionReason::HexPrivateKey64);
    }

    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if matches!(words.len(), 12 | 15 | 18 | 21 | 24 | 25)
        && words
            .iter()
            .all(|w| w.len() >= 3 && w.bytes().all(|b| b.is_ascii_alphabetic()))
    {
        return Err(SecretRejectionReason::MnemonicPhrase(words.len()));
    }

    Ok(())
}

/// Validates a Bitcoin watch-only BIP-380 output descriptor (`wpkh`, `tr`, `wsh`, `sh`, `pkh`),
/// permanently rejecting embedded extended private keys (`xprv`/`tprv`/`yprv`/`zprv`), WIFs, or seeds.
pub fn validate_watchonly_descriptor(descriptor: &str) -> Result<String, String> {
    let trimmed = descriptor.trim();
    if trimmed.is_empty() {
        return Err("Empty descriptor".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    for secret_tok in [
        "xprv",
        "tprv",
        "yprv",
        "zprv",
        "uprv",
        "vprv",
        "spend_key",
        "mnemonic",
        "seed",
    ] {
        if lower.contains(secret_tok) {
            return Err(format!(
                "SECURITY BLOCK: Watch-only descriptor cannot contain private key material ('{}')",
                secret_tok
            ));
        }
    }
    if scan_for_prohibited_secret(trimmed).is_err() {
        return Err("SECURITY BLOCK: Prohibited secret detected in descriptor".to_string());
    }
    let body = trimmed.split('#').next().unwrap_or(trimmed).trim();
    let kind = if body.starts_with("wpkh(") && body.ends_with(')') {
        "BIP-380 Watch-Only P2WPKH"
    } else if body.starts_with("tr(") && body.ends_with(')') {
        "BIP-386 Watch-Only Taproot (P2TR)"
    } else if body.starts_with("wsh(") && body.ends_with(')') {
        "BIP-380 Watch-Only P2WSH"
    } else if (body.starts_with("sh(") || body.starts_with("pkh(")) && body.ends_with(')') {
        "BIP-380 Watch-Only Script/Legacy"
    } else {
        return Err(
            "Unsupported descriptor wrapper (expected wpkh(...), tr(...), wsh(...), sh(...), or pkh(...))"
                .to_string(),
        );
    };
    let inner_ok = body.contains("xpub")
        || body.contains("tpub")
        || body.contains("ypub")
        || body.contains("zpub")
        || body
            .split(&['(', ')', ',', '/'][..])
            .any(|seg| seg.len() >= 64 && seg.bytes().all(|b| b.is_ascii_hexdigit()));
    if !inner_ok {
        return Err("Descriptor lacks recognizable public key or xpub/tpub/zpub".to_string());
    }
    Ok(kind.to_string())
}
