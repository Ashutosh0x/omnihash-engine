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
