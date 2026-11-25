use std::process::Command;

#[test]
fn integration_cli_hardware_and_verify() {
    let bin = env!("CARGO_BIN_EXE_omnihash-engine");
    let hw_out = Command::new(bin)
        .arg("hardware")
        .output()
        .expect("Failed executing omnihash-engine hardware");
    assert!(hw_out.status.success(), "hardware command failed");
    let stdout = String::from_utf8_lossy(&hw_out.stdout);
    assert!(
        stdout.contains("System RAM"),
        "Expected system RAM introspection"
    );
    assert!(stdout.contains("Processor"), "Expected CPU detection");

    let ver_out = Command::new(bin)
        .arg("verify")
        .output()
        .expect("Failed executing omnihash-engine verify");
    assert!(ver_out.status.success(), "verify command failed");
    let ver_str = String::from_utf8_lossy(&ver_out.stdout);
    assert!(ver_str.contains("ALL CRYPTOGRAPHIC & DIFFERENTIAL CONSENSUS TESTS PASSED"));
}

#[test]
fn integration_cli_stratum_dry_run_simulator() {
    let bin = env!("CARGO_BIN_EXE_omnihash-engine");
    let out = Command::new(bin)
        .args(["stratum", "--dry-run", "--diff", "0.001"])
        .output()
        .expect("Failed executing stratum dry-run");
    assert!(out.status.success(), "stratum --dry-run failed");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("[POOL ACCEPTED]"));
    assert!(s.contains("[POOL REJECTED]"));
}

#[test]
fn integration_cli_live_blocks_without_credentials() {
    let bin = env!("CARGO_BIN_EXE_omnihash-engine");
    let out = Command::new(bin)
        .args(["stratum", "--live"])
        .env_remove("OMNIHASH_POOL_HOST")
        .env_remove("OMNIHASH_POOL_USER")
        .output()
        .expect("Failed executing stratum --live");
    assert!(
        !out.status.success(),
        "stratum --live must fail without explicit credentials"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("BLOCKED"));
}

#[test]
fn integration_cli_wallet_management_and_validation() {
    let bin = env!("CARGO_BIN_EXE_omnihash-engine");
    let tmp_cfg = std::env::temp_dir().join("omnihash_integ_wallets.toml");
    let tmp_ledger = std::env::temp_dir().join("omnihash_integ_payouts.toml");
    let _ = std::fs::remove_file(&tmp_cfg);
    let _ = std::fs::remove_file(&tmp_ledger);

    // 1. Validate canonical Bech32 BTC address
    let val_ok = Command::new(bin)
        .args([
            "wallet",
            "validate",
            "--network",
            "btc",
            "--env",
            "mainnet",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        ])
        .output()
        .expect("Failed running wallet validate");
    assert!(val_ok.status.success());

    // 2. Reject wrong-network address cleanly
    let val_bad = Command::new(bin)
        .args([
            "wallet",
            "validate",
            "--network",
            "btc",
            "--env",
            "mainnet",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        ])
        .output()
        .expect("Failed running wrong-network wallet validate");
    assert!(!val_bad.status.success());
    let err_str = String::from_utf8_lossy(&val_bad.stderr);
    assert!(err_str.contains("INCOMPATIBLE"));

    // 3. Refuse ETC mining wallet without verified Etchash implementation + VRAM
    let etc_block = Command::new(bin)
        .args([
            "wallet",
            "add",
            "--network",
            "etc",
            "--address",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "--config",
            &tmp_cfg.to_string_lossy(),
        ])
        .output()
        .expect("Failed running ETC add");
    assert!(!etc_block.status.success());
    assert!(String::from_utf8_lossy(&etc_block.stderr).contains("BLOCKED"));

    // 4. Add & list BTC testnet wallet + record simulated payout entry separately
    let add_ok = Command::new(bin)
        .args([
            "wallet",
            "add",
            "--network",
            "btc",
            "--env",
            "testnet",
            "--address",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "--pool",
            "127.0.0.1:3333",
            "--worker",
            "integ_worker",
            "--rpc-url",
            "http://127.0.0.1:18332",
            "--config",
            &tmp_cfg.to_string_lossy(),
        ])
        .output()
        .expect("Failed running wallet add");
    assert!(add_ok.status.success(), "wallet add failed");

    let list_out = Command::new(bin)
        .args(["wallet", "list", "--config", &tmp_cfg.to_string_lossy()])
        .output()
        .expect("Failed running wallet list");
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_str.contains("[btc.testnet]"));
    assert!(list_str.contains("tb1q****sx.integ_worker"));

    // 5. Run wallet test self-check suite
    let wtest = Command::new(bin)
        .args(["wallet", "test"])
        .output()
        .expect("Failed running wallet test");
    assert!(wtest.status.success(), "wallet test failed");

    // 6. Payout ledger simulated entry cleanly tagged SIMULATED_LOCAL
    let sim_pay = Command::new(bin)
        .args([
            "wallet",
            "payout-history",
            "--network",
            "btc",
            "--env",
            "testnet",
            "--record-sim",
            "--amount",
            "0.00050000",
            "--ledger",
            &tmp_ledger.to_string_lossy(),
        ])
        .output()
        .expect("Failed running payout-history --record-sim");
    assert!(sim_pay.status.success());
    let pay_str = String::from_utf8_lossy(&sim_pay.stdout);
    assert!(pay_str.contains("SIMULATED_LOCAL"));

    let _ = std::fs::remove_file(&tmp_cfg);
    let _ = std::fs::remove_file(&tmp_ledger);
}
