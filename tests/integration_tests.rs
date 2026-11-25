use std::process::Command;
use std::sync::{Mutex, MutexGuard};

fn runall_integ_guard() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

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

#[test]
fn integration_cli_randomx_and_monero_security() {
    let bin = env!("CARGO_BIN_EXE_omnihash-engine");

    let rx_hw = Command::new(bin)
        .args(["randomx", "hardware"])
        .output()
        .expect("Failed executing randomx hardware");
    assert!(rx_hw.status.success(), "randomx hardware failed");
    let hw_s = String::from_utf8_lossy(&rx_hw.stdout);
    assert!(hw_s.contains("AES-NI="));
    assert!(hw_s.contains("Huge Pages"));

    let rx_ver = Command::new(bin)
        .args(["randomx", "verify", "--no-fast"])
        .output()
        .expect("Failed executing randomx verify");
    assert!(rx_ver.status.success(), "randomx verify failed");
    let ver_s = String::from_utf8_lossy(&rx_ver.stdout);
    assert!(ver_s.contains("ALL RANDOMX CONSENSUS REFERENCE VECTORS PASSED"));

    let rx_pool = Command::new(bin)
        .args(["randomx", "pool", "--local-test", "--threads", "2"])
        .output()
        .expect("Failed executing randomx pool --local-test");
    assert!(rx_pool.status.success(), "randomx pool --local-test failed");
    let pool_s = String::from_utf8_lossy(&rx_pool.stdout);
    assert!(pool_s.contains("[LOCAL SIMULATOR PASS]"));

    let sec_spend = Command::new(bin)
        .args([
            "wallet",
            "monero",
            "connect",
            "--spend-key",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ])
        .output()
        .expect("Failed running wallet monero connect --spend-key");
    assert!(!sec_spend.status.success());
    assert!(String::from_utf8_lossy(&sec_spend.stderr).contains("SECURITY BLOCK"));

    let sec_seed = Command::new(bin)
        .args(["wallet", "monero", "connect", "--mnemonic", "test phrase"])
        .output()
        .expect("Failed running wallet monero connect --mnemonic");
    assert!(!sec_seed.status.success());
    assert!(String::from_utf8_lossy(&sec_seed.stderr).contains("SECURITY BLOCK"));

    let dash = Command::new(bin)
        .args(["monero", "dashboard"])
        .output()
        .expect("Failed running monero dashboard");
    assert!(dash.status.success());
    assert!(String::from_utf8_lossy(&dash.stdout).contains("Monero Watch-Only Wallet Status"));

    let tmp_xmr_cfg = std::env::temp_dir().join("omnihash_integ_xmr_wallet.toml");
    let _ = std::fs::remove_file(&tmp_xmr_cfg);
    let xmr_pub = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
    let conn = Command::new(bin)
        .args([
            "wallet",
            "monero",
            "connect",
            "--env",
            "mainnet",
            "--address",
            xmr_pub,
            "--pool",
            "127.0.0.1:3333",
            "--worker",
            "integ_rx",
            "--config",
            &tmp_xmr_cfg.to_string_lossy(),
        ])
        .output()
        .expect("Failed wallet monero connect");
    assert!(conn.status.success(), "wallet monero connect failed");

    let st = Command::new(bin)
        .args([
            "wallet",
            "monero",
            "status",
            "--config",
            &tmp_xmr_cfg.to_string_lossy(),
        ])
        .output()
        .expect("Failed wallet monero status");
    assert!(st.status.success());
    let st_s = String::from_utf8_lossy(&st.stdout);
    assert!(
        st_s.contains("44AF****3A"),
        "Expected masked address after save+reload: {}",
        st_s
    );
    assert!(
        !st_s.contains("SECURITY BLOCK"),
        "Own saved config triggered block: {}",
        st_s
    );

    let disc = Command::new(bin)
        .args([
            "wallet",
            "monero",
            "disconnect",
            "--config",
            &tmp_xmr_cfg.to_string_lossy(),
        ])
        .output()
        .expect("Failed wallet monero disconnect");
    assert!(disc.status.success());
    let _ = std::fs::remove_file(&tmp_xmr_cfg);
}

#[test]
fn integration_cli_v050_help_and_run_all() {
    let _guard = runall_integ_guard();
    let bin = env!("CARGO_BIN_EXE_omnihash-engine");

    // 1. CLI usage lists v0.5.3 TUI, persistent mining, stop & platform entrypoints
    let usage = Command::new(bin)
        .output()
        .expect("Failed executing omnihash-engine with no args");
    assert!(usage.status.success());
    let u_str = String::from_utf8_lossy(&usage.stdout);
    assert!(u_str.contains("v0.5.3"), "Expected v0.5.3 banner");
    assert!(u_str.contains("tui"), "Expected tui subcommand in usage");
    assert!(
        u_str.contains("run-all"),
        "Expected run-all subcommand in usage"
    );
    assert!(u_str.contains("stop"), "Expected stop subcommand in usage");
    assert!(u_str.contains("--continuous"));
    assert!(u_str.contains("--compare-all"));
    assert!(u_str.contains("daemon"));
    assert!(u_str.contains("governor-eval"));
    assert!(u_str.contains("export-ledger"));

    // 2. Run headless `run-all` inside an isolated temp dir so exported reports do not pollute repo
    let tmp_dir = std::env::temp_dir().join("omnihash_v050_run_all_integ");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("Failed creating temp run-all dir");

    let run_all = Command::new(bin)
        .arg("run-all")
        .current_dir(&tmp_dir)
        .output()
        .expect("Failed executing omnihash-engine run-all");
    assert!(run_all.status.success(), "run-all failed");
    let s = String::from_utf8_lossy(&run_all.stdout);
    assert!(s.contains("[UNIFIED ORCHESTRATOR]"));
    assert!(s.contains("[TELEMETRY]"));
    assert!(s.contains("[ETH]") && s.contains("PoS"));
    assert!(s.contains("[PASS] BTC SHA-256d"));
    assert!(s.contains("[PASS] Monero RandomX"));
    assert!(s.contains("[PASS] Litecoin Scrypt-1024-1-1"));
    assert!(s.contains("[PASS] Wallet Secret Rejection"));
    assert!(s.contains("[RESULT] BTC="));

    // Verify snapshot report bundle was exported inside tmp_dir/reports/
    let rep_dir = tmp_dir.join("reports");
    let mut found_json = false;
    let mut found_md = false;
    let mut found_csv = false;
    if let Ok(rd) = std::fs::read_dir(&rep_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("TUI_SNAPSHOT_") && name.ends_with(".json") {
                found_json = true;
                let content = std::fs::read_to_string(entry.path()).unwrap_or_default();
                assert!(content.contains("\"verification_checks\""));
                assert!(content.contains("\"ETH\""));
            } else if name.starts_with("TUI_EXECUTION_REPORT_") && name.ends_with(".md") {
                found_md = true;
            } else if name.starts_with("TUI_BENCHMARK_SNAPSHOT_") && name.ends_with(".csv") {
                found_csv = true;
            }
        }
    }
    assert!(
        found_json && found_md && found_csv,
        "Expected JSON/MD/CSV snapshot exports in isolated reports dir"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn integration_cli_v051_dry_run_explain_and_governor() {
    let _guard = runall_integ_guard();
    let bin = env!("CARGO_BIN_EXE_omnihash-engine");

    // 1. Explain mining walkthrough command
    let exp = Command::new(bin)
        .arg("explain-mining")
        .output()
        .expect("Failed explain-mining");
    assert!(exp.status.success());
    let exp_s = String::from_utf8_lossy(&exp.stdout);
    assert!(exp_s.contains("POOL SHARE != BLOCK DISCOVERY"));
    assert!(exp_s.contains("BITCOIN (SHA-256d)"));
    assert!(exp_s.contains("MONERO (RandomX v1)"));

    // 2. Deterministic workload & tariff governor check
    let gov = Command::new(bin)
        .args(["governor-eval", "--kwh-cost", "0.12"])
        .output()
        .expect("Failed governor-eval");
    assert!(gov.status.success());
    assert!(String::from_utf8_lossy(&gov.stdout).contains("[GOVERNOR] Decision="));

    // 3. `run-all --dry-run --cpu-only --seconds 3` isolated simulation + persisted session report
    let tmp_dir = std::env::temp_dir().join("omnihash_v051_dry_run_integ");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let rep_mining = tmp_dir.join("mining_reports");
    std::fs::create_dir_all(&rep_mining).expect("Failed creating temp dir");

    let dr = Command::new(bin)
        .args([
            "run-all",
            "--dry-run",
            "--cpu-only",
            "--seconds",
            "3",
            "--reports-dir",
            &rep_mining.to_string_lossy(),
        ])
        .current_dir(&tmp_dir)
        .output()
        .expect("Failed running run-all --dry-run");
    assert!(
        dr.status.success(),
        "run-all --dry-run failed: {}",
        String::from_utf8_lossy(&dr.stderr)
    );
    let ds = String::from_utf8_lossy(&dr.stdout);
    assert!(ds.contains("LIVE MINING OPERATIONS"));
    assert!(ds.contains("LOCAL DRY-RUN SIMULATOR"));
    assert!(ds.contains("[PERSISTED] Session report saved to:"));
    assert!(rep_mining.join("daily_summary.json").exists());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn integration_cli_v052_live_gate_and_dry_run_mode_separation() {
    let _guard = runall_integ_guard();
    let bin = env!("CARGO_BIN_EXE_omnihash-engine");

    // 1. Conflicting `--live --dry-run` must be rejected with exit code != 0
    let conflict = Command::new(bin)
        .args(["run-all", "--live", "--dry-run"])
        .output()
        .expect("Failed conflict CLI check");
    assert!(!conflict.status.success());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("[CONFLICT]"));

    // 2. `--live` with zero configured pools/wallets must refuse rather than invent endpoints
    let tmp_live = std::env::temp_dir().join("omnihash_v052_live_gate_empty");
    let _ = std::fs::remove_dir_all(&tmp_live);
    std::fs::create_dir_all(&tmp_live).unwrap();
    let live_blocked = Command::new(bin)
        .args(["run-all", "--live"])
        .current_dir(&tmp_live)
        .output()
        .expect("Failed live gate check");
    assert!(!live_blocked.status.success());
    assert!(String::from_utf8_lossy(&live_blocked.stderr).contains("[LIVE MODE BLOCKED]"));
    let _ = std::fs::remove_dir_all(&tmp_live);

    // 3. Dry-run JSON session output clearly carries DRY-RUN (SIMULATED_LOCAL) metadata + RSS MB
    let tmp_dry = std::env::temp_dir().join("omnihash_v052_dry_json_check");
    let _ = std::fs::remove_dir_all(&tmp_dry);
    let rep_dir = tmp_dry.join("reports_dry");
    std::fs::create_dir_all(&rep_dir).unwrap();
    let dry_out = Command::new(bin)
        .args([
            "run-all",
            "--dry-run",
            "--cpu-only",
            "--seconds",
            "3",
            "--threads",
            "2",
            "--reports-dir",
            &rep_dir.to_string_lossy(),
        ])
        .current_dir(&tmp_dry)
        .output()
        .expect("Failed dry-run v0.5.2 CLI check");
    assert!(dry_out.status.success());
    let mut found_session_json = false;
    for ent in std::fs::read_dir(&rep_dir).unwrap().flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with("session_") && name.ends_with(".json") {
            found_session_json = true;
            let body = std::fs::read_to_string(ent.path()).unwrap();
            assert!(body.contains("\"operating_mode\": \"DRY-RUN (SIMULATED_LOCAL)\""));
            assert!(body.contains("\"is_simulated\": true"));
            assert!(body.contains("\"latest_process_rss_mb\""));
            assert!(body.contains("\"session_avg_hashrate_hs\""));
        }
    }
    assert!(found_session_json, "Expected session JSON report");

    // 4. `stop` command writes clean stop signal in cwd & `--continuous` without config refuses cleanly
    let tmp_stop = std::env::temp_dir().join("omnihash_v053_stop_and_guard");
    let _ = std::fs::remove_dir_all(&tmp_stop);
    std::fs::create_dir_all(&tmp_stop).unwrap();

    let stop_out = Command::new(bin)
        .arg("stop")
        .current_dir(&tmp_stop)
        .output()
        .expect("Failed running omnihash-engine stop");
    assert!(stop_out.status.success());
    assert!(tmp_stop.join("omnihash_runall.stop").exists());

    let missing_cfg = Command::new(bin)
        .args([
            "run-all",
            "--continuous",
            "--wallet-config",
            "does_not_exist_wallets.toml",
        ])
        .current_dir(&tmp_stop)
        .output()
        .expect("Failed running missing wallet-config check");
    assert!(
        !missing_cfg.status.success(),
        "Missing --wallet-config MUST exit non-zero"
    );

    let _ = std::fs::remove_dir_all(&tmp_dry);
    let _ = std::fs::remove_dir_all(&tmp_stop);
}
