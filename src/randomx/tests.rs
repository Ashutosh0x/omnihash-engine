use std::sync::atomic::AtomicU32;
use std::sync::Arc;
use std::thread;

use super::config::{
    validate_mining_credentials_safe, validate_public_monero_login_address, RandomXAesMode,
    RandomXConfig, RandomXExecMode, RandomXMemoryMode,
};
use super::engine::{
    calculate_commitment, verify_reference_vectors, RandomXContext, RandomXContextOptions,
    RandomXVm,
};
use super::pool::{
    build_keepalived_json, build_login_json, build_submit_json, parse_monero_job_line,
    parse_monero_login_response, parse_xmr_target_hex, run_local_monero_pool_simulator,
};
use crate::{ffi, wallet};

#[test]
fn test_randomx_official_consensus_vectors() {
    let _guard = super::test_heavy_alloc_guard();
    // Runs official tevador/RandomX Light Interpreter + Light JIT + Soft-AES + Commitment
    let rep = verify_reference_vectors(false).expect("Official RandomX vectors failed");
    assert!(rep.light_interp_ok, "Light Interpreter consensus failed");
    assert!(rep.light_jit_ok, "Light JIT consensus failed");
    assert!(rep.soft_aes_ok, "Soft-AES parity consensus failed");
    assert!(rep.commitment_ok, "Commitment vector failed");
    assert!(rep.passed_vectors >= 6);
}

#[test]
fn test_randomx_jit_interpreter_and_aes_equivalence_and_rekey() {
    let _guard = super::test_heavy_alloc_guard();
    let seed0 = b"test key 000";
    let seed1 = b"test key 001";
    let msg = b"This is a test";

    let ctx_jit = RandomXContext::new(&RandomXContextOptions {
        key: seed0,
        mem_mode: RandomXMemoryMode::Light,
        exec_mode: RandomXExecMode::Jit,
        aes_mode: RandomXAesMode::Auto,
        use_large_pages: false,
        use_secure_jit: false,
        allow_fallback: true,
        init_threads: 1,
    })
    .expect("JIT ctx init failed");

    let ctx_interp = RandomXContext::new(&RandomXContextOptions {
        key: seed0,
        mem_mode: RandomXMemoryMode::Light,
        exec_mode: RandomXExecMode::Interpreter,
        aes_mode: RandomXAesMode::Soft,
        use_large_pages: false,
        use_secure_jit: false,
        allow_fallback: true,
        init_threads: 1,
    })
    .expect("Interp ctx init failed");

    let mut vm_jit = RandomXVm::create(Arc::clone(&ctx_jit), RandomXAesMode::Auto).unwrap();
    let mut vm_interp = RandomXVm::create(ctx_interp, RandomXAesMode::Soft).unwrap();

    let h_jit = vm_jit.hash_single(msg).unwrap();
    let h_interp = vm_interp.hash_single(msg).unwrap();
    assert_eq!(h_jit, h_interp, "JIT vs Interpreter Soft-AES mismatch!");
    assert_eq!(
        ffi::hex_encode(&h_jit),
        "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f"
    );

    let com = calculate_commitment(msg, &h_jit).unwrap();
    let mut com_input = msg.to_vec();
    com_input.extend_from_slice(&h_jit);
    assert_eq!(
        com,
        wallet::blake2b_256(&com_input),
        "RandomX commitment must equal RFC 7693 Blake2b-256(input || hash)"
    );

    // Epoch switch must alter hash output deterministically
    let ctx_next = RandomXContext::new(&RandomXContextOptions {
        key: seed1,
        mem_mode: RandomXMemoryMode::Light,
        exec_mode: RandomXExecMode::Auto,
        aes_mode: RandomXAesMode::Auto,
        use_large_pages: false,
        use_secure_jit: false,
        allow_fallback: true,
        init_threads: 1,
    })
    .unwrap();
    let mut vm_next = RandomXVm::create(ctx_next, RandomXAesMode::Auto).unwrap();
    let h_next = vm_next.hash_single(msg).unwrap();
    assert_ne!(
        h_jit, h_next,
        "Epoch seed_hash change did not change output"
    );
}

#[test]
fn test_randomx_multithread_safety_and_bounds() {
    let _guard = super::test_heavy_alloc_guard();
    let ctx = RandomXContext::new(&RandomXContextOptions {
        key: b"multithread-epoch-seed",
        mem_mode: RandomXMemoryMode::Light,
        exec_mode: RandomXExecMode::Auto,
        aes_mode: RandomXAesMode::Auto,
        use_large_pages: false,
        use_secure_jit: false,
        allow_fallback: true,
        init_threads: 1,
    })
    .expect("ctx init");

    let stop = AtomicU32::new(0);
    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let c = Arc::clone(&ctx);
        handles.push(thread::spawn(move || {
            let mut vm = RandomXVm::create(c, RandomXAesMode::Auto).unwrap();
            let blob = [0x10u8; 76];
            let res = vm
                .mine_batch(&blob, 39, tid * 100, 8, 0, &AtomicU32::new(0))
                .unwrap();
            assert_eq!(res.hashes_completed, 8);
            vm.hash_single(b"This is a test").unwrap()
        }));
    }
    let _ = &stop;
    let first = handles.remove(0).join().unwrap();
    for h in handles {
        assert_eq!(h.join().unwrap(), first, "Concurrent threads diverged");
    }

    // Invalid batch bounds must fail cleanly instead of panicking or overflowing
    let mut vm = RandomXVm::create(ctx, RandomXAesMode::Auto).unwrap();
    assert!(vm.mine_batch(&[0u8; 20], 39, 0, 1, 0, &stop).is_err());
    assert!(vm.mine_batch(&[0u8; 76], 74, 0, 1, 0, &stop).is_err());
    assert!(vm.mine_batch(&[0u8; 76], 39, 0, 0, 0, &stop).is_err());
}

#[test]
fn test_monero_stratum_protocol_and_security_filters() {
    // 4-byte, 8-byte, 32-byte targets & zero target rejection
    let (t4, d4) = parse_xmr_target_hex("ffffff3f").expect("4-byte target");
    assert!(t4 > 0 && d4 >= 3);
    let (t8, d8) = parse_xmr_target_hex("00000000ffffffff").expect("8-byte target");
    assert!(t8 > 0 && d8 >= 1);
    let (t32, _) = parse_xmr_target_hex(&format!("{}ffffffffffffffff", "00".repeat(24))).unwrap();
    assert_eq!(t32, u64::MAX);
    assert!(parse_xmr_target_hex("00000000").is_err());
    assert!(parse_xmr_target_hex("deadbeef00").is_err());

    // Valid CryptoNote login + job parsing
    let login_ok = r#"{"id":1,"jsonrpc":"2.0","error":null,"result":{"id":"sess_1","job":{"blob":"1000111111111111111111111111111111111111111111111111111111111111111111111111111111111111","job_id":"j1","target":"ffffff3f","seed_hash":"74657374206b6579203030300000000000000000000000000000000000000000","height":3200001,"algo":"rx/0"}}}"#;
    let (sid, job) = parse_monero_login_response(login_ok).unwrap();
    assert_eq!(sid, "sess_1");
    assert_eq!(job.unwrap().height, 3200001);

    // Wrong PoW algorithm rejection (cn/r vs rx/0)
    let bad_algo = r#"{"method":"job","params":{"blob":"1000111111111111111111111111111111111111111111111111111111111111111111111111111111111111","job_id":"j2","target":"ffffff3f","seed_hash":"74657374206b6579203030300000000000000000000000000000000000000000","algo":"cn/r"}}"#;
    assert!(parse_monero_job_line(bad_algo).is_none());

    // Malformed fuzz inputs never panic
    for junk in [
        "",
        "{}",
        r#"{"job_id":"a","blob":"zzzz","target":"ffffff3f","seed_hash":"00"}"#,
        r#"{"job_id":"a","blob":"00","target":"00000000","seed_hash":"00"}"#,
    ] {
        let _ = parse_monero_job_line(junk);
        let _ = parse_monero_login_response(junk);
    }

    // Builders
    assert!(build_login_json(1, "4addr.w1", "x").contains("\"method\":\"login\""));
    assert!(build_submit_json(2, "s1", "j1", 42, &[0xAA; 32]).contains("2a000000"));
    assert!(build_keepalived_json(3, "s1").contains("\"keepalived\""));

    // Reject private spend keys, 25-word seeds, or forbidden keys in mining identity
    assert!(validate_mining_credentials_safe(
        "abbey absorb abuse acquire across actor actual adapt add addict adjust admit adult advice mimic",
        "x"
    )
    .is_err());
    assert!(validate_mining_credentials_safe(
        "user1",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )
    .is_err());
    let valid_xmr = wallet::build_valid_monero_test_address(18);
    assert!(validate_public_monero_login_address(
        &format!("{}.rig01", valid_xmr),
        wallet::NetworkEnv::Mainnet,
        None
    )
    .is_ok());
}

#[test]
fn test_local_monero_pool_simulator_end_to_end() {
    let _guard = super::test_heavy_alloc_guard();
    let mut hw = ffi::OmniHashHardwareInfo::default();
    unsafe {
        ffi::omnihash_init_hardware(&mut hw);
    }
    let cfg = RandomXConfig {
        threads: 2,
        mem_mode: RandomXMemoryMode::Light,
        batch_nonces: 16,
        ..Default::default()
    };
    let stats = run_local_monero_pool_simulator(&hw, &cfg).expect("Monero sim failed");
    assert!(stats.shares_accepted >= 3, "Expected >=3 accepted shares");
    assert!(
        stats.shares_rejected >= 1,
        "Expected rejected invalid share"
    );
    assert!(stats.reconnects >= 1, "Expected reconnect recovery check");
    assert!(
        stats.epoch_switches >= 1,
        "Expected RandomX seed_hash epoch switch"
    );
    unsafe {
        ffi::omnihash_cleanup();
    }
}
