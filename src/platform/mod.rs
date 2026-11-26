#![allow(dead_code)]

pub mod algo_plugin;
pub mod economics;
pub mod fleet;
pub mod governor;
pub mod guard;
pub mod ledger;
pub mod power;
pub mod server;
pub mod sv2_pool;

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    use super::*;

    #[test]
    fn test_platform_secret_guard_and_autolykos2_vram_preflight() {
        use algo_plugin::{Autolykos2Plugin, DeviceCapabilities, MiningAlgorithm, PreflightStatus};
        use guard::{scan_for_prohibited_secret, SecretRejectionReason};

        assert_eq!(
            scan_for_prohibited_secret("  5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ  "),
            Err(SecretRejectionReason::BitcoinWif)
        );
        assert_eq!(
            scan_for_prohibited_secret(
                "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            ),
            Err(SecretRejectionReason::HexPrivateKey64)
        );
        assert!(scan_for_prohibited_secret("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_ok());

        let plugin = Autolykos2Plugin;
        let small_dev = DeviceCapabilities {
            device_id: "low_vram".to_string(),
            free_vram_bytes: 1_500_000_000,
            total_vram_bytes: 2_000_000_000,
            has_sha_ni: false,
            has_avx2: false,
            has_aes_ni: false,
            physical_cores: 4,
            is_cuda_capable: false,
        };
        assert!(matches!(
            plugin.preflight(&small_dev, 1_900_000),
            PreflightStatus::BlockedInsufficientVram { .. }
        ));
        // 4 GiB card is correctly blocked by 2026 Ergo ~7+ GiB table at height 1.9M,
        // while a >= 8.5 GiB card passes VRAM preflight and hits honest KernelNotImplemented.
        let card_4g = DeviceCapabilities {
            free_vram_bytes: 3_800_000_000,
            total_vram_bytes: 4_294_967_296,
            ..small_dev.clone()
        };
        assert!(matches!(
            plugin.preflight(&card_4g, 1_900_000),
            PreflightStatus::BlockedInsufficientVram { .. }
        ));
        let ok_dev = DeviceCapabilities {
            free_vram_bytes: 8_500_000_000,
            total_vram_bytes: 8_589_934_592,
            ..small_dev
        };
        assert_eq!(
            plugin.preflight(&ok_dev, 1_900_000),
            PreflightStatus::KernelNotImplemented
        );
    }

    #[test]
    fn test_platform_governor_safety_sv2_framing_and_fleet_rollback() {
        use fleet::{FleetNodeState, FleetRegistry, NodeConfigSnapshot};
        use governor::{ImmutableSafetyPolicy, WorkloadCandidate, WorkloadGovernor, WorkloadKind};
        use sv2_pool::{PoolEndpoint, PoolFailoverController, Sv2Frame, Sv2Subprotocol};

        let mut pools = HashSet::new();
        pools.insert("approved.pool:3333".to_string());
        let mut addrs = HashSet::new();
        addrs.insert("bc1qsafe".to_string());

        let mut gov = WorkloadGovernor::new(ImmutableSafetyPolicy {
            hard_max_gpu_temp_c: 83.0,
            hard_max_cpu_temp_c: 90.0,
            hard_max_wall_watts: 150.0,
            approved_pool_hosts: pools,
            approved_watch_addresses: addrs,
            min_dwell_time: Duration::from_secs(0),
            min_switch_gain_pct: 5.0,
        });

        // Unapproved pool & low-confidence AI must both be blocked; deterministic thermal cutoff overrides
        let cands = vec![
            WorkloadCandidate {
                kind: WorkloadKind::MineSha256d,
                target_host: Some("evil.pool:3333".to_string()),
                payout_address: Some("bc1qsafe".to_string()),
                expected_gross_usd_per_hr: 5.0,
                expected_wall_watts: 40.0,
                wear_penalty_usd_hr: 0.0,
                forecast_confidence: 1.0,
                source: "DETERMINISTIC",
            },
            WorkloadCandidate {
                kind: WorkloadKind::AiInference {
                    model_id: "qwen".to_string(),
                },
                target_host: None,
                payout_address: None,
                expected_gross_usd_per_hr: 2.0,
                expected_wall_watts: 45.0,
                wear_penalty_usd_hr: 0.0,
                forecast_confidence: 0.90,
                source: "AI_FORECAST",
            },
        ];
        let d_hot = gov.decide(84.0, 60.0, 0.12, &cands);
        assert_eq!(d_hot.chosen, WorkloadKind::IdleCurtailment);
        assert!(!d_hot.safety_overrides_applied.is_empty());

        let d_safe = gov.decide(62.0, 58.0, 0.12, &cands);
        assert!(matches!(d_safe.chosen, WorkloadKind::AiInference { .. }));
        assert!(d_safe
            .safety_overrides_applied
            .iter()
            .any(|s| s.contains("BLOCKED_UNAPPROVED_POOL")));

        // Stratum V2 6-byte LE framing roundtrip
        let f = Sv2Frame {
            extension_type: Sv2Subprotocol::MiningProtocol as u16,
            msg_type: 0x05,
            payload: vec![1, 2, 3, 4],
        };
        let wire = f.encode().unwrap();
        let (decoded, used) = Sv2Frame::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded, f);

        // Pool failover after 3 errors
        let mut fc = PoolFailoverController::new(vec![
            PoolEndpoint {
                id: "pri".to_string(),
                host: "p1".to_string(),
                port: 3333,
                use_tls: false,
                worker_name: "w1".to_string(),
                priority: 0,
            },
            PoolEndpoint {
                id: "bak".to_string(),
                host: "p2".to_string(),
                port: 3333,
                use_tls: true,
                worker_name: "w1".to_string(),
                priority: 1,
            },
        ])
        .unwrap();
        fc.record_connection_or_submit_error();
        fc.record_connection_or_submit_error();
        let sw = fc.record_connection_or_submit_error();
        assert_eq!(sw.id, "bak");

        // Fleet batch update + rollback on unhealthy node
        let mut reg = FleetRegistry::new();
        reg.register_node(
            FleetNodeState {
                node_id: "rig-1".to_string(),
                active_revision: 1,
                previous_revision: None,
                last_heartbeat_unix_ms: 100,
                healthy: true,
            },
            NodeConfigSnapshot {
                revision: 1,
                sha256_hex: "aaa".to_string(),
                allowed_algos: vec!["SHA256D".to_string()],
                max_gpu_temp_c: 78.0,
                max_wall_watts: 120.0,
            },
        );
        reg.stage_batch_update(
            &["rig-1".to_string()],
            NodeConfigSnapshot {
                revision: 2,
                sha256_hex: "bbb".to_string(),
                allowed_algos: vec!["SHA256D".to_string()],
                max_gpu_temp_c: 82.0,
                max_wall_watts: 130.0,
            },
        )
        .unwrap();
        reg.nodes.get_mut("rig-1").unwrap().healthy = false;
        let rolled = reg.rollback_if_unhealthy("rig-1").unwrap();
        assert_eq!(rolled.revision, 1);
        assert_eq!(reg.nodes["rig-1"].active_revision, 1);
    }

    #[test]
    fn test_platform_power_ledger_and_local_openmetrics_mcp_daemon() {
        use ledger::{export_tax_csv, FinancialLedgerRow};
        use power::{extract_watts_from_pdu_json, PowerSample, PowerSourceKind};
        use server::LocalApiDaemon;

        assert!((extract_watts_from_pdu_json("{\"apower\": 84.5}").unwrap() - 84.5).abs() < 1e-6);
        let p = PowerSample::build(
            29.0,
            32.0,
            PowerSourceKind::OsTdpEstimate,
            Some(79.0),
            8.0,
            0.88,
        );
        assert_eq!(p.wall_source, PowerSourceKind::SmartPduWallMeter);
        let csv = export_tax_csv(&[FinancialLedgerRow {
            utc_iso8601: "2026-11-26T00:00:00Z".to_string(),
            asset: "XMR".to_string(),
            algo: "RandomX".to_string(),
            source_kind: "CONFIRMED_ONCHAIN_RPC",
            quantity_atomic: 1_000_000_000_000,
            spot_usd_at_time: 520.0,
            kwh_consumed: 0.5,
            electricity_cost_usd: 0.06,
            txid_or_ref: "abc,123".to_string(),
        }]);
        assert!(csv.contains("CONFIRMED_ONCHAIN_RPC") && csv.contains("abc_123"));

        // Live loopback daemon test: /metrics (# EOF) & /mcp tools/list
        let mut daemon = LocalApiDaemon::spawn(0, Some("secret_tok_123".to_string()), None)
            .expect("Spawn local API daemon");
        let port = daemon.port;

        // 1. Unauthorized must return 401
        let mut s1 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = s1.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let mut out1 = String::new();
        let _ = s1.read_to_string(&mut out1);
        assert!(out1.contains("401 Unauthorized"));

        // 2. Authorized OpenMetrics returns `# EOF`
        let mut s2 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = s2.write_all(
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret_tok_123\r\n\r\n",
        );
        let mut out2 = String::new();
        let _ = s2.read_to_string(&mut out2);
        assert!(out2.contains("omnihash_hashrate_hs") && out2.contains("# EOF"));

        // 3. Authorized MCP tools/list returns read-only tools
        let mcp_body = r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#;
        let req3 = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret_tok_123\r\nContent-Length: {}\r\n\r\n{}",
            mcp_body.len(),
            mcp_body
        );
        let mut s3 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = s3.write_all(req3.as_bytes());
        let mut out3 = String::new();
        let _ = s3.read_to_string(&mut out3);
        assert!(
            out3.contains("omnihash_get_mining_proof")
                && out3.contains("omnihash_get_watch_only_balances")
        );

        daemon.stop();
    }

    #[test]
    fn test_p1_sv2_rfc7748_x25519_rfc8439_chachapoly_and_noise_loopback() {
        use sv2_pool::{
            chacha20_poly1305_open, chacha20_poly1305_seal, run_local_sv2_noise_loopback_self_test,
            x25519, x25519_base,
        };

        // 1. Official RFC 7748 Section 6.1 X25519 Diffie-Hellman test vector
        let alice_sk: [u8; 32] = crate::ffi::hex_decode(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let bob_sk: [u8; 32] = crate::ffi::hex_decode(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let alice_pk = x25519_base(&alice_sk);
        let bob_pk = x25519_base(&bob_sk);
        assert_eq!(
            crate::ffi::hex_encode(&alice_pk),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            crate::ffi::hex_encode(&bob_pk),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let shared_a = x25519(&alice_sk, &bob_pk);
        let shared_b = x25519(&bob_sk, &alice_pk);
        assert_eq!(shared_a, shared_b);
        assert_eq!(
            crate::ffi::hex_encode(&shared_a),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );

        // 2. Official RFC 8439 Section 2.8.2 AEAD_CHACHA20_POLY1305 vector
        let key: [u8; 32] = crate::ffi::hex_decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = crate::ffi::hex_decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = crate::ffi::hex_decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut sealed = chacha20_poly1305_seal(&key, &nonce, &aad, plaintext);
        assert_eq!(sealed.len(), plaintext.len() + 16);
        assert!(crate::ffi::hex_encode(&sealed[..16]).eq("d31a8d34648e60db7b86afbc53ef7ec2"));
        assert_eq!(
            crate::ffi::hex_encode(&sealed[plaintext.len()..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
        let opened = chacha20_poly1305_open(&key, &nonce, &aad, &sealed).unwrap();
        assert_eq!(opened, plaintext);

        // 1-bit tamper must fail authentication
        sealed[5] ^= 0x01;
        assert!(chacha20_poly1305_open(&key, &nonce, &aad, &sealed).is_err());

        // 3. Full Noise_NX_25519_ChaChaPoly_SHA256 loopback handshake & encrypted SetupConnection + DeclareMiningJob
        let msg = run_local_sv2_noise_loopback_self_test().expect("SV2 Noise_NX loopback");
        assert!(msg.contains("Noise_NX"));
    }

    #[test]
    fn test_p3_p4_p7_asic_fleet_modbus_lhm_and_grid_presets() {
        use std::net::TcpListener;
        use std::thread;

        // 1. Mock CGMiner TCP summary responder
        let asic_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let asic_addr = asic_listener.local_addr().unwrap();
        let asic_srv = thread::spawn(move || {
            if let Ok((mut s, _)) = asic_listener.accept() {
                let mut req = [0u8; 256];
                let _ = s.read(&mut req);
                let _ = s.write_all(
                    br#"{"STATUS":[{"STATUS":"S","Msg":"CGMiner stats"}],"SUMMARY":[{"MHS av":235000000.0,"Power":3550.0,"Temperature":74.5,"Accepted":42,"Rejected":0}]}"#,
                );
            }
        });
        let asic_tel = fleet::poll_cgminer_asic(
            "ant-01",
            asic_addr,
            fleet::AsicVendor::AntminerCgminer,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!((asic_tel.hashrate_ths - 235.0).abs() < 0.01);
        assert!((asic_tel.power_watts - 3550.0).abs() < 0.01);
        assert_eq!(asic_tel.accepted_shares, 42);
        let _ = asic_srv.join();

        let mut fleet_reg = fleet::FleetRegistry::new();
        fleet_reg.update_asic(asic_tel);
        let (fleet_ths, fleet_w, fleet_j_th, fleet_max_t) = fleet_reg.aggregate_asic_metrics();
        assert!((fleet_ths - 235.0).abs() < 0.01 && (fleet_w - 3550.0).abs() < 0.01);
        assert!(fleet_j_th > 14.0 && (fleet_max_t - 74.5).abs() < 0.1);

        // 2. Braiins OS+ explicit curtailment safety gate & authorized HTTP POST
        assert!(
            fleet::send_braiins_power_target(asic_addr, 2800, false, Duration::from_secs(1))
                .is_err()
        );
        let bos_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bos_addr = bos_listener.local_addr().unwrap();
        let bos_srv = thread::spawn(move || {
            if let Ok((mut s, _)) = bos_listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        let bos_ok = fleet::send_braiins_power_target(bos_addr, 2800, true, Duration::from_secs(2));
        assert!(bos_ok.is_ok());
        let _ = bos_srv.join();

        // 3. LibreHardwareMonitor / PawnIO JSON bridge mock
        let lhm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let lhm_addr = lhm_listener.local_addr().unwrap();
        let lhm_srv = thread::spawn(move || {
            if let Ok((mut s, _)) = lhm_listener.accept() {
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf);
                let body = r#"{"Text":"Sensor","Children":[{"Text":"CPU Package","Value":"34.2 W","Min":"10 W","Max":"45 W"},{"Text":"Core Average","Value":"63.5 °C"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        let lhm = power::poll_lhm_cpu_bridge(lhm_addr, Duration::from_secs(2)).unwrap();
        assert_eq!(lhm.cpu_package_watts, Some(34.2));
        assert_eq!(lhm.cpu_temp_c, Some(63.5));
        assert_eq!(lhm.source_label, "PAWNIO_LHM_SENSOR");
        let _ = lhm_srv.join();

        // 4. Modbus-TCP MBAP 0x03 read holding & authorized 0x05 coil write
        let mb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mb_addr = mb_listener.local_addr().unwrap();
        let mb_srv = thread::spawn(move || {
            for idx in 0..2 {
                if let Ok((mut s, _)) = mb_listener.accept() {
                    let mut req = [0u8; 32];
                    let _ = s.read(&mut req);
                    if idx == 0 {
                        // MBAP response for FC 0x03: byte count 2, value 0x0190 (400 W)
                        let resp = [
                            0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x01, 0x03, 0x02, 0x01, 0x90,
                        ];
                        let _ = s.write_all(&resp);
                    } else {
                        // MBAP echo for FC 0x05
                        let _ = s.write_all(&req[..12]);
                    }
                }
            }
        });
        let reg_val =
            power::modbus_tcp_read_holding_u16(mb_addr, 1, 100, Duration::from_secs(2)).unwrap();
        assert_eq!(reg_val, 400);
        assert!(power::modbus_tcp_write_coil_authorized(
            mb_addr,
            1,
            5,
            false,
            false,
            Duration::from_secs(1)
        )
        .is_err());
        assert!(power::modbus_tcp_write_coil_authorized(
            mb_addr,
            1,
            5,
            false,
            true,
            Duration::from_secs(2)
        )
        .is_ok());
        let _ = mb_srv.join();

        // 5. Grid presets + TOU schedule
        let presets = crate::adapters::energy::global_2026_regional_presets();
        assert!(presets.iter().any(|p| p.id == "ercot_tx"));
        let tou = crate::adapters::energy::TouEnergySchedule {
            default_kwh_usd: 0.05,
            peak_kwh_usd: 0.25,
            peak_hours_utc: vec![17, 18],
            region_id: "ERCOT".to_string(),
        };
        assert!((tou.effective_rate_for_utc_hour(17) - 0.25).abs() < 1e-9);
        assert!((tou.effective_rate_for_utc_hour(3) - 0.05).abs() < 1e-9);
    }

    #[test]
    fn test_p6_p8_p10_p11_p12_plugins_economics_descriptors_socks5_and_mcp2025() {
        use algo_plugin::{
            Autolykos2Plugin, ComputeBackend, DeviceCapabilities, EtchashPlugin, MiningAlgorithm,
            MiningJob, PreflightStatus,
        };
        use economics::{
            compute_btc_hashprice, compute_ltc_doge_auxpow_economics,
            compute_xmr_xtm_merge_economics, recommend_p2pool_tier, P2PoolTier,
        };
        use ledger::{build_auxpow_merged_rows, export_tax_csv, AuxPowMergeInput};
        use std::net::TcpListener;
        use std::thread;

        // 1. Etchash & Autolykos2 consensus vectors + honest GTX 1650 Ti 4 GiB block
        let etc = EtchashPlugin;
        assert!(etc.verify_consensus_vectors().is_ok());
        let erg = Autolykos2Plugin;
        assert!(erg.verify_consensus_vectors().is_ok());

        let gtx1650ti = DeviceCapabilities {
            device_id: "GTX 1650 Ti".to_string(),
            free_vram_bytes: 3_800_000_000,
            total_vram_bytes: 4_294_967_296,
            has_sha_ni: false,
            has_avx2: false,
            has_aes_ni: true,
            physical_cores: 6,
            is_cuda_capable: true,
        };
        assert!(matches!(
            etc.preflight(&gtx1650ti, 25_740_000),
            PreflightStatus::BlockedInsufficientVram { .. }
        ));
        assert!(matches!(
            erg.preflight(&gtx1650ti, 1_900_000),
            PreflightStatus::BlockedInsufficientVram { .. }
        ));
        // Small CPU test batch check succeeds cleanly on both plugins
        let tiny_job = MiningJob {
            job_id: "test-small",
            header_bytes: b"omnihash_test_header",
            seed_or_epoch: 1,
            dag_size_bytes: 2048,
            target_256: [0xffu8; 32],
        };
        assert!(etc
            .mine_batch(ComputeBackend::CpuScalar, &tiny_job, 0, 2)
            .unwrap()
            .is_some());
        assert!(erg
            .mine_batch(ComputeBackend::CpuScalar, &tiny_job, 0, 2)
            .unwrap()
            .is_some());

        // 2. Economics: BTC Hashprice, Epoch 6 stress, LTC+DOGE AuxPoW, XMR+XTM, P2Pool Nano
        let hp = compute_btc_hashprice(1.05e21, 61_000.0, 3.125, 0.04);
        assert!(hp.usd_per_phs_day > 20.0 && hp.usd_per_phs_day < 40.0);
        assert!(hp.epoch6_usd_per_phs_day < hp.usd_per_phs_day * 0.55);
        let scrypt = compute_ltc_doge_auxpow_economics(30_100.0, 1.6e15, 95.0, 0.22);
        assert!(scrypt.doge_share_pct > 75.0);
        let rx_merge = compute_xmr_xtm_merge_economics(1135.56, 6.8e9, 505.0, 0.20, 30.0, 0.12);
        assert!(rx_merge.combined_usd_per_day > rx_merge.xmr_usd_per_day);
        assert_eq!(recommend_p2pool_tier(1135.56).tier, P2PoolTier::Nano);

        let merged_rows = build_auxpow_merged_rows(&AuxPowMergeInput {
            utc_iso8601: "2026-11-26T00:00:00Z",
            primary_asset: "LTC",
            primary_atomic: 1_000_000,
            primary_spot_usd: 95.0,
            merged_asset: "DOGE",
            merged_atomic: 50_000_000,
            merged_spot_usd: 0.22,
            algo: "Scrypt",
            kwh_consumed: 0.72,
            kwh_cost_usd: 0.12,
            txid: "ltc_tx_01",
        });
        let csv = export_tax_csv(&merged_rows);
        assert!(csv.contains("CONFIRMED_ONCHAIN_RPC") && csv.contains("AUXPOW_MERGED_LOT"));

        // 3. Descriptors & DOGE/XTM Watch-only Validation
        assert!(guard::validate_watchonly_descriptor(
            "wpkh([d34db33f/84h/0h/0h]xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKp/0/*)"
        )
        .is_ok());
        assert!(guard::validate_watchonly_descriptor("wpkh(xprv9s21ZrQH143K2/0/*)").is_err());
        let xtm_res = crate::wallet::validate_address(
            "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            crate::wallet::NetworkKind::Tari,
            crate::wallet::NetworkEnv::Mainnet,
            None,
        );
        assert!(xtm_res.valid);
        let mut doge_raw = [0u8; 25];
        doge_raw[0] = 0x1e;
        let doge_chk = crate::stratum::sha256d_bytes(&doge_raw[..21]);
        doge_raw[21..25].copy_from_slice(&doge_chk[..4]);
        let doge_good = crate::wallet::base58_encode(&doge_raw);
        assert!(
            crate::wallet::validate_address(
                &doge_good,
                crate::wallet::NetworkKind::Dogecoin,
                crate::wallet::NetworkEnv::Mainnet,
                None,
            )
            .valid
        );
        let doge_bad = crate::wallet::validate_address(
            "D7invalid",
            crate::wallet::NetworkKind::Dogecoin,
            crate::wallet::NetworkEnv::Mainnet,
            None,
        );
        assert!(!doge_bad.valid);

        // 4. Pure-std SOCKS5 loopback handshake test
        let s5_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let s5_port = s5_listener.local_addr().unwrap().port();
        let s5_srv = thread::spawn(move || {
            if let Ok((mut s, _)) = s5_listener.accept() {
                let mut h = [0u8; 8];
                let _ = s.read(&mut h);
                let _ = s.write_all(&[0x05, 0x00]); // no auth
                let mut req = [0u8; 64];
                let _ = s.read(&mut req);
                assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x03]); // ATYP=DOMAINNAME
                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]);
            }
        });
        assert!(crate::adapters::connect_tcp_with_optional_socks5(
            "pool.example.onion",
            3333,
            Some(&format!("socks5h://127.0.0.1:{s5_port}")),
            Duration::from_secs(2),
        )
        .is_ok());
        let _ = s5_srv.join();

        // 5. MCP 2025-11-25, SEP-1865 UI Resource & LAN Bearer Token Enforcement
        assert!(server::LocalApiDaemon::spawn_on_addr("0.0.0.0", 0, None, None).is_err());
        let mut daemon = server::LocalApiDaemon::spawn_on_addr(
            "127.0.0.1",
            0,
            Some("omnihash_strong_token_12345".to_string()),
            None,
        )
        .unwrap();
        let dport = daemon.port;
        let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
        let init_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer omnihash_strong_token_12345\r\nContent-Length: {}\r\n\r\n{}",
            init_body.len(),
            init_body
        );
        let mut sc = TcpStream::connect(("127.0.0.1", dport)).unwrap();
        let _ = sc.write_all(init_req.as_bytes());
        let mut init_resp = String::new();
        let _ = sc.read_to_string(&mut init_resp);
        assert!(init_resp.contains("2025-11-25") && init_resp.contains("\"resources\":{}"));

        let list_body = r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#;
        let list_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer omnihash_strong_token_12345\r\nContent-Length: {}\r\n\r\n{}",
            list_body.len(),
            list_body
        );
        let mut sc_list = TcpStream::connect(("127.0.0.1", dport)).unwrap();
        let _ = sc_list.write_all(list_req.as_bytes());
        let mut list_resp = String::new();
        let _ = sc_list.read_to_string(&mut list_resp);
        assert!(list_resp.contains("SEP-1865") && list_resp.contains("ui://omnihash/dashboard"));

        let ui_body = r#"{"jsonrpc":"2.0","id":2,"params":{"uri":"ui://omnihash/dashboard"}}"#;
        let ui_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer omnihash_strong_token_12345\r\nMcp-Method: resources/read\r\nContent-Length: {}\r\n\r\n{}",
            ui_body.len(),
            ui_body
        );
        let mut sc2 = TcpStream::connect(("127.0.0.1", dport)).unwrap();
        let _ = sc2.write_all(ui_req.as_bytes());
        let mut ui_resp = String::new();
        let _ = sc2.read_to_string(&mut ui_resp);
        assert!(ui_resp.contains("ui://omnihash/dashboard") && ui_resp.contains("text/html"));
        daemon.stop();

        // 6. Adaptive 15-20ms GPU batch helper sanity check
        let batch = crate::mep::auto_gpu_batch_for_target_ms(
            560_000_000.0,
            crate::ffi::OMNI_ALGO_SHA256D,
            18.0,
        );
        assert!((65_536..=33_554_432).contains(&batch));
    }
}
