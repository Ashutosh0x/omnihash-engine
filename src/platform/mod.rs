#![allow(dead_code)]

pub mod algo_plugin;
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
}
