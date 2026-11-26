use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::{config, monero_wallet, randomx, wallet};

use super::{unix_now, AdapterHealth, Freshness};

#[derive(Debug, Clone)]
pub struct LocalPortStatus {
    pub label: String,
    pub port: u16,
    pub listening: bool,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct PoolProbeResult {
    pub endpoint: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct WalletRpcOverview {
    pub updated_unix: u64,
    pub local_ports: Vec<LocalPortStatus>,
    pub btc_profiles: Vec<WalletProfileView>,
    pub xmr_wallet_configured: bool,
    pub xmr_public_address_redacted: String,
    pub xmr_network: String,
    pub xmr_rpc_url: Option<String>,
    pub xmr_rpc_status: Freshness,
    pub xmr_rpc_auth_note: String,
    pub xmr_confirmed_balance: Option<String>,
    pub xmr_unlocked_balance: Option<String>,
    pub xmr_transfers: Vec<monero_wallet::MoneroIncomingTx>,
    pub xmr_ledger: monero_wallet::MoneroAccountingLedger,
    pub xmr_runtime_state: String,
    pub pool_probes: Vec<PoolProbeResult>,
    pub rpc_health: AdapterHealth,
}

#[derive(Debug, Clone)]
pub struct WalletProfileView {
    pub network: String,
    pub env: String,
    pub redacted_addr: String,
    pub address_type: String,
    pub pool_host: String,
    pub rpc_url: String,
    pub rpc_status: String,
    pub sync_height: Option<u64>,
    pub verified_balance: Option<String>,
    pub unconfirmed_balance: Option<String>,
    pub verified_tx_count: usize,
    pub verified_txs: Vec<String>,
}

impl Default for WalletRpcOverview {
    fn default() -> Self {
        Self {
            updated_unix: 0,
            local_ports: Vec::new(),
            btc_profiles: Vec::new(),
            xmr_wallet_configured: false,
            xmr_public_address_redacted: "<not configured>".to_string(),
            xmr_network: "mainnet".to_string(),
            xmr_rpc_url: None,
            xmr_rpc_status: Freshness::Offline,
            xmr_rpc_auth_note: "No wallet RPC URL configured".to_string(),
            xmr_confirmed_balance: None,
            xmr_unlocked_balance: None,
            xmr_transfers: Vec::new(),
            xmr_ledger: monero_wallet::MoneroAccountingLedger::default(),
            xmr_runtime_state: "IDLE".to_string(),
            pool_probes: Vec::new(),
            rpc_health: AdapterHealth::new("Local Node & Wallet RPC", "127.0.0.1"),
        }
    }
}

pub fn probe_localhost_ports() -> Vec<LocalPortStatus> {
    let targets = [
        ("Bitcoin Mainnet (bitcoind)", 8332u16),
        ("Bitcoin Testnet (bitcoind)", 18332),
        ("Bitcoin Signet (bitcoind)", 38332),
        ("Litecoin (litecoind)", 9332),
        ("Monero Daemon (monerod)", 18081),
        ("Monero Wallet RPC", 18082),
        ("Monero Stagenet RPC", 38081),
        ("Monero Testnet RPC", 28081),
    ];

    targets
        .into_iter()
        .map(|(label, port)| {
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            let t0 = Instant::now();
            let ok = TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok();
            LocalPortStatus {
                label: label.to_string(),
                port,
                listening: ok,
                latency_ms: if ok {
                    Some(t0.elapsed().as_millis() as u64)
                } else {
                    None
                },
            }
        })
        .collect()
}

pub fn collect_wallet_rpc_overview(probe_pools: bool) -> WalletRpcOverview {
    collect_wallet_rpc_overview_with_config(probe_pools, None)
}

pub fn resolve_wallet_config_path(explicit: Option<&std::path::Path>) -> String {
    if let Some(p) = explicit {
        return p.to_string_lossy().to_string();
    }
    if std::path::Path::new(wallet::UNIFIED_WALLET_CONFIG_PATH).exists() {
        wallet::UNIFIED_WALLET_CONFIG_PATH.to_string()
    } else {
        wallet::DEFAULT_WALLET_CONFIG_PATH.to_string()
    }
}

pub fn collect_wallet_rpc_overview_with_config(
    probe_pools: bool,
    wallet_config_path: Option<&std::path::Path>,
) -> WalletRpcOverview {
    let mut out = WalletRpcOverview {
        updated_unix: unix_now(),
        local_ports: probe_localhost_ports(),
        ..Default::default()
    };

    out.rpc_health.last_attempt_unix = Some(out.updated_unix);
    let any_port = out.local_ports.iter().any(|p| p.listening);
    out.rpc_health.status = if any_port {
        Freshness::Live
    } else {
        Freshness::Offline
    };

    // 1. Multi-chain profile ledger (`--wallet-config` / `config/wallets.toml` / `omnihash_wallets.toml`)
    let wallet_path = resolve_wallet_config_path(wallet_config_path);
    let loaded_store = wallet::WalletStore::load(&wallet_path).ok();
    if let Some(ref store) = loaded_store {
        for p in &store.profiles {
            let mut rpc_status = "UNCONFIGURED".to_string();
            let mut sync_height = None;
            let mut verified_balance: Option<String> = None;
            let mut unconfirmed_balance: Option<String> = None;
            let mut verified_tx_count: usize = 0;
            let mut verified_txs: Vec<String> = Vec::new();
            let ticker = match p.network {
                wallet::NetworkKind::Litecoin => "LTC",
                wallet::NetworkKind::Monero => "XMR",
                wallet::NetworkKind::Ergo => "ERG",
                wallet::NetworkKind::EthereumClassic => "ETC",
                wallet::NetworkKind::Bitcoin => "BTC",
                wallet::NetworkKind::Dogecoin => "DOGE",
                wallet::NetworkKind::Tari => "XTM",
            };
            if let Some(ref url) = p.rpc_url {
                let (u, pass) = wallet::resolve_rpc_credentials(p);
                let method = if p.network == wallet::NetworkKind::Monero {
                    "get_info"
                } else {
                    "getblockchaininfo"
                };
                let params = if p.network == wallet::NetworkKind::Monero {
                    "{}"
                } else {
                    "[]"
                };
                match wallet::call_readonly_json_rpc(
                    url,
                    u.as_deref(),
                    pass.as_deref(),
                    method,
                    params,
                ) {
                    Ok(body) => {
                        rpc_status = "READONLY_CONNECTED".to_string();
                        if let Ok(jv) = super::json::parse_json(&body) {
                            let res = jv.get("result").unwrap_or(&jv);
                            sync_height = res
                                .get("blocks")
                                .or_else(|| res.get("height"))
                                .and_then(|v| v.as_u64());
                        }
                        if matches!(
                            p.network,
                            wallet::NetworkKind::Bitcoin
                                | wallet::NetworkKind::Litecoin
                                | wallet::NetworkKind::Dogecoin
                        ) {
                            if let Ok(wb) = wallet::call_readonly_json_rpc(
                                url,
                                u.as_deref(),
                                pass.as_deref(),
                                "getwalletinfo",
                                "[]",
                            ) {
                                if let Ok(jv) = super::json::parse_json(&wb) {
                                    let r = jv.get("result").unwrap_or(&jv);
                                    if let Some(bal) = r.get("balance").and_then(|v| v.as_f64()) {
                                        verified_balance = Some(format!("{:.8} {}", bal, ticker));
                                    }
                                    if let Some(ub) =
                                        r.get("unconfirmed_balance").and_then(|v| v.as_f64())
                                    {
                                        unconfirmed_balance = Some(format!("{:.8} {}", ub, ticker));
                                    }
                                    if let Some(tc) = r.get("txcount").and_then(|v| v.as_u64()) {
                                        verified_tx_count = tc as usize;
                                    }
                                }
                            }
                            if let Ok(txb) = wallet::call_readonly_json_rpc(
                                url,
                                u.as_deref(),
                                pass.as_deref(),
                                "listtransactions",
                                "[\"*\",8]",
                            ) {
                                if let Ok(jv) = super::json::parse_json(&txb) {
                                    if let Some(super::json::JsonValue::Array(items)) =
                                        jv.get("result")
                                    {
                                        for item in items.iter().rev().take(6) {
                                            let txid = item
                                                .get("txid")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("unknown");
                                            let amt = item
                                                .get("amount")
                                                .and_then(|v| v.as_f64())
                                                .unwrap_or(0.0);
                                            let confs = item
                                                .get("confirmations")
                                                .and_then(|v| v.as_u64())
                                                .unwrap_or(0);
                                            let short = &txid[..10.min(txid.len())];
                                            verified_txs.push(format!(
                                                "{}.. ({:.8} {}, {} confs)",
                                                short, amt, ticker, confs
                                            ));
                                        }
                                        if verified_tx_count == 0 {
                                            verified_tx_count = items.len();
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) if e.contains("401") => {
                        rpc_status = "AUTH_401_FAILED".to_string();
                    }
                    Err(_) => {
                        rpc_status = "OFFLINE".to_string();
                    }
                }
            }
            if verified_balance.is_none()
                && probe_pools
                && matches!(
                    p.network,
                    wallet::NetworkKind::Bitcoin | wallet::NetworkKind::Litecoin
                )
            {
                if let Ok(ob) =
                    wallet::lookup_address_balance_readonly_online(p.network, p.env, &p.address)
                {
                    verified_balance = Some(format!(
                        "{:.8} {} ({})",
                        ob.confirmed_coins, ticker, ob.source_name
                    ));
                    unconfirmed_balance = Some(format!("{:.8} {}", ob.unconfirmed_coins, ticker));
                    verified_tx_count = ob.tx_count;
                    verified_txs = ob.recent_txs;
                }
            }
            out.btc_profiles.push(WalletProfileView {
                network: p.network.code().to_string(),
                env: p.env.code().to_string(),
                redacted_addr: config::redact_credential(&p.address),
                address_type: p.address_type.clone(),
                pool_host: p.pool_host.as_deref().unwrap_or("<none>").to_string(),
                rpc_url: p.rpc_url.as_deref().unwrap_or("<none>").to_string(),
                rpc_status,
                sync_height,
                verified_balance,
                unconfirmed_balance,
                verified_tx_count,
                verified_txs,
            });
        }
    }

    // 2. Monero watch-only wallet (`omnihash_xmr_wallet.toml` or unified `--wallet-config` `[xmr]`)
    let xmr_from_file =
        monero_wallet::MoneroWalletConfig::load(monero_wallet::DEFAULT_MONERO_WALLET_CONFIG).ok();
    let xmr_from_unified = if xmr_from_file.is_none() {
        loaded_store.as_ref().and_then(|st| {
            st.profiles
                .iter()
                .find(|p| p.network == wallet::NetworkKind::Monero)
                .map(|p| monero_wallet::MoneroWalletConfig {
                    network: p.env,
                    public_address: p.address.clone(),
                    address_type: p.address_type.clone(),
                    pool_host: p.pool_host.clone(),
                    pool_tls: p.pool_tls,
                    worker_name: p.worker_name.clone(),
                    wallet_rpc_url: p.rpc_url.clone(),
                    rpc_user: p.rpc_user.clone(),
                    rpc_pass_env: p.rpc_pass_env.clone(),
                    watch_only: true,
                    ..Default::default()
                })
        })
    } else {
        None
    };

    if let Some(xmr_cfg) = xmr_from_file.or(xmr_from_unified) {
        out.xmr_wallet_configured = true;
        out.xmr_public_address_redacted = config::redact_credential(&xmr_cfg.public_address);
        out.xmr_network = format!("{} ({})", xmr_cfg.network.code(), xmr_cfg.address_type);
        out.xmr_rpc_url = xmr_cfg.wallet_rpc_url.clone();

        if xmr_cfg.wallet_rpc_url.is_some() {
            match monero_wallet::query_monero_balance(&xmr_cfg) {
                Ok(b) => {
                    out.xmr_rpc_status = Freshness::Live;
                    out.xmr_rpc_auth_note = "HTTP Digest/Basic Read-Only Authenticated".to_string();
                    out.xmr_confirmed_balance =
                        Some(monero_wallet::format_piconero_xmr(b.balance_piconero));
                    out.xmr_unlocked_balance =
                        Some(monero_wallet::format_piconero_xmr(b.unlocked_piconero));
                    out.rpc_health.status = Freshness::Live;
                    out.rpc_health.last_ok_unix = Some(out.updated_unix);
                    if let Ok(txs) = monero_wallet::query_monero_incoming_transfers(&xmr_cfg) {
                        out.xmr_transfers = txs;
                    }
                }
                Err(e) => {
                    out.xmr_rpc_status = if e.contains("401") {
                        Freshness::Blocked
                    } else {
                        Freshness::Offline
                    };
                    out.xmr_rpc_auth_note = e;
                }
            }
        } else {
            out.xmr_rpc_auth_note = "Watch-only public address mode (no RPC attached)".to_string();
        }
    }

    out.xmr_ledger = monero_wallet::MoneroAccountingLedger::load_or_default(
        monero_wallet::DEFAULT_MONERO_ACCOUNTING_FILE,
    );
    if !out.xmr_wallet_configured && out.xmr_ledger.sim_sessions > 0 {
        out.xmr_rpc_status = Freshness::Simulated;
    }
    if let Ok(st) = fs::read_to_string(randomx::miner::RUNTIME_STATE_FILE) {
        for line in st.lines() {
            if let Some(v) = line.strip_prefix("mode=") {
                out.xmr_runtime_state = v.trim().to_string();
            }
        }
    }

    if probe_pools {
        out.pool_probes = probe_public_pools();
    }

    out
}

fn probe_public_pools() -> Vec<PoolProbeResult> {
    let mut results = Vec::new();
    for (host, port) in [("solo.ckpool.org", 3333u16), ("public-pool.io", 21496)] {
        let t0 = Instant::now();
        match crate::network::probe_public_stratum_subscribe(host, port) {
            Ok(reply) => results.push(PoolProbeResult {
                endpoint: format!("{}:{}", host, port),
                reachable: true,
                latency_ms: Some(t0.elapsed().as_millis() as u64),
                detail: reply.chars().take(64).collect(),
            }),
            Err(e) => results.push(PoolProbeResult {
                endpoint: format!("{}:{}", host, port),
                reachable: false,
                latency_ms: None,
                detail: e,
            }),
        }
    }
    results
}

/// Read-only Bitcoin Core Cluster Mempool, Core v30+ IPC readiness & template audit (`P1`).
#[derive(Debug, Clone)]
pub struct ClusterMempoolStatus {
    pub rpc_url: String,
    pub reachable: bool,
    pub chain: String,
    pub block_height: u64,
    pub subversion: String,
    pub mempool_tx_count: u64,
    pub mempool_vsize_bytes: u64,
    pub mempool_min_fee_sat_vb: f64,
    pub core_v30_ipc_eligible: bool,
    pub note: String,
}

pub fn query_bitcoin_cluster_mempool_and_template(
    rpc_url: &str,
    rpc_user: Option<&str>,
    rpc_pass: Option<&str>,
) -> Result<ClusterMempoolStatus, String> {
    let bc_raw =
        wallet::call_readonly_json_rpc(rpc_url, rpc_user, rpc_pass, "getblockchaininfo", "[]")?;
    let bc_json = super::json::parse_json(&bc_raw)?;
    let bc = bc_json.get("result").unwrap_or(&bc_json);
    let chain = bc
        .get("chain")
        .and_then(|v| v.as_str())
        .unwrap_or("main")
        .to_string();
    let block_height = bc.get("blocks").and_then(|v| v.as_u64()).unwrap_or(0);

    let mp_raw =
        wallet::call_readonly_json_rpc(rpc_url, rpc_user, rpc_pass, "getmempoolinfo", "[]")?;
    let mp_json = super::json::parse_json(&mp_raw)?;
    let mp = mp_json.get("result").unwrap_or(&mp_json);
    let mempool_tx_count = mp.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    let mempool_vsize_bytes = mp.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let mempool_min_fee_btc_kvb = mp
        .get("mempoolminfee")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.00001);
    let mempool_min_fee_sat_vb = mempool_min_fee_btc_kvb * 100_000.0;

    let net_raw =
        wallet::call_readonly_json_rpc(rpc_url, rpc_user, rpc_pass, "getnetworkinfo", "[]").ok();
    let subversion = net_raw
        .as_deref()
        .and_then(|b| super::json::parse_json(b).ok())
        .and_then(|j| {
            j.get("result")
                .unwrap_or(&j)
                .get("subversion")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());

    let core_v30_ipc_eligible =
        subversion.contains(":30.") || subversion.contains(":31.") || subversion.contains(":29.");

    Ok(ClusterMempoolStatus {
        rpc_url: rpc_url.to_string(),
        reachable: true,
        chain,
        block_height,
        subversion: subversion.clone(),
        mempool_tx_count,
        mempool_vsize_bytes,
        mempool_min_fee_sat_vb,
        core_v30_ipc_eligible,
        note: if core_v30_ipc_eligible {
            format!(
                "Core {} ready for `-ipcbind=unix` / `sv2-tp` sovereign templates",
                subversion
            )
        } else {
            format!(
                "Core {} via read-only JSON-RPC (upgrade >= v30 for `-ipcbind` SV2 IPC)",
                subversion
            )
        },
    })
}
