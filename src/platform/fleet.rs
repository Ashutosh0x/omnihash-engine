#![allow(dead_code)]

use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct NodeConfigSnapshot {
    pub revision: u64,
    pub sha256_hex: String,
    pub allowed_algos: Vec<String>,
    pub max_gpu_temp_c: f32,
    pub max_wall_watts: f64,
}

#[derive(Debug, Clone)]
pub struct FleetNodeState {
    pub node_id: String,
    pub active_revision: u64,
    pub previous_revision: Option<NodeConfigSnapshot>,
    pub last_heartbeat_unix_ms: u64,
    pub healthy: bool,
}

pub struct FleetRegistry {
    pub nodes: BTreeMap<String, FleetNodeState>,
    pub history: BTreeMap<u64, NodeConfigSnapshot>,
}

impl FleetRegistry {
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            history: BTreeMap::new(),
        }
    }

    pub fn register_node(&mut self, node: FleetNodeState, initial_cfg: NodeConfigSnapshot) {
        self.history.insert(initial_cfg.revision, initial_cfg);
        self.nodes.insert(node.node_id.clone(), node);
    }

    pub fn stage_batch_update(
        &mut self,
        node_ids: &[String],
        next_cfg: NodeConfigSnapshot,
    ) -> Result<Vec<String>, String> {
        if next_cfg.max_gpu_temp_c > 90.0 || next_cfg.max_wall_watts <= 0.0 {
            return Err(
                "Rejected unsafe fleet config outside deterministic hardware envelope".to_string(),
            );
        }
        let rev = next_cfg.revision;
        self.history.insert(rev, next_cfg);

        let mut updated = Vec::new();
        for id in node_ids {
            if let Some(node) = self.nodes.get_mut(id) {
                if let Some(prev) = self.history.get(&node.active_revision).cloned() {
                    node.previous_revision = Some(prev);
                }
                node.active_revision = rev;
                updated.push(id.clone());
            }
        }
        Ok(updated)
    }

    pub fn rollback_if_unhealthy(&mut self, node_id: &str) -> Option<NodeConfigSnapshot> {
        let node = self.nodes.get_mut(node_id)?;
        if !node.healthy {
            if let Some(prev) = node.previous_revision.take() {
                node.active_revision = prev.revision;
                return Some(prev);
            }
        }
        None
    }
}
