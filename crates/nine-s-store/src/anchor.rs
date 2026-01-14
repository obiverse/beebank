//! Anchor utilities for snapshotting store state.

use serde::{Deserialize, Serialize};

/// Anchor describing a sealed point-in-time state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Anchor {
    pub id: String,
    pub root_hash: String,
    pub seq: u64,
    pub created_at_ms: u128,
}

impl Anchor {
    pub fn new(seq: u64, root_hash: String) -> Self {
        let created_at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or_default();
        let id = format!("anchor-{created_at_ms}");
        Self {
            id,
            root_hash,
            seq,
            created_at_ms,
        }
    }
}
