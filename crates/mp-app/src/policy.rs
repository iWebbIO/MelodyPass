//! Connection timeout, buffer, and statistics policy manager (matches Xray `app/policy`).

use std::collections::HashMap;
use std::time::Duration;

use mp_config::{LevelPolicy, PolicyConfig, SystemPolicy};

/// Default Xray-core policy timeout values.
pub const DEFAULT_HANDSHAKE_SECS: u32 = 4;
pub const DEFAULT_CONN_IDLE_SECS: u32 = 300;
pub const DEFAULT_UPLINK_ONLY_SECS: u32 = 2;
pub const DEFAULT_DOWNLINK_ONLY_SECS: u32 = 5;
pub const DEFAULT_BUFFER_SIZE_KB: i32 = 512;

/// Resolved policy for a specific user level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveLevelPolicy {
    pub handshake: Duration,
    pub conn_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
    pub buffer_size: i32,
    pub stats_user_uplink: bool,
    pub stats_user_downlink: bool,
    pub stats_user_online: bool,
}

impl Default for EffectiveLevelPolicy {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(u64::from(DEFAULT_HANDSHAKE_SECS)),
            conn_idle: Duration::from_secs(u64::from(DEFAULT_CONN_IDLE_SECS)),
            uplink_only: Duration::from_secs(u64::from(DEFAULT_UPLINK_ONLY_SECS)),
            downlink_only: Duration::from_secs(u64::from(DEFAULT_DOWNLINK_ONLY_SECS)),
            buffer_size: DEFAULT_BUFFER_SIZE_KB,
            stats_user_uplink: false,
            stats_user_downlink: false,
            stats_user_online: false,
        }
    }
}

impl From<&LevelPolicy> for EffectiveLevelPolicy {
    fn from(raw: &LevelPolicy) -> Self {
        Self {
            handshake: Duration::from_secs(u64::from(
                raw.handshake.unwrap_or(DEFAULT_HANDSHAKE_SECS),
            )),
            conn_idle: Duration::from_secs(u64::from(
                raw.conn_idle.unwrap_or(DEFAULT_CONN_IDLE_SECS),
            )),
            uplink_only: Duration::from_secs(u64::from(
                raw.uplink_only.unwrap_or(DEFAULT_UPLINK_ONLY_SECS),
            )),
            downlink_only: Duration::from_secs(u64::from(
                raw.downlink_only.unwrap_or(DEFAULT_DOWNLINK_ONLY_SECS),
            )),
            buffer_size: raw.buffer_size.unwrap_or(DEFAULT_BUFFER_SIZE_KB),
            stats_user_uplink: raw.stats_user_uplink,
            stats_user_downlink: raw.stats_user_downlink,
            stats_user_online: raw.stats_user_online,
        }
    }
}

/// Manages per-level policies and system-wide traffic statistics flags.
#[derive(Debug, Clone, Default)]
pub struct PolicyManager {
    levels: HashMap<u32, EffectiveLevelPolicy>,
    system: SystemPolicy,
}

impl PolicyManager {
    /// Construct a `PolicyManager` from an optional `PolicyConfig`.
    pub fn from_config(cfg: Option<&PolicyConfig>) -> Self {
        let Some(cfg) = cfg else {
            return Self::default();
        };
        let mut levels = HashMap::with_capacity(cfg.levels.len());
        for (&level, lp) in &cfg.levels {
            levels.insert(level, EffectiveLevelPolicy::from(lp));
        }
        Self {
            levels,
            system: cfg.system.clone().unwrap_or_default(),
        }
    }

    /// Return the effective policy for `level`, falling back to level 0 or Xray defaults.
    pub fn for_level(&self, level: u32) -> EffectiveLevelPolicy {
        self.levels
            .get(&level)
            .or_else(|| self.levels.get(&0))
            .cloned()
            .unwrap_or_default()
    }

    /// Return the system-wide statistics flags.
    pub fn system(&self) -> &SystemPolicy {
        &self.system
    }

    /// Update or insert a policy for a specific user level.
    pub fn set_level_policy(&mut self, level: u32, policy: EffectiveLevelPolicy) {
        self.levels.insert(level, policy);
    }

    /// Update the system-wide policy.
    pub fn set_system_policy(&mut self, system: SystemPolicy) {
        self.system = system;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_defaults_and_overrides() {
        let mut levels = HashMap::new();
        levels.insert(
            0,
            LevelPolicy {
                handshake: Some(10),
                conn_idle: Some(600),
                uplink_only: None,
                downlink_only: Some(8),
                stats_user_uplink: true,
                stats_user_downlink: false,
                stats_user_online: true,
                buffer_size: Some(1024),
            },
        );
        let cfg = PolicyConfig {
            levels,
            system: Some(SystemPolicy {
                stats_inbound_uplink: true,
                stats_inbound_downlink: true,
                stats_outbound_uplink: false,
                stats_outbound_downlink: true,
            }),
        };

        let pm = PolicyManager::from_config(Some(&cfg));
        let p0 = pm.for_level(0);
        assert_eq!(p0.handshake, Duration::from_secs(10));
        assert_eq!(p0.conn_idle, Duration::from_secs(600));
        assert_eq!(p0.uplink_only, Duration::from_secs(2));
        assert_eq!(p0.downlink_only, Duration::from_secs(8));
        assert_eq!(p0.buffer_size, 1024);
        assert!(p0.stats_user_uplink);
        assert!(!p0.stats_user_downlink);
        assert!(p0.stats_user_online);

        // Unknown level falls back to level 0
        assert_eq!(pm.for_level(99), p0);

        assert!(pm.system().stats_inbound_uplink);
        assert!(pm.system().stats_inbound_downlink);
        assert!(!pm.system().stats_outbound_uplink);
        assert!(pm.system().stats_outbound_downlink);
    }
}
