//! Explicit application-level path selection without network or storage side effects.

/// Requested path policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Attempt authenticated direct connectivity only.
    DirectOnly,
    /// Permit relay when a direct path is unavailable.
    DirectPreferred,
    /// Require transient forwarding through an authorized relay.
    RelayOnly,
    /// Require encrypted asynchronous delivery.
    SyncOnly,
    /// Select from explicitly permitted routes under the delivery requirements.
    Adaptive,
}
/// Per-message permissions and delivery requirements. All permissions default to false.
#[derive(Clone, Copy, Debug, Default)]
pub struct Requirements {
    /// An approved direct authenticated path is currently available.
    pub direct: bool,
    /// The user permits an available relay for this message.
    pub relay: bool,
    /// The user permits an available encrypted sync backend.
    pub sync: bool,
    /// Delivery must be durable even while the peer is online.
    pub durable: bool,
    /// Only a live path satisfies the latency requirement.
    pub realtime: bool,
}
/// A single selected path. Re-evaluate availability explicitly on a path change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    /// Direct authenticated peer session.
    Direct,
    /// Transient authenticated circuit.
    Relay,
    /// Encrypted durable mailbox.
    Sync,
}
impl Policy {
    /// Selects one permitted path, returning None for incompatible requirements.
    pub fn select(self, r: Requirements) -> Option<Path> {
        use Policy::*;
        if r.durable && r.realtime {
            return None;
        }
        if !r.durable {
            if r.direct && matches!(self, DirectOnly | DirectPreferred | Adaptive) {
                return Some(Path::Direct);
            }
            if r.relay && matches!(self, RelayOnly | DirectPreferred | Adaptive) {
                return Some(Path::Relay);
            }
        }
        (r.sync && !r.realtime && matches!(self, SyncOnly | Adaptive)).then_some(Path::Sync)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adaptive_falls_back_from_direct_to_relay_then_sync() {
        let mut routes = Requirements {
            direct: true,
            relay: true,
            sync: true,
            ..Default::default()
        };
        assert_eq!(Policy::Adaptive.select(routes), Some(Path::Direct));
        routes.direct = false;
        assert_eq!(Policy::Adaptive.select(routes), Some(Path::Relay));
        routes.relay = false;
        assert_eq!(Policy::Adaptive.select(routes), Some(Path::Sync));
    }

    #[test]
    fn restrictions_hold_for_every_combination() {
        for mask in 0..32 {
            let r = Requirements {
                direct: mask & 1 != 0,
                relay: mask & 2 != 0,
                sync: mask & 4 != 0,
                durable: mask & 8 != 0,
                realtime: mask & 16 != 0,
            };
            for policy in [
                Policy::DirectOnly,
                Policy::DirectPreferred,
                Policy::RelayOnly,
                Policy::SyncOnly,
                Policy::Adaptive,
            ] {
                match policy.select(r) {
                    Some(Path::Direct) => assert!(
                        r.direct
                            && !r.durable
                            && !matches!(policy, Policy::RelayOnly | Policy::SyncOnly)
                    ),
                    Some(Path::Relay) => assert!(
                        r.relay
                            && !r.durable
                            && !matches!(policy, Policy::DirectOnly | Policy::SyncOnly)
                    ),
                    Some(Path::Sync) => assert!(
                        r.sync
                            && !r.realtime
                            && matches!(policy, Policy::Adaptive | Policy::SyncOnly)
                    ),
                    None => {}
                }
            }
        }
    }
}
