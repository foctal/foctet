use super::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    Idle,
    Probe,
    Preparing,
    Offering,
    Consent,
    Joining,
    PathReady,
    Tcp,
    Authentication,
    Confirmation,
    Open,
    Progress,
    Close,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WifiError {
    #[error("unsupported")]
    Unsupported,
    #[error("bridge unavailable")]
    BridgeUnavailable,
    #[error("permission")]
    Permission,
    #[error("user declined")]
    UserDeclined,
    #[error("radio unavailable")]
    RadioUnavailable,
    #[error("conflict")]
    Conflict,
    #[error("busy")]
    Busy,
    #[error("creation")]
    Creation,
    #[error("association")]
    Association,
    #[error("no address")]
    NoAddress,
    #[error("path unverifiable")]
    PathUnverifiable,
    #[error("network lost")]
    NetworkLost,
    #[error("firewall suspected")]
    FirewallSuspected,
    #[error("admission")]
    Admission,
    #[error("invalid offer")]
    InvalidOffer,
    #[error("expired")]
    Expired,
    #[error("authentication")]
    Authentication,
    #[error("protocol mismatch")]
    ProtocolMismatch,
    #[error("malformed")]
    Malformed,
    #[error("too large")]
    TooLarge,
    #[error("io")]
    Io,
    #[error("cancelled")]
    Cancelled,
    #[error("unexpected eof")]
    UnexpectedEof,
    #[error("closed")]
    Closed,
    #[error("cleanup")]
    Cleanup,
    #[error("quota")]
    Quota,
    #[error("integrity")]
    Integrity,
    #[cfg(feature = "ble")]
    #[error("BLE provisioning failed ({0})")]
    Ble(foctet_ble::BleError),
    #[error("provisioning")]
    Provisioning,
    #[error("timeout during {0:?}")]
    Timeout(Phase),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HostMethod {
    AndroidLohs = 1,
    AndroidGo,
    WindowsGo,
    UbuntuAp,
    ApplePeer,
}
impl HostMethod {
    pub const ALL: [Self; 5] = [
        Self::AndroidLohs,
        Self::AndroidGo,
        Self::WindowsGo,
        Self::UbuntuAp,
        Self::ApplePeer,
    ];
    pub fn mask(self) -> u16 {
        1 << (self as u8 - 1)
    }
}
impl TryFrom<u8> for HostMethod {
    type Error = WifiError;
    fn try_from(n: u8) -> Result<Self> {
        Self::ALL
            .get(n.wrapping_sub(1) as usize)
            .copied()
            .ok_or(WifiError::InvalidOffer)
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Support {
    #[default]
    Unknown,
    Unavailable(WifiError),
    Available,
}
#[derive(Debug, Clone, Copy, Default)]
pub struct WifiCapabilities {
    /// Indexed in HostMethod::ALL order.
    pub host: [Support; 5],
    pub station: Support,
    pub apple_browser: Support,
    pub permission: Support,
    pub concurrent: Support,
    pub custom_lohs: Support,
}
impl WifiCapabilities {
    pub fn can_join(&self, remote: HostMethod) -> Support {
        if remote == HostMethod::ApplePeer {
            self.apple_browser
        } else {
            self.station
        }
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum BandRequest {
    #[default]
    SystemDefault,
    Prefer5GHz,
    Require5GHz,
}
/// Observed path constraints, independent of peer authentication.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathEvidence {
    #[default]
    Unknown,
    /// The native backend constrained TCP to the selected local network.
    ScopedNetwork,
    /// The station saw a new on-link address but OS metadata was redacted.
    NewWifiRoute,
    /// Apple peer discovery permits infrastructure paths.
    ApplePeerEligible,
    /// The selected Apple peer endpoint was link-local. Physical bearer unknown.
    ApplePeerLinkLocal,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Band {
    Ghz2,
    Ghz5,
}
#[derive(Debug, Clone, Copy)]
pub struct HostConfig {
    pub method: HostMethod,
    pub link: JoinConfig,
    pub lifetime_secs: u16,
    pub custom_lohs: bool,
    /// Optional 5 GHz primary channel for an Ubuntu AP with `Prefer5GHz`.
    /// NetworkManager and the driver still enforce local regulatory restrictions.
    pub ubuntu_5ghz_channel: Option<u8>,
}
impl HostConfig {
    pub fn new(method: HostMethod) -> Self {
        Self {
            method,
            link: Default::default(),
            lifetime_secs: 90,
            custom_lohs: false,
            ubuntu_5ghz_channel: None,
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub struct JoinConfig {
    pub band: BandRequest,
    pub max_payload: usize,
    pub progress: Duration,
    /// Allow Network.framework peer discovery with uncertain physical route.
    pub allow_apple_peer: bool,
}
impl Default for JoinConfig {
    fn default() -> Self {
        Self {
            band: BandRequest::SystemDefault,
            max_payload: 65536,
            progress: Duration::from_secs(30),
            allow_apple_peer: false,
        }
    }
}
impl JoinConfig {
    pub(crate) fn check(self, method: HostMethod) -> Result<()> {
        if !profile::RANGE.contains(&self.max_payload)
            || self.progress.is_zero()
            || self.progress > Duration::from_secs(300)
        {
            return Err(WifiError::Malformed);
        }
        if method == HostMethod::ApplePeer && !self.allow_apple_peer {
            return Err(WifiError::PathUnverifiable);
        }
        Ok(())
    }
}
