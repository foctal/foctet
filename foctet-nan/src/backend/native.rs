use super::*;

#[cfg(any(
    test,
    target_os = "android",
    all(target_os = "ios", not(target_abi = "macabi"))
))]
#[path = "mobile.rs"]
mod mobile;

impl NanAdapter {
    /// Construct without probing hardware, requesting permissions or pairing.
    pub fn native() -> Result<Self, NanError> {
        #[cfg(any(
            target_os = "android",
            all(target_os = "ios", not(target_abi = "macabi"))
        ))]
        {
            Ok(Self::new(mobile::Native))
        }
        #[cfg(not(any(
            target_os = "android",
            all(target_os = "ios", not(target_abi = "macabi"))
        )))]
        {
            Ok(Self::new(Desktop))
        }
    }
}

#[cfg(not(any(
    target_os = "android",
    all(target_os = "ios", not(target_abi = "macabi"))
)))]
struct Desktop;
#[cfg(not(any(
    target_os = "android",
    all(target_os = "ios", not(target_abi = "macabi"))
)))]
impl Backend for Desktop {
    fn start(&self, mode: Mode, _: &str, port: Port) -> Result<Box<dyn Session>, NanError> {
        if mode != Mode::Probe {
            return Err(NanError::Unsupported);
        }
        let mut caps = NanCapabilities {
            protected_tcp: Support::Unsupported,
            unavailable: Some(NanError::Unsupported),
            ..Default::default()
        };
        if cfg!(target_vendor = "apple") {
            caps.publish = Support::Unsupported;
            caps.subscribe = Support::Unsupported;
            caps.pairing = Support::Unsupported;
        }
        #[cfg(target_os = "linux")]
        {
            // No portable peer-specific secure NDP backend. Do not infer support
            // from an nl80211 discovery command or inspect network identifiers.
            match std::fs::read_dir("/sys/class/ieee80211") {
                Ok(mut entries) => {
                    if entries.next().is_none() {
                        caps.unavailable = Some(NanError::MissingCapability)
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    caps.unavailable = Some(NanError::Permission)
                }
                _ => {}
            }
        }
        port.capabilities(caps);
        Ok(Box::new(Desktop))
    }
}
#[cfg(not(any(
    target_os = "android",
    all(target_os = "ios", not(target_abi = "macabi"))
)))]
impl Session for Desktop {
    fn select(&self, _: u64) -> Result<(), NanError> {
        Err(NanError::Unsupported)
    }
    fn read(&self, _: u64) -> Result<(), NanError> {
        Err(NanError::Unsupported)
    }
    fn write(&self, _: u64, _: &[u8]) -> Result<(), NanError> {
        Err(NanError::Unsupported)
    }
    fn stop(&self) {}
}
