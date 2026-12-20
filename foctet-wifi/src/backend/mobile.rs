//! Keys are generations, never pointers. Snapshot the installed callback until stop.
use super::*;
use std::collections::HashMap;
#[cfg(target_vendor = "apple")]
#[path = "apple.rs"]
mod platform;
#[cfg(target_os = "android")]
#[path = "android.rs"]
mod platform;
use platform::Host;
static HOST: Mutex<Option<Arc<Host>>> = Mutex::new(None);
fn install(host: Host) {
    let old = HOST.lock().unwrap().replace(Arc::new(host));
    drop(old);
}
type Registry = Mutex<HashMap<u64, (Port, Option<HostMethod>)>>;
fn registry() -> &'static Registry {
    static PORTS: OnceLock<Registry> = OnceLock::new();
    PORTS.get_or_init(Default::default)
}
type Stops = Mutex<HashMap<u64, Sender<Result<()>>>>;
fn shutdowns() -> &'static Stops {
    static STOPS: OnceLock<Stops> = OnceLock::new();
    STOPS.get_or_init(Default::default)
}
fn event(key: u64, code: i32, op: u64, data: Vec<u8>) {
    if code == 7 || code == -13 {
        let complete = shutdowns().lock().unwrap().remove(&key);
        if let Some(tx) = complete {
            let _ = tx.try_send(if code == 7 {
                Ok(())
            } else {
                Err(WifiError::Cleanup)
            });
        }
        return;
    }
    let data = Zeroizing::new(data);
    let entry = registry().lock().unwrap().get(&key).cloned();
    let Some((p, method)) = entry else { return };
    use WifiError::*;
    let band = match op {
        2 => Some(Band::Ghz2),
        5 => Some(Band::Ghz5),
        _ => None,
    };
    match code {
        1 => {
            let bit = |n: u64| {
                if op & n != 0 {
                    Support::Available
                } else {
                    Support::Unavailable(Unsupported)
                }
            };
            p.capabilities(WifiCapabilities {
                host: [bit(1), bit(2), bit(4), bit(8), bit(16)],
                station: bit(32),
                apple_browser: bit(64),
                custom_lohs: bit(128),
                permission: if op & 256 != 0 {
                    Support::Available
                } else if op & 512 != 0 {
                    Support::Unavailable(Permission)
                } else {
                    Support::Unknown
                },
                ..Default::default()
            })
        }
        2 => match method
            .ok_or(Unsupported)
            .and_then(|m| profile::parse_link(m, &data))
        {
            Ok(l) => p.bound(l, band),
            Err(e) => p.fail(e),
        },
        3 => p.verified_path(band),
        4 => {
            p.path_evidence(match (method, op) {
                (Some(HostMethod::ApplePeer), 2) => PathEvidence::ApplePeerLinkLocal,
                (Some(HostMethod::ApplePeer), _) => PathEvidence::ApplePeerEligible,
                (_, 1) => PathEvidence::NewWifiRoute,
                _ => PathEvidence::ScopedNetwork,
            });
            p.tcp_ready()
        }
        5 => {
            let mut data = data;
            p.complete(op, std::mem::take(&mut *data))
        }
        6 => p.consent(),
        _ => p.fail(match code {
            -2 => Unsupported,
            -3 => Permission,
            -4 => RadioUnavailable,
            -5 => Busy,
            -6 => UserDeclined,
            -7 => Conflict,
            -8 => Creation,
            -9 => Association,
            -10 => NoAddress,
            -11 => PathUnverifiable,
            -12 => NetworkLost,
            -13 => Cleanup,
            _ => Io,
        }),
    }
}
pub(super) struct Native;
struct Job {
    done: Receiver<Result<()>>,
    key: u64,
    host: Arc<Host>,
}
impl Backend for Native {
    fn start(&self, mode: Mode, p: Port) -> Result<Box<dyn Session>> {
        #[cfg(target_os = "macos")]
        if HOST.lock().unwrap().is_none() {
            unsafe extern "C" {
                fn foctet_wifi_apple_start();
            }
            // SAFETY: linked Swift installs a process-lifetime C callback and takes no arguments.
            unsafe { foctet_wifi_apple_start() }
        }
        let host = HOST
            .lock()
            .unwrap()
            .clone()
            .ok_or(WifiError::BridgeUnavailable)?;
        let key = p.generation();
        let mut data = Zeroizing::new(Vec::with_capacity(512));
        let (kind, method) = match mode {
            Mode::Probe => (0, None),
            Mode::Host(c) => {
                data.extend([c.method as u8, c.link.band as u8, c.custom_lohs as u8]);
                if c.method == HostMethod::ApplePeer {
                    data.extend(
                        profile::random()?
                            .map(|b| format!("{b:02x}"))
                            .concat()
                            .as_bytes(),
                    )
                }
                (1, Some(c.method))
            }
            Mode::Join(m, c, link) => {
                data.extend([m as u8, c.band as u8]);
                profile::put_link(&mut data, &link);
                (2, Some(m))
            }
        };
        registry().lock().unwrap().insert(key, (p, method));
        let (tx, done) = bounded(1);
        shutdowns().lock().unwrap().insert(key, tx);
        let job = Job { key, host, done };
        job.host.command(key, kind, 0, &data).inspect_err(|_| {
            let _ = job.stop();
        })?;
        Ok(Box::new(job))
    }
}
impl Session for Job {
    fn read(&self, id: u64) -> Result<()> {
        self.host.command(self.key, 4, id, &[])
    }
    fn write(&self, id: u64, data: &[u8]) -> Result<()> {
        self.host.command(self.key, 5, id, data)
    }
    fn stopped(&self) -> Option<Receiver<Result<()>>> {
        Some(self.done.clone())
    }
    fn stop(&self) -> Result<()> {
        registry().lock().unwrap().remove(&self.key);
        self.host.command(self.key, 6, 0, &[])
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        shutdowns().lock().unwrap().remove(&self.key);
    }
}
