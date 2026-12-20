//! A host is snapshotted for the lifetime of each lease. Numeric keys never
//! refer to native pointers and are removed before dispatching shutdown.
use super::*;
use std::collections::HashMap;
#[cfg(all(not(test), target_os = "ios"))]
#[path = "apple.rs"]
mod platform;
#[cfg(all(not(test), target_os = "android"))]
#[path = "android.rs"]
mod platform;
#[cfg(test)]
mod platform {
    use super::*;
    pub(super) struct Host(pub NanError);
    impl Host {
        pub(super) fn command(
            &self,
            key: u64,
            kind: i32,
            _: u64,
            _: &[u8],
        ) -> Result<(), NanError> {
            if kind == 0 {
                return Err(self.0);
            }
            if kind == 1 || kind == 2 {
                event(key, 8, 0, vec![]);
                event(key, 2, 1, vec![])
            }
            Ok(())
        }
    }
}
use platform::Host;

fn registry() -> &'static Mutex<HashMap<u64, Port>> {
    static PORTS: OnceLock<Mutex<HashMap<u64, Port>>> = OnceLock::new();
    PORTS.get_or_init(Default::default)
}
static HOST: Mutex<Option<Arc<Host>>> = Mutex::new(None);
fn install(host: Host) {
    let old = HOST.lock().unwrap().replace(Arc::new(host));
    drop(old);
}
fn event(key: u64, code: i32, op: u64, data: Vec<u8>) {
    let port = registry().lock().unwrap().get(&key).cloned();
    let Some(p) = port else { return };
    use NanError::*;
    match code {
        1 => {
            let bit = |mask| {
                if op & mask != 0 {
                    Support::Available
                } else {
                    Support::Unsupported
                }
            };
            p.capabilities(NanCapabilities::new(
                bit(1),
                bit(2),
                bit(4),
                bit(8),
                bit(16),
                if op & 24 == 0 {
                    Support::Unsupported
                } else {
                    Support::Available
                },
            ));
        }
        2 => p.discovered(op),
        3 => p.verified_path(),
        4 => p.tcp_ready(),
        5 => p.complete(op, data),
        6 => p.require_pairing(),
        7 => p.paired(),
        8 => p.registered(),
        _ => p.fail(match code {
            -2 => MissingCapability,
            -3 => Permission,
            -4 => RadioUnavailable,
            -5 => NoResources,
            -6 => PairingRequired,
            -7 => PairingDenied,
            -8 => Incompatible(Phase::Pairing),
            -9 => Entitlement,
            -10 => UndeclaredService,
            -11 => StalePeer,
            -12 => PathLost,
            -13 => PathUnavailable,
            -14 => Incompatible(Phase::DataPath),
            _ => Io,
        }),
    }
}
pub(super) struct Native;
struct Job {
    host: Arc<Host>,
    key: u64,
}
impl Backend for Native {
    fn start(&self, mode: Mode, service: &str, port: Port) -> Result<Box<dyn Session>, NanError> {
        let host = HOST
            .lock()
            .unwrap()
            .clone()
            .ok_or(NanError::BridgeUnavailable)?;
        let key = port.generation();
        let kind = match mode {
            Mode::Probe => 0,
            Mode::Publish => 1,
            Mode::Subscribe => 2,
        };
        if mode != Mode::Probe {
            port.defer_registration();
        }
        registry().lock().unwrap().insert(key, port);
        let job = Job { host, key };
        job.host
            .command(key, kind, 0, service.as_bytes())
            .inspect_err(|_| job.stop())?;
        Ok(Box::new(job))
    }
}
impl Session for Job {
    fn select(&self, peer: u64) -> Result<(), NanError> {
        self.host.command(self.key, 3, peer, &[])
    }
    fn read(&self, id: u64) -> Result<(), NanError> {
        self.host.command(self.key, 4, id, &[])
    }
    fn write(&self, id: u64, bytes: &[u8]) -> Result<(), NanError> {
        self.host.command(self.key, 5, id, bytes)
    }
    fn stop(&self) {
        registry().lock().unwrap().remove(&self.key);
        let _ = self.host.command(self.key, 6, 0, &[]);
    }
}

#[cfg(test)]
#[test]
fn host_replacement_and_retired_callbacks() {
    future::block_on(async {
        let adapter = NanAdapter::new(Native);
        assert_eq!(
            adapter.capabilities().await.err(),
            Some(NanError::BridgeUnavailable)
        );
        for error in [
            NanError::Permission,
            NanError::RadioUnavailable,
            NanError::Entitlement,
            NanError::UndeclaredService,
            NanError::Incompatible(Phase::Pairing),
        ] {
            install(Host(error));
            assert_eq!(adapter.capabilities().await.err(), Some(error));
        }
        let mut scan = adapter.subscribe(Default::default()).await.unwrap();
        let old = scan.lease.port.generation();
        assert!(scan.next().await.unwrap().is_some());
        install(Host(NanError::NoResources));
        scan.cancel();
        let mut scan = adapter.subscribe(Default::default()).await.unwrap();
        event(old, -12, 0, vec![]);
        assert!(scan.next().await.unwrap().is_some());
        let key = scan.lease.port.generation();
        event(key, -3, 0, vec![]);
        assert_eq!(scan.next().await.err(), Some(NanError::Permission));
        scan.cancel();
        HOST.lock().unwrap().take();
    })
}
