//! Delegate callbacks use numeric generations, never borrowed Rust pointers.
use super::*;
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

pub(super) struct Callbacks {
    pub port: Port,
    pending: Mutex<Option<Command>>,
    server: bool,
}
type Registry = Mutex<HashMap<u64, Arc<Callbacks>>>;
fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

pub(super) fn lookup(id: u64) -> Option<Arc<Callbacks>> {
    registry().lock().ok()?.get(&id).cloned()
}

pub(super) fn run(
    port: Port,
    mode: Mode,
    start: impl FnOnce(u64, i32, Device) -> Result<(), BleError>,
    submit: impl Fn(u64, &Operation) -> Result<(), BleError>,
    stop: impl FnOnce(),
) -> Result<(), BleError> {
    let key = port.generation();
    let callbacks = Arc::new(Callbacks {
        port,
        pending: Mutex::default(),
        server: matches!(mode, Mode::Publish),
    });
    registry().lock().unwrap().insert(key, callbacks.clone());
    let mut device = Device([0; 16]);
    let kind = match mode {
        Mode::Probe => 0,
        Mode::Scan => 1,
        Mode::Publish => 2,
        Mode::Connect(peer) => {
            device = peer;
            3
        }
    };
    let result = start(key, kind, device).and_then(|_| {
        if kind == 3 {
            while let Some(command) = future::block_on(callbacks.port.next()) {
                let op = match command.operation() {
                    Operation::Read => Operation::Read,
                    Operation::Write(bytes) => Operation::Write(bytes.clone()),
                };
                let id = command.id();
                *callbacks.pending.lock().unwrap() = Some(command);
                submit(id, &op)?;
            }
        } else {
            future::block_on(callbacks.port.stopped());
        }
        Ok(())
    });
    registry().lock().unwrap().remove(&key);
    stop();
    result
}

impl Callbacks {
    pub fn ready(&self, limits: Limits) {
        let mut caps = BleCapabilities {
            radio: Support::Available,
            permission: Support::Available,
            limits,
            ..Default::default()
        };
        if self.server {
            // The requester-specific bound arrives with OPEN.
            caps.peer_isolation = Support::Available;
            caps.limits = Limits::MAXIMUM;
        }
        let _ = self.port.ready(caps);
    }

    pub fn state(&self, code: i32) {
        match code {
            0 => self.ready(Limits::default()),
            1 => self.port.fail(BleError::Permission),
            2 => self.port.fail(BleError::RadioUnavailable),
            3 => self.port.fail(BleError::NoComplementaryRole),
            5 => self.port.fail(BleError::Disconnected),
            6 => self.port.fail(BleError::UnsupportedProfile),
            7 => self.port.fail(BleError::Cancelled),
            _ => self.port.fail(BleError::Transport),
        }
    }
    pub fn complete(&self, id: u64, value: Vec<u8>) {
        let mut pending = self.pending.lock().unwrap();
        if pending.as_ref().is_some_and(|cmd| cmd.id() == id) {
            let command = pending.take().unwrap();
            drop(pending);
            command.complete(Ok(value));
        }
    }
}
