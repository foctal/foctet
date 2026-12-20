//! Foreground verification app. Only one trial can own the radio.
#![cfg(any(test, target_os = "ios", target_os = "android"))]
#[cfg(target_os = "ios")]
mod apple;
#[path = "../common/mod.rs"]
mod common;
#[cfg(target_os = "android")]
mod java;

use foctet_ble::{BleAdapter, BleError};
use foctet_core::IdentityKeyPair;
use futures_lite::future;
use std::sync::{Mutex, OnceLock};

struct Trial {
    identity: Option<IdentityKeyPair>,
    stop: Option<async_channel::Sender<()>>,
    log: String,
}
static TRIAL: Mutex<Trial> = Mutex::new(Trial {
    identity: None,
    stop: None,
    log: String::new(),
});

fn fresh_pin() -> String {
    let mut trial = TRIAL.lock().unwrap();
    if trial.stop.is_some() {
        return String::new();
    }
    trial.identity = IdentityKeyPair::try_generate().ok();
    let Some(key) = &trial.identity else {
        trial.log = "Could not generate an identity".into();
        return String::new();
    };
    let pin = key.public_key().map(|b| format!("{b:02x}")).concat();
    trial.log = "Verify both public pins independently before starting.".into();
    pin
}

fn status() -> String {
    TRIAL.lock().unwrap().log.clone()
}

fn cancel() {
    if let Some(stop) = &TRIAL.lock().unwrap().stop {
        stop.close();
    }
}

fn report(line: String) {
    let mut trial = TRIAL.lock().unwrap();
    trial.log.push_str(&line);
    trial.log.push('\n');
}

fn start(peer: &str, central: bool, extended: bool) {
    static ADAPTER: OnceLock<Result<BleAdapter, BleError>> = OnceLock::new();
    let mut trial = TRIAL.lock().unwrap();
    if trial.stop.is_some() {
        return;
    }
    let Some(identity) = trial.identity.as_ref() else {
        trial.log = "Generate fresh pins for each trial.".into();
        return;
    };
    let Some(pin) = common::decode_pin(peer).filter(|p| p != &identity.public_key()) else {
        trial.log = "Enter the other device's 64 hexadecimal digits.".into();
        return;
    };
    let identity = trial.identity.take().unwrap();
    let (tx, rx) = async_channel::bounded::<()>(1);
    trial.stop = Some(tx);
    trial.log = "Starting\n".into();
    let worker = std::thread::Builder::new()
        .name("ble-check".into())
        .spawn(move || {
            let result = future::block_on(future::or(
                async {
                    let _ = rx.recv().await;
                    Err(BleError::Cancelled)
                },
                async {
                    let adapter = ADAPTER
                        .get_or_init(BleAdapter::native)
                        .as_ref()
                        .map_err(|e| *e)?;
                    common::run(adapter, identity, pin, central, extended, report).await
                },
            ));
            let mut trial = TRIAL.lock().unwrap();
            trial.stop = None;
            match result {
                Ok(()) => trial.log.push_str("Orderly close completed"),
                Err(e) => trial.log.push_str(&format!("Stopped: {e}")),
            }
        });
    if worker.is_err() {
        trial.stop = None;
        trial.log = "Worker unavailable".into();
    }
}

#[cfg(test)]
#[test]
fn malformed_or_local_pin_never_starts_the_radio() {
    let pin = fresh_pin();
    assert_eq!(pin.len(), 64);
    assert!(common::decode_pin(&pin.to_uppercase()).is_some());
    for input in [
        pin.clone(),
        "é".repeat(32),
        "+0".repeat(32),
        pin[..62].into(),
        format!("{pin}00"),
    ] {
        start(&input, true, false);
        assert!(status().starts_with("Enter the other device"));
        assert!(TRIAL.lock().unwrap().stop.is_none());
    }
    assert_ne!(fresh_pin(), pin);
    cancel();
}
