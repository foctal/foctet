//! Foreground verification app. Only one trial can own the radio.
#![cfg(any(test, target_os = "ios", target_os = "android"))]
#[cfg(target_os = "ios")]
mod apple;
#[path = "../common/mod.rs"]
mod common;
#[cfg(target_os = "android")]
mod java;
#[cfg(feature = "test-util")]
mod self_test;

use foctet_core::IdentityKeyPair;
use foctet_nan::{NanAdapter, NanError};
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
    let mut trial = TRIAL.lock().unwrap();
    trial.identity = None;
    if let Some(stop) = &trial.stop {
        stop.close();
    }
}

fn report(line: String) {
    let mut trial = TRIAL.lock().unwrap();
    trial.log.push_str(&line);
    trial.log.push('\n');
}

fn start(peer: &str, subscriber: bool, extended: bool) {
    static ADAPTER: OnceLock<Result<NanAdapter, NanError>> = OnceLock::new();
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
    spawn(&mut trial, "Orderly close completed", async move {
        let adapter = ADAPTER
            .get_or_init(NanAdapter::native)
            .as_ref()
            .map_err(|e| *e)?;
        common::run(adapter, identity, pin, subscriber, extended, report).await
    });
}

#[cfg(all(feature = "test-util", any(target_os = "ios", target_os = "android")))]
fn offline() {
    let mut trial = TRIAL.lock().unwrap();
    if trial.stop.is_none() {
        trial.identity = None;
        spawn(&mut trial, "Local self-test passed", self_test::run());
    }
}

fn spawn(
    trial: &mut Trial,
    success: &'static str,
    work: impl Future<Output = Result<(), NanError>> + Send + 'static,
) {
    let (tx, rx) = async_channel::bounded::<()>(1);
    trial.stop = Some(tx);
    trial.log = "Starting\n".into();
    let worker = std::thread::Builder::new()
        .name("nan-check".into())
        .spawn(move || {
            let result = future::block_on(future::or(
                async {
                    let _ = rx.recv().await;
                    Err(NanError::Cancelled)
                },
                work,
            ));
            let mut trial = TRIAL.lock().unwrap();
            trial.stop = None;
            match result {
                Ok(()) => trial.log.push_str(success),
                Err(e) => trial.log.push_str(&format!("Stopped: {e}")),
            }
        });
    if worker.is_err() {
        trial.stop = None;
        trial.log = "Worker unavailable".into();
    }
}

#[cfg(target_os = "android")]
fn discovery_check(subscriber: bool) {
    let mut trial = TRIAL.lock().unwrap();
    if trial.stop.is_some() {
        return;
    }
    trial.identity = None;
    spawn(
        &mut trial,
        "Discovery registration passed. Stop requested.",
        async move {
            let adapter = NanAdapter::native()?;
            report(format!("Native probe {:?}", adapter.capabilities().await?));
            let start = std::time::Instant::now();
            let dwell = std::time::Duration::from_secs(3);
            if subscriber {
                let mut scan = adapter.subscribe(Default::default()).await?;
                report(format!(
                    "Attached, onSubscribeStarted in {:.2?}",
                    start.elapsed()
                ));
                future::or(
                    async {
                        if scan.next().await?.is_some() {
                            report(format!(
                                "onServiceDiscovered in {:.2?}. Unauthenticated, no selection.",
                                start.elapsed()
                            ));
                        }
                        std::future::pending::<Result<(), NanError>>().await
                    },
                    async {
                        futures_timer::Delay::new(dwell).await;
                        Ok(())
                    },
                )
                .await?;
                scan.cancel();
            } else {
                let listener = adapter.publish(Default::default()).await?;
                report(format!(
                    "Attached, onPublishStarted in {:.2?}",
                    start.elapsed()
                ));
                futures_timer::Delay::new(dwell).await;
                listener.close();
            }
            Ok(())
        },
    );
}

#[cfg(all(test, feature = "test-util"))]
#[test]
fn offline_check_rejects_mismatch_and_reconnects() {
    future::block_on(self_test::run()).unwrap();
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
    assert!(TRIAL.lock().unwrap().identity.is_none());
}
