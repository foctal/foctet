//! In-memory ATT radio. The normal link, authentication and channel run unchanged.
use crate::{
    backend::{Operation, Port},
    *,
};
use std::sync::Mutex;

#[derive(Default)]
struct Air {
    published: Mutex<Option<Port>>,
    #[cfg(test)]
    fault: std::sync::atomic::AtomicU8,
    #[cfg(test)]
    pause: Mutex<Option<Pause>>,
    #[cfg(test)]
    last_was_advance: std::sync::atomic::AtomicBool,
}
struct Radio(Arc<Air>, Limits);

/// A central and a peripheral with independent admission buckets.
pub fn pair(central: Limits, peripheral: Limits) -> (BleAdapter, BleAdapter) {
    let air = Arc::new(Air::default());
    (
        BleAdapter::new(Radio(air.clone(), central)),
        BleAdapter::new(Radio(air, peripheral)),
    )
}

impl Backend for Radio {
    fn run(&self, mode: Mode, port: Port) -> Result<(), BleError> {
        use Support::Available;
        let caps = BleCapabilities {
            radio: Available,
            permission: Available,
            scan: Available,
            advertise: Available,
            gatt_client: Available,
            gatt_server: Available,
            peer_isolation: Available,
            limits: self.1,
        };
        let peer = Device([1; 16]);
        future::block_on(async {
            match mode {
                Mode::Probe => port.ready(caps)?,
                Mode::Publish => {
                    *self.0.published.lock().unwrap() = Some(port.clone());
                    port.ready(caps)?;
                    port.stopped().await;
                    let mut slot = self.0.published.lock().unwrap();
                    if slot
                        .as_ref()
                        .is_some_and(|p| p.generation() == port.generation())
                    {
                        *slot = None;
                    }
                }
                Mode::Scan => {
                    port.ready(caps)?;
                    if self.0.published.lock().unwrap().is_some() {
                        port.discovered(peer, -42);
                    }
                    port.stopped().await;
                }
                Mode::Connect(_) => {
                    let remote = self
                        .0
                        .published
                        .lock()
                        .unwrap()
                        .clone()
                        .ok_or(BleError::StaleConnection)?;
                    port.ready(caps)?;
                    while let Some(command) = port.next().await {
                        let op = match command.operation() {
                            Operation::Read => Operation::Read,
                            Operation::Write(v) => {
                                let data = v.clone();
                                #[cfg(test)]
                                let data = self.0.inject(data);
                                Operation::Write(data)
                            }
                        };
                        #[cfg(test)]
                        let pause = self.0.pause_at(&op);
                        #[cfg(test)]
                        if let Some(stop) = &pause
                            && !stop.after
                        {
                            stop.reached.try_send(()).unwrap();
                            port.stopped().await;
                            break;
                        }
                        #[cfg(test)]
                        self.0.last_was_advance.store(
                            matches!(&op, Operation::Write(v) if v.first() == Some(&0x13)),
                            std::sync::atomic::Ordering::Relaxed,
                        );
                        let result = remote.request(peer, op).await;
                        #[cfg(test)]
                        if let Some(stop) = pause {
                            stop.reached.try_send(()).unwrap();
                            port.stopped().await;
                            break;
                        }
                        command.complete(result);
                    }
                    remote.fail(BleError::Closed);
                }
            }
            Ok(())
        })
    }
}
#[cfg(test)]
struct Pause {
    opcode: u8,
    number: u32,
    after: bool,
    reached: async_channel::Sender<()>,
}

#[cfg(test)]
impl Air {
    fn pause_at(&self, op: &Operation) -> Option<Pause> {
        let Operation::Write(bytes) = op else {
            return None;
        };
        let mut lock = self.pause.lock().unwrap();
        let pause = lock.as_ref()?;
        if bytes.first() == Some(&pause.opcode) && bytes[1..5] == pause.number.to_be_bytes() {
            lock.take()
        } else {
            None
        }
    }
    fn inject(&self, mut bytes: Vec<u8>) -> Vec<u8> {
        if bytes[0] == 0x12 && self.fault.swap(0, std::sync::atomic::Ordering::SeqCst) == 1 {
            *bytes.last_mut().unwrap() ^= 1;
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{auth, connect};
    use std::sync::atomic::Ordering;

    #[test]
    fn orderly_close_retires_publication_before_return() {
        future::block_on(async {
            let limits = Limits::default();
            let air = Arc::new(Air::default());
            let a = BleAdapter::new(Radio(air.clone(), limits));
            let b = BleAdapter::new(Radio(air.clone(), limits));
            let (x, y) = connect(&a, &b, auth(1, 2, "close"), auth(2, 1, "close"), limits).await;
            let mut y = y.unwrap();
            let (closed, ()) = future::zip(x.unwrap().close(), async {
                assert_eq!(y.recv().await, Err(BleError::Closed));
                assert!(air.published.lock().unwrap().is_none());
            })
            .await;
            closed.unwrap();
            assert!(air.last_was_advance.load(Ordering::Relaxed));
        });
    }

    #[test]
    fn cancelled_marker_rekey_and_payload_are_terminal() {
        future::block_on(async {
            let limits = Limits::new(247, 244, 244).unwrap();
            for number in [3, 4, 5] {
                for after in [false, true] {
                    let air = Arc::new(Air::default());
                    let a = BleAdapter::new(Radio(air.clone(), limits));
                    let b = BleAdapter::new(Radio(air.clone(), limits));
                    let (x, y) =
                        connect(&a, &b, auth(1, 2, "cancel"), auth(2, 1, "cancel"), limits).await;
                    let mut x = x.unwrap();
                    let mut y = y.unwrap();
                    x.rotation_due();
                    let (reached, rx) = async_channel::bounded(1);
                    *air.pause.lock().unwrap() = Some(Pause {
                        opcode: 0x12,
                        number,
                        after,
                        reached,
                    });
                    let (result, received) = future::zip(
                        future::or(x.send(b"one"), async {
                            rx.recv().await.unwrap();
                            Err(BleError::Cancelled)
                        }),
                        y.recv(),
                    )
                    .await;
                    assert_eq!(result, Err(BleError::Cancelled));
                    assert_eq!(x.send(b"retry").await, Err(BleError::Closed));
                    if number == 5 && after {
                        assert_eq!(received.unwrap(), b"one");
                    } else {
                        assert!(received.is_err());
                    }
                }
            }
        })
    }

    #[test]
    fn cancelled_down_advance_during_rekey_never_delivers_unacknowledged_data() {
        future::block_on(async {
            let limits = Limits::new(247, 244, 244).unwrap();
            // Rotate once to give the peripheral the next rekey turn.
            for number in [3, 4, 5] {
                for after in [false, true] {
                    let air = Arc::new(Air::default());
                    let a = BleAdapter::new(Radio(air.clone(), limits));
                    let b = BleAdapter::new(Radio(air.clone(), limits));
                    let (x, y) =
                        connect(&a, &b, auth(1, 2, "down"), auth(2, 1, "down"), limits).await;
                    let (mut x, mut y) = (x.unwrap(), y.unwrap());
                    x.rotation_due();
                    x.send(b"turn").await.unwrap();
                    assert_eq!(y.recv().await.unwrap(), b"turn");
                    y.rotation_due();
                    let (reached, rx) = async_channel::bounded(1);
                    *air.pause.lock().unwrap() = Some(Pause {
                        opcode: 0x13,
                        number,
                        after,
                        reached,
                    });
                    let (received, sent) = future::zip(
                        future::or(x.recv(), async {
                            rx.recv().await.unwrap();
                            Err(BleError::Cancelled)
                        }),
                        y.send(b"down"),
                    )
                    .await;
                    assert_eq!(received, Err(BleError::Cancelled));
                    assert_eq!(x.recv().await, Err(BleError::Closed));
                    assert_eq!(sent.is_ok(), number == 5 && after);
                }
            }
        });
    }

    #[test]
    fn tamper_is_terminal_and_new_generation_ignores_old_callbacks() {
        future::block_on(async {
            let air = Arc::new(Air::default());
            let a = BleAdapter::new(Radio(air.clone(), Limits::default()));
            let b = BleAdapter::new(Radio(air.clone(), Limits::default()));
            let open = || {
                connect(
                    &a,
                    &b,
                    auth(1, 2, "test"),
                    auth(2, 1, "test"),
                    Limits::default(),
                )
            };
            let (x, y) = open().await;
            let mut x = x.unwrap();
            let mut y = y.unwrap();
            let old = air.published.lock().unwrap().clone().unwrap();
            let other = Device([9; 16]);
            assert_eq!(
                old.request(other, Operation::Read).await,
                Err(BleError::PeerIsolation)
            );
            assert_eq!(
                old.request(other, Operation::Write(vec![0x13])).await,
                Err(BleError::PeerIsolation)
            );
            air.fault.store(1, Ordering::SeqCst);
            x.send(b"authenticated").await.unwrap();
            assert!(y.recv().await.is_err());
            assert_eq!(y.recv().await, Err(BleError::Closed));
            drop(x);
            old.stopped().await;
            while b.0.listener.active() != 0 {
                future::yield_now().await;
            }
            let (x, y) = open().await;
            let mut x = x.unwrap();
            let mut y = y.unwrap();
            let new = air.published.lock().unwrap().clone().unwrap();
            assert_ne!(old.generation(), new.generation());
            old.fail(BleError::RadioUnavailable);
            y.send(b"fresh").await.unwrap();
            assert_eq!(x.recv().await.unwrap(), b"fresh");
            new.fail(BleError::RadioUnavailable);
            assert_eq!(y.recv().await, Err(BleError::RadioUnavailable));
        });
    }
}
