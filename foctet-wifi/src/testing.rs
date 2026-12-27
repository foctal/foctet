//! Bounded virtual link. Only the radio is simulated. Callers supply real pinned identities.
use super::*;
use backend::{BLOCK, Port, Session};
use std::{collections::VecDeque, sync::Mutex};

#[derive(Default)]
struct Side {
    port: Option<Port>,
    input: VecDeque<u8>,
    read: Option<u64>,
    write: Option<(u64, Vec<u8>)>,
    eof: bool,
    hold: bool,
    ack: Option<u64>,
}
struct Air {
    #[cfg(test)]
    teardown: [Option<async_channel::Receiver<Result<()>>>; 2],
    sides: [Side; 2],
    fragment: usize,
    capacity: usize,
}
#[derive(Clone)]
pub struct Control(Arc<Mutex<Air>>);
struct Radio(Control);
struct Link {
    control: Control,
    index: usize,
    key: u64,
}

pub fn pair() -> (WifiAdapter, WifiAdapter) {
    let (a, b, _) = controlled(BLOCK, 1024 * 1024);
    (a, b)
}
/// Limit receive fragments and each direction's buffered bytes.
pub fn controlled(fragment: usize, capacity: usize) -> (WifiAdapter, WifiAdapter, Control) {
    let control = Control(Arc::new(Mutex::new(Air {
        #[cfg(test)]
        teardown: Default::default(),
        sides: Default::default(),
        fragment: fragment.clamp(1, BLOCK),
        capacity: capacity.clamp(BLOCK, 1024 * 1024),
    })));
    let adapter = || WifiAdapter::new(Radio(control.clone()));
    (adapter(), adapter(), control)
}
impl Control {
    #[cfg(test)]
    pub(crate) fn delay_teardown(&self, station: bool) -> async_channel::Sender<Result<()>> {
        let (tx, rx) = async_channel::bounded(1);
        self.0.lock().unwrap().teardown[station as usize] = Some(rx);
        tx
    }

    pub fn port(&self, station: bool) -> Option<Port> {
        self.0.lock().unwrap().sides[station as usize].port.clone()
    }
    pub fn hold_writes(&self, station: bool, hold: bool) {
        let mut air = self.0.lock().unwrap();
        let side = &mut air.sides[station as usize];
        side.hold = hold;
        if !hold && let Some(id) = side.ack.take() {
            side.port.as_ref().unwrap().complete(id, vec![])
        }
    }
    pub fn eof(&self, station: bool) {
        let mut air = self.0.lock().unwrap();
        air.sides[station as usize].eof = true;
        air.pump()
    }
    pub fn inject(&self, station: bool, bytes: &[u8]) {
        let mut air = self.0.lock().unwrap();
        let i = station as usize;
        assert!(air.sides[i].input.len() + bytes.len() <= air.capacity);
        air.sides[i].input.extend(bytes);
        air.pump()
    }
}
impl Air {
    fn pump(&mut self) {
        for i in 0..2 {
            let (a, b) = self.sides.split_at_mut(1);
            let (src, dst) = if i == 0 {
                (&mut a[0], &mut b[0])
            } else {
                (&mut b[0], &mut a[0])
            };
            for _ in 0..2 {
                if src
                    .write
                    .as_ref()
                    .is_some_and(|(_, v)| dst.input.len() + v.len() <= self.capacity)
                {
                    let (id, data) = src.write.take().unwrap();
                    dst.input.extend(data);
                    if src.hold {
                        src.ack = Some(id)
                    } else {
                        src.port.as_ref().unwrap().complete(id, vec![])
                    }
                }
                if (!dst.input.is_empty() || dst.eof)
                    && let Some(id) = dst.read.take()
                {
                    let n = self.fragment.min(dst.input.len());
                    dst.port
                        .as_ref()
                        .unwrap()
                        .complete(id, dst.input.drain(..n).collect())
                }
            }
        }
    }
}
impl Backend for Radio {
    fn start(&self, mode: Mode, port: Port) -> Result<Box<dyn Session>> {
        let index = usize::from(matches!(mode, Mode::Join(..)));
        let link = Link {
            control: self.0.clone(),
            index,
            key: port.generation(),
        };
        if matches!(mode, Mode::Probe) {
            port.capabilities(WifiCapabilities::default());
        } else {
            match mode {
                Mode::Host(c) => port.bound(
                    if c.method == HostMethod::ApplePeer {
                        backend::Link {
                            ssid: Default::default(),
                            password: Default::default(),
                            endpoint: backend::Endpoint::Service("a".repeat(32)),
                        }
                    } else {
                        backend::Link {
                            ssid: Zeroizing::new("test".into()),
                            password: Zeroizing::new("test-only".into()),
                            endpoint: backend::Endpoint::Address([10, 0, 0, 1].into(), 1234),
                        }
                    },
                    None,
                ),
                Mode::Join(..) => {
                    port.consent();
                    port.verified_path(None);
                }
                Mode::Probe => unreachable!(),
            }
            let mut air = self.0.0.lock().unwrap();
            if air.sides[index].port.is_some() {
                return Err(WifiError::Busy);
            }
            air.sides[index] = Side {
                port: Some(port),
                ..Default::default()
            };
            if air.sides.iter().all(|s| s.port.is_some()) {
                for side in &air.sides {
                    side.port.as_ref().unwrap().tcp_ready()
                }
            }
        }
        Ok(Box::new(link))
    }
}
impl Session for Link {
    #[cfg(test)]
    fn stopped(&self) -> Option<async_channel::Receiver<Result<()>>> {
        self.control.0.lock().unwrap().teardown[self.index].take()
    }

    fn read(&self, id: u64) -> Result<()> {
        let mut air = self.control.0.lock().unwrap();
        air.sides[self.index].read = Some(id);
        air.pump();
        Ok(())
    }
    fn write(&self, id: u64, data: &[u8]) -> Result<()> {
        let mut air = self.control.0.lock().unwrap();
        if air.sides[1 - self.index].port.is_none() {
            return Err(WifiError::NetworkLost);
        }
        air.sides[self.index].write = Some((id, data.to_vec()));
        air.pump();
        Ok(())
    }
    fn stop(&self) -> Result<()> {
        let mut air = self.control.0.lock().unwrap();
        if air.sides[self.index]
            .port
            .as_ref()
            .is_some_and(|p| p.generation() == self.key)
        {
            air.sides[self.index] = Side::default();
            air.sides[1 - self.index].eof = true;
            air.pump()
        }
        Ok(())
    }
}
/// Real localhost TCP with synthetic link metadata for portable tests only.
pub fn loopback() -> WifiAdapter {
    WifiAdapter::new(backend::desktop::Loopback)
}
