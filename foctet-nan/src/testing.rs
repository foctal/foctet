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

pub fn pair() -> (NanAdapter, NanAdapter) {
    let (a, b, _) = controlled(BLOCK, 1024 * 1024);
    (a, b)
}
/// Limit receive fragments and each direction's buffered bytes.
pub fn controlled(fragment: usize, capacity: usize) -> (NanAdapter, NanAdapter, Control) {
    let control = Control(Arc::new(Mutex::new(Air {
        sides: Default::default(),
        fragment: fragment.clamp(1, BLOCK),
        capacity: capacity.clamp(BLOCK, 1024 * 1024),
    })));
    let adapter = || NanAdapter::new(Radio(control.clone()));
    (adapter(), adapter(), control)
}
impl Control {
    pub fn port(&self, subscriber: bool) -> Option<Port> {
        self.0.lock().unwrap().sides[subscriber as usize]
            .port
            .clone()
    }
    pub fn hold_writes(&self, subscriber: bool, hold: bool) {
        let mut air = self.0.lock().unwrap();
        let side = &mut air.sides[subscriber as usize];
        side.hold = hold;
        if !hold && let Some(id) = side.ack.take() {
            side.port.as_ref().unwrap().complete(id, vec![])
        }
    }
    #[cfg(test)]
    pub(crate) fn pending_control(&self, subscriber: bool) -> bool {
        use foctet_core::{FRAME_HEADER_LEN, FrameHeader};
        let mut air = self.0.lock().unwrap();
        let bytes = air.sides[subscriber as usize].input.make_contiguous();
        let first = FrameHeader::decode(&bytes[..FRAME_HEADER_LEN]).unwrap();
        let offset = FRAME_HEADER_LEN + first.ct_len as usize;
        let Some(header) = bytes.get(offset..offset + FRAME_HEADER_LEN) else {
            return false;
        };
        FrameHeader::decode(header).unwrap().flags & foctet_core::frame::flags::IS_CONTROL != 0
    }
    pub fn eof(&self, subscriber: bool) {
        let mut air = self.0.lock().unwrap();
        air.sides[subscriber as usize].eof = true;
        air.pump()
    }
    pub fn inject(&self, subscriber: bool, bytes: &[u8]) {
        let mut air = self.0.lock().unwrap();
        let i = subscriber as usize;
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
    fn start(&self, mode: Mode, _: &str, port: Port) -> Result<Box<dyn Session>, NanError> {
        let index = usize::from(mode == Mode::Subscribe);
        let link = Link {
            control: self.0.clone(),
            index,
            key: port.generation(),
        };
        if mode == Mode::Probe {
            port.capabilities(NanCapabilities::default());
        } else {
            let mut air = self.0.0.lock().unwrap();
            if air.sides[index].port.is_some() {
                return Err(NanError::NoResources);
            }
            air.sides[index] = Side {
                port: Some(port),
                ..Default::default()
            };
            if air.sides.iter().all(|s| s.port.is_some()) {
                for side in &air.sides {
                    side.port.as_ref().unwrap().discovered(1)
                }
            }
        }
        Ok(Box::new(link))
    }
}
impl Session for Link {
    fn select(&self, _: u64) -> Result<(), NanError> {
        let port = self
            .control
            .port(self.index == 1)
            .ok_or(NanError::StalePeer)?;
        port.verified_path();
        port.tcp_ready();
        Ok(())
    }
    fn read(&self, id: u64) -> Result<(), NanError> {
        let mut air = self.control.0.lock().unwrap();
        air.sides[self.index].read = Some(id);
        air.pump();
        Ok(())
    }
    fn write(&self, id: u64, data: &[u8]) -> Result<(), NanError> {
        let mut air = self.control.0.lock().unwrap();
        if air.sides[1 - self.index].port.is_none() {
            return Err(NanError::PathLost);
        }
        air.sides[self.index].write = Some((id, data.to_vec()));
        air.pump();
        Ok(())
    }
    fn stop(&self) {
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
    }
}
