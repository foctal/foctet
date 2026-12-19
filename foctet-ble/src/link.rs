//! One assembler and one immutable outgoing fragment per link.
use crate::{
    profile::{Cursor, HEADER, MAX},
    *,
};
use BleError::InvalidFragment;
use async_channel::Sender;

#[derive(Default)]
pub(crate) struct Clock {
    started: Option<Instant>,
    progress: Option<Instant>,
}
impl Clock {
    pub fn tick(&mut self) {
        let now = Instant::now();
        self.started.get_or_insert(now);
        self.progress = Some(now);
    }
    pub fn deadline(&self, end: &mut (Instant, Phase)) {
        for (start, seconds, phase) in [
            (self.started, 120, Phase::Message),
            (self.progress, 5, Phase::Progress),
        ] {
            if let Some(t) = start {
                let next = t + Duration::from_secs(seconds);
                if next < end.0 {
                    *end = (next, phase);
                }
            }
        }
    }
}

pub(crate) struct Incoming {
    cursor: Cursor,
    total: usize,
    bytes: Vec<u8>,
    pub clock: Clock,
}

impl Incoming {
    #[cfg(test)]
    pub fn allocated(&self) -> usize {
        self.bytes.capacity()
    }
    pub fn new() -> Self {
        Self {
            cursor: Cursor::first(),
            total: 0,
            bytes: Vec::new(),
            clock: Clock::default(),
        }
    }
    pub fn partial(&self) -> bool {
        self.total != 0
    }
    pub fn hello_done(&self) -> bool {
        self.cursor.number > 1
    }
    pub fn push(&mut self, bytes: &[u8], limit: u16, active: bool) -> Result<Cursor, BleError> {
        if !active && self.hello_done() {
            return Err(InvalidFragment);
        }
        let cap = if active {
            MAX
        } else {
            foctet_core::MAX_CONTROL_MESSAGE_LEN
        };
        let (total, end) = self.cursor.decode(bytes, limit, cap)?;
        if !self.partial() {
            self.total = total;
            self.bytes = Vec::with_capacity(total);
        } else if self.total != total {
            return Err(InvalidFragment);
        }
        self.bytes.extend_from_slice(&bytes[HEADER..]);
        self.cursor = end;
        self.clock.tick();
        Ok(end)
    }
    /// For Down this runs only after the ADVANCE write succeeded.
    pub fn finish(&mut self) -> Result<Option<Vec<u8>>, BleError> {
        if self.bytes.len() != self.total {
            return Ok(None);
        }
        self.cursor.next()?;
        self.total = 0;
        self.clock = Clock::default();
        Ok(Some(std::mem::take(&mut self.bytes)))
    }
}

pub(crate) struct Send {
    pub data: Vec<u8>,
    pub done: Sender<()>,
}
pub(crate) struct Outgoing {
    cursor: Cursor,
    send: Option<Send>,
    exposed: Option<Cursor>,
    pub clock: Clock,
}
impl Outgoing {
    pub fn new() -> Self {
        Self {
            cursor: Cursor::first(),
            send: None,
            exposed: None,
            clock: Clock::default(),
        }
    }
    pub fn pending(&self) -> bool {
        self.send.is_some()
    }
    pub fn partial(&self) -> bool {
        self.cursor.offset > 0
    }
    pub fn start(&mut self, send: Send) -> Result<(), BleError> {
        if self.pending() || send.data.is_empty() || send.data.len() > MAX {
            return Err(InvalidFragment);
        }
        self.send = Some(send);
        self.clock.tick();
        Ok(())
    }
    pub fn expose(&mut self, limit: u16) -> Option<(Vec<u8>, Cursor)> {
        let (bytes, end) = self.cursor.fragment(&self.send.as_ref()?.data, limit);
        self.exposed = Some(end);
        Some((bytes, end))
    }
    pub fn advance(&mut self, end: Cursor) -> Result<(), BleError> {
        if self.exposed.take() != Some(end) {
            return Err(InvalidFragment);
        }
        self.cursor = end;
        self.clock.tick();
        if usize::from(end.offset) == self.send.as_ref().ok_or(InvalidFragment)?.data.len() {
            self.cursor.next()?;
            self.clock = Clock::default();
            let _ = self.send.take().unwrap().done.try_send(());
        }
        Ok(())
    }
}
