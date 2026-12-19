//! Provisional service identifiers and single-operation limits.

use crate::BleError::{self, InvalidFragment};

/// The only service advertised by this profile.
pub const SERVICE: &str = "563cd528-e357-4adc-86d9-044b58a38d38";
/// Acknowledged central writes.
pub const UP: &str = "9ebcc812-60bc-46d8-924e-b9543ce124a5";
/// Fresh, requester-specific reads.
pub const DOWN: &str = "e0417f0a-bbea-4894-8998-121e91c7de77";
/// Reserved for optional readiness hints. Polling is always required.
pub const WAKE: &str = "40a49db9-8ada-4c6d-b0d3-badb370c8efa";

pub(crate) const MAX: usize = 4096;
pub(crate) const HEADER: usize = 9;
pub(crate) const EMPTY: u8 = 0x14;
pub(crate) const BUSY: u8 = 0x15;

/// Proven single-operation sizes including the link header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub(crate) up: u16,
    pub(crate) down: u16,
}

impl Default for Limits {
    fn default() -> Self {
        Self { up: 20, down: 20 }
    }
}

impl Limits {
    pub(crate) const MAXIMUM: Self = Self { up: 244, down: 244 };

    /// A lower bound from a single ATT operation, never a long-write maximum.
    #[cfg(any(test, feature = "native"))]
    pub(crate) fn single_value(bytes: usize) -> Self {
        if !(20..=514).contains(&bytes) {
            return Self::default();
        }
        let size = bytes.min(244) as u16;
        Self {
            up: size,
            down: size,
        }
    }

    #[cfg(any(
        test,
        all(
            feature = "native",
            any(target_os = "linux", target_os = "android", windows)
        )
    ))]
    pub(crate) fn from_att_mtu(mtu: u16) -> Self {
        Self::single_value(usize::from(mtu.saturating_sub(3)))
    }

    /// Clamp known operation limits to ATT MTU minus three and the profile ceiling.
    pub fn new(mtu: u16, up: u16, down: u16) -> Result<Self, BleError> {
        let cap = mtu.saturating_sub(3).min(244);
        Self::checked(up.min(cap), down.min(cap))
    }
    fn checked(up: u16, down: u16) -> Result<Self, BleError> {
        if !(20..=244).contains(&up) || !(20..=244).contains(&down) {
            return Err(InvalidFragment);
        }
        Ok(Self { up, down })
    }
    pub fn up(self) -> u16 {
        self.up
    }
    pub fn down(self) -> u16 {
        self.down
    }
    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            up: self.up.min(other.up),
            down: self.down.min(other.down),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Setup {
    pub id: u64,
    pub limits: Limits,
}

impl Setup {
    pub fn encode(self, accept: bool) -> Vec<u8> {
        let mut out = vec![0x10 + u8::from(accept)];
        out.extend(self.id.to_be_bytes());
        out.extend(self.limits.up.to_be_bytes());
        out.extend(self.limits.down.to_be_bytes());
        out
    }
    pub fn parse(bytes: &[u8], accept: bool) -> Result<Self, BleError> {
        if bytes.len() != 13 || bytes[0] != 0x10 + u8::from(accept) {
            return Err(InvalidFragment);
        }
        Ok(Self {
            id: u64::from_be_bytes(bytes[1..9].try_into().unwrap()),
            limits: Limits::checked(word(&bytes[9..]), word(&bytes[11..]))?,
        })
    }
    pub fn select(self, local: Limits) -> Self {
        Self {
            limits: self.limits.intersect(local),
            ..self
        }
    }
}

fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub number: u32,
    pub offset: u16,
}

impl Cursor {
    pub fn first() -> Self {
        Self {
            number: 1,
            offset: 0,
        }
    }
    pub fn next(&mut self) -> Result<(), BleError> {
        self.number = self.number.checked_add(1).ok_or(InvalidFragment)?;
        self.offset = 0;
        Ok(())
    }
    fn encode(self, tag: u8) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(self.number.to_be_bytes());
        out.extend(self.offset.to_be_bytes());
        out
    }
    fn parse(bytes: &[u8]) -> Result<Self, BleError> {
        let number = u32::from_be_bytes(bytes[1..5].try_into().unwrap());
        if number == 0 {
            return Err(InvalidFragment);
        }
        Ok(Self {
            number,
            offset: word(&bytes[5..]),
        })
    }
    pub fn advance(self) -> Vec<u8> {
        self.encode(0x13)
    }
    pub fn parse_advance(bytes: &[u8]) -> Result<Self, BleError> {
        if bytes.len() != 7 || bytes[0] != 0x13 {
            return Err(InvalidFragment);
        }
        let next = Self::parse(bytes)?;
        if !(1..=MAX as u16).contains(&next.offset) {
            return Err(InvalidFragment);
        }
        Ok(next)
    }
    pub fn fragment(self, data: &[u8], limit: u16) -> (Vec<u8>, Self) {
        let start = usize::from(self.offset);
        let end = data.len().min(start + usize::from(limit) - HEADER);
        let mut out = self.encode(0x12);
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(&data[start..end]);
        (
            out,
            Self {
                offset: end as u16,
                ..self
            },
        )
    }
    pub fn decode(self, bytes: &[u8], limit: u16, cap: usize) -> Result<(usize, Self), BleError> {
        if bytes.len() <= HEADER
            || bytes.len() > usize::from(limit)
            || bytes[0] != 0x12
            || Self::parse(bytes)? != self
        {
            return Err(InvalidFragment);
        }
        let total = usize::from(word(&bytes[7..]));
        let offset = usize::from(self.offset);
        let end = offset + bytes.len() - HEADER;
        if total > cap || end != total.min(offset + usize::from(limit) - HEADER) {
            return Err(InvalidFragment);
        }
        Ok((
            total,
            Self {
                offset: end as u16,
                ..self
            },
        ))
    }
}
