//! Strict, bounded Wi-Fi v1 parsers. Provisioning bytes require a confidential channel.
use super::*;
use WifiError::{InvalidOffer, Malformed, TooLarge};
use backend::{Endpoint, Link};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
pub const MAX: usize = 262144;
pub(crate) const RANGE: std::ops::RangeInclusive<usize> = 4096..=MAX;
pub const SERVICE: &str = "_foctet-wifi._tcp";
type Id = [u8; 16];
pub(crate) fn random() -> Result<Id> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| WifiError::Io)?;
    Ok(id)
}
pub(crate) fn protocol(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| (32..=126).contains(&b))
}
pub(crate) fn prefix(kind: u8, id: Id) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(Vec::with_capacity(512));
    b.extend(b"FWBO\x01");
    b.push(kind);
    b.extend(id);
    b
}
pub(crate) fn text(b: &mut Vec<u8>, s: &str) {
    b.push(s.len() as u8);
    b.extend(s.as_bytes())
}
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (v, rest) = self.0.split_first_chunk().ok_or(InvalidOffer)?;
        self.0 = rest;
        Ok(*v)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take::<1>()?[0])
    }
    fn short(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take()?))
    }
    fn text(&mut self) -> Result<&'a str> {
        let n = self.byte()?;
        let (b, rest) = self.0.split_at_checked(n.into()).ok_or(InvalidOffer)?;
        self.0 = rest;
        std::str::from_utf8(b).map_err(|_| InvalidOffer)
    }
    fn protocol(&mut self) -> Result<&'a str> {
        let s = self.text()?;
        if protocol(s) {
            Ok(s)
        } else {
            Err(InvalidOffer)
        }
    }
    fn header(&mut self, kind: u8) -> Result<Id> {
        if self.0.len() > 512 || self.take::<5>()? != *b"FWBO\x01" || self.byte()? != kind {
            return Err(InvalidOffer);
        }
        self.take()
    }
    fn end(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(InvalidOffer)
        }
    }
}
fn parse_request(b: &[u8]) -> Result<(Id, &str, u16)> {
    let mut c = Cursor(b);
    let id = c.header(1)?;
    let app = c.protocol()?;
    let mask = c.short()?;
    c.end()?;
    if !(1..=31).contains(&mask) {
        return Err(InvalidOffer);
    }
    Ok((id, app, mask))
}
pub(crate) fn request(b: &[u8], app: &str, method: HostMethod) -> Result<Id> {
    let (id, p, mask) = parse_request(b)?;
    if p != app || mask & method.mask() == 0 {
        return Err(WifiError::ProtocolMismatch);
    }
    Ok(id)
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Context {
    pub request: Id,
    pub attempt: Id,
    pub method: HostMethod,
}
impl Context {
    pub fn receipt(self) -> Zeroizing<Vec<u8>> {
        let mut b = prefix(3, self.request);
        b.extend(self.attempt);
        b
    }
}
pub(crate) fn put_link(b: &mut Vec<u8>, link: &Link) {
    b.push(if matches!(link.endpoint, Endpoint::Service(_)) {
        3
    } else {
        1
    });
    text(b, &link.ssid);
    text(b, &link.password);
    match &link.endpoint {
        Endpoint::Address(ip, port) => {
            match ip {
                IpAddr::V4(ip) => {
                    b.push(1);
                    b.extend(ip.octets())
                }
                IpAddr::V6(ip) => {
                    b.push(2);
                    b.extend(ip.octets())
                }
            }
            b.extend(port.to_be_bytes());
        }
        Endpoint::Service(name) => {
            b.push(3);
            text(b, name)
        }
    }
}
pub(crate) fn offer(ctx: Context, app: &str, lifetime: u16, link: &Link) -> Zeroizing<Vec<u8>> {
    let mut b = prefix(2, ctx.request);
    b.extend(ctx.attempt);
    text(&mut b, app);
    b.push(ctx.method as u8);
    b.extend(lifetime.to_be_bytes());
    put_link(&mut b, link);
    b
}
pub(crate) fn parse_link(method: HostMethod, b: &[u8]) -> Result<Link> {
    let mut c = Cursor(b);
    if b.len() > 512
        || c.byte()?
            != if method == HostMethod::ApplePeer {
                3
            } else {
                1
            }
    {
        return Err(InvalidOffer);
    }
    let ssid = c.text()?;
    let password = c.text()?;
    let endpoint = match c.byte()? {
        1 => Endpoint::Address(Ipv4Addr::from(c.take::<4>()?).into(), c.short()?),
        2 => Endpoint::Address(Ipv6Addr::from(c.take::<16>()?).into(), c.short()?),
        3 => Endpoint::Service(c.text()?.into()),
        _ => return Err(InvalidOffer),
    };
    c.end()?;
    let link = Link {
        ssid: Zeroizing::new(ssid.into()),
        password: Zeroizing::new(password.into()),
        endpoint,
    };
    link.check(method)?;
    Ok(link)
}
pub(crate) fn parse_offer(b: &[u8]) -> Result<(Context, &str, u16, Link)> {
    let mut c = Cursor(b);
    let request = c.header(2)?;
    let attempt = c.take()?;
    let app = c.protocol()?;
    let method = c.byte()?.try_into()?;
    let lifetime = c.short()?;
    if !(1..=120).contains(&lifetime) {
        return Err(InvalidOffer);
    }
    Ok((
        Context {
            request,
            attempt,
            method,
        },
        app,
        lifetime,
        parse_link(method, c.0)?,
    ))
}
pub(crate) enum Record<'a> {
    Hello(Context, &'a str, usize),
    Ready(Context, &'a str, usize),
    Data(&'a [u8]),
    Close,
    Closed,
}
impl Record<'_> {
    pub fn encode(&self) -> Result<Vec<u8>> {
        use Record::*;
        match *self {
            Hello(ctx, p, n) | Ready(ctx, p, n) => {
                if !protocol(p) || !RANGE.contains(&n) {
                    return Err(Malformed);
                }
                let mut b = vec![if matches!(self, Hello(..)) { 1 } else { 2 }];
                b.extend(b"FWIF\x01");
                b.extend(ctx.request);
                b.extend(ctx.attempt);
                b.push(ctx.method as u8);
                text(&mut b, p);
                b.extend((n as u32).to_be_bytes());
                Ok(b)
            }
            Data(d) if d.len() <= MAX => Ok([&[3][..], d].concat()),
            Data(_) => Err(TooLarge),
            Close => Ok(vec![4]),
            Closed => Ok(vec![5]),
        }
    }
}
pub(crate) fn decode(bytes: &[u8]) -> Result<Record<'_>> {
    use Record::*;
    match bytes {
        [kind @ (1 | 2), b'F', b'W', b'I', b'F', 1, body @ ..] => {
            let mut c = Cursor(body);
            let ctx = Context {
                request: c.take()?,
                attempt: c.take()?,
                method: c.byte()?.try_into()?,
            };
            let p = c.protocol()?;
            let n = u32::from_be_bytes(c.take()?) as usize;
            c.end()?;
            if !RANGE.contains(&n) {
                return Err(Malformed);
            }
            Ok(if *kind == 1 {
                Hello(ctx, p, n)
            } else {
                Ready(ctx, p, n)
            })
        }
        [3, data @ ..] if data.len() <= MAX => Ok(Data(data)),
        [3, ..] => Err(TooLarge),
        [4] => Ok(Close),
        [5] => Ok(Closed),
        _ => Err(Malformed),
    }
}
pub(crate) fn reject(bytes: &[u8], id: Id) -> Result<WifiError> {
    let mut c = Cursor(bytes);
    if c.header(4)? != id {
        return Err(InvalidOffer);
    }
    let reason = match c.byte()? {
        1 => WifiError::RadioUnavailable,
        2 => WifiError::UserDeclined,
        3 => WifiError::Busy,
        4 => WifiError::ProtocolMismatch,
        _ => return Err(InvalidOffer),
    };
    c.end()?;
    Ok(reason)
}
/// Exercise all parsers without constructing a usable invitation.
pub fn validate(bytes: &[u8]) {
    let _ = decode(bytes);
    let _ = parse_request(bytes);
    let _ = reject(bytes, [0; 16]);
    let _ = parse_offer(bytes);
    let _ = bulk::parse(bytes);
}
