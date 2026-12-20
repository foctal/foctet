//! Plaintext records carried inside exactly one encrypted application TLV.
use crate::NanError::{self, Malformed, TooLarge};

pub const SERVICE: &str = "_foctet-nan._tcp";
pub const MAX: usize = 256 * 1024;
pub(crate) const RANGE: std::ops::RangeInclusive<usize> = 4096..=MAX;

pub fn valid_service(name: &str) -> bool {
    let Some(base) = name.strip_prefix('_').and_then(|s| s.strip_suffix("._tcp")) else {
        return false;
    };
    (1..=15).contains(&base.len())
        && !base.starts_with('-')
        && !base.ends_with('-')
        && !base.contains("--")
        && base.bytes().any(|b| b.is_ascii_lowercase())
        && base
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
pub(crate) fn protocol(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| (32..=126).contains(&b))
}

#[derive(PartialEq, Eq)]
pub enum Record<'a> {
    Hello(&'a str, &'a str, usize),
    Ready(&'a str, &'a str, usize),
    Data(&'a [u8]),
    Close,
    Closed,
}
impl Record<'_> {
    pub fn encode(&self) -> Result<Vec<u8>, NanError> {
        use Record::*;
        match *self {
            Hello(s, p, n) | Ready(s, p, n) => {
                if !valid_service(s) || !protocol(p) || !RANGE.contains(&n) {
                    return Err(Malformed);
                }
                let mut out = vec![if matches!(self, Hello(..)) { 1 } else { 2 }];
                out.extend(b"FNAN\x01");
                for text in [s, p] {
                    out.push(text.len() as u8);
                    out.extend(text.as_bytes());
                }
                out.extend((n as u32).to_be_bytes());
                Ok(out)
            }
            Data(b) if b.len() <= MAX => Ok([&[3][..], b].concat()),
            Data(_) => Err(TooLarge),
            Close => Ok(vec![4]),
            Closed => Ok(vec![5]),
        }
    }
}
fn text<'a>(input: &mut &'a [u8]) -> Result<&'a str, NanError> {
    let (&n, rest) = input.split_first().ok_or(Malformed)?;
    let (s, tail) = rest.split_at_checked(n as usize).ok_or(Malformed)?;
    *input = tail;
    std::str::from_utf8(s).map_err(|_| Malformed)
}
pub fn decode(bytes: &[u8]) -> Result<Record<'_>, NanError> {
    use Record::*;
    match bytes {
        [kind @ (1 | 2), b'F', b'N', b'A', b'N', 1, body @ ..] => {
            let mut tail = body;
            let service = text(&mut tail)?;
            let app = text(&mut tail)?;
            let n = u32::from_be_bytes(tail.try_into().map_err(|_| Malformed)?) as usize;
            if !valid_service(service) || !protocol(app) || !RANGE.contains(&n) {
                return Err(Malformed);
            }
            Ok(if *kind == 1 {
                Hello(service, app, n)
            } else {
                Ready(service, app, n)
            })
        }
        [3, b @ ..] if b.len() <= MAX => Ok(Data(b)),
        [3, ..] => Err(TooLarge),
        [4] => Ok(Close),
        [5] => Ok(Closed),
        _ => Err(Malformed),
    }
}
