//! Versioned portable gateway requests for native channels and authenticated HTTPS carriers.
use super::*;
/// One authenticated device operation.
#[derive(Serialize, Deserialize)]
pub enum Request {
    Publish(Envelope),
    Fetch { after: u64, history: bool },
    Ack(Receipt),
    Receipts(Key),
    Delete(Key),
    Directory,
}
/// One gateway result. Verify receipts, rosters and envelopes at the trusted endpoint.
#[derive(Serialize, Deserialize)]
pub enum Response {
    Accepted(u64),
    Page(Vec<(u64, Envelope)>),
    Receipts(Vec<Receipt>),
    Done,
    Directory(Vec<u8>),
    Rejected(Fault),
}
/// Wire-stable, low-cardinality failure.
#[derive(Serialize, Deserialize)]
pub enum Fault {
    Unauthorized,
    Conflict,
    Quota,
    Invalid,
    Storage,
}
impl From<Fault> for Error {
    fn from(f: Fault) -> Self {
        match f {
            Fault::Unauthorized => Self::Unauthorized,
            Fault::Conflict => Self::Conflict,
            Fault::Quota => Self::Quota,
            Fault::Invalid => Self::Invalid,
            Fault::Storage => Self::Storage,
        }
    }
}

impl Request {
    /// Encodes a bounded request for an authenticated carrier.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        wire_size(self, MAX_ENVELOPE + 4096)?;
        wire_encode(b"FSQ1", self)
    }
    /// Decodes one request, rejecting unsupported versions and trailing bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        wire_decode(b"FSQ1", b, MAX_ENVELOPE + 4096)
    }
}
impl Response {
    /// Encodes an opaque response.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        wire_size(self, MAX_ENVELOPE + 4096)?;
        wire_encode(b"FSP1", self)
    }
    /// Parses a bounded response.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        wire_decode(b"FSP1", b, MAX_ENVELOPE + 4096)
    }
}
#[cfg(feature = "gateway")]
/// Dispatches one operation using a device identity established by the carrier.
/// The host supplies trusted server time and an independently scoped gateway.
pub async fn handle<B: gateway::Backend>(
    gw: &mut gateway::Gateway<B>,
    id: Key,
    now: u64,
    request: Request,
) -> Response {
    let result = match request {
        Request::Publish(e) => gw.publish(id, &e, now).await.map(Response::Accepted),
        Request::Fetch { after, history } => gw
            .fetch(id, after, 1, history, now)
            .await
            .map(Response::Page),
        Request::Ack(r) => gw.acknowledge(id, &r, now).await.map(|_| Response::Done),
        Request::Receipts(c) => gw.receipts(id, c, now).await.map(Response::Receipts),
        Request::Delete(c) => gw.delete(id, c, now).await.map(|_| Response::Done),
        Request::Directory => gw.authorized_directory(id).await.map(Response::Directory),
    };
    result.unwrap_or_else(|e| {
        Response::Rejected(match e {
            Error::Unauthorized => Fault::Unauthorized,
            Error::Conflict => Fault::Conflict,
            Error::Quota => Fault::Quota,
            Error::Storage => Fault::Storage,
            _ => Fault::Invalid,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_one_request_and_response_bytes_are_stable() {
        let fetch = b"FSQ1\x01\xac\x02\x01";
        assert!(matches!(
            Request::from_bytes(fetch),
            Ok(Request::Fetch {
                after: 300,
                history: true
            })
        ));
        assert_eq!(
            Request::Fetch {
                after: 300,
                history: true
            }
            .to_bytes()
            .unwrap(),
            fetch
        );
        let conflict = b"FSP1\x05\x01";
        assert!(matches!(
            Response::from_bytes(conflict),
            Ok(Response::Rejected(Fault::Conflict))
        ));
        assert_eq!(
            Response::Rejected(Fault::Conflict).to_bytes().unwrap(),
            conflict
        );
    }
}
