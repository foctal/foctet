//! One encrypted request, invitation and receipt on a live pinned BLE channel.
use super::*;
use foctet_ble::{BleChannel, PinnedBleAuth};
use foctet_core::{HandshakeSigner, PeerIdentity};
pub const PROTOCOL: &str = "foctet-wifi-bootstrap/1";
pub fn pinned(
    local: impl HandshakeSigner + Clone + 'static,
    peer: PeerIdentity,
    app: &str,
) -> Result<(PinnedBleAuth, PinnedWifiAuth)> {
    let auth = PinnedWifiAuth::new(local.clone(), peer, app)?;
    if local.public_key() != auth.local {
        return Err(WifiError::Authentication);
    }
    Ok((
        PinnedBleAuth::new(local, peer, PROTOCOL).map_err(|_| WifiError::Authentication)?,
        auth,
    ))
}
fn check(ch: &BleChannel, auth: &PinnedWifiAuth) -> Result<()> {
    auth.verify(ch.peer())?;
    if ch.local_binding() != (auth.local, PROTOCOL) {
        return Err(WifiError::Authentication);
    }
    Ok(())
}
async fn send(ch: &mut BleChannel, b: &[u8]) -> Result<()> {
    if b.len() > ch.max_payload_len().min(512) {
        return Err(WifiError::TooLarge);
    }
    ch.send(b).await.map_err(WifiError::Ble)
}
async fn recv(ch: &mut BleChannel) -> Result<Zeroizing<Vec<u8>>> {
    let b = Zeroizing::new(ch.recv().await.map_err(WifiError::Ble)?);
    if b.len() > 512 {
        return Err(WifiError::TooLarge);
    }
    Ok(b)
}
/// Pre-bind the authorized listener before this short exchange.
pub async fn provide(ch: &mut BleChannel, mut listener: WifiListener) -> Result<Provisioned> {
    check(ch, &listener.auth)?;
    let peer = ch.peer();
    let request = recv(ch).await?;
    let bytes = listener.take_offer(peer, &request)?;
    send(ch, &bytes).await?;
    drop(bytes);
    let receipt = recv(ch).await?;
    if receipt.as_slice()
        != listener
            .context
            .ok_or(WifiError::InvalidOffer)?
            .receipt()
            .as_slice()
    {
        return Err(WifiError::InvalidOffer);
    }
    Ok(Provisioned {
        listener,
        peer,
        receipt,
    })
}
pub struct Provisioned {
    listener: WifiListener,
    peer: AuthenticatedPeer,
    receipt: Zeroizing<Vec<u8>>,
}
impl Provisioned {
    pub async fn accept(self) -> Result<WifiChannel> {
        self.listener.accept(self.peer, &self.receipt).await
    }
}
pub async fn request(
    ch: &mut BleChannel,
    auth: &PinnedWifiAuth,
    methods: &[HostMethod],
) -> Result<JoinOffer> {
    check(ch, auth)?;
    let request = Request::new(auth, ch.peer(), methods)?;
    send(ch, &request.encode()).await?;
    let bytes = recv(ch).await?;
    let offer = request.import(ch.peer(), &bytes)?;
    drop(bytes);
    send(ch, &offer.receipt()).await?;
    Ok(offer)
}
