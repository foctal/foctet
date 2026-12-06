//! Pinned, two-party rendezvous service. Only validated candidate offers are exchanged.
use foctet_core::{IdentityKeyPair, PeerIdentity};
use foctet_transport::{HandshakeConcurrencyLimiter, HandshakeRateLimiter, TokioTransportBuilder};
use std::{
    error::Error,
    fs,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::TcpListener, sync::oneshot, task::JoinSet, time::timeout};
use zeroize::Zeroizing;

type Failure = Box<dyn Error + Send + Sync>;
struct Waiting {
    author: [u8; 32],
    offer: Vec<u8>,
    reply: oneshot::Sender<Vec<u8>>,
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [addr, seed_path, a, b] = args.as_slice() else {
        return Err("usage: foctet-signald LISTEN RAW-SEED-FILE PEER-A-HEX PEER-B-HEX".into());
    };
    let seed = Zeroizing::new(fs::read(seed_path)?);
    let local = IdentityKeyPair::from_secret_key_bytes(seed.as_slice().try_into()?);
    let mut peers = [[0u8; 32]; 2];
    hex::decode_to_slice(a, &mut peers[0])?;
    hex::decode_to_slice(b, &mut peers[1])?;
    if peers[0] == peers[1] {
        return Err("peer identities must differ".into());
    }
    let listener = TcpListener::bind(addr.parse::<SocketAddr>()?).await?;
    let slots = HandshakeConcurrencyLimiter::new(32);
    let rate = HandshakeRateLimiter::new(8., 16);
    let waiting = Arc::new(Mutex::new(None::<Waiting>));
    let mut jobs = JoinSet::new();
    let signal = foctet_transport::shutdown_signal();
    tokio::pin!(signal);
    eprintln!(
        "event=ready address={} identity={}",
        listener.local_addr()?,
        hex::encode(local.public_key())
    );
    loop {
        tokio::select! {
            stop = &mut signal => {stop?;break;}
            Some(_) = jobs.join_next() => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                waiting.lock().expect("waiting slot").take_if(|p|p.reply.is_closed());
            }
            accepted = listener.accept() => {
                let (io,addr) = accepted?;
                if rate.admit().is_err() {continue;}
                let Ok(permit) = slots.acquire() else {continue;};
                let local = local.clone();
                let waiting = waiting.clone();
                jobs.spawn(async move {
                    let _permit = permit;
                    timeout(Duration::from_secs(32), async {
                        exchange(io, addr, peers, local, waiting).await
                    }).await
                });
            }
        }
    }
    jobs.shutdown().await;
    Ok(())
}

async fn exchange(
    mut io: tokio::net::TcpStream,
    addr: SocketAddr,
    peers: [[u8; 32]; 2],
    local: IdentityKeyPair,
    waiting: Arc<Mutex<Option<Waiting>>>,
) -> Result<(), Failure> {
    let mut pin = [0; 32];
    io.read_exact(&mut pin).await?;
    if !peers.contains(&pin) {
        return Err("unknown peer".into());
    }
    let auth = foctet_p2p::signaling_auth(local, PeerIdentity::new(pin))?;
    let mut channel = TokioTransportBuilder::new()
        .establish_production_responder(io, Default::default(), auth)
        .await?;
    channel
        .core_channel_mut()
        .framed_mut()
        .set_max_ciphertext_len(foctet_p2p::MAX_OFFER + 64);
    channel
        .send_application(addr.to_string().as_bytes())
        .await?;
    let offer = channel.recv_application().await?;
    let peer = if pin == peers[0] { peers[1] } else { peers[0] };
    foctet_p2p::verify_advertisement(&offer, PeerIdentity::new(pin), peer)?;
    let rx = {
        let mut slot = waiting.lock().expect("waiting slot");
        slot.take_if(|p| p.reply.is_closed());
        let (tx, rx) = oneshot::channel();
        match slot.as_ref() {
            Some(p) if p.author == pin => return Err("already waiting".into()),
            Some(p) => {
                foctet_p2p::match_offers(
                    &p.offer,
                    &offer,
                    PeerIdentity::new(peer),
                    PeerIdentity::new(pin),
                )?;
                let previous = slot.take().expect("occupied");
                previous.reply.send(offer).map_err(|_| "expired")?;
                let _ = tx.send(previous.offer);
            }
            None => {
                *slot = Some(Waiting {
                    author: pin,
                    offer,
                    reply: tx,
                });
            }
        }
        rx
    };
    channel.send_application(&rx.await?).await?;
    channel.close().await?;
    Ok(())
}
