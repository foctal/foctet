//! Explicitly provisioned WSS rendezvous. Only FD01 records reach this adapter.
use super::*;
use crate::{
    attempt::{Control, Trial, negotiate},
    network::{Link, Route, Snapshot, public},
};
use data_encoding::HEXLOWER;
use foctet_discovery::{MAX_RECORD, PATH, Role, SUBPROTOCOL};
use futures_util::{SinkExt, StreamExt};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{Message, client::IntoClientRequest, protocol::WebSocketConfig},
};

#[derive(Default)]
pub(crate) struct Internet {
    tcp: bool,
    punch: bool,
    ice: bool,
    disclose_private: bool,
    service: Option<SocketAddr>,
    #[cfg(test)]
    pub root: Option<rustls::pki_types::CertificateDer<'static>>,
}
impl EndpointBuilder {
    /// Configure permitted Internet carriers. TCP requires a globally reachable receiver.
    pub fn carriers(mut self, carriers: &[Carrier]) -> Result<Self> {
        if carriers.is_empty() || (!cfg!(feature = "ice-quion") && carriers.contains(&Carrier::Ice))
        {
            return Err(Error::Unsupported);
        }
        self.internet.tcp = carriers.contains(&Carrier::Tcp);
        self.internet.punch = carriers.contains(&Carrier::Punch);
        self.internet.ice = carriers.contains(&Carrier::Ice);
        Ok(self)
    }
    /// Opt in to revealing private host and related candidates to the authenticated ICE peer.
    pub fn disclose_private_ice(mut self, allow: bool) -> Self {
        self.internet.disclose_private = allow;
        self
    }
    /// Use a pre-resolved service address. TLS still verifies the installed DNS name.
    pub fn service_address(mut self, address: SocketAddr) -> Self {
        self.internet.service = Some(address);
        self
    }
}
impl Internet {
    pub fn capabilities(&self, t: &Trial) -> u16 {
        let defaults = !(self.tcp || self.punch || self.ice);
        let host = public(t.route.link.ip()) || cfg!(test) && t.route.link.ip().is_loopback();
        let stun = t.state.profile.as_ref().is_some_and(|p| {
            p.stun()
                .iter()
                .any(|s| s.is_ipv4() == t.route.link.ip().is_ipv4())
        });
        let mut mask = 0;
        if (defaults || self.tcp) && (t.requester() || host) {
            mask |= Carrier::Tcp.bit()
        }
        if (defaults || self.punch) && (host || stun) {
            mask |= Carrier::Punch.bit()
        }
        if self.ice && (host || self.disclose_private && stun) {
            mask |= Carrier::Ice.bit()
        }
        mask
    }
    #[cfg(feature = "ice-quion")]
    pub fn disclose(&self, a: SocketAddr) -> bool {
        public(a.ip())
            || (self.disclose_private
                && match a.ip() {
                    IpAddr::V4(v) => v.is_private(),
                    IpAddr::V6(v) => v.is_unique_local(),
                })
            || cfg!(test) && a.ip().is_loopback()
    }
}

struct Lease {
    id: Id,
    counter: u64,
    renew: Instant,
    until: Instant,
    expires: u64,
    waiting: bool,
}
pub(crate) struct Socket {
    stream: WebSocketStream<TlsStream<TcpStream>>,
    lease: Option<Lease>,
    // A signed service time can only shorten the local admission budget.
    clock: Option<(u64, Instant)>,
    released: Option<Id>,
    pub(crate) final_flight: Option<Id>,
}
impl Socket {
    fn admission_time(&self) -> Result<u64> {
        let local = now()?;
        let Some((signed, at)) = self.clock else {
            return Ok(local);
        };
        let elapsed = at.elapsed();
        let service = signed
            .saturating_add(elapsed.as_secs())
            .saturating_add(u64::from(elapsed.subsec_nanos() != 0));
        if local.abs_diff(service) > 16 {
            return Err(Error::Replay);
        }
        Ok(local.max(service))
    }
    pub async fn send(&mut self, b: Vec<u8>) -> Result<()> {
        self.live()?;
        self.stream
            .send(Message::Binary(b.into()))
            .await
            .map_err(|_| Error::Interrupted)
    }
    fn live(&self) -> Result<()> {
        if let Some(l) = &self.lease
            && (self.admission_time()? >= l.expires || Instant::now() >= l.until)
        {
            return Err(Error::Replay);
        }
        Ok(())
    }
    fn registered(&mut self, id: Id, expires: u64) -> Result<()> {
        let s = expires.saturating_sub(self.admission_time()?);
        if !(1..=120).contains(&s) {
            return Err(Error::Replay);
        }
        let counter = match &self.lease {
            None => 0,
            Some(l) if l.waiting && l.id == id && expires > l.expires => l.counter,
            _ => return Err(Error::Replay),
        };
        let now = Instant::now();
        self.lease = Some(Lease {
            id,
            counter,
            renew: now + seconds((70 + u64::from(random::<2>()?[0] % 11)).min(s * 2 / 3)),
            until: now + seconds(s),
            expires,
            waiting: false,
        });
        Ok(())
    }
    pub async fn read(&mut self) -> Result<Record> {
        loop {
            self.live()?;
            let wake = self
                .lease
                .as_ref()
                .map(|l| if l.waiting { l.until } else { l.renew });
            let renew = async {
                match wake {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let msg = tokio::select! {
                biased;
                _ = renew => {
                    let l = self.lease.as_mut().ok_or(Error::Protocol)?;
                    if l.waiting { return Err(Error::Timeout) }
                    l.waiting = true;
                    l.counter = l.counter.checked_add(1).ok_or(Error::Replay)?;
                    let b = Record::Renew { lease: l.id, counter: l.counter }.encode()?;
                    timeout(seconds(5), self.send(b)).await??;
                    continue
                }
                m = self.stream.next() => m.ok_or(Error::Interrupted)?.map_err(|_| Error::Protocol)?,
            };
            self.live()?;
            match msg {
                Message::Binary(b) => {
                    let r = Record::decode(&b)?;
                    if let Record::Registered { lease, expires } = r
                        && self.lease.is_some()
                    {
                        self.registered(lease, expires)?;
                        continue;
                    }
                    if let Record::Released(t) = r {
                        self.released = Some(t);
                    }
                    return Ok(r);
                }
                Message::Ping(_) => timeout(seconds(5), self.stream.flush())
                    .await?
                    .map_err(|_| Error::Interrupted)?,
                Message::Pong(_) => {}
                Message::Close(_) => return Err(Error::Interrupted),
                _ => return Err(Error::Protocol),
            }
        }
    }
}

// Only TCP reachability can advance to another DNS answer. The chosen stream
// leaves this loop before any TLS handshake, WSS upgrade or FD01 login.
async fn connect_service(
    addresses: &[SocketAddr],
    links: &[Link],
    current: &[Link],
) -> Result<(TcpStream, SocketAddr, Link)> {
    let deadline = Instant::now() + seconds(3);
    let mut last = Error::DirectUnavailable;
    for (i, &dest) in addresses.iter().enumerate() {
        if !links
            .iter()
            .any(|link| link.ip().is_ipv4() == dest.is_ipv4())
        {
            continue;
        }
        let source = match Link::route_source(dest).await {
            Ok(ip) => ip,
            Err(Error::NoLocalPath) => continue,
            Err(e) => return Err(e),
        };
        let Some(&link) = links.iter().find(|link| link.ip() == source) else {
            last = Error::NetworkChanged;
            continue;
        };
        if !current.contains(&link) {
            return Err(Error::NetworkChanged);
        }
        // Share the original connect budget among the remaining answers.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }
        match timeout(remaining / (addresses.len() - i) as u32, link.dial(dest)).await {
            Ok(Ok(stream)) => return Ok((stream, dest, link)),
            Ok(Err(Error::DirectUnavailable | Error::NoLocalPath)) => {
                last = Error::DirectUnavailable
            }
            Err(_) | Ok(Err(Error::Timeout)) => last = Error::Timeout,
            Ok(Err(e)) => return Err(e),
        }
    }
    Err(last)
}

async fn open(
    state: &State,
    epoch: &Epoch,
    snap: &Snapshot,
    room: Room,
    role: Role,
) -> Result<(Control, Route)> {
    let profile = state.profile.as_ref().ok_or(Error::ProfileUnavailable)?;
    let now = now()?;
    if !profile.pins().iter().any(|pin| pin.valid(now)) {
        return Err(Error::ProfileUnavailable);
    }
    let host = profile.host();
    let port = profile.port();
    let addresses = if let Some(address) = state.internet.service {
        if address.port() != port {
            return Err(Error::Configuration);
        }
        vec![address]
    } else {
        let name = host.to_owned();
        epoch
            .blocking(move || {
                use std::net::ToSocketAddrs;
                Ok((name.as_str(), port)
                    .to_socket_addrs()?
                    .take(8)
                    .collect::<Vec<_>>())
            })
            .await?
    };
    let allowed = |addr: &SocketAddr| public(addr.ip()) || cfg!(test) && addr.ip().is_loopback();
    if !addresses.iter().all(allowed) || !profile.stun().iter().all(allowed) {
        return Err(Error::PolicyDenied);
    }
    if epoch.stop.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let current = state.snapshot(epoch).await?;
    let (stream, dest, link) = connect_service(&addresses, &snap.links, &current.links).await?;
    let services = addresses
        .iter()
        .chain(profile.stun())
        .map(|a| a.ip())
        .chain(snap.local.iter().copied())
        .collect();
    let route = Route {
        policy: state.network.clone(),
        link,
        bootstrap: dest,
        services,
        remote: true,
    };
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[cfg(test)]
    let roots = {
        let mut roots = roots;
        if let Some(root) = &state.internet.root {
            roots.add(root.clone()).unwrap()
        }
        roots
    };
    let config = rustls::ClientConfig::builder_with_provider(crate::provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Configuration)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| Error::Configuration)?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|_| Error::Authentication)?;
    let mut req = format!("wss://{host}:{port}{PATH}")
        .into_client_request()
        .map_err(|_| Error::Configuration)?;
    req.headers_mut().insert(
        "Foctet-Room",
        HEXLOWER
            .encode(&room.digest())
            .parse()
            .map_err(|_| Error::Configuration)?,
    );
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        SUBPROTOCOL.parse().map_err(|_| Error::Configuration)?,
    );
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_RECORD))
        .max_frame_size(Some(MAX_RECORD))
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_RECORD * 2)
        .read_buffer_size(MAX_RECORD);
    let (stream, response) = client_async_with_config(req, tls, Some(config))
        .await
        .map_err(|_| Error::Protocol)?;
    let h = response.headers();
    if response.status() != 101
        || h.get_all("Sec-WebSocket-Protocol").iter().count() != 1
        || h.get("Sec-WebSocket-Protocol")
            .is_none_or(|v| v != SUBPROTOCOL)
        || h.contains_key("Sec-WebSocket-Extensions")
        || h.contains_key("Set-Cookie")
    {
        return Err(Error::Protocol);
    }
    let mut socket = Socket {
        stream,
        lease: None,
        clock: None,
        released: None,
        final_flight: None,
    };
    let challenge = socket.read().await?;
    let login = challenge.login(profile, room, role, &state.key, super::now()?)?;
    let Record::Challenge { time, .. } = challenge else {
        return Err(Error::Protocol);
    };
    socket.clock = Some((time, Instant::now()));
    let mut io = Control::Remote(Box::new(socket));
    io.send(&login).await?;
    Ok((io, route))
}

fn pending(
    io: &Control,
    r: Record,
    a: Option<EndpointId>,
    b: EndpointId,
) -> Result<(Id, EndpointId, Duration)> {
    let Control::Remote(socket) = io else {
        return Err(Error::Protocol);
    };
    if r == Record::Unavailable {
        return Err(Error::PeerUnavailable);
    }
    let (attempt, requester, left) =
        foctet_discovery::validate_pending(&r, a, b, socket.admission_time()?)?;
    Ok((attempt, requester, seconds(left)))
}
async fn start(io: &mut Control, t: Id) -> Result<()> {
    match timeout(seconds(5), io.read()).await?? {
        Record::Start(id) if id == t => Ok(()),
        Record::Unavailable => Err(Error::PeerUnavailable),
        _ => Err(Error::Protocol),
    }
}
pub async fn dial(
    state: Arc<State>,
    epoch: Epoch,
    snap: &Snapshot,
    peer: EndpointId,
    creds: Credentials,
    pair: Pair,
    confirm: Option<Confirm>,
) -> Result<DirectConnection> {
    let p = state
        .profile
        .as_ref()
        .ok_or(Error::ProfileUnavailable)?
        .id();
    let pair = Arc::new(pair);
    let mut confirm = confirm;
    for retry in 0..3 {
        if retry != 0 {
            let jitter = u64::from(random::<2>()?[0]);
            tokio::time::sleep(
                seconds(if retry == 1 { 1 } else { 3 }) + Duration::from_millis(jitter),
            )
            .await;
        }
        state.check(peer)?;
        let room = creds.room(p, state.namespace, peer, now()?)?;
        let (mut io, route) = timeout(
            seconds(5),
            open(&state, &epoch, snap, room, Role::Requester),
        )
        .await??;
        let event = timeout(seconds(5), io.read()).await??;
        let (t, _, remaining) = pending(&io, event, Some(state.id()), peer)?;
        let before = pair.remaining();
        let result = timeout(remaining, async {
            start(&mut io, t).await?;
            let trial = Trial::new(
                state.clone(),
                epoch.clone(),
                route,
                room,
                t,
                peer,
                creds.clone(),
            );
            negotiate(&mut io, trial, Some(pair.clone()), confirm.take())
                .await?
                .ok_or(Error::Protocol)
        })
        .await?;
        // Only a confirmed pre-authentication reachability failure clears a carrier.
        // A guest encounter or an ambiguous error cannot authorize a second attempt.
        if !matches!(result, Err(Error::DirectUnavailable))
            || creds.mode() == Mode::Guest
            || pair.remaining() == 0
            || pair.remaining() == before
        {
            return result;
        }
    }
    Err(Error::DirectUnavailable)
}
async fn registration(
    state: &State,
    epoch: &Epoch,
    snap: &Snapshot,
    room: Room,
) -> Result<(Control, Route)> {
    timeout(seconds(5), async {
        let (mut io, route) = open(state, epoch, snap, room, Role::Receiver).await?;
        let Record::Registered { lease, expires } = io.read().await? else {
            return Err(Error::Protocol);
        };
        let Control::Remote(s) = &mut io else {
            return Err(Error::Protocol);
        };
        s.registered(lease, expires)?;
        Ok((io, route))
    })
    .await?
}
pub async fn register(
    state: &Arc<State>,
    epoch: &Epoch,
    snap: &Snapshot,
    tasks: &mut tokio::task::JoinSet<Result<()>>,
) -> Result<()> {
    let p = state
        .profile
        .as_ref()
        .ok_or(Error::ProfileUnavailable)?
        .id();
    let initial = now()?;
    let rooms = state.rooms(p, initial)?;
    if rooms.len() > 8 {
        return Err(Error::Busy);
    }
    for mut room in rooms {
        let private = if room.mode == Mode::Private {
            Some(
                state
                    .peers
                    .iter()
                    .find_map(|(peer, creds)| {
                        (creds.room(p, state.namespace, state.id(), initial).ok() == Some(room))
                            .then_some(*peer)
                    })
                    .ok_or(Error::PolicyDenied)?,
            )
        } else {
            None
        };
        let (mut io, mut route) = registration(state, epoch, snap, room).await?;
        let (state, epoch, snap) = (state.clone(), epoch.clone(), snap.clone());
        tasks.spawn(async move {
            // Never admit a second use of T during the maximum attempt lifetime.
            let mut recent = std::collections::VecDeque::new();
            loop {
                if let Some(peer) = private {
                    let current =
                        state
                            .credentials(peer)?
                            .room(p, state.namespace, state.id(), now()?)?;
                    if current != room {
                        room = current;
                        // End old admission before occupying a new registration slot.
                        drop(io);
                        (io, route) = registration(&state, &epoch, &snap, room).await?;
                    }
                }
                let event = if room.mode == Mode::Private {
                    match timeout(seconds(60 - now()? % 60), io.read()).await {
                        Ok(r) => r?,
                        Err(_) => continue,
                    }
                } else {
                    io.read().await?
                };
                let (t, a, remaining) = pending(&io, event, None, state.id())?;
                let time = Instant::now();
                while recent.front().is_some_and(|&(_, until)| until <= time) {
                    recent.pop_front();
                }
                if recent.len() >= 256 || recent.iter().any(|&(id, _)| id == t) {
                    return Err(Error::Replay);
                }
                recent.push_back((t, time + seconds(90)));
                let granted = state.credentials(a).and_then(|c| {
                    if c.room(p, state.namespace, state.id(), now()?)? != room {
                        return Err(Error::PolicyDenied);
                    }
                    Ok((c, permit(&state.attempts)?))
                });
                if let Ok((creds, _guard)) = granted {
                    let trial = Trial::new(
                        state.clone(),
                        epoch.clone(),
                        route.clone(),
                        room,
                        t,
                        a,
                        creds,
                    );
                    let result = timeout(remaining, async {
                        io.send(&Record::Permit(t)).await?;
                        start(&mut io, t).await?;
                        negotiate(&mut io, trial, None, None).await
                    })
                    .await;
                    let Control::Remote(socket) = &io else {
                        return Err(Error::Protocol);
                    };
                    if !matches!(result, Ok(Ok(_)))
                        && socket.released.is_none()
                        && socket.final_flight != Some(t)
                    {
                        io.send(&Record::Cancel(t)).await?;
                    }
                } else {
                    io.send(&Record::Cancel(t)).await?;
                }
                let Control::Remote(socket) = &mut io else {
                    return Err(Error::Protocol);
                };
                // A cancelled decision may already have consumed Released. A
                // failure on the direct path after flight six cannot cancel T.
                if socket.released.is_none() {
                    let record = timeout(seconds(5), socket.read()).await??;
                    if record != Record::Released(t) {
                        return Err(Error::Replay);
                    }
                }
                if socket.released.take() != Some(t) {
                    return Err(Error::Replay);
                }
                socket.final_flight = None;
                if room.mode == Mode::Guest {
                    return Ok(());
                }
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Link;

    fn links() -> [Link; 2] {
        ["192.0.2.1/24", "127.0.0.1/8"].map(|net| Link {
            index: 1,
            net: net.parse().unwrap(),
            multicast: false,
        })
    }

    #[tokio::test]
    async fn service_uses_os_route_even_when_it_is_not_first() -> Result<()> {
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let dest = server.local_addr()?;
        let links = links();
        let (stream, chosen, link) = connect_service(&[dest], &links, &links).await?;
        assert!(link == links[1]);
        assert_eq!(chosen, dest);
        assert_eq!(stream.local_addr()?.ip(), link.ip());
        Ok(())
    }

    #[tokio::test]
    async fn service_tries_next_address_after_refusal() -> Result<()> {
        let unavailable = tokio::net::TcpSocket::new_v4()?;
        unavailable.bind("127.0.0.1:0".parse().unwrap())?;
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let addresses = [unavailable.local_addr()?, server.local_addr()?];
        let allowed = &links()[1..];
        let (_, chosen, _) = connect_service(&addresses, allowed, allowed).await?;
        assert_eq!(chosen, addresses[1]);
        Ok(())
    }

    #[tokio::test]
    async fn service_never_uses_unapproved_or_removed_link() -> Result<()> {
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let dest = server.local_addr()?;
        let links = links();
        for (before, after) in [(&links[..1], &links[..]), (&links[..], &links[..1])] {
            assert!(matches!(
                connect_service(&[dest], before, after).await,
                Err(Error::NetworkChanged)
            ));
        }
        Ok(())
    }
}
