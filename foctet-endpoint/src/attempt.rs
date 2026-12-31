//! Both bootstrap transports converge on the same six flights and fresh direct handshake.
use super::*;
use crate::{
    connection::Path,
    network::{Route, Snapshot},
};
use foctet_core::{
    ChannelBinding, ControlMessage, MessageConfig, MessageEndpoint, ProductionSessionAuth, Session,
    SessionState,
};
use foctet_discovery::{Candidates, Flights, MAX_MESSAGE, Role, body_len};
use foctet_p2p::{self as p2p, Exchange};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) enum Control {
    Local(TcpStream),
    #[cfg(feature = "internet")]
    Remote(Box<remote::Socket>),
}
impl Control {
    pub async fn send(&mut self, r: &Record) -> Result<()> {
        let b = r.encode()?;
        timeout(seconds(10), async {
            match self {
                Self::Local(s) => s.write_all(&b).await.map_err(|_| Error::Interrupted),
                #[cfg(feature = "internet")]
                Self::Remote(s) => {
                    s.send(b).await?;
                    if let Record::Flight {
                        attempt, step: 6, ..
                    } = r
                    {
                        s.final_flight = Some(*attempt);
                    }
                    Ok(())
                }
            }
        })
        .await?
    }
    pub async fn read(&mut self) -> Result<Record> {
        match self {
            Self::Local(s) => {
                let mut h = [0; 7];
                s.read_exact(&mut h).await?;
                let len = body_len(&h)?;
                let mut b = vec![0; 7 + len];
                b[..7].copy_from_slice(&h);
                s.read_exact(&mut b[7..]).await?;
                Ok(Record::decode(&b)?)
            }
            #[cfg(feature = "internet")]
            Self::Remote(s) => s.read().await,
        }
    }
}
pub(crate) async fn listen(
    state: Arc<State>,
    epoch: Epoch,
    stop: CancellationToken,
    ready: oneshot::Sender<Vec<SocketAddr>>,
) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    let pending = tokio_util::task::TaskTracker::new();
    let result = tokio::select! {
        biased;
        _=stop.cancelled()=>Ok(()),
        r=receive(state,epoch,stop.clone(),ready,&mut tasks,&pending)=>r,
    };
    stop.cancel();
    tasks.shutdown().await;
    pending.close();
    pending.wait().await;
    result
}

async fn receive(
    state: Arc<State>,
    epoch: Epoch,
    stop: CancellationToken,
    ready: oneshot::Sender<Vec<SocketAddr>>,
    tasks: &mut tokio::task::JoinSet<Result<()>>,
    pending: &tokio_util::task::TaskTracker,
) -> Result<()> {
    let snap = state.snapshot(&epoch).await?;
    let mut links = vec![];
    if epoch.scope.local() && state.guest.as_ref().is_none_or(|c| c.profile() == LOCAL) {
        if state.rooms(LOCAL, now()?)?.is_empty() {
            return Err(Error::PolicyDenied);
        }
        for &link in &snap.links {
            let Ok(listener) = TcpListener::bind((link.ip(), 0)).await else {
                continue;
            };
            let local = listener.local_addr()?;
            if !(state.network.disclose)(local) {
                continue;
            }
            links.push((link, local));
            let (state, epoch, stop, snap) =
                (state.clone(), epoch.clone(), stop.clone(), snap.clone());
            let pending = pending.clone();
            tasks.spawn(async move {
                loop {
                    let (s, addr) = listener.accept().await?;
                    if snap.on_link(addr).ok() != Some(link) || !(state.network.destination)(addr) {
                        continue;
                    }
                    let Ok(permit) = permit(&state.attempts) else {
                        continue;
                    };
                    let (state, e, cancel) = (state.clone(), epoch.clone(), stop.clone());
                    let route = Route::local(link, addr, state.network.clone());
                    pending.spawn(async move {
                        let _permit = permit;
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => {},
                            _ = timeout(seconds(90), inbound(state, e, s, route)) => {},
                        }
                    });
                }
            });
        }
    }
    #[cfg(feature = "internet")]
    if epoch.scope.remote()
        && state.remote_presence
        && state.guest.as_ref().is_none_or(|c| c.profile() != LOCAL)
    {
        remote::register(&state, &epoch, &snap, tasks).await?;
    }
    if tasks.is_empty() {
        return Err(if epoch.scope.local() {
            Error::NoLocalPath
        } else {
            Error::PolicyDenied
        });
    }
    #[cfg(feature = "lan")]
    let mut ad = None;
    let mut ready = Some(ready);
    let mut previous = now()?;
    loop {
        let time = now()?;
        if time + 1 < previous {
            return Err(Error::Replay);
        }
        previous = time;
        if state.guest.as_ref().is_some_and(|c| c.expiry() <= time) {
            return Err(Error::Replay);
        }
        #[cfg(feature = "lan")]
        if !links.is_empty() && epoch.scope != Scope::NearbyOnly {
            let rooms = state.rooms(LOCAL, time)?;
            let new = lan::Publication::publish(&links, &rooms, time)?;
            drop(ad.replace(new));
        }
        if let Some(tx) = ready.take() {
            tx.send(links.iter().map(|(_, a)| *a).collect())
                .map_err(|_| Error::Cancelled)?;
        }
        tokio::select! {
            r=tasks.join_next()=>return r.ok_or(Error::Closed)?.map_err(|_|Error::Interrupted)?,
            _=tokio::time::sleep(seconds((60-time%60).min(45)))=>{}
        }
        if snap != state.snapshot(&epoch).await? {
            return Err(Error::NetworkChanged);
        }
    }
}

async fn inbound(state: Arc<State>, epoch: Epoch, s: TcpStream, route: Route) -> Result<()> {
    route.link.check_route(route.bootstrap).await?;
    s.set_nodelay(true)?;
    let mut io = Control::Local(s);
    let Record::Request {
        room,
        requester,
        nonce,
    } = timeout(seconds(5), io.read()).await??
    else {
        return Err(Error::Protocol);
    };
    let creds = state.credentials(requester)?;
    let time = now()?;
    let r = creds.room(LOCAL, state.namespace, state.id(), time)?;
    let r = if r.digest() == room {
        r
    } else if creds.mode() == Mode::Private {
        [time.saturating_sub(60), time + 60]
            .into_iter()
            .find_map(|time| {
                creds
                    .room(LOCAL, state.namespace, state.id(), time)
                    .ok()
                    .filter(|r| r.digest() == room)
            })
            .ok_or(Error::PolicyDenied)?
    } else {
        return Err(Error::PolicyDenied);
    };
    let t = random()?;
    io.send(&Record::Reply { nonce, attempt: t }).await?;
    negotiate(
        &mut io,
        Trial::new(state, epoch, route, r, t, requester, creds),
        None,
        None,
    )
    .await
    .map(|_| ())
}

async fn bootstrap(
    policy: &NetworkPolicy,
    snap: &Snapshot,
    scope: Scope,
    target: &EndpointAddr,
    room: Room,
    creds: &Credentials,
) -> Result<(Control, Route)> {
    let time = now()?;
    for h in target.hints() {
        if let EndpointHint::Bootstrap {
            address,
            expires,
            source,
        } = *h
        {
            if time >= expires {
                continue;
            }
            if scope == Scope::NearbyOnly && source != Provenance::Nearby {
                continue;
            }
            if source == Provenance::Nearby
                && (!cfg!(feature = "nearby") || scope == Scope::LanOnly)
            {
                continue;
            }
            if !(policy.destination)(address) {
                return Err(Error::PolicyDenied);
            }
            let link = snap.on_link(address)?;
            match link.dial(address).await {
                Ok(s) => {
                    return Ok((
                        Control::Local(s),
                        Route::local(link, address, policy.clone()),
                    ));
                }
                Err(Error::DirectUnavailable | Error::Timeout) => continue,
                Err(e) => return Err(e),
            }
        }
    }
    #[cfg(feature = "lan")]
    if scope != Scope::NearbyOnly {
        let mut denied = false;
        for (link, dest) in lan::discover(snap, room, creds).await? {
            if !(policy.destination)(dest) {
                denied = true;
                continue;
            }
            match link.dial(dest).await {
                Ok(s) => return Ok((Control::Local(s), Route::local(link, dest, policy.clone()))),
                Err(Error::DirectUnavailable | Error::Timeout) => continue,
                Err(e) => return Err(e),
            }
        }
        return Err(if denied {
            Error::PolicyDenied
        } else {
            Error::DirectUnavailable
        });
    }
    let _ = (room, creds);
    Err(Error::NoLocalPath)
}
pub(crate) async fn dial(
    state: Arc<State>,
    epoch: Epoch,
    scope: Scope,
    target: EndpointAddr,
    options: ConnectOptions,
    pair: Pair,
) -> Result<DirectConnection> {
    let peer = target.id();
    for h in target.hints() {
        if let EndpointHint::Profile(p) = h
            && (!scope.remote() || state.profile.as_ref().map(DiscoveryProfile::id) != Some(*p))
        {
            return Err(Error::PolicyDenied);
        }
    }
    let snap = state.snapshot(&epoch).await?;
    let creds = options.creds;
    if scope.local() && creds.card().is_none_or(|card| card.profile() == LOCAL) {
        let room = creds.room(LOCAL, state.namespace, peer, now()?)?;
        match timeout(
            seconds(8),
            bootstrap(&state.network, &snap, scope, &target, room, &creds),
        )
        .await
        .unwrap_or(Err(Error::NoLocalPath))
        {
            Ok((mut io, route)) => {
                let nonce = random()?;
                io.send(&Record::Request {
                    room: room.digest(),
                    requester: state.id(),
                    nonce,
                })
                .await?;
                let Record::Reply {
                    nonce: echo,
                    attempt,
                } = timeout(seconds(5), io.read()).await??
                else {
                    return Err(Error::Protocol);
                };
                if nonce != echo {
                    return Err(Error::Replay);
                }
                let mut epoch = epoch;
                epoch.scope = scope;
                let trial = Trial::new(state, epoch, route, room, attempt, peer, creds);
                return negotiate(&mut io, trial, Some(Arc::new(pair)), options.confirm)
                    .await?
                    .ok_or(Error::Protocol);
            }
            Err(Error::NoLocalPath | Error::DirectUnavailable | Error::Timeout)
                if scope.remote() && creds.card().is_none() => {}
            Err(e) => return Err(e),
        }
    }
    #[cfg(feature = "internet")]
    if scope.remote() {
        return remote::dial(state, epoch, &snap, peer, creds, pair, options.confirm).await;
    }
    Err(Error::DirectUnavailable)
}

pub(crate) struct Trial {
    pub state: Arc<State>,
    pub epoch: Epoch,
    pub route: Route,
    pub room: Room,
    pub t: Id,
    pub peer: EndpointId,
    pub creds: Credentials,
}
impl Trial {
    pub fn new(
        state: Arc<State>,
        epoch: Epoch,
        route: Route,
        room: Room,
        t: Id,
        peer: EndpointId,
        creds: Credentials,
    ) -> Self {
        Self {
            state,
            epoch,
            route,
            room,
            t,
            peer,
            creds,
        }
    }
    pub fn requester(&self) -> bool {
        self.peer == self.room.receiver
    }
    pub fn scope(&self) -> Scope {
        if self.route.remote {
            Scope::InternetDirect
        } else if self.epoch.scope == Scope::NearbyOnly {
            Scope::NearbyOnly
        } else {
            Scope::LanOnly
        }
    }
    pub fn check(&self) -> Result<()> {
        if self.epoch.stop.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if let Some(card) = self.creds.card() {
            card.validate(
                self.room.profile,
                self.state.namespace,
                self.room.receiver,
                now()?,
            )?
        }
        self.state.check(self.peer)
    }
    fn capabilities(&self) -> u16 {
        #[cfg(feature = "internet")]
        if self.route.remote {
            return self.state.internet.capabilities(self);
        }
        Carrier::Tcp.bit()
    }
}

struct Sequence<'a> {
    io: &'a mut Control,
    flights: Flights,
    trial: &'a Trial,
}
impl Sequence<'_> {
    async fn send(&mut self, step: u8, payload: Vec<u8>) -> Result<()> {
        self.trial.check()?;
        let r = Record::Flight {
            attempt: self.trial.t,
            step,
            payload,
        };
        self.flights.advance(
            if self.trial.requester() {
                Role::Requester
            } else {
                Role::Receiver
            },
            &r,
        )?;
        self.io.send(&r).await
    }
    async fn read(&mut self, step: u8) -> Result<Vec<u8>> {
        let wait = match step {
            4 => 60,
            5 if self.trial.room.mode == Mode::Guest => 60,
            _ => 10,
        };
        let r = timeout(seconds(wait), self.io.read()).await??;
        if matches!(r, Record::Unavailable) || matches!(r,Record::Cancel(t) if t==self.trial.t) {
            return Err(Error::PeerUnavailable);
        }
        self.flights.advance(
            if self.trial.requester() {
                Role::Receiver
            } else {
                Role::Requester
            },
            &r,
        )?;
        let Record::Flight {
            payload,
            step: actual,
            ..
        } = r
        else {
            return Err(Error::Protocol);
        };
        if step != actual {
            return Err(Error::Replay);
        }
        Ok(payload)
    }
    async fn open(&mut self, ch: &mut MessageEndpoint, step: u8) -> Result<Vec<u8>> {
        let m = ch.open(&self.read(step).await?)?;
        if m.header.stream_id != 0
            || m.header.flags != 0
            || m.header.seq != u64::from((step - 3) / 2)
        {
            return Err(Error::Protocol);
        }
        Ok(m.plaintext)
    }
    async fn authenticate(&mut self, c: Hash) -> Result<MessageEndpoint> {
        let t = self.trial;
        let auth = ProductionSessionAuth::pinned_identity(t.state.key.clone(), t.peer.into())
            .with_channel_binding(ChannelBinding::new(c)?)
            .into_session_auth();
        let session = if t.requester() {
            let (mut s, hello) = Session::try_new_initiator_with_auth(Default::default(), auth)?;
            self.send(1, hello.encode()).await?;
            if s.handle_control(&ControlMessage::decode(&self.read(2).await?)?)?
                .is_some()
            {
                return Err(Error::Protocol);
            }
            s
        } else {
            let mut s = Session::try_new_responder_with_auth(Default::default(), auth)?;
            let hello = s
                .handle_control(&ControlMessage::decode(&self.read(1).await?)?)?
                .ok_or(Error::Authentication)?;
            self.send(2, hello.encode()).await?;
            s
        };
        if session.state() != SessionState::Active
            || !session
                .authenticated_peer()
                .is_some_and(|p| p.matches(&t.peer.into()))
        {
            return Err(Error::Authentication);
        }
        Ok(MessageEndpoint::from_session_lease_with_config(
            session.claim_message_endpoint()?,
            MessageConfig {
                max_message_size: MAX_MESSAGE,
                ..Default::default()
            },
        ))
    }
}

pub(crate) async fn negotiate(
    io: &mut Control,
    t: Trial,
    outgoing: Option<Arc<Pair>>,
    confirm: Option<Confirm>,
) -> Result<Option<DirectConnection>> {
    let a = if t.requester() { t.state.id() } else { t.peer };
    let c = t.room.binding(t.t, a)?;
    let mut seq = Sequence {
        io,
        flights: Flights::start(t.t, a, t.room.receiver)?,
        trial: &t,
    };
    let mut ch = {
        let _slot = permit(&t.state.handshakes)?;
        seq.authenticate(c).await?
    };
    let mask = t.capabilities() & outgoing.as_ref().map_or(7, |p| p.remaining());
    if mask == 0 {
        return Err(Error::DirectUnavailable);
    }
    if let Some(pair) = outgoing {
        let init = t.creds.init(&c, random()?, mask)?;
        seq.send(3, ch.seal(0, 0, init.bytes())?).await?;
        if t.room.mode == Mode::Guest
            && !timeout(
                seconds(60),
                confirm.ok_or(Error::PolicyDenied)?(init.comparison(&c)),
            )
            .await?
        {
            return Err(Error::PolicyDenied);
        }
        let pick = t
            .creds
            .verify_pick(&c, &init, &seq.open(&mut ch, 4).await?)?;
        let selected = pick.carrier();
        let result = finish(&mut seq, ch, pair.clone(), c, init, pick).await;
        if matches!(result, Err(Error::DirectUnavailable)) {
            pair.failed(mask, selected)
        }
        return result.map(Some);
    }
    let init = t.creds.verify_init(&c, &seq.open(&mut ch, 3).await?)?;
    let pair = t.state.pair(t.peer, false, t.room.mode, t.epoch.scope)?;
    let common = mask & init.capabilities();
    let carrier = [Carrier::Tcp, Carrier::Ice, Carrier::Punch]
        .into_iter()
        .find(|c| common & c.bit() != 0)
        .ok_or(Error::DirectUnavailable)?;
    let comparison = if t.room.mode == Mode::Guest {
        t.state.burn()?;
        Some(init.comparison(&c))
    } else {
        None
    };
    t.check()?;
    let (decision, rx) = oneshot::channel();
    let deadline = Instant::now() + seconds(60);
    t.state
        .tx
        .try_send(Incoming {
            peer: t.peer,
            scope: t.scope(),
            deadline,
            comparison,
            decision,
        })
        .map_err(|_| Error::Busy)?;
    let mut result = tokio::select! {
        r=tokio::time::timeout_at(deadline,rx)=>r?.map_err(|_|Error::Cancelled)?,
        _=seq.io.read()=>return Err(Error::Cancelled),
    };
    let approved = async {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let pick = t.creds.pick(&c, &init, random()?, carrier)?;
        seq.send(4, ch.seal(0, 0, pick.bytes())?).await?;
        finish(&mut seq, ch, Arc::new(pair), c, init, pick).await
    };
    let r = tokio::select! {
        biased;
        _ = result.closed() => return Err(Error::Cancelled),
        r = approved => r,
    };
    let status = r.as_ref().map(|_| None).map_err(|e| *e);
    let _ = result.send(r);
    status
}

async fn finish(
    seq: &mut Sequence<'_>,
    mut ch: MessageEndpoint,
    pair: Arc<Pair>,
    c: Hash,
    init: foctet_discovery::Init,
    pick: foctet_discovery::Pick,
) -> Result<DirectConnection> {
    let t = seq.trial;
    t.check()?;
    let me = t.state.id();
    let peer = t.peer;
    let a = t.requester();
    let carrier = pick.carrier();
    let ex = Exchange {
        namespace: t.state.namespace,
        id: pick.exchange(&c, &init)?,
    };
    let received = if !a {
        Some(seq.open(&mut ch, 5).await?)
    } else {
        None
    };
    let link = t.route.link;
    if !t.state.snapshot(&t.epoch).await?.links.contains(&link) {
        return Err(Error::NetworkChanged);
    }
    t.check()?;
    let mut listener = None;
    #[cfg(feature = "internet")]
    let mut udp = None;
    let (leaf, offer) = match carrier {
        Carrier::Tcp if a => (vec![], vec![]),
        Carrier::Tcp => {
            Candidates::decode(
                received.as_deref().ok_or(Error::Protocol)?,
                carrier,
                true,
                peer,
                me,
            )?;
            let l = TcpListener::bind((link.ip(), 0)).await?;
            let addr = l.local_addr()?;
            if !(t.state.network.disclose)(addr) {
                return Err(Error::PolicyDenied);
            }
            listener = Some(l);
            (
                vec![],
                p2p::advertise(ex, &t.state.key, peer.into(), &[addr])
                    .map_err(|_| Error::Protocol)?,
            )
        }
        #[cfg(feature = "internet")]
        _ => {
            let (pending, leaf, offer) = quic::prepare(t, ex, carrier).await?;
            udp = Some(pending);
            (leaf, offer)
        }
        #[cfg(not(feature = "internet"))]
        _ => return Err(Error::Unsupported),
    };
    let mine = Candidates {
        leaf: &leaf,
        offer: &offer,
    }
    .encode(carrier, a, me, peer)?;
    seq.send(if a { 5 } else { 6 }, ch.seal(0, 0, &mine)?)
        .await?;
    let theirs = match received {
        Some(b) => b,
        None => seq.open(&mut ch, 6).await?,
    };
    let remote = Candidates::decode(&theirs, carrier, !a, peer, me)?;
    // Once all six slots are present the LAN bootstrap has no further role.
    match seq.io {
        Control::Local(s) => {
            let _ = s.shutdown().await;
        }
        #[cfg(feature = "internet")]
        Control::Remote(_) => {}
    }
    let (ca, cb) = if a {
        (&mine, &theirs)
    } else {
        (&theirs, &mine)
    };
    let f = pick.transcript(&c, &init, ca, cb);
    let _slot = permit(&t.state.handshakes)?;
    t.check()?;
    let mut expires = u64::MAX;
    for (raw, author, audience) in [(offer.as_slice(), me, peer), (remote.offer, peer, me)] {
        if !raw.is_empty() {
            let verify = || p2p::offer_expiry(raw, ex, author.into(), audience.to_bytes());
            // The sender may have crossed a Unix second before we did. Check the
            // identical signed bytes once more, without increasing the horizon.
            let expiry = match verify() {
                Err(p2p::Error::Offer) if author == peer => {
                    tokio::time::sleep(seconds(1)).await;
                    t.check()?;
                    verify()
                }
                other => other,
            };
            expires = expires.min(expiry.map_err(|_| Error::Authentication)?);
        }
    }
    let budget = expires
        .saturating_sub(now()?)
        .min(if t.route.remote { 30 } else { 8 });
    if budget == 0 {
        return Err(Error::Replay);
    }
    let path = timeout(seconds(budget), async {
        let path = match carrier {
            Carrier::Tcp => tcp(t, listener, ex, remote.offer).await?,
            #[cfg(feature = "internet")]
            _ => udp.ok_or(Error::Protocol)?.connect(t, ex, remote).await?,
            #[cfg(not(feature = "internet"))]
            _ => return Err(Error::Unsupported),
        };
        path.confirm(a, &f, peer).await
    })
    .await??;
    t.check()?;
    if now()? >= expires {
        return Err(Error::Replay);
    }
    DirectConnection::activate(
        path,
        peer,
        Metadata {
            namespace: ex.namespace,
            exchange: ex.id,
            carrier,
            mode: t.room.mode,
            transcript: f,
            scope: t.scope(),
        },
        t.state.clone(),
        &t.epoch,
        pair,
        link,
    )
}

async fn tcp(t: &Trial, listener: Option<TcpListener>, ex: Exchange, offer: &[u8]) -> Result<Path> {
    let secure = |s| p2p::secure(s, ex, t.state.key.clone(), t.peer.into());
    if let Some(listener) = listener {
        for _ in 0..8 {
            let (s, addr) = listener.accept().await?;
            if !t.route.allows(addr) || t.route.link.check_route(addr).await.is_err() {
                continue;
            }
            if let Ok(Ok(ch)) = timeout(seconds(3), secure(s)).await {
                return Ok(Path::Tcp(Box::new(ch)));
            }
        }
        return Err(Error::Authentication);
    }
    let addresses = p2p::candidates(offer, ex, t.peer.into(), t.state.key.public_key())
        .map_err(|_| Error::Authentication)?;
    let [dest] = addresses.as_slice() else {
        return Err(Error::PolicyDenied);
    };
    if !t.route.allows(*dest) {
        return Err(Error::PolicyDenied);
    }
    t.check()?;
    let s = t.route.link.dial(*dest).await.map_err(|e| {
        if e == Error::Timeout {
            Error::DirectUnavailable
        } else {
            e
        }
    })?;
    Ok(Path::Tcp(Box::new(
        secure(s).await.map_err(|_| Error::Authentication)?,
    )))
}
