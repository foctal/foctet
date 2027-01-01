//! Full-mode, single-component UDP ICE for direct QUIC connections.
use super::*;
use rice_proto::{
    agent::{Agent, AgentPoll},
    candidate::{Candidate, CandidateType, TransportType},
    component::ComponentConnectionState,
    stream::Credentials,
};
use std::{collections::BTreeMap, sync::Arc};
use stun_proto::{Instant as IceTime, agent::Transmit};
use stun_types::message::MessageWrite as _;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::JoinSet,
};
mod consent;
#[cfg(test)]
mod interop;
#[cfg(feature = "ice-quion")]
mod quion_path;
#[cfg(feature = "ice-quion")]
pub use quion_path::{DirectQuion, QUION_ALPN, QuionRole};
mod socket;

type Route = (SocketAddr, SocketAddr);
type Sockets = BTreeMap<SocketAddr, Arc<UdpSocket>>;
const UDP: TransportType = TransportType::Udp;

/// A fresh ICE generation. Exchange its signed offer through the pinned signaling
/// service or another confidential authenticated channel. Never multicast credentials.
pub struct Gathering {
    sockets: Sockets,
    candidates: Vec<Candidate>,
    foundations: Vec<(CandidateType, std::net::IpAddr, Option<std::net::IpAddr>)>,
    refresh: JoinSet<()>,
    credentials: Credentials,
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
}
impl Gathering {
    /// Gathers host and server-reflexive candidates on up to eight pre-bound UDP sockets.
    /// Socket and STUN-server order express local preference. Supply concrete interface
    /// addresses so checks and application traffic originate on the advertised interface.
    pub async fn new(
        sockets: Vec<UdpSocket>,
        stun_servers: &[SocketAddr],
        exchange: Exchange,
        local: IdentityKeyPair,
        peer: PeerIdentity,
    ) -> Result<Self, Error> {
        if sockets.is_empty()
            || sockets.len() > MAX_CANDIDATES
            || stun_servers.len() > 4
            || local.public_key() == peer.public_key
        {
            return Err(Error::Offer);
        }
        if !stun_servers.is_empty() {
            check_addresses(stun_servers)?;
        }
        let mut gathered = Self {
            sockets: BTreeMap::new(),
            candidates: vec![],
            foundations: Vec::new(),
            refresh: JoinSet::new(),
            credentials: Credentials::new(
                rice_proto::random_string(12),
                rice_proto::random_string(32),
            ),
            exchange,
            local,
            peer,
        };
        let mut jobs = JoinSet::new();
        for (order, socket) in sockets.into_iter().enumerate() {
            let address = socket.local_addr()?;
            check_addresses(&[address])?;
            // A link-local zone index belongs to this host and cannot be
            // transferred in a remote SDP candidate.
            if matches!(address, SocketAddr::V6(a) if a.ip().is_unicast_link_local() || a.scope_id() != 0 || a.flowinfo() != 0)
            {
                return Err(Error::Configuration);
            }
            if socket.peer_addr().is_ok() {
                return Err(Error::Offer);
            }
            let socket = Arc::new(socket);
            if gathered.sockets.insert(address, socket.clone()).is_some() {
                return Err(Error::Offer);
            }
            gathered.add(address, address, CandidateType::Host, None)?;
            let servers: Vec<_> = stun_servers
                .iter()
                .copied()
                .filter(|a| a.is_ipv4() == address.is_ipv4())
                .collect();
            jobs.spawn(async move {
                let mut mapped = Vec::new();
                // Reserve time for the rest of a ten-second FD01 flight. Each
                // socket has a single STUN reader, even with multiple servers.
                let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
                for (i, &server) in servers.iter().enumerate() {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let budget = remaining / (servers.len() - i) as u32;
                    if let Ok(Ok(addr)) = timeout(budget, udp::discover(&socket, server)).await {
                        mapped.push((server, addr));
                    }
                }
                (order, address, mapped)
            });
        }
        let mut results = Vec::new();
        while let Some(result) = jobs.join_next().await {
            results.push(result.map_err(io::Error::other)?);
        }
        results.sort_by_key(|r| r.0);
        for (_, base, addrs) in results {
            for (server, addr) in addrs {
                if gathered.candidates.len() < MAX_CANDIDATES {
                    gathered.add(
                        base,
                        addr,
                        CandidateType::ServerReflexive,
                        Some(server.ip()),
                    )?;
                    if addr != base {
                        let socket = gathered.sockets[&base].clone();
                        gathered.refresh.spawn(async move {
                            loop {
                                tokio::time::sleep(Duration::from_secs(15)).await;
                                let request = stun_types::message::Message::builder_request(
                                    stun_types::message::BINDING,
                                    stun_types::message::MessageWriteVec::new(),
                                )
                                .finish();
                                if socket.send_to(&request, server).await.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                }
            }
        }
        Ok(gathered)
    }
    fn add(
        &mut self,
        base: SocketAddr,
        addr: SocketAddr,
        kind: CandidateType,
        server: Option<std::net::IpAddr>,
    ) -> Result<(), Error> {
        check_addresses(&[addr])?;
        if !self.sockets.contains_key(&base) || base.is_ipv4() != addr.is_ipv4() {
            return Err(Error::Offer);
        }
        if self
            .candidates
            .iter()
            .any(|c| c.address == addr && c.base_address == base)
        {
            return Ok(());
        }
        if self.candidates.len() >= MAX_CANDIDATES {
            return Err(Error::Offer);
        }
        let index = self.candidates.len();
        let key = (kind, base.ip(), server);
        let foundation = self
            .foundations
            .iter()
            .position(|k| *k == key)
            .unwrap_or_else(|| {
                self.foundations.push(key);
                self.foundations.len() - 1
            });
        let mut builder = Candidate::builder(1, kind, UDP, &foundation.to_string(), addr)
            .base_address(base)
            .priority(Candidate::calculate_priority(
                kind,
                UDP,
                None,
                8191 - index as u32,
                1,
            ));
        if kind == CandidateType::ServerReflexive {
            builder = builder.related_address(base);
        }
        self.candidates.push(builder.build());
        Ok(())
    }
    /// Adds a live router lease for the indicated socket before signing the offer.
    pub fn add_mapped(&mut self, base: SocketAddr, external: SocketAddr) -> Result<(), Error> {
        self.add(base, external, CandidateType::ServerReflexive, None)
    }
    /// Produces a bounded, audience-bound offer with standard SDP candidate attributes.
    pub fn offer(&self) -> Result<Vec<u8>, Error> {
        self.offer_with_policy(|_| true)
    }

    /// Enforce outbound disclosure separately from ICE destination policy.
    /// Reject the whole generation if any host, reflexive or related address
    /// would be disclosed. Never modify a signed SDP candidate.
    pub fn offer_with_policy(
        &self,
        disclose: impl Fn(SocketAddr) -> bool,
    ) -> Result<Vec<u8>, Error> {
        if self
            .candidates
            .iter()
            .any(|c| !disclose(c.address) || c.related_address.is_some_and(|a| !disclose(a)))
        {
            return Err(Error::Configuration);
        }
        sign_offer(
            Offer {
                transport: Transport::Ice,
                exchange: self.exchange,
                audience: self.peer.public_key,
                expires: now()? + 120,
                addresses: self.candidates.iter().map(|c| c.address).collect(),
                ice: Some(IceParameters {
                    ufrag: self.credentials.ufrag.clone(),
                    password: self.credentials.passwd.clone(),
                    candidates: self
                        .candidates
                        .iter()
                        .map(Candidate::to_sdp_string)
                        .collect(),
                }),
            },
            &self.local,
        )
    }

    #[cfg(feature = "ice")]
    /// Runs authenticated connectivity checks, regular nomination and a mutually
    /// pinned Foctet handshake over QUIC. The address policy also applies to
    /// peer-reflexive checks and every outbound ICE destination.
    pub async fn connect(
        self,
        offer: &[u8],
        tls: udp::TlsRole,
        allow: impl Fn(SocketAddr) -> bool + Send + Sync + 'static,
    ) -> Result<udp::DirectQuic, Error> {
        let initiate = self.local.public_key() < self.peer.public_key;
        if initiate != matches!(tls, udp::TlsRole::Client(..)) {
            return Err(Error::Offer);
        }
        let (socket, path, mut guard) = self.nominate(offer, allow).await?;
        let (server, client) = match tls {
            udp::TlsRole::Client(c, n) => (None, Some((c, n))),
            udp::TlsRole::Server(s) => (Some(s), None),
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            Default::default(),
            server,
            Arc::new(socket),
            Arc::new(quinn::TokioRuntime),
        )?;
        let result = timeout(
            Duration::from_secs(15),
            udp::establish(endpoint, path, client, Duration::from_secs(15)),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        // The endpoint now owns cancellation through its abstract socket.
        guard.0.take();
        Ok(result)
    }

    async fn nominate(
        self,
        offer: &[u8],
        allow: impl Fn(SocketAddr) -> bool + Send + Sync + 'static,
    ) -> Result<(socket::NominatedSocket, udp::DirectPath, Cancel), Error> {
        let remote = verified_offer(offer, self.peer, self.local.public_key())?;
        if remote.transport != Transport::Ice || remote.exchange != self.exchange {
            return Err(Error::Offer);
        }
        let params = remote.ice.ok_or(Error::Offer)?;
        let initiate = self.local.public_key() < self.peer.public_key;
        let mut agent = Agent::builder()
            .controlling(initiate)
            // Leave time for another pair with the same foundation when its
            // higher-priority sibling is blackholed.
            .set_request_retransmits(
                Duration::from_millis(500),
                Duration::from_secs(2),
                4,
                Duration::from_secs(2),
            )
            .build();
        let stream = agent.add_stream();
        let mut ice = agent.mut_stream(stream).ok_or(Error::Offer)?;
        let component = ice.add_component().map_err(io::Error::other)?;
        let consent = consent::Consent::new(&self.credentials, &params);
        ice.set_local_credentials(self.credentials);
        ice.set_remote_credentials(Credentials::new(params.ufrag, params.password));
        for c in self.candidates {
            ice.add_local_candidate(c);
        }
        let mut remote_count = 0;
        for (s, addr) in params.candidates.into_iter().zip(remote.addresses) {
            let c = parse_candidate(&s)?;
            if c.address != addr
                || c.component_id != component
                || c.transport_type != UDP
                || c.priority == 0
                || c.priority > i32::MAX as u32
                || !matches!(
                    c.candidate_type,
                    CandidateType::Host | CandidateType::ServerReflexive
                )
            {
                return Err(Error::Offer);
            }
            if allow(addr) {
                ice.add_remote_candidate(c);
                remote_count += 1;
            }
        }
        if remote_count == 0 {
            return Err(Error::Exhausted);
        }
        ice.end_of_remote_candidates();
        let (packets, rx) = mpsc::channel(32);
        let (selected, ready) = oneshot::channel();
        let sockets = self.sockets;
        let (valid_until, validity) = tokio::sync::watch::channel(consent.deadline());
        let driver = tokio::spawn(run(
            agent,
            (stream, component),
            sockets.clone(),
            allow,
            selected,
            packets,
            (consent, valid_until),
        ));
        let guard = Cancel(Some(driver.abort_handle()));
        let (base, remote) = timeout(Duration::from_secs(30), ready)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Exhausted)?;
        drop(self.refresh);
        let socket = socket::NominatedSocket {
            local: base,
            socket: sockets.get(&base).ok_or(Error::Offer)?.clone(),
            remote,
            packets: std::sync::Mutex::new(rx),
            consent: validity,
            driver: driver.abort_handle(),
        };
        let path = udp::direct_path(vec![remote], self.exchange, self.local, self.peer)?;
        Ok((socket, path, guard))
    }
}

// Cancellation before nomination must release the sockets too.
struct Cancel(Option<tokio::task::AbortHandle>);
impl Drop for Cancel {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

fn parse_candidate(sdp: &str) -> Result<Candidate, Error> {
    let (foundation, fields) = sdp
        .strip_prefix("a=candidate:")
        .and_then(|s| s.split_once(' '))
        .ok_or(Error::Offer)?;
    if !(1..=32).contains(&foundation.len())
        || !foundation
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return Err(Error::Offer);
    }
    // RFC 8839 allows '/' in the opaque foundation. Rice's SDP parser
    // accepts '-' in its place. This one-to-one internal representation
    // preserves foundation equality without modifying the signed offer.
    if foundation.contains('/') {
        format!("a=candidate:{} {fields}", foundation.replace('/', "-"))
            .parse()
            .map_err(|_| Error::Offer)
    } else {
        sdp.parse().map_err(|_| Error::Offer)
    }
}

fn transient_datagram_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::TimedOut
    )
}

async fn run(
    mut agent: Agent,
    (stream, component): (usize, usize),
    mut sockets: Sockets,
    allow: impl Fn(SocketAddr) -> bool + Send + Sync + 'static,
    selected: oneshot::Sender<(SocketAddr, SocketAddr)>,
    packets: mpsc::Sender<Vec<u8>>,
    (mut consent, valid_until): (
        consent::Consent,
        tokio::sync::watch::Sender<tokio::time::Instant>,
    ),
) -> Result<(), Error> {
    let (tx, mut rx) = mpsc::channel(32);
    let mut readers = JoinSet::new();
    let allow = Arc::new(allow);
    for (&local, socket) in &sockets {
        let tx = tx.clone();
        let socket = socket.clone();
        let allow = allow.clone();
        readers.spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let (n, remote) = match socket.recv_from(&mut buf).await {
                    Ok(p) => p,
                    Err(e) if transient_datagram_error(&e) => {
                        // Some stacks report ICMP errors from an earlier check
                        // through recv_from on the shared socket.
                        tokio::time::sleep(Duration::from_millis(1)).await;
                        continue;
                    }
                    Err(e) => return (local, e),
                };
                if !allow(remote) || check_addresses(&[remote]).is_err() {
                    continue;
                }
                if let Ok(slot) = tx.try_reserve() {
                    slot.send((local, remote, buf[..n].to_vec()));
                }
            }
        });
    }
    drop(tx);
    let start = std::time::Instant::now();
    let clock = || IceTime::from_nanos(start.elapsed().as_nanos() as i64);
    let mut selected = Some(selected);
    let mut active: Option<(SocketAddr, SocketAddr)> = None;
    let mut sources = std::collections::BTreeSet::new();
    let mut initial_packets = BTreeMap::new();
    let mut nomination: Option<Route> = None;
    loop {
        if let Some(route) = nomination.take() {
            if !allow(route.1) || !sockets.contains_key(&route.0) {
                return Err(Error::Offer);
            }
            if active.is_some_and(|old| old != route) {
                return Err(Error::Exhausted);
            }
            if active.is_none() {
                // The TLS client can finish nomination one check earlier than
                // the server. Deliver its first Initial only on the selected
                // route; otherwise QUIC must wait for its initial PTO.
                if let Some(packet) = initial_packets.remove(&route) {
                    let _ = packets.try_send(packet);
                }
                initial_packets.clear();
                consent.start(tokio::time::Instant::now());
                valid_until.send_replace(consent.deadline());
            }
            active = Some(route);
            if let Some(sender) = selected.take() {
                sender.send(route).map_err(|_| Error::Exhausted)?;
            }
        }
        if let Some((base, remote)) = active
            && let Some(probe) = consent.probe(tokio::time::Instant::now())?
        {
            if !allow(remote) {
                return Err(Error::Exhausted);
            }
            if let Err(error) = sockets[&base].send_to(&probe, remote).await
                && !transient_datagram_error(&error)
            {
                return Err(error.into());
            }
        }
        let wake = match agent.poll(clock()) {
            AgentPoll::WaitUntil(t) => t,
            AgentPoll::SelectedPair(p) => {
                let pair = p.selected.candidate_pair();
                let route = (pair.local.base_address, pair.remote.address);
                nomination = Some(route);
                continue;
            }
            AgentPoll::ComponentStateChange(c)
                if active.is_none() && c.state == ComponentConnectionState::Failed =>
            {
                return Err(Error::Exhausted);
            }
            AgentPoll::Closed | AgentPoll::AllocateSocket(_) => return Err(Error::Exhausted),
            _ => continue,
        };
        while let Some(out) = agent.poll_transmit(clock()) {
            let out = out.transmit;
            if allow(out.to)
                && let Some(s) = sockets.get(&out.from)
            {
                let adjusted =
                    consent.wire_check(&out.data, (out.from, out.to), agent.controlling())?;
                if let Err(error) = s
                    .send_to(adjusted.as_deref().unwrap_or(&out.data), out.to)
                    .await
                    && active == Some((out.from, out.to))
                    && !transient_datagram_error(&error)
                {
                    return Err(error.into());
                }
            }
        }
        let wait = wake
            .duration_since(clock())
            .min(consent.wait(tokio::time::Instant::now()));
        let (local, remote, data) = tokio::select! {
            _ = tokio::time::sleep(wait) => continue,
            finished = readers.join_next() => {
                let (base, error) = finished.ok_or(Error::Exhausted)?.map_err(io::Error::other)?;
                sockets.remove(&base);
                if sockets.is_empty() || active.is_some_and(|pair| pair.0 == base) {
                    return Err(error.into());
                }
                continue;
            },
            datagram = rx.recv() => datagram.ok_or(Error::Exhausted)?,
        };
        let Some(receiving_socket) = sockets.get(&local) else {
            continue;
        };
        let route = (local, remote);
        let is_stun =
            data.len() >= 20 && data[0] & 0xc0 == 0 && data[4..8] == [0x21, 0x12, 0xa4, 0x42];
        if !is_stun {
            if active == Some(route) && !data.is_empty() {
                let _ = packets.try_send(data);
            } else if active.is_none()
                && sources.contains(&route)
                && initial_packets.len() < MAX_CANDIDATES
                && (1200..=4096).contains(&data.len())
                && data[0] & 0xf0 == 0xc0
                && data[1..5] == 1u32.to_be_bytes()
            {
                // A bounded QUIC v1 Initial from a previously authenticated
                // source. No endpoint receives early data before nomination.
                initial_packets.entry(route).or_insert(data);
            }
            continue;
        }
        if data.len() > 2048 {
            continue;
        }
        let now = tokio::time::Instant::now();
        match consent.receive(&data, route, active == Some(route), now)? {
            consent::Action::Reply(reply) => {
                if let Err(error) = receiving_socket.send_to(&reply, remote).await
                    && !transient_datagram_error(&error)
                {
                    return Err(error.into());
                }
                continue;
            }
            consent::Action::Ignore => {
                if *valid_until.borrow() != consent.deadline() {
                    valid_until.send_replace(consent.deadline());
                }
                continue;
            }
            consent::Action::Nominated if !agent.controlling() => nomination = Some(route),
            consent::Action::Check | consent::Action::Nominated => {}
        }
        if sources.contains(&route) || sources.len() < MAX_CANDIDATES * MAX_CANDIDATES * 2 {
            sources.insert(route);
            agent
                .mut_stream(stream)
                .ok_or(Error::Offer)?
                .handle_incoming_data(component, Transmit::new(data, UDP, remote, local), clock());
        }
    }
}
