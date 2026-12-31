use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio_util::task::TaskTracker;

/// No fallback to any storage or relayed carrier.
#[derive(Clone, Copy, Default, Debug)]
pub enum ConnectionPolicy {
    #[default]
    DirectOnly,
}
/// A job may only narrow its endpoint's current authority.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Scope {
    LanOnly,
    NearbyOnly,
    #[default]
    LocalOnly,
    InternetDirect,
    Auto,
}
impl Scope {
    pub(crate) fn local(self) -> bool {
        self != Self::InternetDirect
    }
    pub(crate) fn remote(self) -> bool {
        matches!(self, Self::InternetDirect | Self::Auto)
    }
    fn permits(self, narrow: Self) -> bool {
        self == narrow
            || self == Self::Auto
            || (self == Self::LocalOnly && matches!(narrow, Self::LanOnly | Self::NearbyOnly))
    }
}
/// Explicit provider selection. No default operator.
#[derive(Default)]
pub struct Discovery(Option<DiscoveryProfile>);
impl Discovery {
    pub fn local_only() -> Self {
        Self(None)
    }
    pub fn self_hosted(profile: DiscoveryProfile) -> Self {
        Self(Some(profile))
    }
    pub fn official() -> Result<Self> {
        Err(Error::ProfileUnavailable)
    }
}
/// Endpoint-wide budgets. No queue grows with the number of remote requests.
#[derive(Clone, Copy)]
pub struct Limits {
    pub attempts: usize,
    pub decisions: usize,
    pub handshakes: usize,
    pub connections: usize,
    pub record_bytes: usize,
    pub traffic_bytes: u64,
    pub frames: u64,
    pub age: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            attempts: 8,
            decisions: 32,
            handshakes: if cfg!(any(target_os = "ios", target_os = "android")) {
                2
            } else {
                4
            },
            connections: 32,
            record_bytes: 1024 * 1024,
            traffic_bytes: 64 << 30,
            frames: 32_000_000,
            age: seconds(21600),
        }
    }
}
pub(crate) type Confirm = Box<dyn FnOnce(Id) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send>;
/// Per-dial authority and budget. Credentials are never copied into public hints.
#[derive(Default)]
pub struct ConnectOptions {
    pub(crate) scope: Option<Scope>,
    pub(crate) budget: Option<Duration>,
    pub(crate) creds: Credentials,
    pub(crate) confirm: Option<Confirm>,
}
impl ConnectOptions {
    pub fn scope(mut self, scope: Scope) -> Self {
        self.scope = Some(scope);
        self
    }
    pub fn timeout(mut self, duration: Duration) -> Self {
        self.budget = Some(duration);
        self
    }
    pub fn private(mut self, secret: Hash) -> Result<Self> {
        self.creds = Credentials::private(secret)?;
        Ok(self)
    }
    /// Require the sender to compare the full commitment before releasing candidates.
    pub fn guest<F: Future<Output = bool> + Send + 'static>(
        mut self,
        card: GuestCard,
        confirm: impl FnOnce(Id) -> F + Send + 'static,
    ) -> Self {
        self.creds = Credentials::guest(card);
        self.confirm = Some(Box::new(move |id| Box::pin(confirm(id))));
        self
    }
}
/// Additional application restrictions. Built-in scope and address checks always apply.
/// Predicates run synchronously on the connection task and must not block.
#[derive(Clone)]
pub struct NetworkPolicy {
    /// Filter an interface and assign its local preference. Lower costs come first.
    pub interface: Arc<dyn Fn(u32, IpAddr) -> Option<u32> + Send + Sync>,
    /// Check before sharing a bootstrap address or signing a candidate.
    pub disclose: Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>,
    /// Restrict remote peers, including learned ICE destinations, independently.
    pub destination: Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>,
}
impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            interface: Arc::new(|_, _| Some(0)),
            disclose: Arc::new(|_| true),
            destination: Arc::new(|_| true),
        }
    }
}
/// Explicit identity and namespace are mandatory. Incoming trust defaults to deny.
#[derive(Default)]
pub struct EndpointBuilder {
    network: NetworkPolicy,
    identity: Option<IdentityKeyPair>,
    namespace: Option<Id>,
    discovery: Discovery,
    scope: Option<Scope>,
    source: Option<IpAddr>,
    peers: BTreeMap<EndpointId, Credentials>,
    guest: Option<GuestCard>,
    ephemeral: bool,
    remote_presence: bool,
    limits: Limits,
    #[cfg(feature = "internet")]
    pub(crate) internet: remote::Internet,
}
impl EndpointBuilder {
    pub fn identity(mut self, key: IdentityKeyPair) -> Self {
        self.identity = Some(key);
        self.ephemeral = false;
        self
    }
    pub fn namespace(mut self, n: Id) -> Self {
        self.namespace = Some(n);
        self
    }
    pub fn discovery(mut self, d: Discovery) -> Self {
        self.discovery = d;
        self
    }
    pub fn policy(self, policy: ConnectionPolicy) -> Self {
        match policy {
            ConnectionPolicy::DirectOnly => self,
        }
    }
    pub fn scope(mut self, s: Scope) -> Self {
        self.scope = Some(s);
        self
    }
    /// Bind a specific eligible source. Also permits a selected virtual Ethernet interface.
    pub fn source(mut self, ip: IpAddr) -> Self {
        self.source = Some(ip);
        self
    }
    /// Apply a local interface cost model and separate disclosure and destination rules.
    pub fn network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.network = policy;
        self
    }
    pub fn limits(mut self, l: Limits) -> Self {
        self.limits = l;
        self
    }
    /// Listening on an Internet profile requires an additional explicit opt-in.
    pub fn remote_presence(mut self, enabled: bool) -> Self {
        self.remote_presence = enabled;
        self
    }
    pub fn allow_peer(mut self, peer: EndpointId) -> Self {
        self.peers.entry(peer).or_default();
        self
    }
    pub fn allow_private(mut self, peer: EndpointId, secret: Hash) -> Result<Self> {
        self.peers.insert(peer, Credentials::private(secret)?);
        Ok(self)
    }
    /// Generate a separate, one-encounter identity for sending or receiving a guest invitation.
    pub fn guest(mut self) -> Result<Self> {
        self.identity = Some(IdentityKeyPair::try_generate().map_err(|_| Error::Random)?);
        self.ephemeral = true;
        Ok(self)
    }
    /// Bind a guest receiver and reserve exactly one fresh invitation in memory.
    pub async fn invite(mut self) -> Result<(Endpoint, GuestCard)> {
        self = self.guest()?;
        let id = self
            .identity
            .as_ref()
            .ok_or(Error::Configuration)?
            .endpoint_id();
        let p = if self.scope.is_some_and(|s| !s.remote()) {
            LOCAL
        } else {
            self.discovery
                .0
                .as_ref()
                .map_or(LOCAL, DiscoveryProfile::id)
        };
        if p != LOCAL && !self.remote_presence {
            return Err(Error::PolicyDenied);
        }
        let time = now()?;
        let card = GuestCard::issue(
            p,
            self.namespace.ok_or(Error::Configuration)?,
            id,
            time,
            time + 300,
            random()?,
        )?;
        self.guest = Some(card.clone());
        Ok((self.bind().await?, card))
    }
    /// Prepare state only. No socket is opened by this operation.
    pub async fn bind(self) -> Result<Endpoint> {
        let id = self
            .identity
            .as_ref()
            .ok_or(Error::Configuration)?
            .endpoint_id();
        let n = self.namespace.ok_or(Error::Configuration)?;
        let scope = self.scope.unwrap_or(if self.discovery.0.is_some() {
            Scope::InternetDirect
        } else {
            Scope::LocalOnly
        });
        if self.peers.len() > 4096
            || self.peers.contains_key(&id)
            || self.ephemeral && !self.peers.is_empty()
            || self
                .peers
                .values()
                .filter(|c| c.mode() == Mode::Private)
                .count()
                > 8
        {
            return Err(Error::Configuration);
        }
        if let Some(p) = &self.discovery.0 {
            if p.namespace() != n
                || p.pins()
                    .iter()
                    .any(|pin| pin.key == id || self.peers.contains_key(&pin.key))
            {
                return Err(Error::Configuration);
            }
            if !cfg!(feature = "internet") {
                return Err(Error::Unsupported);
            }
        }
        if self.remote_presence && self.discovery.0.is_none() {
            return Err(Error::ProfileUnavailable);
        }
        if scope.remote() && self.discovery.0.is_none() {
            return Err(Error::ProfileUnavailable);
        }
        if scope == Scope::NearbyOnly && (!cfg!(feature = "nearby") || self.source.is_none()) {
            return Err(Error::Unsupported);
        }
        let l = self.limits;
        if [l.attempts, l.decisions, l.handshakes, l.connections]
            .iter()
            .any(|v| !(1..=1024).contains(v))
            || !(37..=16 * 1024 * 1024 - 22).contains(&l.record_bytes)
            || l.traffic_bytes == 0
            || l.frames == 0
            || l.age.is_zero()
        {
            return Err(Error::Configuration);
        }
        let (tx, rx) = mpsc::channel(l.decisions);
        let state = State {
            network: self.network,
            key: self.identity.unwrap(),
            namespace: n,
            profile: self.discovery.0,
            peers: self.peers,
            source: self.source,
            guest: self.guest,
            ephemeral: self.ephemeral,
            #[cfg(feature = "internet")]
            remote_presence: self.remote_presence,
            burned: AtomicBool::new(false),
            listening: Arc::new(Semaphore::new(1)),
            receiver: Mutex::new(None),
            limits: l,
            tx,
            attempts: Arc::new(Semaphore::new(l.attempts)),
            handshakes: Arc::new(Semaphore::new(l.handshakes)),
            connections: Arc::new(Semaphore::new(l.connections)),
            pairs: Mutex::new(BTreeMap::new()),
            revoked: Mutex::new(BTreeSet::new()),
            #[cfg(feature = "internet")]
            internet: self.internet,
        };
        Ok(Endpoint(Arc::new(Owner {
            state: Arc::new(state),
            rx: Arc::new(AsyncMutex::new(rx)),
            epoch: AsyncMutex::new(Epoch::new(scope)),
        })))
    }
}

pub(crate) struct State {
    pub network: NetworkPolicy,
    pub key: IdentityKeyPair,
    pub namespace: Id,
    pub profile: Option<DiscoveryProfile>,
    pub peers: BTreeMap<EndpointId, Credentials>,
    pub source: Option<IpAddr>,
    pub guest: Option<GuestCard>,
    pub ephemeral: bool,
    #[cfg(feature = "internet")]
    pub remote_presence: bool,
    burned: AtomicBool,
    listening: Arc<Semaphore>,
    receiver: Mutex<Option<CancellationToken>>,
    pub limits: Limits,
    pub tx: mpsc::Sender<Incoming>,
    pub attempts: Arc<Semaphore>,
    pub handshakes: Arc<Semaphore>,
    pub connections: Arc<Semaphore>,
    pairs: Mutex<BTreeMap<EndpointId, Arc<Claim>>>,
    revoked: Mutex<BTreeSet<EndpointId>>,
    #[cfg(feature = "internet")]
    pub internet: remote::Internet,
}
impl State {
    pub async fn snapshot(&self, epoch: &Epoch) -> Result<network::Snapshot> {
        let source = self.source;
        let mut snap = epoch
            .blocking(move || Ok(network::Snapshot::capture(source)))
            .await?;
        let cost = |l: &network::Link| (self.network.interface)(l.index, l.ip());
        snap.links.retain(|l| cost(l).is_some());
        snap.links.sort_by_key(cost);
        snap.links.truncate(8);
        Ok(snap)
    }
    pub fn id(&self) -> EndpointId {
        self.key.endpoint_id()
    }
    pub fn check(&self, peer: EndpointId) -> Result<()> {
        if peer == self.id()
            || self
                .profile
                .as_ref()
                .is_some_and(|p| p.pins().iter().any(|k| k.key == peer))
        {
            return Err(Error::PolicyDenied);
        }
        if self.revoked.lock().unwrap().contains(&peer) {
            return Err(Error::Revoked);
        }
        Ok(())
    }
    pub fn pair(
        self: &Arc<Self>,
        peer: EndpointId,
        outbound: bool,
        mode: Mode,
        scope: Scope,
    ) -> Result<Pair> {
        self.check(peer)?;
        let mut pairs = self.pairs.lock().unwrap();
        if let Some(old) = pairs.get(&peer) {
            // Only a verified incoming request can displace a simultaneous dial.
            if outbound
                || !old.outbound
                || old.active.load(Ordering::Acquire)
                || peer >= self.id()
                || mode == Mode::Guest
                || old.mode != mode
                || old.scope != scope
            {
                return Err(Error::Busy);
            }
            old.stop.cancel();
        }
        let claim = Arc::new(Claim {
            remaining: std::sync::atomic::AtomicU16::new(7),
            outbound,
            mode,
            scope,
            stop: CancellationToken::new(),
            active: AtomicBool::new(false),
        });
        pairs.insert(peer, claim.clone());
        Ok(Pair(self.clone(), peer, claim))
    }
    pub fn burn(&self) -> Result<()> {
        if self.burned.swap(true, Ordering::AcqRel) {
            return Err(Error::Replay);
        }
        Ok(())
    }
    pub fn credentials(&self, peer: EndpointId) -> Result<Credentials> {
        self.check(peer)?;
        if let Some(card) = &self.guest {
            if self.burned.load(Ordering::Acquire) {
                return Err(Error::Replay);
            }
            Ok(Credentials::guest(card.clone()))
        } else {
            self.peers.get(&peer).cloned().ok_or(Error::PolicyDenied)
        }
    }
    pub fn rooms(&self, p: Id, time: u64) -> Result<Vec<Room>> {
        if let Some(card) = &self.guest {
            return Ok(vec![Credentials::guest(card.clone()).room(
                p,
                self.namespace,
                self.id(),
                time,
            )?]);
        }
        let mut rooms = Vec::new();
        for (peer, creds) in &self.peers {
            if self.check(*peer).is_err() {
                continue;
            }
            let r = creds.room(p, self.namespace, self.id(), time)?;
            if !rooms.contains(&r) {
                rooms.push(r)
            }
        }
        Ok(rooms)
    }
}
struct Claim {
    remaining: std::sync::atomic::AtomicU16,
    outbound: bool,
    mode: Mode,
    scope: Scope,
    stop: CancellationToken,
    active: AtomicBool,
}
pub(crate) struct Pair(Arc<State>, EndpointId, Arc<Claim>);
impl Pair {
    pub fn remaining(&self) -> u16 {
        self.2.remaining.load(Ordering::Acquire)
    }
    pub fn failed(&self, mask: u16, carrier: Carrier) {
        self.2
            .remaining
            .store(mask & !carrier.bit(), Ordering::Release)
    }
    pub fn commit(&self) -> Result<()> {
        let pairs = self.0.pairs.lock().unwrap();
        if !pairs.get(&self.1).is_some_and(|c| Arc::ptr_eq(c, &self.2)) {
            return Err(Error::Cancelled);
        }
        self.2.active.store(true, Ordering::Release);
        Ok(())
    }
}
impl Drop for Pair {
    fn drop(&mut self) {
        let mut pairs = self.0.pairs.lock().unwrap();
        if pairs.get(&self.1).is_some_and(|c| Arc::ptr_eq(c, &self.2)) {
            pairs.remove(&self.1);
        }
    }
}
pub(crate) fn permit(s: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit> {
    s.clone().try_acquire_owned().map_err(|_| Error::Busy)
}

#[derive(Clone)]
pub(crate) struct Epoch {
    pub scope: Scope,
    pub stop: CancellationToken,
    pub tasks: TaskTracker,
    workers: Arc<Semaphore>,
}
impl Epoch {
    fn new(scope: Scope) -> Self {
        Self {
            scope,
            stop: CancellationToken::new(),
            tasks: TaskTracker::new(),
            workers: Arc::new(Semaphore::new(8)),
        }
    }
    // Blocking OS calls can outlive the awaiting future. Hold the permit on
    // the worker itself and include it in the generation's shutdown barrier.
    pub async fn blocking<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let guard = self
            .workers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::Closed)?;
        let stop = self.stop.clone();
        self.tasks
            .spawn_blocking(move || {
                let _guard = guard;
                if stop.is_cancelled() {
                    return Err(Error::Cancelled);
                }
                job()
            })
            .await
            .map_err(|_| Error::Interrupted)?
    }
    fn cancel(&self) {
        self.stop.cancel();
        self.tasks.close();
    }
    fn check(&self) -> Result<()> {
        if self.stop.is_cancelled() {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
}
struct Owner {
    state: Arc<State>,
    rx: Arc<AsyncMutex<mpsc::Receiver<Incoming>>>,
    epoch: AsyncMutex<Epoch>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.epoch.get_mut().cancel();
    }
}

/// Cloneable controller. All clones share authorization, queues and network generation.
#[derive(Clone)]
pub struct Endpoint(Arc<Owner>);

/// Point-in-time local usage. Counts may change independently while sampling.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct Usage {
    pub attempts: usize,
    pub handshakes: usize,
    pub connections: usize,
    pub queued_decisions: usize,
}
impl Endpoint {
    pub fn builder() -> EndpointBuilder {
        EndpointBuilder::default()
    }
    pub fn id(&self) -> EndpointId {
        self.0.state.id()
    }
    /// Local backpressure diagnostics without contact or network identifiers.
    pub fn usage(&self) -> Usage {
        let s = &self.0.state;
        Usage {
            attempts: s.limits.attempts - s.attempts.available_permits(),
            handshakes: s.limits.handshakes - s.handshakes.available_permits(),
            connections: s.limits.connections - s.connections.available_permits(),
            queued_decisions: s.limits.decisions - s.tx.capacity(),
        }
    }
    /// Cancel and drain the previous generation including active connections.
    /// Acquire a new receive lease after this returns.
    pub async fn set_scope(&self, scope: Scope) -> Result<()> {
        let mut e = self.0.epoch.lock().await;
        e.check()?;
        if scope.remote() && self.0.state.profile.is_none() {
            return Err(Error::ProfileUnavailable);
        }
        if scope == Scope::NearbyOnly
            && (!cfg!(feature = "nearby") || self.0.state.source.is_none())
        {
            return Err(Error::Unsupported);
        }
        e.cancel();
        e.tasks.wait().await;
        *e = Epoch::new(scope);
        Ok(())
    }
    /// Invalidate all cached network evidence after a platform network change.
    pub async fn network_changed(&self) -> Result<()> {
        let mut e = self.0.epoch.lock().await;
        e.check()?;
        e.cancel();
        e.tasks.wait().await;
        *e = Epoch::new(e.scope);
        Ok(())
    }
    /// Permanently deny a pin on this owner. Drain the entire generation conservatively.
    pub async fn revoke(&self, peer: EndpointId) -> Result<()> {
        {
            let mut denied = self.0.state.revoked.lock().unwrap();
            if denied.len() >= 4096 && !denied.contains(&peer) {
                return Err(Error::Busy);
            }
            denied.insert(peer);
        }
        self.network_changed().await
    }
    pub async fn close(&self) {
        let e = self.0.epoch.lock().await;
        e.cancel();
        e.tasks.wait().await;
    }
    /// Begin listening until the lease is dropped or this generation is cancelled.
    pub async fn listen(&self) -> Result<ReceiveLease> {
        let state = self.0.state.clone();
        let e = self.0.epoch.lock().await;
        e.check()?;
        if state.ephemeral && state.burned.load(Ordering::Acquire) {
            return Err(Error::Replay);
        }
        let guard = permit(&state.listening)?;
        let stop = e.stop.child_token();
        *state.receiver.lock().unwrap() = Some(stop.clone());
        let decisions = self.0.rx.clone();
        let epoch = e.clone();
        let token = stop.clone();
        let (tx, rx) = oneshot::channel();
        let handle = e.tasks.spawn(async move {
            let _guard = guard;
            let _cancel = token.clone().drop_guard();
            let result = attempt::listen(state.clone(), epoch, token, tx).await;
            // Admission and all pending attempts are stopped. Drain stale prompts
            // before releasing the single receive permit to a new generation.
            let mut queue = decisions.lock().await;
            while queue.try_recv().is_ok() {}
            if state.guest.is_some() {
                let _ = state.burn();
            }
            result
        });
        drop(e);
        let cancel = stop.clone().drop_guard();
        let addresses = match rx.await {
            Ok(a) => a,
            Err(_) => {
                return Err(handle
                    .await
                    .ok()
                    .and_then(|r| r.err())
                    .unwrap_or(Error::Cancelled));
            }
        };
        cancel.disarm();
        Ok(ReceiveLease {
            stop,
            addresses,
            handle: Some(handle),
        })
    }
    /// Receive only requests authenticated by the pinned control session.
    /// Returns Closed when there is no live receive lease.
    pub async fn accept(&self) -> Result<Incoming> {
        let stop = self
            .0
            .state
            .receiver
            .lock()
            .unwrap()
            .clone()
            .ok_or(Error::Closed)?;
        let next = async {
            let mut rx = self.0.rx.lock().await;
            while let Some(item) = rx.recv().await {
                if !item.decision.is_closed() && Instant::now() < item.deadline {
                    return Ok(item);
                }
            }
            Err(Error::Closed)
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => Err(Error::Closed),
            r = next => r,
        }
    }
    pub async fn connect(&self, target: impl Into<EndpointAddr>) -> Result<DirectConnection> {
        self.connect_with(target, ConnectOptions::default()).await
    }
    /// Establish a fresh session after interruption, under the same owner, pin,
    /// relationship mode and actual path scope. Supply fresh hints if needed.
    /// The caller must authorize any application resume separately.
    pub async fn reconnect(
        &self,
        previous: &DirectConnection,
        target: impl Into<EndpointAddr>,
        mut options: ConnectOptions,
    ) -> Result<DirectConnection> {
        let target = target.into();
        let state = &self.0.state;
        let metadata = previous.metadata();
        if !previous.owner.ptr_eq(&Arc::downgrade(state))
            || target.id() != previous.peer_id()
            || metadata.mode == Mode::Guest
            || options.scope.is_some_and(|s| s != metadata.scope)
        {
            return Err(Error::PolicyDenied);
        }
        if !previous.is_closed() {
            return Err(Error::Busy);
        }
        if options.creds.mode() == Mode::Mutual
            && let Some(contact) = state.peers.get(&target.id())
        {
            options.creds = contact.clone();
        }
        if options.creds.mode() != metadata.mode {
            return Err(Error::PolicyDenied);
        }
        previous.closed().await;
        self.connect_with(target, options.scope(metadata.scope))
            .await
    }
    /// Dropping the future cancels its owned negotiation.
    pub async fn connect_with(
        &self,
        target: impl Into<EndpointAddr>,
        mut options: ConnectOptions,
    ) -> Result<DirectConnection> {
        let target = target.into();
        let state = self.0.state.clone();
        let peer = target.id();
        let e = self.0.epoch.lock().await;
        e.check()?;
        let scope = options.scope.unwrap_or(e.scope);
        if !e.scope.permits(scope)
            || state.ephemeral != (options.creds.mode() == Mode::Guest)
            || state.guest.is_some()
        {
            return Err(Error::PolicyDenied);
        }
        if scope == Scope::NearbyOnly && (!cfg!(feature = "nearby") || state.source.is_none()) {
            return Err(Error::Unsupported);
        }
        if let Some(private) = state.peers.get(&peer).filter(|c| c.mode() == Mode::Private)
            && options.creds.mode() == Mode::Mutual
        {
            options.creds = private.clone();
        }
        if let Some(card) = options.creds.card() {
            card.validate(
                if scope.remote() && !(scope.local() && card.profile() == LOCAL) {
                    state
                        .profile
                        .as_ref()
                        .ok_or(Error::ProfileUnavailable)?
                        .id()
                } else {
                    LOCAL
                },
                state.namespace,
                peer,
                now()?,
            )?;
            state.burn()?;
        }
        let guard = permit(&state.attempts)?;
        let pair = state.pair(peer, true, options.creds.mode(), scope)?;
        let superseded = pair.2.stop.clone();
        let epoch = e.clone();
        let (mut tx, rx) = oneshot::channel();
        let budget = options.budget.unwrap_or(seconds(90)).min(seconds(90));
        e.tasks.spawn(async move {
            let _guard = guard;
            let dial = attempt::dial(state, epoch.clone(), scope, target, options, pair);
            let res = tokio::select! {
                biased;
                _ = epoch.stop.cancelled() => Err(Error::Cancelled),
                _ = superseded.cancelled() => Err(Error::Cancelled),
                _ = tx.closed() => return,
                r = timeout(budget, dial) => r.unwrap_or(Err(Error::Timeout)),
            };
            let _ = tx.send(res);
        });
        drop(e);
        rx.await.map_err(|_| Error::Cancelled)?
    }
}

/// Explicit receive authority. Drop stops admission and pending decisions.
pub struct ReceiveLease {
    stop: CancellationToken,
    addresses: Vec<SocketAddr>,
    handle: Option<tokio::task::JoinHandle<Result<()>>>,
}
impl ReceiveLease {
    /// For explicit, out-of-band bootstrap only. These are control sockets.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
    pub async fn stopped(&self) {
        self.stop.cancelled().await
    }
    pub async fn close(mut self) -> Result<()> {
        self.stop.cancel();
        self.handle
            .take()
            .unwrap()
            .await
            .map_err(|_| Error::Interrupted)?
    }
}
impl Drop for ReceiveLease {
    fn drop(&mut self) {
        self.stop.cancel()
    }
}

/// A verified request. Drop or reject consumes it without disclosing candidates.
pub struct Incoming {
    pub(crate) peer: EndpointId,
    pub(crate) scope: Scope,
    pub(crate) comparison: Option<Id>,
    pub(crate) deadline: Instant,
    pub(crate) decision: oneshot::Sender<oneshot::Sender<Result<DirectConnection>>>,
}
impl Incoming {
    pub fn peer_id(&self) -> EndpointId {
        self.peer
    }
    pub fn scope(&self) -> Scope {
        self.scope
    }
    pub fn comparison(&self) -> Option<Id> {
        self.comparison
    }
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    /// Dismiss a pending UI prompt if the requester disconnects or authority expires.
    pub async fn cancelled(&mut self) {
        self.decision.closed().await
    }
    pub fn reject(self) {}
    /// For a guest, call only after independently comparing all commitment bytes.
    pub async fn approve(self) -> Result<DirectConnection> {
        if Instant::now() >= self.deadline {
            return Err(Error::Timeout);
        }
        let (tx, rx) = oneshot::channel();
        self.decision.send(tx).map_err(|_| Error::Cancelled)?;
        rx.await.map_err(|_| Error::Cancelled)?
    }
}
