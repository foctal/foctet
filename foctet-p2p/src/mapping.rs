//! Explicit, finite IPv4 router leases for a bound UDP socket or TCP listener.
use super::*;
use crab_nat::{InternetProtocol, PortMapping, PortMappingOptions, PortMappingType};
use igd_next::{
    PortMappingProtocol,
    aio::{Gateway, tokio::Tokio},
};
use std::{
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU16,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{oneshot, watch},
    time::Instant,
};

/// Router protocols in the application's authorized preference order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    /// Port Control Protocol (RFC 6887).
    Pcp,
    /// NAT Port Mapping Protocol (RFC 6886).
    NatPmp,
    /// UPnP Internet Gateway Device WAN port mapping.
    Upnp,
}
/// Explicit permission for one gateway and a finite requested lease.
pub struct Policy {
    /// Trusted IPv4 gateway on the endpoint's interface.
    pub gateway: Ipv4Addr,
    /// Each permitted method, in preference order.
    pub methods: Vec<Method>,
    /// Requested lease in whole seconds, from 60 to 7200 inclusive.
    pub lifetime_seconds: u32,
}
/// Address currently advertised by a renewable lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// External socket address granted by the gateway.
    pub external: SocketAddr,
    /// Protocol used for this grant.
    pub method: Method,
    /// Monotonic local expiry for this grant.
    pub expires: Instant,
}
/// Owns renewal and removal. Drop requests background cleanup. Await close to
/// observe the result. Keep the mapped listener/socket open for this lifetime.
pub struct Lease {
    state: watch::Receiver<Option<Mapping>>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), Error>>,
}
impl Lease {
    /// Creates a mapping only for this already-bound UDP socket.
    pub async fn udp(socket: &UdpSocket, policy: Policy) -> Result<Self, Error> {
        Self::start(socket.local_addr()?, InternetProtocol::Udp, policy, 1900).await
    }
    /// Creates a mapping only for this already-bound TCP listener.
    pub async fn tcp(listener: &TcpListener, policy: Policy) -> Result<Self, Error> {
        Self::start(listener.local_addr()?, InternetProtocol::Tcp, policy, 1900).await
    }
    /// Current usable external address. Never advertises an expired grant.
    pub fn current(&self) -> Option<Mapping> {
        self.state.borrow().filter(|m| m.expires > Instant::now())
    }
    /// Observe renewal, external address changes, or loss of the lease.
    pub fn watch(&self) -> watch::Receiver<Option<Mapping>> {
        self.state.clone()
    }
    /// Waits for bounded router cleanup. An error indicates an unknown removal outcome.
    pub async fn close(mut self) -> Result<(), Error> {
        self.stop.take();
        (&mut self.task).await.map_err(io::Error::other)?
    }
    async fn start(
        local: SocketAddr,
        protocol: InternetProtocol,
        policy: Policy,
        ssdp_port: u16,
    ) -> Result<Self, Error> {
        if !local.is_ipv4()
            || local.port() == 0
            || policy.gateway.is_unspecified()
            || policy.gateway.is_multicast()
            || policy.gateway.is_broadcast()
            || !(60..=7200).contains(&policy.lifetime_seconds)
            || policy.methods.is_empty()
            || policy.methods.len() > 3
            || policy
                .methods
                .iter()
                .enumerate()
                .any(|(i, m)| policy.methods[..i].contains(m))
        {
            return Err(Error::Configuration);
        }
        let route = UdpSocket::bind("0.0.0.0:0").await?;
        route.connect((policy.gateway, 5351)).await?;
        let ip = route.local_addr()?.ip();
        if !local.ip().is_unspecified() && local.ip() != ip {
            return Err(Error::Configuration);
        }
        let local = SocketAddr::new(ip, local.port());
        let (stop, cancel) = oneshot::channel();
        let (status, state) = watch::channel(None);
        let (ready, rx) = oneshot::channel();
        // The actor completes a pending request even if this future is cancelled,
        // so a newly granted mapping still has a live owner to release it.
        let task = tokio::spawn(async move {
            let mut last = Error::Exhausted;
            for &method in &policy.methods {
                if ready.is_closed() {
                    return Ok(());
                }
                let attempt = timeout(
                    Duration::from_secs(8),
                    Grant::acquire(local, protocol, &policy, method, ssdp_port),
                )
                .await;
                let grant = match attempt {
                    Ok(Ok(g)) => g,
                    Ok(Err(e)) => {
                        last = e;
                        continue;
                    }
                    Err(_) => {
                        last = Error::Timeout;
                        continue;
                    }
                };
                status.send_replace(Some(grant.mapping));
                let _ = ready.send(Ok(()));
                return maintain(grant, status, cancel).await;
            }
            let _ = ready.send(Err(last));
            Ok(())
        });
        rx.await.map_err(|_| Error::Exhausted)??;
        Ok(Self {
            stop: Some(stop),
            task,
            state,
        })
    }
}
enum Backend {
    Datagram(PortMapping),
    Igd {
        gateway: Box<Gateway<Tokio>>,
        protocol: PortMappingProtocol,
        local: SocketAddr,
    },
}
struct Grant {
    backend: Backend,
    mapping: Mapping,
    seconds: u32,
    requested_seconds: u32,
}
fn failure(e: impl std::fmt::Display) -> Error {
    io::Error::other(e.to_string()).into()
}
// IGD serializes the arguments listed in the router-provided action schema.
// Require the fields that constrain the grant, renewal and deletion on wire.
fn supports_finite_leases(schema: &std::collections::HashMap<String, Vec<String>>) -> bool {
    let mapping = [
        "NewRemoteHost",
        "NewExternalPort",
        "NewProtocol",
        "NewInternalPort",
        "NewInternalClient",
        "NewEnabled",
        "NewLeaseDuration",
    ];
    let supports = |action: &str, required: &[&str]| {
        schema.get(action).is_some_and(|args| {
            required
                .iter()
                .all(|name| args.iter().any(|arg| arg == name))
        })
    };
    supports("AddPortMapping", &mapping)
        && supports("DeletePortMapping", &mapping[..3])
        && (!schema.contains_key("AddAnyPortMapping") || supports("AddAnyPortMapping", &mapping))
}
impl Grant {
    async fn acquire(
        local: SocketAddr,
        proto: InternetProtocol,
        policy: &Policy,
        method: Method,
        ssdp_port: u16,
    ) -> Result<Self, Error> {
        let port = NonZeroU16::new(local.port()).ok_or(Error::Offer)?;
        let gw = policy.gateway.into();
        let options = PortMappingOptions {
            external_port: None,
            lifetime_seconds: Some(policy.lifetime_seconds),
            timeout_config: Some(crab_nat::TimeoutConfig {
                initial_timeout: Duration::from_millis(350),
                max_retries: 2,
                max_retry_timeout: Some(Duration::from_secs(2)),
            }),
        };
        let (backend, external, seconds) = match method {
            Method::Pcp => {
                let base = crab_nat::pcp::BaseMapRequest::new(gw, local.ip(), proto, port);
                let grant = crab_nat::pcp::port_mapping(base, None, None, options)
                    .await
                    .map_err(failure)?;
                let PortMappingType::Pcp { external_ip, .. } = grant.mapping_type() else {
                    return Err(Error::Offer);
                };
                let addr = SocketAddr::new(external_ip, grant.external_port().get());
                let seconds = grant.lifetime();
                (Backend::Datagram(grant), addr, seconds)
            }
            Method::NatPmp => {
                let ip = crab_nat::natpmp::external_address(gw, options.timeout_config)
                    .await
                    .map_err(failure)?;
                let grant = crab_nat::natpmp::port_mapping(gw, proto, port, options)
                    .await
                    .map_err(failure)?;
                let addr = SocketAddr::new(ip.into(), grant.external_port().get());
                let seconds = grant.lifetime();
                (Backend::Datagram(grant), addr, seconds)
            }
            Method::Upnp => {
                let search = |destination| {
                    let mut options = igd_next::SearchOptions::default();
                    options.allowed_gateway_ips = vec![IpAddr::V4(policy.gateway)];
                    options.bind_addr = SocketAddr::new(local.ip(), 0);
                    options.broadcast_address = destination;
                    options.timeout = Some(Duration::from_secs(2));
                    igd_next::aio::tokio::search_gateway(options)
                };
                let unicast = SocketAddr::new(policy.gateway.into(), ssdp_port);
                let gateway = match search(unicast).await {
                    Ok(g) => g,
                    Err(e) if policy.gateway.is_loopback() => return Err(failure(e)),
                    Err(_) => search(SocketAddr::from(([239, 255, 255, 250], 1900)))
                        .await
                        .map_err(failure)?,
                };
                if gateway.addr.ip() != IpAddr::V4(policy.gateway) {
                    return Err(Error::Offer);
                }
                if !supports_finite_leases(&gateway.control_schema) {
                    return Err(failure("gateway lacks finite port mapping actions"));
                }
                let protocol = match proto {
                    InternetProtocol::Udp => PortMappingProtocol::UDP,
                    InternetProtocol::Tcp => PortMappingProtocol::TCP,
                };
                let ip = gateway.get_external_ip().await.map_err(failure)?;
                let external = gateway
                    .add_any_port(protocol, local, policy.lifetime_seconds, "Foctet")
                    .await
                    .map_err(failure)?;
                (
                    Backend::Igd {
                        gateway: Box::new(gateway),
                        protocol,
                        local,
                    },
                    SocketAddr::new(ip, external),
                    policy.lifetime_seconds,
                )
            }
        };
        let grant = Self {
            backend,
            mapping: Mapping {
                external,
                method,
                expires: Instant::now() + Duration::from_secs(seconds.into()),
            },
            seconds,
            requested_seconds: policy.lifetime_seconds,
        };
        if seconds == 0
            || seconds > policy.lifetime_seconds
            || check_addresses(&[external]).is_err()
            || !external.is_ipv4()
        {
            let _ = grant.release().await;
            return Err(Error::Offer);
        }
        Ok(grant)
    }
    async fn renew(&mut self) -> Result<(), Error> {
        let external = match &mut self.backend {
            Backend::Datagram(grant) => {
                grant.renew().await.map_err(failure)?;
                self.seconds = grant.lifetime();
                let ip = match grant.mapping_type() {
                    PortMappingType::Pcp { external_ip, .. } => external_ip,
                    PortMappingType::NatPmp => {
                        crab_nat::natpmp::external_address(grant.gateway(), None)
                            .await
                            .map_err(failure)?
                            .into()
                    }
                };
                SocketAddr::new(ip, grant.external_port().get())
            }
            Backend::Igd {
                gateway,
                protocol,
                local,
            } => {
                let ip = gateway.get_external_ip().await.map_err(failure)?;
                let port = self.mapping.external.port();
                gateway
                    .add_port(*protocol, port, *local, self.seconds, "Foctet")
                    .await
                    .map_err(failure)?;
                SocketAddr::new(ip, port)
            }
        };
        check_addresses(&[external])?;
        if self.seconds == 0 || self.seconds > self.requested_seconds || !external.is_ipv4() {
            return Err(Error::Offer);
        }
        self.mapping.external = external;
        self.mapping.expires = Instant::now() + Duration::from_secs(self.seconds.into());
        Ok(())
    }
    async fn release(self) -> Result<(), Error> {
        let operation = async {
            match self.backend {
                Backend::Datagram(grant) => grant.try_drop().await.map_err(|(e, _)| failure(e)),
                Backend::Igd {
                    gateway, protocol, ..
                } => gateway
                    .remove_port(protocol, self.mapping.external.port())
                    .await
                    .map_err(failure),
            }
        };
        timeout(Duration::from_secs(4), operation)
            .await
            .map_err(|_| Error::Timeout)?
    }
}
async fn maintain(
    mut grant: Grant,
    state: watch::Sender<Option<Mapping>>,
    mut stop: oneshot::Receiver<()>,
) -> Result<(), Error> {
    loop {
        let wait = grant
            .mapping
            .expires
            .saturating_duration_since(Instant::now())
            / 2;
        tokio::select! {_= &mut stop=>break, _=tokio::time::sleep(wait)=>{}}
        let remaining = grant
            .mapping
            .expires
            .saturating_duration_since(Instant::now());
        let renewed = timeout(remaining.min(Duration::from_secs(5)), grant.renew()).await;
        if !matches!(renewed, Ok(Ok(()))) {
            state.send_replace(None);
            if grant.mapping.expires > Instant::now() {
                grant.release().await?;
            }
            return Err(match renewed {
                Ok(Err(e)) => e,
                _ => Error::Timeout,
            });
        }
        state.send_replace(Some(grant.mapping));
    }
    state.send_replace(None);
    grant.release().await
}

#[cfg(test)]
mod tests;
