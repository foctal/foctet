//! Opt-in DNS-SD publication and discovery of short-lived signed TCP offers.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use std::{collections::HashMap, net::IpAddr};
use tokio::{net::TcpListener, task::JoinHandle};

const SERVICE: &str = "_foctet._tcp.local.";
const CHUNK: usize = 220;
const MAX_CHUNKS: usize = 13;

fn failure(err: mdns_sd::Error) -> Error {
    io::Error::other(err).into()
}

struct Daemon(ServiceDaemon);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}
impl Daemon {
    fn new(interface: Option<IpAddr>) -> Result<Self, Error> {
        let d = Self(ServiceDaemon::new().map_err(failure)?);
        if let Some(ip) = interface {
            d.0.disable_interface(IfKind::All).map_err(failure)?;
            d.0.enable_interface(IfKind::Addr(ip)).map_err(failure)?;
        }
        Ok(d)
    }
}

fn addresses(bind: SocketAddr, interface: Option<IpAddr>) -> Result<Vec<SocketAddr>, Error> {
    let mut ips = if bind.ip().is_unspecified() {
        netdev::get_interfaces()
            .iter()
            .flat_map(netdev::Interface::ip_addrs)
            .collect()
    } else {
        vec![bind.ip()]
    };
    ips.retain(|ip| {
        ip.is_ipv4() == bind.is_ipv4()
            && interface.is_none_or(|i| i == *ip)
            && !ip.is_multicast()
            && !ip.is_unspecified()
            && (!ip.is_loopback() || interface == Some(*ip) || bind.ip().is_loopback())
            && !matches!(ip,IpAddr::V6(v) if v.is_unicast_link_local())
    });
    ips.sort_unstable();
    ips.dedup();
    let addresses: Vec<_> = ips
        .into_iter()
        .take(MAX_CANDIDATES)
        .map(|ip| SocketAddr::new(ip, bind.port()))
        .collect();
    check_addresses(&addresses)?;
    Ok(addresses)
}

#[test]
fn wildcard_listener_advertises_only_the_selected_interface() {
    let bind = SocketAddr::from(([0, 0, 0, 0], 1234));
    let selected = SocketAddr::from(([127, 0, 0, 1], bind.port()));
    assert_eq!(addresses(bind, Some(selected.ip())).unwrap(), [selected]);
}

/// A live advertisement. Dropping it stops refreshing and withdraws the service.
pub struct Advertisement {
    daemon: Daemon,
    fullname: String,
    refresh: JoinHandle<Result<(), Error>>,
}
impl Advertisement {
    /// Waits for a registration/refresh failure while the listener is running.
    pub async fn stopped(&mut self) -> Result<(), Error> {
        (&mut self.refresh).await.map_err(io::Error::other)?
    }
}
impl Drop for Advertisement {
    fn drop(&mut self) {
        self.refresh.abort();
        let _ = self.daemon.0.unregister(&self.fullname);
    }
}

/// Announces an already-bound TCP listener. A wildcard listener re-enumerates
/// interfaces on refresh. An optional interface IP restricts multicast traffic.
pub fn publish(
    listener: &TcpListener,
    exchange: Exchange,
    local: IdentityKeyPair,
    peer: PeerIdentity,
    interface: Option<IpAddr>,
) -> Result<Advertisement, Error> {
    let daemon = Daemon::new(interface)?;
    let service = daemon.0.clone();
    let bind = listener.local_addr()?;
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).map_err(|_| CoreError::RandomSource)?;
    let name = hex::encode(nonce);
    let host = format!("{name}.local.");
    let announce = move || -> Result<String, Error> {
        let addrs = addresses(bind, interface)?;
        let offer = URL_SAFE_NO_PAD.encode(advertise(exchange, &local, peer, &addrs)?);
        let properties: HashMap<String, String> = offer
            .as_bytes()
            .chunks(CHUNK)
            .enumerate()
            .map(|(i, b)| (format!("f{i}"), String::from_utf8_lossy(b).into_owned()))
            .collect();
        let ips: Vec<_> = addrs.iter().map(|a| a.ip()).collect();
        let record = ServiceInfo::new(SERVICE, &name, &host, &ips[..], bind.port(), properties)
            .map_err(failure)?;
        let fullname = record.get_fullname().to_owned();
        service.register(record).map_err(failure)?;
        Ok(fullname)
    };
    let fullname = announce()?;
    let refresh = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            announce()?;
        }
    });
    Ok(Advertisement {
        daemon,
        fullname,
        refresh,
    })
}

/// Waits for a signed offer addressed to this endpoint. The DNS name, SRV and
/// address records are untrusted. Pass the returned offer to the direct dialer.
pub async fn discover(
    exchange: Exchange,
    peer: PeerIdentity,
    audience: [u8; 32],
    interface: Option<IpAddr>,
    deadline: Duration,
) -> Result<Vec<u8>, Error> {
    let daemon = Daemon::new(interface)?;
    let events = daemon.0.browse(SERVICE).map_err(failure)?;
    timeout(deadline, async {
        loop {
            if let ServiceEvent::ServiceResolved(record) =
                events.recv_async().await.map_err(io::Error::other)?
            {
                let mut txt = String::new();
                for i in 0..MAX_CHUNKS {
                    let Some(chunk) = record.get_property_val_str(&format!("f{i}")) else {
                        break;
                    };
                    if chunk.len() > CHUNK {
                        txt.clear();
                        break;
                    }
                    txt.push_str(chunk);
                }
                if let Ok(offer) = URL_SAFE_NO_PAD.decode(txt)
                    && candidates(&offer, exchange, peer, audience).is_ok()
                {
                    return Ok(offer);
                }
            }
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}
