//! Blocking control APIs run on a dedicated worker. The socket pump has one
//! more worker so the radio can still be checked while a read is suspended.
use super::*;
use WifiError::*;
use netdev::ipnet::IpNet;
use socket2::{Domain, Socket, Type};
use std::{
    net::{SocketAddr, SocketAddrV6, TcpListener},
    sync::atomic::AtomicBool,
    thread,
};
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;
pub(crate) struct Native;
static ACTIVE: AtomicBool = AtomicBool::new(false);
struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release)
    }
}
impl Backend for Native {
    fn start(&self, mode: Mode, port: Port) -> Result<Box<dyn Session>> {
        if matches!(mode, Mode::Probe) {
            return worker(port, |p, _, _| {
                p.capabilities(os::probe()?);
                Ok(())
            });
        }
        if ACTIVE.swap(true, Ordering::AcqRel) {
            return Err(Busy);
        }
        let permit = Permit;
        worker(port, move |p, rx, s| {
            let _permit = permit;
            let (mut link, host, band) = match mode {
                Mode::Host(cfg) if cfg.method == os::METHOD => {
                    let secret = || {
                        Ok::<_, WifiError>(profile::random()?.map(|b| format!("{b:02x}")).concat())
                    };
                    let link = Link {
                        ssid: Zeroizing::new(format!("DIRECT-FW-{}", &secret()?[..12])),
                        password: Zeroizing::new(secret()?),
                        endpoint: Endpoint::Address([0; 4].into(), 0),
                    };
                    (link, Some(cfg), cfg.link.band)
                }
                Mode::Join(m, c, link) if m != HostMethod::ApplePeer => (link, None, c.band),
                _ => return Err(Unsupported),
            };
            if band == BandRequest::Require5GHz {
                return Err(PathUnverifiable);
            }
            p.check()?;
            let hosting = host.is_some();
            let radio = os::Radio::activate(&link, host, p)?;
            if !hosting {
                p.consent()
            }
            let (iface, local) = loop {
                p.check()?;
                if radio.ready()? {
                    let mut candidates = interfaces()?.into_iter().filter(|i| {
                        i.up && radio.matches(i)
                            && match &link.endpoint {
                                Endpoint::Address(_, _) if hosting => os::host_address(i.ip()),
                                Endpoint::Address(ip, _) => on_link(i, *ip),
                                _ => false,
                            }
                    });
                    if let Some(iface) = candidates.next() {
                        if candidates.next().is_some() {
                            return Err(PathUnverifiable);
                        }
                        let local = scoped(iface.ip(), 0, &iface);
                        break (iface, local);
                    }
                }
                thread::sleep(Duration::from_millis(200))
            };
            let socket =
                Socket::new(Domain::for_address(local), Type::STREAM, None).map_err(|_| Io)?;
            os::bind(&socket, &iface)?;
            socket.bind(&local.into()).map_err(|_| PathUnverifiable)?;
            let stream = if hosting {
                socket.listen(2).map_err(|_| Io)?;
                let listener: TcpListener = socket.into();
                listener.set_nonblocking(true).map_err(|_| Io)?;
                let bound = listener.local_addr().map_err(|_| Io)?;
                if bound.ip() != local.ip() || bound.port() == 0 {
                    return Err(PathUnverifiable);
                }
                link.endpoint = Endpoint::Address(local.ip(), bound.port());
                p.bound(link, None);
                loop {
                    p.check()?;
                    if !radio.ready()? {
                        return Err(NetworkLost);
                    }
                    match listener.accept() {
                        Ok((stream, remote))
                            if on_link(&iface, remote.ip())
                                && stream.local_addr().ok() == Some(bound) =>
                        {
                            break stream;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(100))
                        }
                        _ => return Err(PathUnverifiable),
                    }
                }
            } else {
                let Endpoint::Address(ip, n) = link.endpoint else {
                    return Err(Unsupported);
                };
                let dest = scoped(ip, n, &iface);
                p.verified_path(None);
                socket
                    .connect_timeout(&dest.into(), Duration::from_secs(10))
                    .map_err(|_| Io)?;
                socket.into()
            };
            if stream.local_addr().map_err(|_| Io)?.ip() != local.ip() || !radio.ready()? {
                return Err(PathUnverifiable);
            }
            p.path_evidence(PathEvidence::ScopedNetwork);
            thread::scope(|scope| {
                let pump = scope.spawn(|| serve(stream, p, rx, s));
                while !pump.is_finished() && p.check().is_ok() {
                    if !radio.ready().unwrap_or(false)
                        || !interfaces().is_ok_and(|list| list.contains(&iface))
                    {
                        p.fail(NetworkLost);
                        break;
                    }
                    thread::sleep(Duration::from_millis(400));
                }
                pump.join().map_err(|_| Io)?
            })
        })
    }
}
fn scoped(ip: IpAddr, port: u16, iface: &InterfaceAddress) -> SocketAddr {
    if let IpAddr::V6(ip) = ip
        && ip.is_unicast_link_local()
    {
        return SocketAddr::V6(SocketAddrV6::new(ip, port, 0, iface.index));
    }
    SocketAddr::new(ip, port)
}
/// One address per candidate so multiple matching prefixes remain ambiguous.
#[derive(Debug, PartialEq, Eq)]
struct InterfaceAddress {
    name: String,
    index: u32,
    addr: IpNet,
    up: bool,
}
impl InterfaceAddress {
    fn ip(&self) -> IpAddr {
        self.addr.addr()
    }
}

fn addresses(device: &netdev::Interface) -> impl Iterator<Item = InterfaceAddress> + '_ {
    let v4 = device.ipv4.iter().copied().map(IpNet::V4);
    let v6 = device.ipv6.iter().enumerate().filter_map(|(n, net)| {
        let flags = device.ipv6_addr_flags.get(n)?;
        if flags.tentative || flags.duplicated || flags.deprecated {
            return None;
        }
        if net.addr().is_unicast_link_local()
            && device
                .ipv6_scope_ids
                .get(n)
                .is_some_and(|&id| id != 0 && id != device.index)
        {
            return None;
        }
        Some(IpNet::V6(*net))
    });
    v4.chain(v6)
        .filter(|_| device.index != 0)
        .map(|addr| InterfaceAddress {
            name: device.name.clone(),
            index: device.index,
            addr,
            up: device.is_oper_up(),
        })
}

fn interfaces() -> Result<Vec<InterfaceAddress>> {
    let devices = netdev::get_interfaces();
    if devices.is_empty() {
        return Err(NoAddress);
    }
    Ok(devices.iter().flat_map(addresses).collect())
}

fn on_link(iface: &InterfaceAddress, peer: IpAddr) -> bool {
    if peer == iface.ip()
        || peer.is_multicast()
        || peer.is_unspecified()
        || peer.is_loopback()
        || iface.addr.prefix_len() == 0
        || !iface.addr.contains(&peer)
    {
        return false;
    }
    match (iface.addr, peer) {
        (IpNet::V4(net), IpAddr::V4(ip)) => ip != net.network() && ip != net.broadcast(),
        (IpNet::V6(_), IpAddr::V6(_)) => true,
        _ => false,
    }
}

#[test]
fn scoped_link_local_candidates() {
    let mut device = netdev::Interface::dummy();
    device.index = 7;
    device.oper_state = netdev::interface::state::OperState::Up;
    device.ipv6.push("fe80::1/64".parse().unwrap());
    device.ipv6_scope_ids.push(7);
    device.ipv6_addr_flags.push(Default::default());
    let iface = addresses(&device).next().unwrap();
    assert!(iface.up);
    let peer = "fe80::2".parse().unwrap();
    assert!(on_link(&iface, peer));
    assert_eq!(
        scoped(peer, 1234, &iface),
        "[fe80::2%7]:1234".parse().unwrap()
    );
    assert!(!on_link(&iface, iface.ip()));
    assert!(!on_link(&iface, "fe80:0:0:1::2".parse().unwrap()));
    device.ipv6_scope_ids[0] = 8;
    assert_eq!(addresses(&device).count(), 0);
    device.ipv6_scope_ids[0] = 7;
    device.ipv6_addr_flags[0].tentative = true;
    assert_eq!(addresses(&device).count(), 0);
}

#[test]
fn ipv4_prefix_rejects_non_hosts_and_ambiguous_paths() {
    let mut device = netdev::Interface::dummy();
    device.index = 1;
    device.ipv4.push("192.0.2.1/24".parse().unwrap());
    device.ipv4.push("192.0.2.2/24".parse().unwrap());
    let count = |ip: &str| {
        addresses(&device)
            .filter(|i| on_link(i, ip.parse().unwrap()))
            .count()
    };
    assert_eq!(count("192.0.2.3"), 2);
    for ip in ["192.0.2.0", "192.0.2.255", "192.0.3.1", "fe80::2"] {
        assert_eq!(count(ip), 0);
    }
}
