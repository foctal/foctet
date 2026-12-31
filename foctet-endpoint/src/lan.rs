//! Scoped DNS-SD only. The address is an untrusted control hint.
use super::*;
use data_encoding::HEXLOWER;
use mdns_sd::{IfKind, ScopedIp, ServiceDaemon, ServiceEvent, ServiceInfo};
use network::{Link, Snapshot};
const SERVICE: &str = "_foctet-ep._tcp.local.";
struct Daemon(ServiceDaemon);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}
fn local(_: mdns_sd::Error) -> Error {
    Error::NoLocalPath
}
fn daemon(links: &[Link]) -> Result<Daemon> {
    let d = Daemon(ServiceDaemon::new().map_err(local)?);
    d.0.disable_interface(IfKind::All).map_err(local)?;
    for link in links.iter().filter(|l| l.multicast) {
        d.0.enable_interface(IfKind::Addr(link.ip()))
            .map_err(local)?;
    }
    Ok(d)
}
pub struct Publication {
    daemon: Daemon,
    names: Vec<String>,
}
impl Drop for Publication {
    fn drop(&mut self) {
        for name in &self.names {
            let _ = self.daemon.0.unregister(name);
        }
    }
}
impl Publication {
    pub fn publish(links: &[(Link, SocketAddr)], rooms: &[Room], time: u64) -> Result<Self> {
        let daemon = daemon(&links.iter().map(|(l, _)| *l).collect::<Vec<_>>())?;
        let mut p = Self {
            daemon,
            names: vec![],
        };
        for (link, address) in links.iter().filter(|(l, _)| l.multicast) {
            for room in rooms {
                let name = HEXLOWER.encode(&random::<12>()?);
                let hint = HEXLOWER.encode(&room.hint(time / 60)?);
                let props = [("v", "1"), ("h", hint.as_str())];
                let mut r = ServiceInfo::new(
                    SERVICE,
                    &name,
                    &format!("{name}.local."),
                    link.ip(),
                    address.port(),
                    &props[..],
                )
                .map_err(local)?;
                r.set_interfaces(vec![IfKind::Addr(link.ip())]);
                r.set_host_ttl(60).map_err(local)?;
                r.set_other_ttl(60).map_err(local)?;
                p.names.push(r.get_fullname().into());
                p.daemon.0.register(r).map_err(local)?;
            }
        }
        Ok(p)
    }
}
fn lookup_hints(room: Room, creds: &Credentials, time: u64) -> Result<Vec<String>> {
    let mut hints = Vec::with_capacity(3);
    for instant in [time, time.saturating_sub(60), time.saturating_add(60)] {
        // In private mode the room itself rotates with the hint.
        let r = if room.mode == Mode::Private {
            creds.room(LOCAL, room.namespace, room.receiver, instant)?
        } else {
            room
        };
        hints.push(HEXLOWER.encode(&r.hint(instant / 60)?));
    }
    Ok(hints)
}

pub async fn discover(
    snap: &Snapshot,
    room: Room,
    creds: &Credentials,
) -> Result<Vec<(Link, SocketAddr)>> {
    let hints = lookup_hints(room, creds, now()?)?;
    #[cfg(target_os = "android")]
    if let Some(link) = snap.links.iter().find(|l| l.ip().is_ipv4() && l.multicast) {
        tokio::select! {
            Ok(result) = legacy_query(snap, *link, &hints) => return Ok(vec![result]),
            result = browse(snap, &hints) => return result,
        }
    }
    browse(snap, &hints).await
}

async fn browse(snap: &Snapshot, hints: &[String]) -> Result<Vec<(Link, SocketAddr)>> {
    let d = daemon(&snap.links)?;
    let events = d.0.browse(SERVICE).map_err(local)?;
    let mut candidates = Vec::new();
    let mut until = Instant::now() + Duration::from_millis(1500);
    while let Ok(event) = tokio::time::timeout_at(until, events.recv_async()).await {
        let ServiceEvent::ServiceResolved(r) = event.map_err(|_| Error::NoLocalPath)? else {
            continue;
        };
        if r.get_properties().len() != 2
            || r.get_property_val_str("v") != Some("1")
            || !hints
                .iter()
                .any(|h| Some(h.as_str()) == r.get_property_val_str("h"))
        {
            continue;
        }
        for ip in r.get_addresses() {
            let dest = SocketAddr::new(ip.to_ip_addr(), r.get_port());
            let Ok(link) = snap.on_link(dest) else {
                continue;
            };
            let matches = match ip {
                ScopedIp::V4(a) => a.interface_ids().iter().any(|i| i.index == link.index),
                ScopedIp::V6(a) => a.scope_id().index == link.index,
                _ => false,
            };
            if matches && link.multicast && !candidates.contains(&(link, dest)) {
                if candidates.is_empty() {
                    // Briefly collect simultaneous answers so interface cost decides.
                    until = until.min(Instant::now() + Duration::from_millis(75));
                }
                candidates.push((link, dest));
                candidates.sort_by_key(|(l, a)| (snap.links.iter().position(|x| x == l), *a));
                candidates.truncate(8);
            }
        }
        if Instant::now() >= until {
            break;
        }
    }
    if candidates.is_empty() {
        Err(Error::NoLocalPath)
    } else {
        Ok(candidates)
    }
}

// Android may filter inbound Wi-Fi multicast without an application MulticastLock.
// Ask for a legacy unicast mDNS reply on an ephemeral, source-bound socket.
// Accept only a complete single-packet DNS-SD answer for the actual sender.
#[cfg(target_os = "android")]
async fn legacy_query(snap: &Snapshot, link: Link, hints: &[String]) -> Result<(Link, SocketAddr)> {
    use simple_dns::{CLASS, Name, Packet, PacketFlag, Question, TYPE, rdata::RData};
    let id = u16::from_be_bytes(random()?);
    let name = Name::new(SERVICE).map_err(|_| Error::Protocol)?;
    let mut query = Packet::new_query(id);
    query.questions.push(Question::new(
        name.clone(),
        TYPE::PTR.into(),
        CLASS::IN.into(),
        false,
    ));
    let bytes = query.build_bytes_vec().map_err(|_| Error::Protocol)?;
    let socket = tokio::net::UdpSocket::bind((link.ip(), 0)).await?;
    let mut buf = [0; 4097];
    let mut ticks = tokio::time::interval(Duration::from_millis(500));
    loop {
        let (n, src) = tokio::select! {
            _=ticks.tick()=>{socket.send_to(&bytes,SocketAddr::from(([224,0,0,251],5353))).await?;continue}
            r=socket.recv_from(&mut buf)=>r?,
        };
        if n > 4096 || src.port() != 5353 || snap.on_link(src).ok() != Some(link) {
            continue;
        }
        let Ok(packet) = Packet::parse(&buf[..n]) else {
            continue;
        };
        if packet.id() != id
            || !packet.has_flags(PacketFlag::RESPONSE)
            || packet.has_flags(PacketFlag::TRUNCATION)
        {
            continue;
        }
        let records = || {
            packet
                .answers
                .iter()
                .chain(&packet.additional_records)
                .filter(|r| r.class == CLASS::IN && r.ttl != 0)
        };
        for ptr in packet
            .answers
            .iter()
            .filter(|r| r.name == name && r.ttl != 0)
        {
            let RData::PTR(instance) = &ptr.rdata else {
                continue;
            };
            let valid = records().any(|r| {
                let RData::TXT(txt) = &r.rdata else {
                    return false;
                };
                r.name == instance.0
                    && txt.iter_raw().count() == 2
                    && txt
                        .iter_raw()
                        .any(|(k, v)| k == b"v" && v == Some(&b"1"[..]))
                    && txt
                        .iter_raw()
                        .any(|(k, v)| k == b"h" && hints.iter().any(|s| Some(s.as_bytes()) == v))
            });
            if !valid {
                continue;
            }
            for r in records().filter(|r| r.name == instance.0) {
                let RData::SRV(srv) = &r.rdata else { continue };
                let addr = SocketAddr::new(src.ip(), srv.port);
                let same_host = records().any(|a| {
                    matches!(&a.rdata, RData::A(ip)
                        if a.name == srv.target && IpAddr::V4(ip.address.into()) == src.ip())
                });
                if snap.on_link(addr).ok() == Some(link) && same_host {
                    return Ok((link, addr));
                }
            }
        }
    }
}

#[cfg(test)]
#[test]
fn private_rollover_matches_only_adjacent_slots() -> Result<()> {
    let pin = IdentityKeyPair::from_secret_key_bytes([9; 32]).endpoint_id();
    let creds = Credentials::private([5; 32])?;
    let room = |slot| creds.room(LOCAL, [1; 16], pin, slot * 60u64);
    let expected = HEXLOWER.encode(&room(42)?.hint(42)?);
    for slot in 40..=44 {
        let hints = lookup_hints(room(slot)?, &creds, slot * 60)?;
        assert_eq!(hints.contains(&expected), (41..=43).contains(&slot));
    }
    Ok(())
}
