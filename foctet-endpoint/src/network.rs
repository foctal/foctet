use super::*;
use netdev::ipnet::IpNet;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Link {
    pub index: u32,
    pub net: IpNet,
    pub multicast: bool,
}
impl Link {
    pub fn ip(self) -> IpAddr {
        self.net.addr()
    }
    // Ask the kernel for its current preferred route without sending a datagram.
    // A prefix match alone cannot detect a competing, more specific VPN route.
    pub async fn route_source(dest: SocketAddr) -> Result<IpAddr> {
        let any = if dest.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let probe = tokio::net::UdpSocket::bind(any).await?;
        probe.connect(dest).await.map_err(|_| Error::NoLocalPath)?;
        Ok(probe.local_addr()?.ip())
    }
    pub async fn check_route(self, dest: SocketAddr) -> Result<()> {
        if Self::route_source(dest).await? != self.ip() {
            return Err(Error::NetworkChanged);
        }
        Ok(())
    }
    pub async fn dial(self, dest: SocketAddr) -> Result<TcpStream> {
        self.check_route(dest).await?;
        let socket = if self.ip().is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        socket.bind((self.ip(), 0).into())?;
        let stream = timeout(seconds(3), socket.connect(dest))
            .await?
            .map_err(|_| Error::DirectUnavailable)?;
        if stream.local_addr()?.ip() != self.ip() || stream.peer_addr()? != dest {
            return Err(Error::NetworkChanged);
        }
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Snapshot {
    pub links: Vec<Link>,
    pub local: Vec<IpAddr>,
}
impl Snapshot {
    pub fn capture(source: Option<IpAddr>) -> Self {
        let mut links = Vec::new();
        let mut local = Vec::new();
        for i in netdev::get_interfaces() {
            local.extend(i.ip_addrs());
            if !i.is_up() || i.is_loopback() || i.is_tun() || i.is_point_to_point() {
                continue;
            }
            if source.is_none() && !i.is_physical() {
                continue;
            }
            for net in i.ip_addrs_with_prefix() {
                if net.prefix_len() == 0
                    || !unicast(net.addr())
                    || source.is_some_and(|s| s != net.addr())
                {
                    continue;
                }
                links.push(Link {
                    net,
                    index: i.index,
                    multicast: i.is_multicast(),
                });
            }
        }
        local.sort_unstable();
        links.retain(|l| local.iter().filter(|&&a| a == l.ip()).count() == 1);
        links.sort_by_key(|l| (l.ip().is_ipv6(), l.index, l.ip()));

        #[cfg(test)]
        if source.is_some_and(|s| s.is_loopback()) {
            links = vec![Link {
                index: 1,
                net: "127.0.0.1/8".parse().unwrap(),
                multicast: false,
            }];
        }
        Self { links, local }
    }
    pub fn on_link(&self, d: SocketAddr) -> Result<Link> {
        let ip = d.ip();
        #[cfg(test)]
        if ip.is_loopback() && self.links.first().is_some_and(|l| l.ip() == ip) {
            return Ok(self.links[0]);
        }
        if !unicast(ip)
            || self.local.contains(&ip)
            || d.port() < 1024
            || matches!(d,SocketAddr::V6(a) if a.scope_id()!=0 || a.flowinfo()!=0)
        {
            return Err(Error::PolicyDenied);
        }
        let mut links = self.links.iter().filter(|l| {
            l.net.contains(&ip)
                && l.net.network() != ip
                && (!ip.is_ipv4() || l.net.broadcast() != ip)
        });
        let link = links.next().ok_or(Error::NoLocalPath)?;
        if links.next().is_some() {
            return Err(Error::PolicyDenied);
        }
        Ok(*link)
    }
}
fn unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !matches!(
            v.octets(),
            [0 | 127 | 224..=255, ..]
                | [169, 254, ..]
                | [192, 0, 0 | 2, ..]
                | [192, 88, 99, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
                | [100, 64..=127, ..]
        ),
        IpAddr::V6(v) => {
            (v.is_unique_local() || v.segments()[0] & 0xe000 == 0x2000)
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}
#[cfg(feature = "internet")]
pub fn public(ip: IpAddr) -> bool {
    unicast(ip)
        && match ip {
            IpAddr::V4(v) => !v.is_private(),
            IpAddr::V6(v) => !v.is_unique_local(),
        }
}

#[derive(Clone)]
pub(crate) struct Route {
    pub policy: NetworkPolicy,
    pub link: Link,
    pub bootstrap: SocketAddr,
    #[cfg(feature = "internet")]
    pub services: Vec<IpAddr>,
    pub remote: bool,
}
impl Route {
    pub fn local(link: Link, bootstrap: SocketAddr, policy: NetworkPolicy) -> Self {
        Self {
            policy,
            link,
            bootstrap,
            remote: false,
            #[cfg(feature = "internet")]
            services: vec![],
        }
    }
    pub fn allows(&self, d: SocketAddr) -> bool {
        if !(self.policy.destination)(d) {
            return false;
        }
        #[cfg(test)]
        if self.remote && self.link.ip().is_loopback() {
            return d.ip().is_loopback() && d != self.bootstrap;
        }
        if !self.remote {
            return self.bootstrap.ip() == d.ip() && d.port() >= 1024 && self.bootstrap != d;
        }
        #[cfg(feature = "internet")]
        {
            self.link.ip().is_ipv4() == d.is_ipv4()
                && d.port() >= 1024
                && public(d.ip())
                && !self.services.contains(&d.ip())
                && d.ip() != self.link.ip()
        }
        #[cfg(not(feature = "internet"))]
        {
            false
        }
    }
}
