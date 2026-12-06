#![cfg(feature = "port-mapping")]
use foctet_p2p::mapping::{Lease, Method, Policy};
use std::{net::Ipv4Addr, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

fn policy(method: Method) -> Policy {
    Policy {
        gateway: Ipv4Addr::LOCALHOST,
        methods: vec![method],
        lifetime_seconds: 60,
    }
}

#[tokio::test]
async fn finite_pcp_and_pmp_grants_renew_and_release() {
    timeout(Duration::from_secs(12), async {
        let router = UdpSocket::bind("127.0.0.1:5351").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port().to_be_bytes();
        let server = tokio::spawn(async move {
            let mut nonce = None;
            let mut released = 0;
            let mut buf = [0; 1024];
            while released < 3 {
                let (n, peer) = router.recv_from(&mut buf).await.unwrap();
                let req = &buf[..n];
                let response = match (req[0], req[1]) {
                    (2, 1) => {
                        assert_eq!(&req[40..42], &port);
                        assert_eq!(req[36], 17);
                        if let Some(previous) = &nonce {
                            assert_eq!(&req[24..36], previous);
                        } else {
                            nonce = Some(req[24..36].to_vec());
                        }
                        let deleting = req[4..8] == [0; 4];
                        let mut r = req.to_vec();
                        r[1] = 129;
                        r[8..24].fill(0);
                        r[8..12].copy_from_slice(&22u32.to_be_bytes());
                        if deleting {
                            released += 1;
                        } else {
                            r[4..8].copy_from_slice(&2u32.to_be_bytes());
                        }
                        r[42..44].copy_from_slice(&49321u16.to_be_bytes());
                        r[44..60].copy_from_slice(
                            &Ipv4Addr::new(203, 0, 113, 2).to_ipv6_mapped().octets(),
                        );
                        r
                    }
                    (0, 0) => vec![0, 128, 0, 0, 0, 0, 0, 22, 203, 0, 113, 2],
                    (0, 1) => {
                        assert_eq!(&req[4..6], &port);
                        let mut r = vec![0, 129, 0, 0, 0, 0, 0, 22];
                        r.extend_from_slice(&port);
                        r.extend_from_slice(
                            &(if req[8..12] == [0; 4] { 0u16 } else { 49321 }).to_be_bytes(),
                        );
                        let lifetime = if req[8..12] == [0; 4] {
                            released += 1;
                            0u32
                        } else if released == 2 {
                            7201
                        } else {
                            2
                        };
                        r.extend_from_slice(&lifetime.to_be_bytes());
                        r
                    }
                    _ => panic!("unexpected router operation"),
                };
                router.send_to(&response, peer).await.unwrap();
            }
        });
        for method in [Method::Pcp, Method::NatPmp] {
            let lease = Lease::udp(&socket, policy(method)).await.unwrap();
            let first = lease.current().unwrap();
            assert_eq!(first.external, "203.0.113.2:49321".parse().unwrap());
            assert_eq!(first.method, method);
            let mut state = lease.watch();
            state
                .wait_for(|next| next.is_some_and(|m| m.expires > first.expires))
                .await
                .unwrap();
            lease.close().await.unwrap();
            assert_eq!(*state.borrow(), None);
        }
        assert!(Lease::udp(&socket, policy(Method::NatPmp)).await.is_err());
        server.await.unwrap();
    })
    .await
    .unwrap();
}
