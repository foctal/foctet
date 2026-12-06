use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn igd_ssdp_soap_finite_grant_and_removal() {
    for permanent_only in [false, true] {
        timeout(Duration::from_secs(10), exercise_igd(permanent_only))
            .await
            .unwrap();
    }
}

async fn exercise_igd(permanent_only: bool) {
    let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ssdp_port = ssdp.local_addr().unwrap().port();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = http.local_addr().unwrap();
    let ssdp = tokio::spawn(async move {
        let mut buf = [0; 2048];
        let (len, peer) = ssdp.recv_from(&mut buf).await.unwrap();
        assert!(buf[..len].starts_with(b"M-SEARCH "));
        let reply = format!(
            "HTTP/1.1 200 OK\r\nLOCATION: http://{location}/device.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
        );
        ssdp.send_to(reply.as_bytes(), peer).await.unwrap();
    });
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = local.local_addr().unwrap().port();
    let soap = tokio::spawn(async move {
        loop {
            let (mut io, _) = http.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0; 2048];
            let (head, end) = loop {
                let n = io.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                raw.extend_from_slice(&buf[..n]);
                if let Some(i) = raw.windows(4).position(|s| s == b"\r\n\r\n") {
                    break (String::from_utf8(raw[..i].to_vec()).unwrap(), i + 4);
                }
            };
            let len = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .map(|(_, v)| v.trim().parse::<usize>().unwrap())
                .unwrap_or(0);
            while raw.len() < end + len {
                let n = io.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                raw.extend_from_slice(&buf[..n]);
            }
            let body = String::from_utf8_lossy(&raw[end..]);
            let mut deleted = false;
            let refused = permanent_only && body.contains("AddAnyPortMapping");
            let xml = if refused {
                assert!(body.contains("<NewLeaseDuration>60</NewLeaseDuration>"));
                "<Envelope><Body><Fault><detail><UPnPError><errorCode>725</errorCode><errorDescription>OnlyPermanentLeasesSupported</errorDescription></UPnPError></detail></Fault></Body></Envelope>".to_owned()
            } else if head.starts_with("GET /device.xml") {
                "<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><SCPDURL>/schema</SCPDURL><controlURL>/control</controlURL></service></serviceList></device></root>".to_owned()
            } else if head.starts_with("GET /schema") {
                let mut xml = String::from("<scpd><actionList>");
                let mapping_args = vec![
                    "NewRemoteHost",
                    "NewExternalPort",
                    "NewProtocol",
                    "NewInternalPort",
                    "NewInternalClient",
                    "NewEnabled",
                    "NewPortMappingDescription",
                    "NewLeaseDuration",
                ];
                for (action, args) in [
                    ("AddPortMapping", mapping_args.clone()),
                    ("AddAnyPortMapping", mapping_args),
                    (
                        "DeletePortMapping",
                        vec!["NewRemoteHost", "NewExternalPort", "NewProtocol"],
                    ),
                ] {
                    xml += &format!("<action><name>{action}</name><argumentList>");
                    for arg in args {
                        xml += &format!(
                            "<argument><name>{arg}</name><direction>in</direction></argument>"
                        );
                    }
                    xml += "</argumentList></action>";
                }
                xml + "</actionList></scpd>"
            } else {
                let (action, children) = if body.contains("GetExternalIPAddress") {
                    (
                        "GetExternalIPAddress",
                        "<NewExternalIPAddress>203.0.113.8</NewExternalIPAddress>",
                    )
                } else if body.contains("AddAnyPortMapping") {
                    assert!(body.contains("<NewLeaseDuration>60</NewLeaseDuration>"));
                    assert!(body.contains(&format!("<NewInternalPort>{port}</NewInternalPort>")));
                    (
                        "AddAnyPortMapping",
                        "<NewReservedPort>32101</NewReservedPort>",
                    )
                } else {
                    assert!(body.contains("DeletePortMapping"));
                    assert!(body.contains(">32101<"));
                    deleted = true;
                    ("DeletePortMapping", "")
                };
                format!(
                    "<Envelope><Body><{action}Response>{children}</{action}Response></Body></Envelope>"
                )
            };
            let status = if refused {
                "500 Internal Server Error"
            } else {
                "200 OK"
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                xml.len()
            );
            io.write_all(response.as_bytes()).await.unwrap();
            if deleted || refused {
                break;
            }
        }
    });
    let result = Lease::start(
        local.local_addr().unwrap(),
        InternetProtocol::Tcp,
        Policy {
            gateway: Ipv4Addr::LOCALHOST,
            methods: vec![Method::Upnp],
            lifetime_seconds: 60,
        },
        ssdp_port,
    )
    .await;
    if permanent_only {
        assert!(result.is_err());
    } else {
        let lease = result.unwrap();
        assert_eq!(
            lease.current().unwrap().external,
            "203.0.113.8:32101".parse().unwrap()
        );
        lease.close().await.unwrap();
    }
    ssdp.await.unwrap();
    soap.await.unwrap();
}
