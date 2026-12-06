use std::net::SocketAddr;
use stun_types::{
    attribute::XorMappedAddress,
    message::{Message, MessageWriteVec},
    prelude::*,
};
use tokio::net::UdpSocket;

pub async fn mapped_address(socket: &UdpSocket) -> SocketAddr {
    let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = stun.local_addr().unwrap();
    let reply = tokio::spawn(async move {
        let mut buf = [0; 256];
        let (n, peer) = stun.recv_from(&mut buf).await.unwrap();
        let request = Message::from_bytes(&buf[..n]).unwrap();
        let mut msg = Message::builder_success(&request, MessageWriteVec::new());
        msg.add_attribute(&XorMappedAddress::new(peer, request.transaction_id()))
            .unwrap();
        stun.send_to(&msg.finish(), peer).await.unwrap();
    });
    let mapped = foctet_p2p::udp::discover(socket, server).await.unwrap();
    reply.await.unwrap();
    mapped
}
