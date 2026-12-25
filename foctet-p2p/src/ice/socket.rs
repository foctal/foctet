//! QUIC uses the nominated UDP socket while the ICE agent continues receiving STUN.
use super::*;
use std::{fmt, sync::Mutex};
pub(super) struct NominatedSocket {
    pub socket: Arc<UdpSocket>,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub packets: Mutex<mpsc::Receiver<Vec<u8>>>,
    pub consent: tokio::sync::watch::Receiver<tokio::time::Instant>,
    pub driver: tokio::task::AbortHandle,
}
impl fmt::Debug for NominatedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NominatedSocket")
    }
}
impl Drop for NominatedSocket {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
impl NominatedSocket {
    pub(super) fn check_consent(&self) -> io::Result<()> {
        if self.consent.has_changed().is_err()
            || tokio::time::Instant::now() >= *self.consent.borrow()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    pub(super) fn send(&self, destination: SocketAddr, bytes: &[u8]) -> io::Result<()> {
        self.check_consent()?;
        if destination != self.remote {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.socket.try_send_to(bytes, destination).map(|_| ())
    }
}

#[cfg(feature = "ice")]
mod quinn_backend {
    use super::*;
    use quinn::udp::{RecvMeta, Transmit};
    use std::{
        io::IoSliceMut,
        pin::Pin,
        task::{Context, Poll, ready},
    };

    type Ready = Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + Sync>>;
    struct Writable {
        socket: Arc<UdpSocket>,
        pending: Option<Ready>,
    }
    impl fmt::Debug for Writable {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Writable")
        }
    }
    impl quinn::UdpPoller for Writable {
        fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.pending.is_none() {
                let socket = self.socket.clone();
                self.pending = Some(Box::pin(async move { socket.writable().await }));
            }
            let result = ready!(self.pending.as_mut().expect("installed").as_mut().poll(cx));
            self.pending = None;
            Poll::Ready(result)
        }
    }
    impl quinn::AsyncUdpSocket for NominatedSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
            Box::pin(Writable {
                socket: self.socket.clone(),
                pending: None,
            })
        }
        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            if transmit
                .segment_size
                .is_some_and(|n| n < transmit.contents.len())
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            self.send(transmit.destination, transmit.contents)
        }
        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let mut queue = self.packets.lock().map_err(|_| io::ErrorKind::BrokenPipe)?;
            let mut received = 0;
            for (buf, meta) in bufs.iter_mut().zip(meta) {
                let packet = loop {
                    let next = if received == 0 {
                        ready!(queue.poll_recv(cx)).ok_or(io::ErrorKind::BrokenPipe)?
                    } else if let Ok(packet) = queue.try_recv() {
                        packet
                    } else {
                        return Poll::Ready(Ok(received));
                    };
                    if next.len() <= buf.len() {
                        break next;
                    }
                };
                buf[..packet.len()].copy_from_slice(&packet);
                *meta = RecvMeta {
                    addr: self.remote,
                    len: packet.len(),
                    stride: packet.len(),
                    ecn: None,
                    dst_ip: Some(self.local.ip()),
                };
                received += 1;
            }
            Poll::Ready(Ok(received))
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use quinn::AsyncUdpSocket as _;
        use tokio::{sync::watch, time::Instant};

        #[tokio::test]
        async fn expired_or_revoked_consent_blocks_the_quic_send_path() {
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let remote = peer.local_addr().unwrap();
            let (validity, consent) = watch::channel(Instant::now() + Duration::from_secs(30));
            let (_, packets) = mpsc::channel(1);
            let driver = tokio::spawn(std::future::pending::<()>());
            let io = NominatedSocket {
                socket: socket.clone(),
                local: socket.local_addr().unwrap(),
                remote,
                packets: Mutex::new(packets),
                consent,
                driver: driver.abort_handle(),
            };
            let tx = Transmit {
                destination: remote,
                contents: b"live",
                ecn: None,
                segment_size: None,
                src_ip: None,
            };
            socket.writable().await.unwrap();
            io.try_send(&tx).unwrap();
            let mut buf = [0; 16];
            assert_eq!(peer.recv_from(&mut buf).await.unwrap().0, 4);
            validity.send_replace(Instant::now());
            assert_eq!(
                io.try_send(&tx).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            validity.send_replace(Instant::now() + Duration::from_secs(30));
            drop(validity);
            assert_eq!(
                io.try_send(&tx).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }
}
