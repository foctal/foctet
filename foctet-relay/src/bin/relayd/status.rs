//! Loopback-only health and aggregate metrics for the relay process.
use std::io;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
pub async fn respond(
    mut socket: TcpStream,
    active: usize,
    waiting: usize,
    sessions: usize,
    complete: u64,
    rejected: u64,
) -> io::Result<()> {
    let mut buf = [0; 1024];
    let mut used = 0;
    while !buf[..used].windows(4).any(|s| s == b"\r\n\r\n") {
        if used == buf.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let n = socket.read(&mut buf[used..]).await?;
        if n == 0 {
            return Ok(());
        }
        used += n;
    }
    let request = buf[..used]
        .split(|&b| b == b'\r')
        .next()
        .unwrap_or_default();
    let (status, body) = match request {
        b"GET /health HTTP/1.1" | b"GET /health HTTP/1.0" => ("200 OK", "ready\n".to_owned()),
        b"GET /metrics HTTP/1.1" | b"GET /metrics HTTP/1.0" => (
            "200 OK",
            format!(
                "foctet_relay_clients {active}\nfoctet_relay_waiting {waiting}\nfoctet_relay_sessions {sessions}\nfoctet_relay_completed_total {complete}\nfoctet_relay_rejected_or_failed_total {rejected}\n"
            ),
        ),
        _ => ("404 Not Found", String::new()),
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(header.as_bytes()).await?;
    socket.write_all(body.as_bytes()).await?;
    socket.shutdown().await
}
