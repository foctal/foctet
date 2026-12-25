//! WebTransport datagram example using Quinn.
use webtrans::quinn as backend;

mod webtrans_datagram;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    webtrans_datagram::run().await
}
