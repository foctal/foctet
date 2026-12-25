//! WebTransport datagram example using Quion.
use webtrans::quion as backend;

mod webtrans_datagram;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    webtrans_datagram::run().await
}
