//! Probe one role at a time. No device identifiers or message data are printed.
use foctet_ble::{BleAdapter, BleError, ScanConfig};
use std::time::Duration;

async fn probe() -> Result<(), BleError> {
    let adapter = BleAdapter::native()?;
    let duration = Duration::from_secs(3);
    let config = ScanConfig::new(duration)?;
    match std::env::args().nth(1).as_deref() {
        None => println!("{:?}", adapter.capabilities().await?),
        Some("scan") => {
            let mut scan = adapter.scan(config).await?;
            let mut count = 0;
            while scan.next().await?.is_some() {
                count += 1;
            }
            println!("Scan completed with {count} candidate(s)");
        }
        Some("publish") => {
            let listener = adapter.listen(config).await?;
            println!("Service registered for a three-second publication trial");
            futures_timer::Delay::new(duration).await;
            listener.close();
        }
        _ => return Err(BleError::UnsupportedProfile),
    }
    Ok(())
}
fn main() {
    if let Err(error) = futures_lite::future::block_on(probe()) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
