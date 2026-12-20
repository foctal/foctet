//! Explicit on-device test of Rust and the verification workload. No radio access.
use super::*;
use foctet_nan::testing;
use std::time::Instant;

pub async fn run() -> Result<(), NanError> {
    let key = || IdentityKeyPair::try_generate().map_err(|_| NanError::Authentication);
    report("Local virtual stream. No radio or remote peer.".into());
    for wrong_pin in [true, false] {
        let (client, server) = testing::pair();
        let a = key()?;
        let b = key()?;
        let pin_a = a.public_key();
        let pin_b = if wrong_pin {
            key()?.public_key()
        } else {
            b.public_key()
        };
        let started = Instant::now();
        let (left, right) = future::zip(
            common::run(&client, a, pin_b, true, false, |_| {}),
            common::run(&server, b, pin_a, false, false, |_| {}),
        )
        .await;
        if wrong_pin {
            if left != Err(NanError::Authentication) || right.is_ok() {
                return Err(NanError::Authentication);
            }
            report("Wrong pin rejected on fresh session.".into());
        } else {
            left?;
            right?;
            report(format!(
                "Fresh pins, bidirectional BLAKE3 and close passed in {:.2?}.",
                started.elapsed()
            ));
        }
    }
    Ok(())
}
