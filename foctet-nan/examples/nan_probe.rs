fn main() -> Result<(), foctet_nan::NanError> {
    let adapter = foctet_nan::NanAdapter::native()?;
    println!(
        "{} {:?}",
        std::env::consts::OS,
        futures_lite::future::block_on(adapter.capabilities())?
    );
    Ok(())
}
