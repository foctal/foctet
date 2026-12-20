use std::ffi::{CStr, CString, c_char};

fn export(text: String) -> *mut c_char {
    CString::new(text).unwrap_or_default().into_raw()
}

#[unsafe(no_mangle)]
extern "C" fn check_pin() -> *mut c_char {
    export(super::fresh_pin())
}
#[unsafe(no_mangle)]
extern "C" fn check_status() -> *mut c_char {
    export(super::status())
}
#[unsafe(no_mangle)]
unsafe extern "C" fn check_free(ptr: *mut c_char) {
    // SAFETY: The Swift caller returns each exported string once, unchanged.
    unsafe {
        drop(CString::from_raw(ptr));
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn check_start(peer: *const c_char, subscriber: bool, extended: bool) {
    // SAFETY: Swift passes a NUL-terminated string valid for this call.
    let input = unsafe { CStr::from_ptr(peer) };
    super::start(input.to_str().unwrap_or_default(), subscriber, extended);
}
#[unsafe(no_mangle)]
extern "C" fn check_cancel() {
    super::cancel();
}
#[unsafe(no_mangle)]
extern "C" fn check_running() -> bool {
    super::TRIAL.lock().unwrap().stop.is_some()
}

// Exercise the real native bridge without selecting or authorizing a peer.
#[unsafe(no_mangle)]
extern "C" fn check_apple_host() {
    use foctet_nan::{DiscoveryConfig, NanAdapter, NanError, Support};
    use std::time::Duration;
    let mut trial = super::TRIAL.lock().unwrap();
    if trial.stop.is_some() {
        return;
    }
    trial.identity = None;
    super::spawn(&mut trial, "Apple host checks passed", async {
        let adapter = NanAdapter::native()?;
        let caps = adapter.capabilities().await?;
        super::report(format!("Native probe {caps:?}"));
        if [
            caps.publish,
            caps.subscribe,
            caps.pairing,
            caps.system_paired_path,
        ]
        .iter()
        .any(|role| *role != Support::Available)
        {
            return Err(NanError::MissingCapability);
        }
        for i in 0..102 {
            let (cfg, expected) = if i < 2 {
                (
                    DiscoveryConfig::new("_undeclared._tcp", Duration::from_secs(3))?,
                    NanError::UndeclaredService,
                )
            } else {
                (DiscoveryConfig::default(), NanError::PairingRequired)
            };
            let error = if i % 2 == 0 {
                adapter.publish(cfg).await.err()
            } else {
                adapter.subscribe(cfg).await.err()
            };
            if error != Some(expected) {
                return Err(error.unwrap_or(NanError::ProtocolMismatch));
            }
        }
        super::report(
            "Undeclared service rejected in both roles. 100 missing selections rejected.".into(),
        );
        Ok(())
    });
}

#[cfg(feature = "test-util")]
#[unsafe(no_mangle)]
extern "C" fn check_offline() {
    super::offline()
}
