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
unsafe extern "C" fn check_start(peer: *const c_char, central: bool, extended: bool) {
    // SAFETY: Swift passes a NUL-terminated string valid for this call.
    let input = unsafe { CStr::from_ptr(peer) };
    super::start(input.to_str().unwrap_or_default(), central, extended);
}
#[unsafe(no_mangle)]
extern "C" fn check_cancel() {
    super::cancel();
}
#[unsafe(no_mangle)]
extern "C" fn check_running() -> bool {
    super::TRIAL.lock().unwrap().stop.is_some()
}
