//! ARC owns all Core Bluetooth objects on a serial dispatch queue.
use super::*;
use std::{
    cell::Cell,
    ffi::{CString, c_char, c_void},
    ptr,
};

pub(super) struct CoreBluetooth;

unsafe extern "C" {
    fn fb_start(
        key: u64,
        mode: i32,
        device: *const u8,
        service: *const c_char,
        up: *const c_char,
        down: *const c_char,
    ) -> *mut c_void;
    fn fb_command(handle: *mut c_void, id: u64, bytes: *const u8, len: usize);
    fn fb_stop(handle: *mut c_void);
}

impl Backend for CoreBluetooth {
    fn run(&self, mode: Mode, port: Port) -> Result<(), BleError> {
        let handle = Cell::new(ptr::null_mut());
        callbacks::run(
            port,
            mode,
            |key, kind, device| {
                let [service, up, down] = [profile::SERVICE, profile::UP, profile::DOWN]
                    .map(|s| CString::new(s).unwrap());
                // SAFETY: fb_start copies the UUIDs and device token before returning a retained object.
                handle.set(unsafe {
                    fb_start(
                        key,
                        kind,
                        device.0.as_ptr(),
                        service.as_ptr(),
                        up.as_ptr(),
                        down.as_ptr(),
                    )
                });
                if handle.get().is_null() {
                    return Err(BleError::Transport);
                }
                Ok(())
            },
            |id, op| {
                let (data, len) = match op {
                    Operation::Read => (ptr::null(), 0),
                    Operation::Write(data) => (data.as_ptr(), data.len()),
                };
                // SAFETY: the handle is live and NSData copies the borrowed slice synchronously.
                unsafe {
                    fb_command(handle.get(), id, data, len);
                }
                Ok(())
            },
            || {
                // SAFETY: transfer the sole retained reference back to ARC exactly once.
                unsafe {
                    fb_stop(handle.get());
                }
            },
        )
    }
}

#[unsafe(no_mangle)]
extern "C" fn fb_state(key: u64, code: i32) {
    if let Some(cb) = callbacks::lookup(key) {
        cb.state(code);
    }
}
#[unsafe(no_mangle)]
extern "C" fn fb_capacity(key: u64, bytes: usize, ready: bool) -> bool {
    let Some(cb) = callbacks::lookup(key) else {
        return false;
    };
    let limits = Limits::single_value(bytes);
    if ready {
        cb.ready(limits);
    }
    cb.port.check_limits(limits).is_ok()
}
#[unsafe(no_mangle)]
unsafe extern "C" fn fb_found(key: u64, device: *const [u8; 16], rssi: i16) {
    if let Some(cb) = callbacks::lookup(key) {
        // SAFETY: the delegate passes the address of an initialized uuid_t for this call.
        cb.port.discovered(Device(unsafe { *device }), rssi);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn fb_complete(key: u64, id: u64, bytes: *const u8, len: usize) {
    if let Some(cb) = callbacks::lookup(key) {
        if len > 244 || (len != 0 && bytes.is_null()) {
            return cb.state(4);
        }
        // SAFETY: the delegate keeps its immutable NSData alive throughout this callback.
        let value = if len == 0 {
            vec![]
        } else {
            unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec()
        };
        cb.complete(id, value);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn fb_request(
    key: u64,
    device: *const [u8; 16],
    data: *mut u8,
    len: i32,
    capacity: usize,
    bytes: usize,
) -> i32 {
    let Some(cb) = callbacks::lookup(key) else {
        return -1;
    };
    if capacity != 244 || !(-1..=244).contains(&len) {
        return -1;
    }
    // SAFETY: the delegate supplies a uuid_t and a writable stack buffer of the checked capacity.
    let (peer, buffer) = unsafe {
        (
            Device(*device),
            std::slice::from_raw_parts_mut(data, capacity),
        )
    };
    let op = if len < 0 {
        Operation::Read
    } else {
        Operation::Write(buffer[..len as usize].to_vec())
    };
    match future::block_on(
        cb.port
            .request_with_limits(peer, op, Limits::single_value(bytes)),
    ) {
        Ok(value) if value.len() <= buffer.len() => {
            buffer[..value.len()].copy_from_slice(&value);
            value.len() as i32
        }
        _ => -1,
    }
}
