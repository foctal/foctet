//! Android hosts install the bundled Java bridge once after loading their JNI library.
use super::*;
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JClass, JObject, JValue},
};
use std::{cell::RefCell, sync::OnceLock};

static HOST: OnceLock<(JavaVM, GlobalRef)> = OnceLock::new();
struct Android;

pub(super) fn adapter() -> Result<BleAdapter, BleError> {
    HOST.get()
        .map(|_| BleAdapter::new(Android))
        .ok_or(BleError::NoComplementaryRole)
}

impl Backend for Android {
    fn run(&self, mode: Mode, port: Port) -> Result<(), BleError> {
        let (vm, host) = HOST.get().ok_or(BleError::NoComplementaryRole)?;
        let mut thread = vm
            .attach_current_thread()
            .map_err(|_| BleError::Transport)?;
        let env = RefCell::new(&mut *thread);
        let instance = RefCell::new(None::<GlobalRef>);
        callbacks::run(
            port,
            mode,
            |key, kind, device| {
                let mut env = env.borrow_mut();
                let result = (|| -> jni::errors::Result<_> {
                    let id = env.byte_array_from_slice(&device.0)?;
                    let service = env.new_string(profile::SERVICE)?;
                    let up = env.new_string(profile::UP)?;
                    let down = env.new_string(profile::DOWN)?;
                    const START: &str = concat!(
                        "(JI[BLjava/lang/String;Ljava/lang/String;Ljava/lang/String;)",
                        "Lorg/foctet/ble/FoctetBle;"
                    );
                    let args = [
                        JValue::Long(key as i64),
                        JValue::Int(kind),
                        JValue::Object(&id),
                        JValue::Object(&service),
                        JValue::Object(&up),
                        JValue::Object(&down),
                    ];
                    let job = env.call_method(host.as_obj(), "start", START, &args)?.l()?;
                    env.new_global_ref(job)
                })();
                instance.replace(Some(result.map_err(|_| {
                    let _ = env.exception_clear();
                    BleError::Transport
                })?));
                Ok(())
            },
            |id, op| {
                let mut env = env.borrow_mut();
                let obj = instance.borrow();
                let job = obj.as_ref().ok_or(BleError::Closed)?;
                env.with_local_frame(4, |env| -> jni::errors::Result<()> {
                    let bytes = match op {
                        Operation::Read => JObject::null(),
                        Operation::Write(v) => env.byte_array_from_slice(v)?.into(),
                    };
                    env.call_method(
                        job.as_obj(),
                        "submit",
                        "(J[B)V",
                        &[JValue::Long(id as i64), JValue::Object(&bytes)],
                    )?;
                    Ok(())
                })
                .map_err(|_| {
                    let _ = env.exception_clear();
                    BleError::Transport
                })
            },
            || {
                if let Some(job) = instance.take() {
                    let mut env = env.borrow_mut();
                    if env.call_method(job.as_obj(), "stop", "()V", &[]).is_err() {
                        let _ = env.exception_clear();
                    }
                }
            },
        )
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_FoctetBle_install(env: JNIEnv, host: JObject) {
    if let (Ok(vm), Ok(context)) = (env.get_java_vm(), env.new_global_ref(host)) {
        let _ = HOST.set((vm, context));
    }
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_FoctetBle_state(_: JNIEnv, _: JClass, key: i64, code: i32) {
    if let Some(cb) = callbacks::lookup(key as u64) {
        cb.state(code);
    }
}
fn token(env: &JNIEnv, bytes: JByteArray) -> Option<Device> {
    if env.get_array_length(&bytes).ok()? != 16 {
        return None;
    }
    Some(Device(env.convert_byte_array(bytes).ok()?.try_into().ok()?))
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_FoctetBle_found(
    env: JNIEnv,
    _: JClass,
    key: i64,
    device: JByteArray,
    rssi: i32,
) {
    if let (Some(cb), Some(device)) = (callbacks::lookup(key as u64), token(&env, device)) {
        cb.port.discovered(device, rssi as i16);
    }
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_FoctetBle_complete(
    env: JNIEnv,
    _: JClass,
    key: i64,
    id: i64,
    data: JByteArray,
) {
    if let Some(cb) = callbacks::lookup(key as u64) {
        if env.get_array_length(&data).is_ok_and(|n| n <= 244)
            && let Ok(data) = env.convert_byte_array(data)
        {
            cb.complete(id as u64, data);
        } else {
            cb.state(4);
        }
    }
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_FoctetBle_capacity(
    _: JNIEnv,
    _: JClass,
    key: i64,
    mtu: i32,
    ready: jni::sys::jboolean,
) -> jni::sys::jboolean {
    let Some(cb) = callbacks::lookup(key as u64) else {
        return jni::sys::JNI_FALSE;
    };
    let limits = att_limits(mtu);
    if ready != 0 {
        cb.ready(limits);
    }
    cb.port.check_limits(limits).is_ok().into()
}

fn att_limits(mtu: i32) -> Limits {
    Limits::from_att_mtu(mtu.try_into().unwrap_or_default())
}

// Hosts built with the original Java bridge have no per-device MTU callback.
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_FoctetBle_request(
    env: JNIEnv,
    class: JClass,
    key: i64,
    device: JByteArray,
    data: JByteArray,
) -> jni::sys::jbyteArray {
    Java_org_foctet_ble_FoctetBle_requestWithMtu(env, class, key, device, data, 23)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_FoctetBle_requestWithMtu(
    env: JNIEnv,
    _: JClass,
    key: i64,
    device: JByteArray,
    data: JByteArray,
    mtu: i32,
) -> jni::sys::jbyteArray {
    let handle = || {
        let cb = callbacks::lookup(key as u64)?;
        let peer = token(&env, device)?;
        let op = if data.is_null() {
            Operation::Read
        } else {
            if env.get_array_length(&data).ok()? > 244 {
                return None;
            }
            Operation::Write(env.convert_byte_array(data).ok()?)
        };
        let response =
            future::block_on(cb.port.request_with_limits(peer, op, att_limits(mtu))).ok()?;
        Some(env.byte_array_from_slice(&response).ok()?.into_raw())
    };
    handle().unwrap_or(std::ptr::null_mut())
}
