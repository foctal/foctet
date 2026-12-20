use super::*;
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JClass, JObject, JValue},
};
pub(super) struct Host(JavaVM, GlobalRef);
impl Host {
    pub fn command(&self, key: u64, kind: i32, op: u64, bytes: &[u8]) -> Result<(), NanError> {
        let mut env = self
            .0
            .attach_current_thread()
            .map_err(|_| NanError::BridgeUnavailable)?;
        env.with_local_frame(4, |env| -> jni::errors::Result<()> {
            let data = env.byte_array_from_slice(bytes)?;
            env.call_method(
                self.1.as_obj(),
                "command",
                "(JIJ[B)V",
                &[
                    JValue::Long(key as i64),
                    JValue::Int(kind),
                    JValue::Long(op as i64),
                    JValue::Object(&data),
                ],
            )?;
            Ok(())
        })
        .map_err(|_| {
            let _ = env.exception_clear();
            NanError::Io
        })
    }
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_nan_FoctetNan_install(env: JNIEnv, obj: JObject) {
    if let (Ok(vm), Ok(host)) = (env.get_java_vm(), env.new_global_ref(obj)) {
        install(Host(vm, host))
    }
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_nan_FoctetNan_event(
    env: JNIEnv,
    _: JClass,
    key: i64,
    code: i32,
    op: i64,
    data: JByteArray,
) {
    let bytes = if data.is_null() {
        Some(vec![])
    } else {
        env.get_array_length(&data)
            .ok()
            .filter(|&n| n as usize <= BLOCK)
            .and_then(|_| env.convert_byte_array(data).ok())
    };
    event(
        key as u64,
        if bytes.is_some() { code } else { -1 },
        op as u64,
        bytes.unwrap_or_default(),
    )
}
