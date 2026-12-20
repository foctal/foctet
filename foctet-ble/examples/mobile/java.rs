use jni::{
    JNIEnv,
    objects::{JClass, JString},
    sys::{JNI_TRUE, jboolean, jstring},
};

fn export(env: JNIEnv, text: String) -> jstring {
    env.new_string(text)
        .map(JString::into_raw)
        .unwrap_or_default()
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_demo_MainActivity_pin(env: JNIEnv, _: JClass) -> jstring {
    export(env, super::fresh_pin())
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_demo_MainActivity_status(env: JNIEnv, _: JClass) -> jstring {
    export(env, super::status())
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_demo_MainActivity_start(
    mut env: JNIEnv,
    _: JClass,
    peer: JString,
    central: jboolean,
    extended: jboolean,
) {
    if let Ok(input) = env.get_string(&peer) {
        super::start(
            &input.to_string_lossy(),
            central == JNI_TRUE,
            extended == JNI_TRUE,
        );
    }
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_ble_demo_MainActivity_cancel(_: JNIEnv, _: JClass) {
    super::cancel();
}
