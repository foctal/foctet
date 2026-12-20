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
extern "system" fn Java_org_foctet_nan_demo_MainActivity_pin(env: JNIEnv, _: JClass) -> jstring {
    export(env, super::fresh_pin())
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_nan_demo_MainActivity_status(env: JNIEnv, _: JClass) -> jstring {
    export(env, super::status())
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_nan_demo_MainActivity_start(
    mut env: JNIEnv,
    _: JClass,
    peer: JString,
    subscriber: jboolean,
    extended: jboolean,
) {
    if let Ok(input) = env.get_string(&peer) {
        super::start(
            &input.to_string_lossy(),
            subscriber == JNI_TRUE,
            extended == JNI_TRUE,
        );
    }
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_nan_demo_MainActivity_cancel(_: JNIEnv, _: JClass) {
    super::cancel();
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_nan_demo_MainActivity_running(_: JNIEnv, _: JClass) -> jboolean {
    super::TRIAL.lock().unwrap().stop.is_some().into()
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_nan_demo_MainActivity_discovery(
    _: JNIEnv,
    _: JClass,
    subscriber: jboolean,
) {
    super::discovery_check(subscriber == JNI_TRUE);
}
#[unsafe(no_mangle)]
extern "system" fn Java_org_foctet_nan_demo_MainActivity_offline(_: JNIEnv, _: JClass) -> jboolean {
    #[cfg(feature = "test-util")]
    super::offline();
    cfg!(feature = "test-util").into()
}
