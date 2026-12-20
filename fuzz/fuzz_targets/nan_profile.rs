#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.len() <= foctet_nan::profile::MAX + 1 {
        let _ = foctet_nan::profile::decode(data);
    }
});
