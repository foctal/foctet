fn main() {
    #[cfg(feature = "native")]
    if std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("apple") {
        println!("cargo:rerun-if-changed=src/backend/apple.m");
        println!("cargo:rerun-if-changed=examples/Info.plist");
        cc::Build::new()
            .file("src/backend/apple.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("foctet_ble_apple");
        println!("cargo:rustc-link-lib=framework=CoreBluetooth");
        println!("cargo:rustc-link-lib=framework=Foundation");
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
            println!(
                "cargo:rustc-link-arg-examples=-Wl,-sectcreate,__TEXT,__info_plist,{}/examples/Info.plist",
                env!("CARGO_MANIFEST_DIR")
            );
        }
    }
}
