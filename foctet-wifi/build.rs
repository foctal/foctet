use std::{env, process::Command};
fn main() {
    if env::var_os("CARGO_FEATURE_NATIVE").is_none()
        || env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos")
    {
        return;
    }
    let dir = env::var("OUT_DIR").unwrap();
    let arch = if env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "aarch64" {
        "arm64"
    } else {
        "x86_64"
    };
    println!("cargo:rerun-if-changed=apple");
    println!("cargo:rerun-if-changed=examples/Info.plist");
    let status = Command::new("xcrun")
        .args([
            "--sdk",
            "macosx",
            "swiftc",
            "-target",
            &format!("{arch}-apple-macosx12.0"),
            "-O",
            "-emit-library",
            "-static",
            "-import-objc-header",
            "apple/FoctetWifi.h",
            "apple/FoctetWifi.swift",
            "-o",
            &format!("{dir}/libfw_apple.a"),
        ])
        .status()
        .expect("Swift compiler required");
    assert!(status.success(), "Wi-Fi bridge compilation failed");
    let compiler = Command::new("xcrun")
        .args(["--find", "swiftc"])
        .output()
        .unwrap();
    let compiler = String::from_utf8(compiler.stdout).unwrap();
    let lib = std::path::Path::new(compiler.trim())
        .parent()
        .unwrap()
        .join("../lib/swift/macosx");
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    println!("cargo:rustc-link-lib=static=fw_apple");
    for framework in ["Network", "CoreWLAN", "Foundation"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
    println!(
        "cargo:rustc-link-arg-examples=-Wl,-sectcreate,__TEXT,__info_plist,{}/examples/Info.plist",
        env::var("CARGO_MANIFEST_DIR").unwrap()
    );
}
