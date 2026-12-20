//! Dry probe or one explicitly authorized bidirectional foreground trial.
mod common;
use foctet_core::IdentityKeyPair;
use foctet_wifi::WifiAdapter;
use futures_lite::future::block_on;
fn input() -> std::io::Result<String> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().into())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["probe"] {
        println!("{:?}", block_on(WifiAdapter::native()?.capabilities())?);
        return Ok(());
    }
    if matches!(args.as_slice(), [cmd, approval] | [cmd, approval, _] if cmd == "check-host" && approval == "approve")
    {
        use foctet_wifi::{HostConfig, HostMethod, PinnedWifiAuth};
        let method = match std::env::consts::OS {
            "windows" => HostMethod::WindowsGo,
            "linux" => HostMethod::UbuntuAp,
            "macos" => HostMethod::ApplePeer,
            _ => return Err("no desktop host".into()),
        };
        let mut config = HostConfig::new(method);
        if let Some(channel) = args.get(2) {
            config.link.band = foctet_wifi::BandRequest::Prefer5GHz;
            config.ubuntu_5ghz_channel = Some(channel.parse()?);
        }
        config.link.allow_apple_peer = method == HostMethod::ApplePeer;
        let pin = foctet_core::PeerIdentity::new(IdentityKeyPair::try_generate()?.public_key());
        let auth = PinnedWifiAuth::new(IdentityKeyPair::try_generate()?, pin, "host-check/1")?;
        let listener = block_on(WifiAdapter::native()?.host(config, auth))?;
        println!("Bound temporary listener, no invitation issued");
        block_on(listener.close())?;
        return Ok(());
    }
    let [role, method, ble, band, size, first] = args.as_slice() else {
        return Err("usage: wifi_check probe | check-host approve [ubuntu-channel] | host|join lohs|custom|go|windows|ubuntu|apple central|peripheral auto|prefer5[:ubuntu-channel]|require5 short|bench|gib|soak host-first|station-first".into());
    };
    let mut opts = match method.as_str() {
        "lohs" => 1,
        "custom" => 17,
        "go" => 2,
        "windows" => 3,
        "ubuntu" => 4,
        "apple" => 5,
        _ => return Err("invalid method".into()),
    };
    opts |= match role.as_str() {
        "host" => 8,
        "join" => 0,
        _ => return Err("invalid role".into()),
    };
    let mut channel = None;
    opts |= match band.as_str() {
        "auto" => 0,
        "prefer5" => 32,
        s if role == "host" && method == "ubuntu" && s.starts_with("prefer5:") => {
            channel = Some(s["prefer5:".len()..].parse()?);
            32
        }
        "require5" => 64,
        _ => return Err("invalid band".into()),
    };
    opts |= match size.as_str() {
        "short" => 0,
        "bench" => 256,
        "gib" => 512,
        "soak" => 768,
        _ => return Err("invalid workload".into()),
    };
    opts |= match first.as_str() {
        "host-first" => 0,
        "station-first" => 128,
        _ => return Err("invalid direction".into()),
    };
    let central = match ble.as_str() {
        "central" => true,
        "peripheral" => false,
        _ => return Err("invalid BLE role".into()),
    };
    let local = IdentityKeyPair::try_generate()?;
    println!(
        "Local public pin {}",
        local.public_key().map(|b| format!("{b:02x}")).concat()
    );
    println!("Enter the independently verified peer public pin");
    let other = common::decode_pin(&input()?).ok_or("invalid pin")?;
    println!(
        "Wi-Fi may disconnect. Apple peer mode can advertise on LAN and cannot attest a direct route. Type approve to start."
    );
    if input()? != "approve" {
        return Err("cancelled".into());
    }
    let adapter = foctet_ble::BleAdapter::native()?;
    block_on(common::run(
        &adapter,
        local,
        other,
        central,
        opts,
        channel,
        |s| println!("{s}"),
    ))?;
    println!("Orderly close completed");
    Ok(())
}
