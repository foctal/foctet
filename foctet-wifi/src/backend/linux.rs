//! Private system bus connection. Volatile activation is tied to this client.
use super::*;
use dbus::{
    Path,
    arg::{PropMap, RefArg, Variant},
    blocking::{Connection, stdintf::org_freedesktop_dbus::Properties},
};
use std::collections::HashMap;
const NM: &str = "org.freedesktop.NetworkManager";
const ROOT: &str = "/org/freedesktop/NetworkManager";
const DEV: &str = "org.freedesktop.NetworkManager.Device";
const WIFI: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const ACTIVE_IF: &str = "org.freedesktop.NetworkManager.Connection.Active";
const AP: &str = "org.freedesktop.NetworkManager.AccessPoint";
pub(super) const METHOD: HostMethod = HostMethod::UbuntuAp;
type Object = Path<'static>;
fn bus_error(e: dbus::Error) -> WifiError {
    match e.name() {
        Some(n) if n.contains("Denied") || n.contains("Authorized") => Permission,
        Some(n) if n.contains("ServiceUnknown") => RadioUnavailable,
        _ => Io,
    }
}
fn proxy<'a>(bus: &'a Connection, path: &str) -> dbus::blocking::Proxy<'a, &'a Connection> {
    bus.with_proxy(NM, path.to_owned(), Duration::from_secs(4))
}
struct Device {
    bus: Connection,
    path: Object,
    iface: String,
    ap: bool,
    permission: Support,
}
impl Device {
    fn get() -> Result<Self> {
        let bus = Connection::new_system().map_err(bus_error)?;
        let manager = proxy(&bus, ROOT);
        if !manager
            .get::<bool>(NM, "WirelessEnabled")
            .map_err(bus_error)?
        {
            return Err(RadioUnavailable);
        }
        let (paths,): (Vec<Object>,) = manager
            .method_call(NM, "GetDevices", ())
            .map_err(bus_error)?;
        let mut radios = vec![];
        for path in paths {
            let d = proxy(&bus, &path);
            if d.get::<u32>(DEV, "DeviceType").map_err(bus_error)? == 2
                && d.get::<bool>(DEV, "Managed").map_err(bus_error)?
            {
                radios.push(path)
            }
        }
        let path = match radios.len() {
            0 => return Err(RadioUnavailable),
            1 => radios.remove(0),
            _ => return Err(Conflict),
        };
        let dev = proxy(&bus, &path);
        let iface = dev.get::<String>(DEV, "Interface").map_err(bus_error)?;
        let caps = dev
            .get::<u32>(WIFI, "WirelessCapabilities")
            .map_err(bus_error)?;
        let (perms,): (HashMap<String, String>,) = manager
            .method_call(NM, "GetPermissions", ())
            .map_err(bus_error)?;
        let permission = match perms
            .get("org.freedesktop.NetworkManager.network-control")
            .map(String::as_str)
        {
            Some("yes") => Support::Available,
            Some("no") => Support::Unavailable(Permission),
            _ => Support::Unknown,
        };
        Ok(Self {
            bus,
            path,
            iface,
            ap: caps & 0x40 != 0,
            permission,
        })
    }
}
pub(super) fn probe() -> Result<WifiCapabilities> {
    let mut c = WifiCapabilities {
        host: [Support::Unavailable(Unsupported); 5],
        apple_browser: Support::Unavailable(Unsupported),
        ..Default::default()
    };
    match Device::get() {
        Ok(device) => {
            c.permission = device.permission;
            c.station = Support::Available;
            if device.ap {
                c.host[3] = Support::Available
            }
        }
        Err(e) => {
            c.host[3] = Support::Unavailable(e);
            c.station = Support::Unavailable(e)
        }
    }
    Ok(c)
}
fn isolated(iface: &str) -> bool {
    ["ipv4", "ipv6"].iter().all(|family| {
        ["all", iface].iter().all(|name| {
            std::fs::read_to_string(format!("/proc/sys/net/{family}/conf/{name}/forwarding"))
                .is_ok_and(|v| v.trim() == "0")
        })
    })
}
fn prop(v: impl RefArg + 'static) -> Variant<Box<dyn RefArg>> {
    Variant(Box::new(v))
}
fn volatile_profile(
    iface: &str,
    wireless: PropMap,
    password: &str,
    local: bool,
) -> (HashMap<String, PropMap>, PropMap) {
    let mut settings = HashMap::<String, PropMap>::new();
    settings.insert(
        "connection".into(),
        PropMap::from([
            ("id".into(), prop("Foctet temporary".to_owned())),
            ("interface-name".into(), prop(iface.to_owned())),
            ("type".into(), prop("802-11-wireless".to_owned())),
            ("autoconnect".into(), prop(false)),
        ]),
    );
    settings.insert("802-11-wireless".into(), wireless);
    settings.insert(
        "802-11-wireless-security".into(),
        PropMap::from([
            ("key-mgmt".into(), prop("wpa-psk".to_owned())),
            ("proto".into(), prop(vec!["rsn".to_owned()])),
            ("psk".into(), prop(password.to_owned())),
            // NOT_SAVED requests a fresh secret from an agent even with a PSK
            // supplied here. Keep it with the client-bound volatile profile.
            ("psk-flags".into(), prop(0u32)),
        ]),
    );
    for (family, method) in [
        ("ipv4", if local { "disabled" } else { "auto" }),
        ("ipv6", if local { "link-local" } else { "disabled" }),
    ] {
        settings.insert(
            family.into(),
            PropMap::from([
                ("method".into(), prop(method.to_owned())),
                ("never-default".into(), prop(true)),
                ("ignore-auto-dns".into(), prop(true)),
                ("ignore-auto-routes".into(), prop(true)),
            ]),
        );
    }
    let opts = PropMap::from([
        ("persist".into(), prop("volatile".to_owned())),
        ("bind-activation".into(), prop("dbus-client".to_owned())),
    ]);
    (settings, opts)
}

#[test]
fn volatile_profile_uses_supplied_secret_without_prompting() {
    use dbus::arg::prop_cast;
    for local in [false, true] {
        let (settings, opts) = volatile_profile("wlan0", PropMap::new(), "test-only", local);
        let text = |map: &PropMap, key: &str| prop_cast::<String>(map, key).cloned().unwrap();
        assert_eq!(text(&opts, "persist"), "volatile");
        assert_eq!(text(&opts, "bind-activation"), "dbus-client");
        assert_eq!(
            prop_cast::<bool>(&settings["connection"], "autoconnect"),
            Some(&false)
        );
        let security = &settings["802-11-wireless-security"];
        assert_eq!(text(security, "psk"), "test-only");
        assert_eq!(prop_cast::<u32>(security, "psk-flags"), Some(&0));
        for family in ["ipv4", "ipv6"] {
            let ip = &settings[family];
            assert_ne!(text(ip, "method"), "shared");
            for key in ["never-default", "ignore-auto-dns", "ignore-auto-routes"] {
                assert_eq!(prop_cast::<bool>(ip, key), Some(&true));
            }
        }
    }
}

pub(super) struct Radio {
    device: Device,
    active: Object,
    ssid: Zeroizing<String>,
    host: bool,
}
impl Radio {
    pub fn activate(link: &Link, config: Option<HostConfig>, p: &Port) -> Result<Self> {
        let host = config.is_some();
        let device = Device::get()?;
        if device.permission == Support::Unavailable(Permission) {
            return Err(Permission);
        }
        if host && !device.ap {
            return Err(Unsupported);
        }
        if host && !isolated(&device.iface) {
            return Err(Conflict);
        }
        let dev = proxy(&device.bus, &device.path);
        if dev.get::<u32>(DEV, "State").map_err(bus_error)? != 30 {
            return Err(Conflict);
        }
        let mut wireless = PropMap::from([
            ("ssid".into(), prop(link.ssid.as_bytes().to_vec())),
            (
                "mode".into(),
                prop(if host { "ap" } else { "infrastructure" }.to_owned()),
            ),
        ]);
        if let Some(cfg) = config.filter(|cfg| cfg.link.band == BandRequest::Prefer5GHz) {
            wireless.insert("band".into(), prop("a".to_owned()));
            if let Some(channel) = cfg.ubuntu_5ghz_channel {
                wireless.insert("channel".into(), prop(u32::from(channel)));
            }
        }
        let local = host || matches!(link.endpoint, Endpoint::Address(IpAddr::V6(_), _));
        let (settings, opts) = volatile_profile(&device.iface, wireless, &link.password, local);
        p.check()?;
        let (_, active, _): (Object, Object, PropMap) = proxy(&device.bus, ROOT)
            .method_call(
                NM,
                "AddAndActivateConnection2",
                (settings, device.path.clone(), Path::from("/"), opts),
            )
            .map_err(bus_error)?;
        Ok(Self {
            device,
            active,
            ssid: link.ssid.clone(),
            host,
        })
    }
    pub fn ready(&self) -> Result<bool> {
        let d = &self.device;
        if self.host && !isolated(&d.iface) {
            return Err(Conflict);
        }
        match proxy(&d.bus, &self.active)
            .get::<u32>(ACTIVE_IF, "State")
            .map_err(bus_error)?
        {
            1 => return Ok(false),
            2 => {}
            _ => return Err(NetworkLost),
        }
        let dev = proxy(&d.bus, &d.path);
        if dev
            .get::<Object>(DEV, "ActiveConnection")
            .map_err(bus_error)?
            != self.active
        {
            return Err(NetworkLost);
        }
        if !self.host {
            let ap = dev
                .get::<Object>(WIFI, "ActiveAccessPoint")
                .map_err(bus_error)?;
            if proxy(&d.bus, &ap)
                .get::<Vec<u8>>(AP, "Ssid")
                .map_err(bus_error)?
                != self.ssid.as_bytes()
            {
                return Err(PathUnverifiable);
            }
        }
        Ok(true)
    }
    pub fn matches(&self, i: &InterfaceAddress) -> bool {
        i.name == self.device.iface
    }
}
impl Drop for Radio {
    fn drop(&mut self) {
        let _: std::result::Result<(), _> = proxy(&self.device.bus, ROOT).method_call(
            NM,
            "DeactivateConnection",
            (self.active.clone(),),
        );
    }
}
pub(super) fn host_address(ip: IpAddr) -> bool {
    matches!(ip,IpAddr::V6(v) if v.is_unicast_link_local())
}
pub(super) fn bind(socket: &Socket, iface: &InterfaceAddress) -> Result<()> {
    socket
        .bind_device(Some(iface.name.as_bytes()))
        .map_err(|_| Permission)
}
