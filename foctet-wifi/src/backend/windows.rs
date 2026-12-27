//! Native WLAN calls are serialized on a single MTA worker. Notification
//! contexts are generation numbers and never contain Rust addresses.
use super::*;
use std::{ffi::c_void, os::windows::io::AsRawSocket, ptr};
use windows::{
    Devices::WiFiDirect::{
        WiFiDirectAdvertisementPublisher as Publisher,
        WiFiDirectAdvertisementPublisherStatus as Status,
        WiFiDirectAdvertisementPublisherStatusChangedEventArgs as Changed,
    },
    Foundation::TypedEventHandler,
    Security::Credentials::PasswordCredential,
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::{
            IpHelper::{GetIfEntry2, MIB_IF_ROW2},
            WiFi::*,
        },
        Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
        },
        System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
    },
    core::{GUID, HSTRING, PCWSTR},
};
pub(super) const METHOD: HostMethod = HostMethod::WindowsGo;
fn check(code: u32) -> Result<()> {
    match code {
        0 => Ok(()),
        5 => Err(Permission),
        _ => Err(Association),
    }
}
pub(super) struct Wlan(HANDLE);
impl Drop for Wlan {
    fn drop(&mut self) {
        // SAFETY: the worker is the unique owner of this valid handle.
        unsafe {
            WlanCloseHandle(self.0, None);
        }
    }
}
impl Wlan {
    fn open() -> Result<Self> {
        let mut h = HANDLE::default();
        let mut version = 0;
        // SAFETY: both output pointers live through the synchronous call.
        check(unsafe { WlanOpenHandle(2, None, &mut version, &mut h) })?;
        Ok(Self(h))
    }
    fn device(&self) -> Result<WLAN_INTERFACE_INFO> {
        let mut list = ptr::null_mut();
        // SAFETY: successful enumeration owns the list until WlanFreeMemory.
        // Only inspect the first entry when the returned count is exactly one.
        unsafe {
            check(WlanEnumInterfaces(self.0, None, &mut list))?;
            let result = match (*list).dwNumberOfItems {
                0 => Err(RadioUnavailable),
                1 => Ok((*list).InterfaceInfo[0]),
                _ => Err(Conflict),
            };
            WlanFreeMemory(list.cast());
            result
        }
    }
    fn associated(&self, id: &GUID, ssid: &str) -> Result<bool> {
        let mut bytes = ptr::null_mut();
        let mut size = 0;
        // SAFETY: current_connection returns WLAN_CONNECTION_ATTRIBUTES.
        // Copy before freeing the allocation, after validating its length.
        let info = unsafe {
            let code = WlanQueryInterface(
                self.0,
                id,
                wlan_intf_opcode_current_connection,
                None,
                &mut size,
                &mut bytes,
                None,
            );
            if code == 5023 {
                return Ok(false);
            }
            check(code)?;
            let info = (size as usize >= size_of::<WLAN_CONNECTION_ATTRIBUTES>())
                .then(|| *bytes.cast::<WLAN_CONNECTION_ATTRIBUTES>());
            WlanFreeMemory(bytes);
            info.ok_or(Association)?
        };
        let name = info.wlanAssociationAttributes.dot11Ssid;
        Ok(info.isState == wlan_interface_state_connected
            && info.wlanConnectionMode == wlan_connection_mode_temporary_profile
            && info.wlanSecurityAttributes.dot11AuthAlgorithm == DOT11_AUTH_ALGO_RSNA_PSK
            && name.ucSSID.get(..name.uSSIDLength as usize) == Some(ssid.as_bytes()))
    }
}
pub(super) fn probe() -> Result<WifiCapabilities> {
    let mut c = WifiCapabilities {
        host: [Support::Unavailable(Unsupported); 5],
        apple_browser: Support::Unavailable(Unsupported),
        ..Default::default()
    };
    match Wlan::open().and_then(|w| w.device()) {
        Ok(_) => {
            c.host[2] = Support::Unknown;
            c.station = Support::Available
        }
        Err(e) => {
            c.host[2] = Support::Unavailable(e);
            c.station = Support::Unavailable(e)
        }
    }
    Ok(c)
}
pub(super) struct Apartment {
    published: bool,
}
impl Drop for Apartment {
    fn drop(&mut self) {
        // The publisher is already released. Windows can still dispatch
        // native cleanup after Stopped and adapter disconnection. Give it
        // a bounded grace period before the last MTA worker can exit.
        // No listener, publisher or application callback is retained here.
        if self.published {
            thread::sleep(Duration::from_millis(750));
        }
        // SAFETY: paired with successful RoInitialize on this worker.
        unsafe { RoUninitialize() }
    }
}
static NOTICE: Mutex<Option<(usize, GUID, u32)>> = Mutex::new(None);
unsafe extern "system" fn notice(data: *mut L2_NOTIFICATION_DATA, ctx: *mut c_void) {
    // SAFETY: WLAN lends this notification only during this callback.
    let Some(data) = (unsafe { data.as_ref() }) else {
        return;
    };
    if let Ok(mut guard) = NOTICE.lock()
        && let Some((key, id, state)) = guard.as_mut()
        && *key == ctx as usize
        && *id == data.InterfaceGuid
    {
        let code = data.NotificationCode;
        if code == wlan_notification_acm_connection_complete.0 as u32 {
            *state = 1
        }
        if code == wlan_notification_acm_connection_attempt_fail.0 as u32
            || code == wlan_notification_acm_disconnected.0 as u32
        {
            *state = 2
        }
    }
}
pub(super) enum Radio {
    Host {
        publisher: Publisher,
        token: i64,
        stopped: std::sync::mpsc::Receiver<()>,
        before: Vec<InterfaceAddress>,
        _apartment: Apartment,
    },
    Station {
        wlan: Wlan,
        id: GUID,
        ssid: Zeroizing<String>,
    },
}
fn error(e: windows::core::Error) -> WifiError {
    if e.code().0 as u32 == 0x80070005 {
        Permission
    } else {
        Creation
    }
}
impl Radio {
    pub fn activate(link: &Link, host: Option<HostConfig>, p: &Port) -> Result<Self> {
        let wlan = Wlan::open()?;
        let device = wlan.device()?;
        if host.is_some() {
            // SAFETY: fresh dedicated thread. Apartment guard balances this call.
            unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.map_err(error)?;
            let mut apartment = Apartment { published: false };
            let before = interfaces()?;
            if before.iter().any(|i| i.up && virtual_wifi(i)) {
                return Err(Conflict);
            }
            let publisher = Publisher::new().map_err(error)?;
            let ad = publisher.Advertisement().map_err(error)?;
            ad.SetIsAutonomousGroupOwnerEnabled(true).map_err(error)?;
            let legacy = ad.LegacySettings().map_err(error)?;
            legacy.SetIsEnabled(true).map_err(error)?;
            legacy
                .SetSsid(&HSTRING::from(link.ssid.as_str()))
                .map_err(error)?;
            let password = PasswordCredential::new().map_err(error)?;
            password
                .SetPassword(&HSTRING::from(link.password.as_str()))
                .map_err(error)?;
            legacy.SetPassphrase(&password).map_err(error)?;
            let port = p.clone();
            let (notify, stopped) = std::sync::mpsc::sync_channel(1);
            let token = publisher
                .StatusChanged(&TypedEventHandler::<Publisher, Changed>::new(
                    move |_, event| {
                        if let Some(event) = event.as_ref() {
                            let status = event.Status()?;
                            if status == Status::Aborted {
                                port.fail(Conflict);
                            }
                            if matches!(status, Status::Stopped | Status::Aborted) {
                                let _ = notify.try_send(());
                            }
                        }
                        Ok(())
                    },
                ))
                .map_err(error)?;
            if let Err(e) = p.check().and_then(|()| publisher.Start().map_err(error)) {
                let _ = publisher.RemoveStatusChanged(token);
                return Err(e);
            }
            apartment.published = true;
            Ok(Self::Host {
                publisher,
                token,
                stopped,
                before,
                _apartment: apartment,
            })
        } else {
            if device.isState != wlan_interface_state_disconnected {
                return Err(Conflict);
            }
            let id = device.InterfaceGuid;
            let hex = link
                .ssid
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>();
            let pass = Zeroizing::new(
                link.password
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;"),
            );
            let xml = Zeroizing::new(format!(
                r#"<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>FW-{hex}</name><SSIDConfig><SSID><hex>{hex}</hex></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{}</keyMaterial></sharedKey></security></MSM></WLANProfile>"#,
                pass.as_str()
            ));
            let wide = Zeroizing::new(xml.encode_utf16().chain([0]).collect::<Vec<_>>());
            let params = WLAN_CONNECTION_PARAMETERS {
                wlanConnectionMode: wlan_connection_mode_temporary_profile,
                strProfile: PCWSTR(wide.as_ptr()),
                dot11BssType: dot11_BSS_type_infrastructure,
                ..Default::default()
            };
            let key = usize::try_from(p.generation()).map_err(|_| Busy)?;
            *NOTICE.lock().unwrap() = Some((key, id, 0));
            p.check()?;
            // SAFETY: WLAN copies the profile before returning. The callback
            // receives an opaque generation value that is never dereferenced.
            unsafe {
                check(WlanRegisterNotification(
                    wlan.0,
                    WLAN_NOTIFICATION_SOURCE_ACM,
                    false,
                    Some(notice),
                    Some(key as *const c_void),
                    None,
                    None,
                ))?;
                check(WlanConnect(wlan.0, &id, &params, None))?;
            }
            Ok(Self::Station {
                wlan,
                id,
                ssid: link.ssid.clone(),
            })
        }
    }
    pub fn ready(&self) -> Result<bool> {
        match self {
            Self::Host { publisher, .. } => match publisher.Status().map_err(error)? {
                Status::Started => Ok(true),
                Status::Created => Ok(false),
                _ => Err(Conflict),
            },
            Self::Station { wlan, id, ssid } => {
                match NOTICE.lock().unwrap().as_ref().map(|v| v.2) {
                    Some(0) => Ok(false),
                    Some(1) => wlan.associated(id, ssid),
                    _ => Err(Association),
                }
            }
        }
    }
    pub fn matches(&self, i: &InterfaceAddress) -> bool {
        match self {
            Self::Host { before, .. } => {
                virtual_wifi(i) && !before.iter().any(|b| b.ip() == i.ip())
            }
            Self::Station { id, .. } => i.name.eq_ignore_ascii_case(&format!("{{{id:?}}}")),
        }
    }
}
fn virtual_wifi(i: &InterfaceAddress) -> bool {
    let index = i.index;
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: caller owns the initialized output row for the entire call.
    (unsafe { GetIfEntry2(&mut row).is_ok() })
        && row.Type == 71
        && row.InterfaceAndOperStatusFlags._bitfield & 1 == 0
}
impl Drop for Radio {
    fn drop(&mut self) {
        match self {
            Self::Host {
                publisher,
                token,
                stopped,
                ..
            } => {
                // Stop can return before the group owner has shut down.
                // Keep the publisher, handler and MTA alive until the terminal
                // event. Bound the wait on this dedicated worker to stay
                // within the five-second lease cleanup budget.
                let running = matches!(publisher.Status(), Ok(Status::Started));
                if publisher.Stop().is_ok() && running {
                    let _ = stopped.recv_timeout(Duration::from_secs(3));
                }
                let _ = publisher.RemoveStatusChanged(*token);
            }
            Self::Station { wlan, id, ssid } => {
                *NOTICE.lock().unwrap() = None;
                // SAFETY: the worker still owns the handle and GUID. Only
                // disconnect the exact temporary association we requested.
                unsafe {
                    WlanRegisterNotification(
                        wlan.0,
                        WLAN_NOTIFICATION_SOURCE_NONE,
                        false,
                        None,
                        None,
                        None,
                        None,
                    );
                    if wlan.associated(id, ssid) == Ok(true) {
                        WlanDisconnect(wlan.0, id, None);
                    }
                }
            }
        }
    }
}
pub(super) fn host_address(ip: IpAddr) -> bool {
    matches!(ip,IpAddr::V4(v) if v.is_private())
}
pub(super) fn bind(socket: &Socket, iface: &InterfaceAddress) -> Result<()> {
    let index = iface.index;
    let (level, opt, value) = if iface.ip().is_ipv4() {
        (IPPROTO_IP.0, IP_UNICAST_IF, index.to_be_bytes())
    } else {
        (IPPROTO_IPV6.0, IPV6_UNICAST_IF, index.to_ne_bytes())
    };
    // SAFETY: the socket owns this live handle. Winsock copies the four bytes.
    if unsafe {
        setsockopt(
            SOCKET(socket.as_raw_socket() as usize),
            level,
            opt,
            Some(&value),
        )
    } != 0
    {
        return Err(PathUnverifiable);
    }
    Ok(())
}
