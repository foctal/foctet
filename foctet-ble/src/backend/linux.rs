//! BlueZ system bus. All D-Bus and GATT objects live on this thread.
use super::*;
use bluer::{
    Adapter as BlueAdapter, AdapterEvent, Address, DiscoveryFilter, ErrorKind, Session,
    adv::Advertisement,
    gatt::{WriteOp, local::*, remote},
};
use futures_lite::StreamExt;
use uuid::Uuid;

pub(super) struct Bluez;

impl From<bluer::Error> for BleError {
    fn from(err: bluer::Error) -> Self {
        match err.kind {
            ErrorKind::NotAuthorized | ErrorKind::NotPermitted => Self::Permission,
            ErrorKind::NotReady | ErrorKind::NotFound => Self::RadioUnavailable,
            ErrorKind::NotSupported => Self::NoComplementaryRole,
            _ => Self::Transport,
        }
    }
}

fn token(address: Address) -> Device {
    let mut id = [0; 16];
    id[..6].copy_from_slice(&address.0);
    Device(id)
}
fn uuid(value: &str) -> Uuid {
    value.parse().expect("constant UUID")
}

fn discovery_filter() -> DiscoveryFilter {
    DiscoveryFilter {
        uuids: [uuid(profile::SERVICE)].into_iter().collect(),
        transport: bluer::DiscoveryTransport::Le,
        ..Default::default()
    }
}

#[test]
fn discovery_only_scans_le_for_the_profile() {
    let filter = discovery_filter();
    assert_eq!(filter.transport, bluer::DiscoveryTransport::Le);
    assert_eq!(filter.uuids, [uuid(profile::SERVICE)].into_iter().collect());
}

impl Backend for Bluez {
    fn run(&self, mode: Mode, port: Port) -> Result<(), BleError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| BleError::Transport)?;
        if matches!(mode, Mode::Connect(_)) {
            return rt.block_on(run(mode, &port));
        }
        rt.block_on(future::or(
            async {
                port.stopped().await;
                Ok(())
            },
            run(mode, &port),
        ))
    }
}

async fn run(mode: Mode, port: &Port) -> Result<(), BleError> {
    // A system bus may be reachable even when bluetoothd cannot start.
    let adapter = tokio::time::timeout(Duration::from_secs(3), async {
        Session::new().await?.default_adapter().await
    })
    .await
    .map_err(|_| BleError::RadioUnavailable)?
    .map_err(|e| match BleError::from(e) {
        BleError::Permission => BleError::Permission,
        _ => BleError::RadioUnavailable,
    })?;
    if !adapter.is_powered().await? {
        return Err(BleError::RadioUnavailable);
    }
    let mut caps = BleCapabilities {
        radio: Support::Available,
        ..Default::default()
    };
    if matches!(adapter.supported_advertising_instances().await, Ok(0)) {
        caps.advertise = Support::Unavailable(BleError::NoComplementaryRole);
    }
    let watch = async {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if !adapter.is_powered().await.unwrap_or(false) {
                return Err(BleError::RadioUnavailable);
            }
        }
    };
    future::or(watch, async {
        match mode {
            Mode::Probe => port.ready(caps),
            Mode::Scan => {
                let service = uuid(profile::SERVICE);
                adapter.set_discovery_filter(discovery_filter()).await?;
                let mut events = adapter.discover_devices_with_changes().await?;
                port.ready(caps)?;
                while let Some(event) = events.next().await {
                    if let AdapterEvent::DeviceAdded(address) = event {
                        let device = adapter.device(address)?;
                        if device
                            .uuids()
                            .await
                            .ok()
                            .flatten()
                            .is_some_and(|ids| ids.contains(&service))
                            && let Ok(Some(rssi)) = device.rssi().await
                        {
                            port.discovered(token(address), rssi);
                        }
                    }
                }
                Err(BleError::Transport)
            }
            Mode::Publish => publish(&adapter, port, caps).await,
            Mode::Connect(id) => {
                let device = adapter.device(Address(id.0[..6].try_into().unwrap()))?;
                let owned = !device.is_connected().await?;
                if owned {
                    let connect = future::or(async { Some(device.connect().await) }, async {
                        port.stopped().await;
                        None
                    })
                    .await;
                    match connect {
                        Some(result) => result?,
                        None => {
                            // BlueZ Disconnect also cancels a pending Connect.
                            request_disconnect(&device).await;
                            return Ok(());
                        }
                    }
                }
                let result = future::or(
                    async {
                        port.stopped().await;
                        Ok(())
                    },
                    client(&device, port, caps),
                )
                .await;
                if owned {
                    request_disconnect(&device).await;
                }
                result
            }
        }
    })
    .await
}

async fn request_disconnect(device: &bluer::Device) {
    // BlueZ can defer the Disconnect reply for two seconds after the
    // authenticated close. Poll Disconnect first, then use an ordered
    // round trip on the same D-Bus connection to flush it before teardown.
    let _ = future::or(device.disconnect(), async {
        device.is_connected().await.map(|_| ())
    })
    .await;
}

async fn characteristic_limits(
    up: &remote::Characteristic,
    down: &remote::Characteristic,
) -> Limits {
    // bluer 0.17 already subtracts five bytes from the MTU property. Keep
    // that conservative margin instead of trying to reconstruct a raw MTU.
    let (write, read) = future::zip(up.mtu(), down.mtu()).await;
    let up = Limits::single_value(write.unwrap_or_default()).up();
    let down = Limits::single_value(read.unwrap_or_default()).down();
    Limits { up, down }
}

async fn client(
    device: &bluer::Device,
    port: &Port,
    mut caps: BleCapabilities,
) -> Result<(), BleError> {
    let mut matched = None;
    for service in device.services().await? {
        if service.uuid().await? == uuid(profile::SERVICE) {
            if matched.is_some() || !service.primary().await? {
                return Err(BleError::UnsupportedProfile);
            }
            matched = Some(service);
        }
    }
    let service = matched.ok_or(BleError::UnsupportedProfile)?;
    let (mut up, mut down) = (None, None);
    for ch in service.characteristics().await? {
        let id = ch.uuid().await?;
        if id == uuid(profile::UP) {
            if up.is_some() || !ch.flags().await?.write {
                return Err(BleError::UnsupportedProfile);
            }
            up = Some(ch);
        } else if id == uuid(profile::DOWN) {
            if down.is_some() || !ch.flags().await?.read {
                return Err(BleError::UnsupportedProfile);
            }
            down = Some(ch);
        }
    }
    let (Some(up), Some(down)) = (up, down) else {
        return Err(BleError::UnsupportedProfile);
    };
    caps.limits = characteristic_limits(&up, &down).await;
    port.ready(caps)?;
    let write = remote::CharacteristicWriteRequest {
        op_type: WriteOp::Request,
        ..Default::default()
    };
    while let Some(command) = port.next().await {
        if caps.limits != Limits::default() {
            port.check_limits(characteristic_limits(&up, &down).await)?;
        }
        let result = match command.operation() {
            Operation::Read => down.read().await,
            Operation::Write(bytes) => up.write_ext(bytes, &write).await.map(|_| vec![]),
        };
        command.complete(result.map_err(Into::into));
    }
    Ok(())
}

async fn publish(
    adapter: &BlueAdapter,
    port: &Port,
    mut caps: BleCapabilities,
) -> Result<(), BleError> {
    let reader = port.clone();
    let writer = port.clone();
    let up = Characteristic {
        uuid: uuid(profile::UP),
        write: Some(CharacteristicWrite {
            write: true,
            method: CharacteristicWriteMethod::Fun(Box::new(move |data, req| {
                let port = writer.clone();
                Box::pin(async move {
                    if req.offset != 0
                        || req.prepare_authorize
                        || req.op_type != WriteOp::Request
                        || req.mtu < 23
                        || data.len() > 244
                    {
                        return Err(ReqError::NotSupported);
                    }
                    port.request_with_limits(
                        token(req.device_address),
                        Operation::Write(data),
                        Limits::from_att_mtu(req.mtu),
                    )
                    .await
                    .map(|_| ())
                    .map_err(|_| ReqError::NotPermitted)
                })
            })),
            ..Default::default()
        }),
        ..Default::default()
    };
    let down = Characteristic {
        uuid: uuid(profile::DOWN),
        read: Some(CharacteristicRead {
            read: true,
            fun: Box::new(move |req| {
                let port = reader.clone();
                Box::pin(async move {
                    if req.offset != 0 || req.mtu < 23 {
                        return Err(ReqError::InvalidOffset);
                    }
                    port.request_with_limits(
                        token(req.device_address),
                        Operation::Read,
                        Limits::from_att_mtu(req.mtu),
                    )
                    .await
                    .map_err(|_| ReqError::NotPermitted)
                })
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let service = uuid(profile::SERVICE);
    let _app = adapter
        .serve_gatt_application(Application {
            services: vec![Service {
                uuid: service,
                primary: true,
                characteristics: vec![up, down],
                ..Default::default()
            }],
            ..Default::default()
        })
        .await?;
    let advertisement = adapter
        .advertise(Advertisement {
            service_uuids: [service].into_iter().collect(),
            ..Default::default()
        })
        .await?;
    caps.peer_isolation = Support::Available;
    caps.limits = Limits::MAXIMUM;
    port.ready(caps)?;
    let id = port.reserved().await.ok_or(BleError::Cancelled)?;
    drop(advertisement);
    let peer = adapter.device(Address(id.0[..6].try_into().unwrap()))?;
    let mut events = peer.events().await?;
    if !peer.is_connected().await? {
        return Err(BleError::Closed);
    }
    while let Some(event) = events.next().await {
        if matches!(
            event,
            bluer::DeviceEvent::PropertyChanged(bluer::DeviceProperty::Connected(false))
        ) {
            break;
        }
    }
    Err(BleError::Closed)
}
