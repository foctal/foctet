//! WinRT objects are created and retired on a dedicated MTA thread.
use super::*;
use ::windows::{
    Devices::{
        Bluetooth::{Advertisement::*, GenericAttributeProfile::*, *},
        Radios::RadioState,
    },
    Foundation::{Deferral, TypedEventHandler},
    Storage::Streams::{DataReader, DataWriter, IBuffer},
    Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
    core::{GUID, HSTRING, Result as WinResult},
};

pub(super) struct WinRt;

impl From<::windows::core::Error> for BleError {
    fn from(e: ::windows::core::Error) -> Self {
        match e.code().0 as u32 {
            0x80070005 => Self::Permission,
            0x80004003 | 0x80070490 => Self::RadioUnavailable,
            _ => Self::Transport,
        }
    }
}
// Drop registrations also when a setup or GATT future is cancelled.
struct Cleanup<F: FnMut()>(F);
impl<F: FnMut()> Drop for Cleanup<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

fn uuid(value: &str) -> GUID {
    GUID::from_u128(u128::from_str_radix(&value.replace('-', ""), 16).expect("constant UUID"))
}
fn buffer(data: &[u8]) -> WinResult<IBuffer> {
    let writer = DataWriter::new()?;
    writer.WriteBytes(data)?;
    writer.DetachBuffer()
}
fn bytes(value: IBuffer) -> WinResult<Vec<u8>> {
    let mut bytes = vec![0; value.Length()?.min(245) as usize];
    DataReader::FromBuffer(&value)?.ReadBytes(&mut bytes)?;
    Ok(bytes)
}

impl Backend for WinRt {
    fn run(&self, mode: Mode, port: Port) -> Result<(), BleError> {
        // SAFETY: this fresh driver thread has no apartment. Balance each successful initialization.
        unsafe {
            RoInitialize(RO_INIT_MULTITHREADED)?;
        }
        let result = future::block_on(future::or(
            async {
                port.stopped().await;
                Ok(())
            },
            run(mode, &port),
        ));
        // SAFETY: the apartment's local objects were dropped with the future.
        unsafe {
            RoUninitialize();
        }
        result
    }
}

async fn run(mode: Mode, port: &Port) -> Result<(), BleError> {
    let adapter =
        BluetoothAdapter::GetDefaultAsync()?
            .await
            .map_err(|e| match BleError::from(e) {
                BleError::Permission => BleError::Permission,
                _ => BleError::RadioUnavailable,
            })?;
    if !adapter.IsLowEnergySupported()?
        || adapter.GetRadioAsync()?.await?.State()? != RadioState::On
    {
        return Err(BleError::RadioUnavailable);
    }
    let role = |ok| {
        if ok {
            Support::Unknown
        } else {
            Support::Unavailable(BleError::NoComplementaryRole)
        }
    };
    let central = role(adapter.IsCentralRoleSupported()?);
    let peripheral = role(adapter.IsPeripheralRoleSupported()?);
    let caps = BleCapabilities {
        radio: Support::Available,
        scan: central,
        gatt_client: central,
        advertise: peripheral,
        gatt_server: peripheral,
        ..Default::default()
    };
    match mode {
        Mode::Probe => port.ready(caps),
        Mode::Scan => {
            central.check()?;
            let watcher = BluetoothLEAdvertisementWatcher::new()?;
            watcher
                .AdvertisementFilter()?
                .Advertisement()?
                .ServiceUuids()?
                .Append(uuid(profile::SERVICE))?;
            let events = port.clone();
            let token = watcher.Received(&TypedEventHandler::<
                BluetoothLEAdvertisementWatcher,
                BluetoothLEAdvertisementReceivedEventArgs,
            >::new(move |_, args| {
                let args = args.ok()?;
                let mut token = [0; 16];
                token[..8].copy_from_slice(&args.BluetoothAddress()?.to_be_bytes());
                token[8..12].copy_from_slice(&args.BluetoothAddressType()?.0.to_be_bytes());
                events.discovered(Device(token), args.RawSignalStrengthInDBm()?);
                Ok(())
            }))?;
            let _scan = Cleanup(|| {
                let _ = watcher.Stop();
                let _ = watcher.RemoveReceived(token);
            });
            watcher.Start()?;
            port.ready(caps)?;
            loop {
                if watcher.Status()? == BluetoothLEAdvertisementWatcherStatus::Aborted {
                    return Err(BleError::RadioUnavailable);
                }
                Delay::new(Duration::from_millis(100)).await;
            }
        }
        Mode::Connect(device) => {
            central.check()?;
            let address = u64::from_be_bytes(device.0[..8].try_into().unwrap());
            let kind =
                BluetoothAddressType(i32::from_be_bytes(device.0[8..12].try_into().unwrap()));
            let dev = BluetoothLEDevice::FromBluetoothAddressWithBluetoothAddressTypeAsync(
                address, kind,
            )?
            .await?;
            let _connection = Cleanup(|| {
                let _ = dev.Close();
            });
            client(&dev, port, caps).await
        }
        Mode::Publish => {
            peripheral.check()?;
            publish(port, caps).await
        }
    }
}

async fn characteristic(
    service: &GattDeviceService,
    id: &str,
) -> Result<GattCharacteristic, BleError> {
    let result = service
        .GetCharacteristicsForUuidWithCacheModeAsync(uuid(id), BluetoothCacheMode::Uncached)?
        .await?;
    if result.Status()? != GattCommunicationStatus::Success
        || result.Characteristics()?.Size()? != 1
    {
        return Err(BleError::UnsupportedProfile);
    }
    Ok(result.Characteristics()?.GetAt(0)?)
}
fn session_limits(session: &GattSession) -> Limits {
    Limits::from_att_mtu(session.MaxPduSize().unwrap_or_default())
}

async fn client(
    dev: &BluetoothLEDevice,
    port: &Port,
    mut caps: BleCapabilities,
) -> Result<(), BleError> {
    let result = dev
        .GetGattServicesForUuidWithCacheModeAsync(
            uuid(profile::SERVICE),
            BluetoothCacheMode::Uncached,
        )?
        .await?;
    if result.Status()? != GattCommunicationStatus::Success || result.Services()?.Size()? != 1 {
        return Err(BleError::UnsupportedProfile);
    }
    let service = result.Services()?.GetAt(0)?;
    let _service = Cleanup(|| {
        let _ = service.Close();
    });
    let up = characteristic(&service, profile::UP).await?;
    let down = characteristic(&service, profile::DOWN).await?;
    if !up
        .CharacteristicProperties()?
        .contains(GattCharacteristicProperties::Write)
        || !down
            .CharacteristicProperties()?
            .contains(GattCharacteristicProperties::Read)
    {
        return Err(BleError::UnsupportedProfile);
    }
    let session = service.Session().ok();
    let current = || session.as_ref().map(session_limits).unwrap_or_default();
    caps.limits = current();
    port.ready(caps)?;
    while let Some(cmd) = port.next().await {
        port.check_limits(current())?;
        let result: Result<_, BleError> = async {
            let value = match cmd.operation() {
                Operation::Read => {
                    let read = down
                        .ReadValueWithCacheModeAsync(BluetoothCacheMode::Uncached)?
                        .await?;
                    if read.Status()? != GattCommunicationStatus::Success {
                        return Err(BleError::Transport);
                    }
                    bytes(read.Value()?)?
                }
                Operation::Write(data) => {
                    let status = up
                        .WriteValueWithOptionAsync(
                            &buffer(data)?,
                            GattWriteOption::WriteWithResponse,
                        )?
                        .await?;
                    if status != GattCommunicationStatus::Success {
                        return Err(BleError::Transport);
                    }
                    vec![]
                }
            };
            Ok(value)
        }
        .await;
        cmd.complete(result);
    }

    Ok(())
}

struct Deferred(Deferral);
impl Drop for Deferred {
    fn drop(&mut self) {
        let _ = self.0.Complete();
    }
}

#[derive(Clone)]
struct Server {
    port: Port,
    owner: Arc<OnceLock<(HSTRING, GattSession)>>,
}
impl Server {
    fn request(&self, session: GattSession, op: Operation) -> Option<Vec<u8>> {
        let id = session.DeviceId().ok()?.Id().ok()?;
        if id.is_empty() || session.SessionStatus().ok()? != GattSessionStatus::Active {
            return None;
        }
        let limits = session_limits(&session);
        if matches!(&op,Operation::Write(data) if profile::Setup::parse(data,false).is_ok()) {
            let _ = self.owner.set((id.clone(), session));
        }
        let (owner, original) = self.owner.get()?;
        if owner != &id || original.SessionStatus().ok()? != GattSessionStatus::Active {
            return None;
        }
        let limits = limits.intersect(session_limits(original));
        future::block_on(self.port.request_with_limits(Device([1; 16]), op, limits)).ok()
    }
}

async fn local(
    service: &GattLocalService,
    id: &str,
    properties: GattCharacteristicProperties,
) -> Result<GattLocalCharacteristic, BleError> {
    let params = GattLocalCharacteristicParameters::new()?;
    params.SetCharacteristicProperties(properties)?;
    let result = service
        .CreateCharacteristicAsync(uuid(id), &params)?
        .await?;
    if result.Error()? != BluetoothError::Success {
        return Err(BleError::NoComplementaryRole);
    }
    Ok(result.Characteristic()?)
}

async fn publish(port: &Port, mut caps: BleCapabilities) -> Result<(), BleError> {
    let result = GattServiceProvider::CreateAsync(uuid(profile::SERVICE))?.await?;
    if result.Error()? != BluetoothError::Success {
        return Err(BleError::NoComplementaryRole);
    }
    let provider = result.ServiceProvider()?;
    let service = provider.Service()?;
    let up = local(&service, profile::UP, GattCharacteristicProperties::Write).await?;
    let down = local(&service, profile::DOWN, GattCharacteristicProperties::Read).await?;
    let reader = Server {
        port: port.clone(),
        owner: Arc::default(),
    };
    let writer = reader.clone();
    let owner = reader.owner.clone();
    let read = down.ReadRequested(&TypedEventHandler::<
        GattLocalCharacteristic,
        GattReadRequestedEventArgs,
    >::new(move |_, args| {
        let args = args.ok()?;
        let _deferral = Deferred(args.GetDeferral()?);
        let req = args.GetRequestAsync()?.join()?;
        if req.Offset()? == 0
            && let Some(data) = reader.request(args.Session()?, Operation::Read)
        {
            req.RespondWithValue(&buffer(&data)?)
        } else {
            req.RespondWithProtocolError(0x02)
        }
    }))?;
    let _read = Cleanup(|| {
        let _ = down.RemoveReadRequested(read);
    });
    let write = up.WriteRequested(&TypedEventHandler::<
        GattLocalCharacteristic,
        GattWriteRequestedEventArgs,
    >::new(move |_, args| {
        let args = args.ok()?;
        let _deferral = Deferred(args.GetDeferral()?);
        let req = args.GetRequestAsync()?.join()?;
        if req.Option()? == GattWriteOption::WriteWithResponse
            && req.Offset()? == 0
            && req.Value()?.Length()? <= 244
            && writer
                .request(args.Session()?, Operation::Write(bytes(req.Value()?)?))
                .is_some()
        {
            req.Respond()
        } else {
            req.RespondWithProtocolError(0x03)
        }
    }))?;
    let _write = Cleanup(|| {
        let _ = up.RemoveWriteRequested(write);
    });
    let params = GattServiceProviderAdvertisingParameters::new()?;
    params.SetIsConnectable(true)?;
    params.SetIsDiscoverable(true)?;
    let (events, statuses) = bounded(16);
    let reporter = port.clone();
    let token = provider.AdvertisementStatusChanged(&TypedEventHandler::<
        GattServiceProvider,
        GattServiceProviderAdvertisementStatusChangedEventArgs,
    >::new(move |_, args| {
        let args = args.ok()?;
        if events.try_send((args.Status()?, args.Error()?)).is_err() {
            reporter.fail(BleError::Transport);
        }
        Ok(())
    }))?;
    let registration = Cleanup(|| {
        let _ = provider.RemoveAdvertisementStatusChanged(token);
    });
    provider.StartAdvertisingWithParameters(&params)?;
    let _advertising = Cleanup(|| {
        let _ = provider.StopAdvertising();
    });
    let mut started = false;
    while let Some(event) = future::or(
        async {
            port.reserved().await;
            None
        },
        async { Some(statuses.recv().await) },
    )
    .await
    {
        let (status, error) = event.map_err(|_| BleError::Closed)?;
        if advertising_ready(started, status, error)? {
            caps.peer_isolation = Support::Available;
            caps.limits = Limits::MAXIMUM;
            port.ready(caps)?;
            started = true;
        }
    }
    drop(registration);
    // StopAdvertising also withdraws the dynamic service on Windows.
    // Keep it published until teardown. Server checks the owner on every request.
    let (_, session) = owner.get().ok_or(BleError::PeerIsolation)?;
    while session.SessionStatus()? == GattSessionStatus::Active {
        port.check_limits(session_limits(session))?;
        Delay::new(Duration::from_millis(250)).await;
    }
    Err(BleError::Closed)
}

fn advertising_ready(
    started: bool,
    status: GattServiceProviderAdvertisementStatus,
    error: BluetoothError,
) -> Result<bool, BleError> {
    use GattServiceProviderAdvertisementStatus as Status;
    if error != BluetoothError::Success {
        return Err(BleError::NoComplementaryRole);
    }
    match status {
        Status::Started => Ok(!started),
        // WinRT can cycle through Aborted with Success between Started
        // notifications. Setup and discovery both have bounded deadlines.
        Status::Aborted => Ok(false),
        Status::Created if !started => Ok(false),
        _ => Err(BleError::NoComplementaryRole),
    }
}

#[test]
fn transient_abort_during_publication_does_not_signal_readiness_twice() {
    use GattServiceProviderAdvertisementStatus as Status;
    let ok = BluetoothError::Success;
    assert_eq!(advertising_ready(false, Status::Aborted, ok), Ok(false));
    assert_eq!(advertising_ready(false, Status::Started, ok), Ok(true));
    assert_eq!(advertising_ready(true, Status::Started, ok), Ok(false));
    assert_eq!(advertising_ready(true, Status::Aborted, ok), Ok(false));
    assert!(advertising_ready(true, Status::Stopped, ok).is_err());
    assert!(advertising_ready(false, Status::Aborted, BluetoothError::RadioNotAvailable).is_err());
    assert!(advertising_ready(false, Status::StartedWithoutAllAdvertisementData, ok).is_err());
}
