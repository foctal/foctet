#if os(iOS) && !targetEnvironment(macCatalyst) && canImport(WiFiAware)
import Foundation
import WiFiAware
import Network
import DeviceDiscoveryUI
import UIKit

@available(iOS 26, *)
@MainActor
public final class FoctetNan {
    public static let shared = FoctetNan()
    public var selected: WAPairedDevice?
    private var active: Trial?
    #if DEBUG
    fileprivate(set) var diagnostic = ""
    #endif
    public var supported: Bool { WACapabilities.supportedFeatures.contains(.wifiAware) }

    public func install() {
        foctet_nan_install { key, kind, op, bytes, count in
            let data = bytes.map { Data(bytes: $0, count: Int(count)) } ?? Data()
            DispatchQueue.main.async { FoctetNan.shared.command(key, kind, op, data) }
        }
    }

    public func pairingController(service: String, subscriber: Bool) -> UIViewController? {
        guard supported else { return nil }
        if subscriber, let sub = WASubscribableService.allServices[service] {
            let browser = WASubscriberBrowser.wifiAware(.connecting(to: .userSpecifiedDevices, from: sub))
            // The descriptor alone omits the provider's Wi-Fi Aware parameters.
            return DDDevicePickerViewController(browseDescriptor: browser.makeDescriptor(),
                                                parameters: browser.configureParameters(nil),
                                                access: .permanent)
        }
        guard !subscriber, let pub = WAPublishableService.allServices[service] else { return nil }
        let provider = WAPublisherListener.wifiAware(.connecting(to: pub, from: .userSpecifiedDevices))
        guard DDDevicePairingViewController.isSupported(provider) else { return nil }
        return DDDevicePairingViewController(listenerProvider: provider, access: .permanent)
    }

    private func command(_ key: UInt64, _ kind: Int32, _ op: UInt64, _ data: Data) {
        if kind == 0 {
            guard supported else { foctet_nan_event(key, -2, 0, nil, 0); return }
            let publish = !WAPublishableService.allServices.isEmpty
            let subscribe = !WASubscribableService.allServices.isEmpty
            guard publish || subscribe else { foctet_nan_event(key, -10, 0, nil, 0); return }
            let roles: UInt64 = (publish ? 1 : 0) | (subscribe ? 2 : 0)
            foctet_nan_event(key, 1, roles | 4 | 16, nil, 0)
            return
        }
        if kind == 1 || kind == 2 {
            guard active == nil else { foctet_nan_event(key, -5, 0, nil, 0); return }
            guard supported else { foctet_nan_event(key, -2, 0, nil, 0); return }
            let service = String(decoding: data, as: UTF8.self)
            let declared = kind == 1 ? WAPublishableService.allServices[service] != nil
                                     : WASubscribableService.allServices[service] != nil
            guard declared else { foctet_nan_event(key, -10, 0, nil, 0); return }
            guard let selected else { foctet_nan_event(key, -6, 0, nil, 0); return }
            let trial = Trial(key, selected)
            #if DEBUG
            diagnostic = ""
            #endif
            active = trial
            trial.start(service, kind == 2)
            return
        }
        guard let trial = active, trial.key == key else { return }
        if kind == 6 { active = nil; trial.stop() }
        else { trial.submit(kind, op, data) }
    }
}

@available(iOS 26, *)
@MainActor
private final class Trial {
    let key: UInt64
    let device: WAPairedDevice
    var endpoint: WAEndpoint?
    var connection: NetworkConnection<TCP>?
    var discovery, observer, transfer: Task<Void, Never>?
    var initial: Task<TCP.Message<Data>, Error>?
    var reachedEOF = false
    var ready = false
    var stopped = false
    func trace(_ stage: String) {
        #if DEBUG
        guard !stopped, FoctetNan.shared.diagnostic.utf8.count < 1024 else { return }
        FoctetNan.shared.diagnostic += "Apple " + stage + "\n"
        #endif
    }
    init(_ key: UInt64, _ device: WAPairedDevice) {
        self.key = key
        self.device = device
    }
    func stop() {
        guard !stopped else { return }
        trace("stopping session")
        stopped = true
        // A suspended receive can retain the channel after task cancellation.
        // Finish the verified TCP stream without sending any application bytes.
        if ready, let connection, connection.state == .ready {
            connection.sendIdempotent(Data(), endOfStream: true)
        }
        discovery?.cancel()
        observer?.cancel()
        validation?.cancel()
        transfer?.cancel()
        initial?.cancel()
        discovery = nil
        observer = nil
        validation = nil
        transfer = nil
        initial = nil
        connection = nil
        endpoint = nil
    }
    func event(_ code: Int32, _ op: UInt64 = 0, _ data: Data = Data()) {
        guard !stopped else { return }
        data.withUnsafeBytes {
            foctet_nan_event(key, code, op, $0.bindMemory(to: UInt8.self).baseAddress, Int32($0.count))
        }
        if code < 0 { stop() }
    }
    func fail(_ error: Error) {
        let reason = (error as? WAError) ?? (error as? NWError)?.wifiAware
        if case .posix(let code) = error as? NWError { trace("POSIX \(code.rawValue)") }
        switch reason {
        case .entitlementMissing: event(-9)
        case .serviceNotDeclared: event(-10)
        case .serviceAlreadyPublishing, .serviceAlreadySubscribing, .noRadioResources: event(-5)
        case .noPairedDevices, .deviceInvalid, .deviceNoLongerAvailable: event(-11)
        case .wifiAwareUnsupported: event(-2)
        default: event(ready ? -12 : -13)
        }
    }
    func start(_ service: String, _ subscriber: Bool) {
        observer = Task {
            do {
                for try await devices in WAPairedDevice.allDevices {
                    guard devices[device.id] != nil else { event(-11); return }
                }
            } catch { fail(error) }
        }
        discovery = Task { [self] in
            do {
                if subscriber {
                    guard let sub = WASubscribableService.allServices[service] else { event(-10); return }
                    let browser = NetworkBrowser(for: .wifiAware(.connecting(to: .selected([device]), from: sub)))
                    browser.onStateUpdate { [weak self] _, state in
                        switch state {
                        case .ready: self?.trace("browser ready"); self?.event(8)
                        case .failed(let error): self?.fail(error)
                        case .cancelled: self?.event(-12)
                        default: break
                        }
                    }
                    try await browser.run { results in
                        guard !self.stopped, self.connection == nil else { return }
                        let match = results.first { $0.device.id == self.device.id }
                        if self.endpoint != nil && match == nil { self.event(-11); return }
                        if self.endpoint == nil, let match {
                            self.endpoint = match
                            self.event(2, 1)
                        }
                    }
                } else {
                    guard let pub = WAPublishableService.allServices[service] else { event(-10); return }
                    let listener = try NetworkListener(
                        for: .wifiAware(.connecting(to: pub, from: .selected([device]))),
                        using: .parameters { TCP() }.wifiAware { $0.performanceMode = .bulk }
                    )
                    listener.onStateUpdate { [weak self] _, state in
                        switch state {
                        case .ready: self?.trace("listener ready"); self?.event(8)
                        case .failed(let error): self?.fail(error)
                        case .cancelled: self?.event(-12)
                        default: break
                        }
                    }
                    try await listener.run { incoming in
                        guard self.connection == nil, !self.stopped else { return }
                        self.event(2, 1)
                        self.open(incoming)
                    }
                }
            } catch { fail(error) }
        }
    }
    var validation: Task<Void, Never>?
    func validate(_ path: NWPath) {
        validation?.cancel()
        validation = Task {
            // An update can race publication of the new path's Aware metadata.
            // Pause transfers and re-read only this connection's current path.
            for attempt in 0...5 {
                guard !Task.isCancelled, !stopped else { return }
                guard let current = connection?.currentPath, current.status == .satisfied,
                      path.status == .satisfied else { break }
                let metadata = try? await current.wifiAware
                guard !Task.isCancelled, !stopped else { return }
                if let metadata {
                    guard metadata.endpoint.device.id == device.id else { break }
                    if attempt > 0 { trace("Aware metadata refreshed") }
                    if !ready {
                        trace("selected Aware path verified")
                        ready = true
                        event(3)
                        event(4)
                    }
                    validation = nil
                    return
                }
                if attempt < 5 { try? await Task.sleep(for: .milliseconds(50)) }
            }
            trace("selected Aware path unavailable")
            event(ready ? -12 : -13)
        }
    }
    func validated() async -> Bool {
        while let pending = validation, !stopped, !Task.isCancelled { await pending.value }
        return ready && !stopped && !Task.isCancelled
    }
    func open(_ link: NetworkConnection<TCP>) {
        trace("opening TCP")
        connection = link
        _ = link.onPathUpdate { [weak self] _, path in
            if let self, !self.stopped, self.ready || self.validation != nil { self.validate(path) }
        }.onStateUpdate { [weak self] c, state in
            guard let self, !self.stopped else { return }
            switch state {
            case .preparing: self.trace("TCP preparing")
            case .ready:
                guard let path = c.currentPath else { self.event(-13); return }
                self.validate(path)
            case .failed(let error): self.trace("connection failed"); self.fail(error)
            case .cancelled: self.trace("connection cancelled"); self.event(-12)
            case .waiting(let error):
                self.trace("connection waiting")
                if self.ready { self.fail(error) }
            default: break
            }
        }
        // A stream connection starts on first I/O. Keep exactly one receive credit.
        initial = Task { [weak self] in
            do { return try await link.receive(atLeast: 1, atMost: 65536) }
            catch {
                guard let self, !self.stopped else { throw error }
                self.trace("initial receive failed")
                self.fail(error)
                throw error
            }
        }
    }
    func submit(_ kind: Int32, _ op: UInt64, _ bytes: Data) {
        guard !stopped else { return }
        if kind == 3 {
            if let endpoint, connection == nil {
                open(NetworkConnection(
                    to: endpoint,
                    using: .parameters { TCP() }.wifiAware { $0.performanceMode = .bulk }
                ))
            }
            else if connection == nil { event(-11) }
            return
        }
        guard let link = connection, ready else { event(-12); return }
        transfer = Task {
            do {
                guard await validated() else { return }
                if kind == 4 {
                    if reachedEOF { event(5, op); return }
                    let message: TCP.Message<Data>
                    if let initial {
                        message = try await initial.value
                        self.initial = nil
                    } else {
                        message = try await link.receive(atLeast: 1, atMost: 65536)
                    }
                    guard await validated() else { return }
                    // A final receive can contain bytes as well as the FIN.
                    // Deliver its content exactly once, then report EOF.
                    reachedEOF = message.metadata.endOfStream
                    event(5, op, message.content)
                } else {
                    try await link.send(bytes)
                    guard await validated() else { return }
                    event(5, op)
                }
            } catch {
                trace(kind == 4 ? "receive failed" : "send failed")
                fail(error)
            }
        }
    }
}
#endif
