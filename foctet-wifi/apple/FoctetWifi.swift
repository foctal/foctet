import Foundation
import Network
#if os(iOS)
import NetworkExtension
#else
import CoreWLAN
#endif

private let queue = DispatchQueue(label: "org.foctet.wifi")
private var active: LinkJob?
private let service = "_foctet-wifi._tcp"

@_cdecl("foctet_wifi_apple_start")
public func installFoctetWifi() {
    foctet_wifi_install { key, kind, op, bytes, size in
        let data = bytes.map { Data(bytes: $0, count: Int(size)) } ?? Data()
        queue.async {
            if kind == 0 {
                #if targetEnvironment(simulator)
                foctet_wifi_event(key, 1, 0, nil, 0)
                #else
                foctet_wifi_event(key, 1, 16 | 32 | 64, nil, 0)
                #endif
            } else if kind == 1 || kind == 2 {
                guard active == nil else { foctet_wifi_event(key, -5, 0, nil, 0); return }
                let job = LinkJob(key)
                active = job
                job.begin(data, host: kind == 1)
            } else if let job = active, job.key == key {
                switch kind {
                case 4: job.read(op)
                case 5: job.write(op, data)
                case 6: job.stop(); foctet_wifi_event(key, 7, 0, nil, 0)
                default: job.event(-1)
                }
            }
        }
    }
}

// Compare the complete on-link prefix on the selected Wi-Fi interface.
// Byte offsets use the platform sockaddr_in and sockaddr_in6 layouts.
private struct Route: Hashable {
    let name: String
    let address: Data
}
private func localRoutes(_ target: Data) -> Set<Route>? {
    var result = Set<Route>()
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0 else { return nil }
    defer { freeifaddrs(list) }
    var cursor = list
    while let node = cursor?.pointee {
        cursor = node.ifa_next
        guard let address = node.ifa_addr, let mask = node.ifa_netmask else { continue }
        let v4 = target.count == 4
        guard Int32(address.pointee.sa_family) == (v4 ? AF_INET : AF_INET6) else { continue }
        let offset = v4 ? 4 : 8
        guard Int(address.pointee.sa_len) >= offset + target.count,
              Int(mask.pointee.sa_len) > offset else { continue }
        let ip = Data(bytes: UnsafeRawPointer(address).advanced(by: offset), count: target.count)
        // Darwin may trim trailing zero octets from a sockaddr netmask.
        let length = min(target.count, Int(mask.pointee.sa_len) - offset)
        var bits = Data(bytes: UnsafeRawPointer(mask).advanced(by: offset), count: length)
        bits.append(Data(count: target.count - length))
        guard ip != target, bits.contains(where: { $0 != 0 }) else { continue }
        if target.indices.allSatisfy({ (target[$0] & bits[$0]) == (ip[$0] & bits[$0]) }) {
            result.insert(Route(name: String(cString: node.ifa_name), address: ip))
        }
    }
    return result
}
private func onLink(_ target: Data, _ interface: NWInterface?) -> Bool {
    localRoutes(target)?.contains { interface == nil || $0.name == interface?.name } == true
}

private final class LinkJob {
    let key: UInt64
    var listener: NWListener?
    var browser: NWBrowser?
    var connection: NWConnection?
    var monitor: NWPathMonitor?
    var selected: NWInterface?
    var target = Data()
    var peer = false
    var ready = false
    var previous = Set<Route>()
    var selectedRoute: Route?
    var redacted = false
    var associated = false
    var live: Bool { active === self }
    init(_ key: UInt64) { self.key = key }

    func event(_ code: Int32, _ op: UInt64 = 0, _ data: Data = Data()) {
        guard live else { return }
        data.withUnsafeBytes { buffer in
            foctet_wifi_event(key, code, op, buffer.bindMemory(to: UInt8.self).baseAddress, Int32(data.count))
        }
    }
    func stop() {
        active = nil
        listener?.cancel()
        browser?.cancel()
        monitor?.cancel()
        connection?.cancel()
        // joinOnce is OS-managed. Never remove a previously saved configuration.
    }
    func parameters() -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let p = NWParameters(tls: nil, tcp: tcp)
        p.includePeerToPeer = peer
        p.prohibitedInterfaceTypes = [.cellular, .wiredEthernet, .loopback]
        if !peer { p.requiredInterfaceType = .wifi; p.requiredInterface = selected }
        return p
    }
    func begin(_ bytes: Data, host: Bool) {
        #if targetEnvironment(simulator)
        event(-2)
        #else
        // Rust validates the entire bounded link record before dispatch.
        var data = bytes
        peer = data.removeFirst() == 5
        data.removeFirst()
        if host {
            guard peer else { event(-2); return }
            data.removeFirst()
            publish(String(decoding: data, as: UTF8.self))
            return
        }
        func text() -> String {
            let n = Int(data.removeFirst())
            defer { data.removeFirst(n) }
            return String(decoding: data.prefix(n), as: UTF8.self)
        }
        data.removeFirst()
        let ssid = text(), pass = text()
        let tag = data.removeFirst()
        if peer { event(6); browse(text()); return }
        target = Data(Array(data.prefix(tag == 1 ? 4 : 16)))
        let port = UInt16(data[data.endIndex - 2]) << 8 | UInt16(data[data.endIndex - 1])
        associate(ssid, pass, port)
        #endif
    }
    func associate(_ ssid: String, _ password: String, _ port: UInt16) {
        #if os(iOS)
        let configuration = NEHotspotConfiguration(ssid: ssid, passphrase: password, isWEP: false)
        configuration.joinOnce = true
        guard let snapshot = localRoutes(target) else { event(-11); return }
        previous = snapshot
        NEHotspotConfigurationManager.shared.apply(configuration) { [weak self] error in
            queue.async { [weak self] in
                guard let self, self.live else { return }
                if let e = error as NSError?, e.code != NEHotspotConfigurationError.alreadyAssociated.rawValue {
                    self.event(e.code == NEHotspotConfigurationError.userDenied.rawValue ? -6 : -9)
                    return
                }
                // When the OS redacts current-network metadata, accept only
                // a newly acquired, unambiguous Wi-Fi route after successful
                // configuration. Compare the new address on the selected
                // interface even when other networks have overlapping subnets.
                self.associated = error == nil
                self.event(6)
                self.waitForAddress(ssid, port)
            }
        }
        #else
        guard let iface = CWWiFiClient.shared().interface(), iface.powerOn() else { event(-4); return }
        DispatchQueue.global().async { [weak self] in
            do {
                let matches = try iface.scanForNetworks(withSSID: Data(ssid.utf8))
                    .filter { $0.ssidData == Data(ssid.utf8) && $0.supportsSecurity(.wpa2Personal) }
                guard matches.count == 1, let network = matches.first else {
                    queue.async { [weak self] in self?.event(-11) }
                    return
                }
                guard queue.sync(execute: { self?.live == true }) else { return }
                try iface.associate(to: network, password: password)
                queue.async { [weak self] in
                    guard let self, self.live else { return }
                    self.event(6)
                    self.waitForAddress(ssid, port)
                }
            } catch { queue.async { [weak self] in self?.event(-9) } }
        }
        #endif
    }
    func waitForAddress(_ ssid: String, _ port: UInt16) {
        let watch = NWPathMonitor(requiredInterfaceType: .wifi)
        monitor = watch
        watch.pathUpdateHandler = { [weak self] _ in
            guard let self, self.live else { return }
            if let iface = self.selected, !onLink(self.target, iface) { self.event(-12) }
        }
        watch.start(queue: queue)
        checkStation(ssid, port)
    }
    func checkStation(_ ssid: String, _ port: UInt16) {
        guard live else { return }
        #if os(iOS)
        NEHotspotNetwork.fetchCurrent { [weak self] network in
            queue.async { [weak self] in
                guard let self, self.live else { return }
                let matches = network?.ssid.data(using: .utf8) == Data(ssid.utf8)
                let confirmed = matches && network?.securityType == .personal
                self.redacted = network == nil
                self.station(confirmed, ssid, port)
            }
        }
        #else
        let iface = CWWiFiClient.shared().interface()
        station(iface?.ssidData() == Data(ssid.utf8), ssid, port)
        #endif
    }
    func station(_ matches: Bool, _ ssid: String, _ port: UInt16) {
        guard live else { return }
        // Network.framework can list one interface more than once. Distinct
        // interface indices sharing the prefix remain ambiguous.
        let available = monitor?.currentPath.availableInterfaces ?? []
        var seen = Set<Int>()
        let routes = available.filter {
            $0.type == .wifi && onLink(target, $0) && seen.insert($0.index).inserted
        }
        let scoped = localRoutes(target)?.filter { $0.name == routes.first?.name } ?? []
        let acquired = associated && redacted && scoped.count == 1 && Set(scoped).isDisjoint(with: previous)
        if let iface = selected {
            guard (matches || acquired), routes.count == 1, routes.first?.index == iface.index,
                  let selectedRoute, scoped.contains(selectedRoute) else { event(-12); return }
        } else if (matches || acquired) && routes.count == 1, let iface = routes.first,
                  let number = Network.NWEndpoint.Port(rawValue: port), let local = scoped.first {
            selectedRoute = local
            selected = iface
            let host: Network.NWEndpoint.Host
            if let ip = IPv4Address(target, iface) { host = .ipv4(ip) }
            else if let ip = IPv6Address(target, iface) { host = .ipv6(ip) }
            else { event(-11); return }
            event(3)
            use(NWConnection(host: host, port: number, using: parameters()))
        }
        queue.asyncAfter(deadline: .now() + .milliseconds(selected == nil ? 300 : 1000)) { [weak self] in
            self?.checkStation(ssid, port)
        }
    }
    func publish(_ name: String) {
        do {
            let server = try NWListener(using: parameters())
            listener = server
            server.newConnectionLimit = 1
            server.service = .init(name: name, type: service)
            server.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready: self?.event(2, 0, Data([3, 0, 0, 3, 32]) + name.utf8)
                case .failed: self?.event(-8)
                default: break
                }
            }
            server.newConnectionHandler = { [weak self] c in
                guard let self, self.live, self.connection == nil else { c.cancel(); return }
                self.use(c)
            }
            server.start(queue: queue)
        } catch { event(-8) }
    }
    func browse(_ name: String) {
        let b = NWBrowser(for: .bonjour(type: service, domain: nil), using: parameters())
        browser = b
        b.stateUpdateHandler = { [weak self] state in
            if case .failed = state { self?.event(-9) }
        }
        b.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self, self.live, self.connection == nil else { return }
            for result in results {
                if case .service(let instance, _, _, _) = result.endpoint, instance == name {
                    self.browser?.cancel()
                    self.event(3)
                    self.use(NWConnection(to: result.endpoint, using: self.parameters()))
                    return
                }
            }
        }
        b.start(queue: queue)
    }
    func allowed(_ path: Network.NWPath) -> Bool {
        guard path.status == .satisfied, !path.usesInterfaceType(.cellular),
              !path.usesInterfaceType(.wiredEthernet), !path.usesInterfaceType(.loopback) else { return false }
        if peer { return path.usesInterfaceType(.wifi) || path.usesInterfaceType(.other) }
        guard let iface = selected else { return false }
        return path.usesInterfaceType(.wifi) && path.availableInterfaces.contains(where: { $0.index == iface.index }) && onLink(target, iface)
    }
    func use(_ c: NWConnection) {
        connection = c
        c.pathUpdateHandler = { [weak self] path in
            if let self, self.ready && !self.allowed(path) { self.event(-12) }
        }
        c.stateUpdateHandler = { [weak self, weak c] state in
            guard let self, self.live else { return }
            switch state {
            case .ready:
                guard let path = c?.currentPath, self.allowed(path) else { self.event(-11); return }
                self.ready = true
                var evidence: UInt64 = self.redacted ? 1 : 0
                if self.peer, case .hostPort(let remote, _) = path.remoteEndpoint {
                    switch remote {
                    case .ipv4(let address) where address.isLinkLocal: evidence = 2
                    case .ipv6(let address) where address.isLinkLocal: evidence = 2
                    default: break
                    }
                }
                self.event(4, evidence)
            case .waiting where c?.currentPath?.unsatisfiedReason == .localNetworkDenied:
                // The first local-network prompt can produce a transient
                // denial. Allow the connection to recover within its TCP budget.
                queue.asyncAfter(deadline: .now() + 8) { [weak self, weak c] in
                    guard let self, self.live, !self.ready, let c,
                          c.currentPath?.unsatisfiedReason == .localNetworkDenied else { return }
                    self.event(-3)
                }
            case .failed, .cancelled: self.event(-12)
            default: break
            }
        }
        c.start(queue: queue)
    }
    func read(_ op: UInt64) {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, _, error in
            self?.event(error == nil ? 5 : -12, op, data ?? Data())
        }
    }
    func write(_ op: UInt64, _ bytes: Data) {
        connection?.send(content: bytes, completion: .contentProcessed { [weak self] error in
            self?.event(error == nil ? 5 : -12, op)
        })
    }
}
