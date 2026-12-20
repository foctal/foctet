import SwiftUI
import WiFiAware
import DeviceDiscoveryUI

private func readText(_ text: UnsafeMutablePointer<CChar>) -> String {
    defer { check_free(text) }
    return String(cString: text)
}

@main
struct NANCheck: App {
    var body: some Scene {
        #if NAN_DIAGNOSTICS_ONLY
        WindowGroup { DiagnosticsView() }
        #else
        WindowGroup { TrialView() }
        #endif
    }
}

#if !NAN_DIAGNOSTICS_ONLY
private struct PresentationAnchor: UIViewControllerRepresentable {
    let controller: UIViewController
    func makeUIViewController(context: Context) -> UIViewController { controller }
    func updateUIViewController(_ controller: UIViewController, context: Context) {}
}

private struct TrialView: View {
    @Environment(\.scenePhase) private var phase
    @State private var pin = ""
    @State private var peer = ""
    @State private var result = ""
    @State private var subscriber = true
    @State private var extended = false
    @State private var running = false
    @State private var devices: [WAPairedDevice] = []
    @State private var selected: WAPairedDevice.ID?
    @State private var anchor = UIViewController()
    @State private var pairing: UIViewController?
    @State private var pickerTask: Task<Void, Never>?
    @State private var consentStart: ContinuousClock.Instant?
    @State private var note = ""
    @State private var consent = ""
    @State private var setupDeadline: ContinuousClock.Instant?
    private let host = FoctetNan.shared
    @FocusState private var editing: Bool

    private func presentPairing() {
        editing = false
        guard pairing == nil, !running,
              let root = anchor.viewIfLoaded?.window?.rootViewController,
              root.presentedViewController == nil else {
            consent = "Close the current presentation and try again."
            return
        }
        guard let controller = host.pairingController(service: "_foctet-nan._tcp", subscriber: subscriber) else {
            consent = "System pairing unavailable. Check the service and signed roles."
            return
        }
        pairing = controller
        consentStart = .now
        consent = "Opening system pairing…"
        root.present(controller, animated: true) {
            guard pairing === controller else { return }
            consent = "System pairing presented."
            if let picker = controller as? DDDevicePickerViewController {
                pickerTask = Task {
                    do {
                        _ = try await picker.endpoint
                        guard !Task.isCancelled else { return }
                        note = "Select the authorized device and verify its Foctet pin."
                    } catch {
                        guard !Task.isCancelled else { return }
                        note = "Pairing declined or unavailable."
                    }
                    if pairing === picker { endPairing() }
                }
            }
        }
    }

    private func endPairing() {
        guard let controller = pairing, let start = consentStart else { return }
        pairing = nil
        pickerTask?.cancel()
        pickerTask = nil
        consentStart = nil
        if controller.presentingViewController != nil { controller.dismiss(animated: true) }
        consent = "System pairing closed after \(start.duration(to: .now)). Check the authorized devices list."
    }

    private func reset() {
        let next = readText(check_pin())
        if !next.isEmpty {
            pin = next
            peer = ""
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Wi-Fi Aware") {
                    Text(host.supported ? "Wi-Fi Aware supported" : "Unavailable on this device")
                    Picker("Role", selection: $subscriber) {
                        Text("Subscriber").tag(true)
                        Text("Publisher").tag(false)
                    }.pickerStyle(.segmented)
                    Button(subscriber ? "Find a publisher" : "Pair a subscriber", action: presentPairing)
                        .buttonStyle(.borderedProminent)
                    if !consent.isEmpty { Text(consent) }
                    Picker("Paired device", selection: $selected) {
                        Text("Select a device").tag(nil as WAPairedDevice.ID?)
                        ForEach(Array(devices.enumerated()), id: \.element.id) { index, device in
                            Text(device.pairingInfo?.pairingName ?? "Device \(index + 1)").tag(Optional(device.id))
                        }
                    }
                    if !note.isEmpty { Text(note) }
                }.disabled(running || !host.supported)
                Section("This device's public pin") {
                    if !pin.isEmpty { Text(pin).font(.body.monospaced()).textSelection(.enabled) }
                    Button("New pin", action: reset).disabled(running)
                }
                Section("Verified peer pin") {
                    TextField("64 hexadecimal digits", text: $peer, axis: .vertical)
                        .focused($editing)
                        .font(.body.monospaced())
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    if subscriber { Toggle("Include 512 MiB soak", isOn: $extended) }
                    Button("Start") {
                        editing = false
                        guard !peer.utf8.contains(0) else {
                            peer = ""
                            return
                        }
                        host.selected = devices.first { $0.id == selected }
                        check_start(peer, subscriber, extended)
                    }.disabled(selected == nil || pin.isEmpty)
                }.disabled(running)
                Section {
                    Button("Cancel", role: .destructive) { pin = ""; check_cancel() }
                }
                Section("Trial") {
                    Text(result.isEmpty ? "No active trial" : result).font(.callout.monospaced()).textSelection(.enabled)
                }
            }
            .navigationTitle("Foctet NAN")
            .navigationBarTitleDisplayMode(.inline)
            .scrollDismissesKeyboard(.interactively)
        }
        .background(PresentationAnchor(controller: anchor).frame(width: 0, height: 0))
        .task {
            guard host.supported else { return }
            do {
                for try await list in WAPairedDevice.allDevices {
                    devices = list.values.sorted { $0.id < $1.id }
                    if let selected, list[selected] == nil { self.selected = nil }
                    note = devices.isEmpty ? "No authorized devices" : "Select a peer and verify its Foctet pin."
                }
            } catch { note = "Cannot read authorized devices. Check the signed entitlement." }
        }
        .onChange(of: phase) { _, value in
            if value != .active && (running || value == .background) {
                UIApplication.shared.isIdleTimerDisabled = false
                setupDeadline = nil
                endPairing()
                pin = ""
                peer = ""
                check_cancel()
            }
        }
        .task {
            host.install()
            #if DEBUG
            if ProcessInfo.processInfo.arguments.contains("--check-apple-host") {
                running = true
                setupDeadline = ContinuousClock.now.advanced(by: .seconds(180))
                await checkHost()
            } else if let run = ProcessInfo.processInfo.environment["FOCTET_USB_RUN"],
                      let id = UUID(uuidString: run) {
                await checkPair(id)
            }
            #endif
            while !Task.isCancelled {
                let active = check_running()
                if running && !active { pin = "" }
                running = active
                if let pairing, let start = consentStart {
                    let elapsed = start.duration(to: .now)
                    if elapsed >= .seconds(120) || (elapsed >= .seconds(1) && pairing.presentingViewController == nil) {
                        endPairing()
                    }
                }
                let preparing = setupDeadline.map { ContinuousClock.now < $0 } ?? false
                UIApplication.shared.isIdleTimerDisabled = (running || pairing != nil || preparing)
                    && UIApplication.shared.applicationState == .active
                result = readText(check_status())
                try? await Task.sleep(for: .milliseconds(250))
            }
        }
    }

    #if DEBUG
    // An explicitly launched development trial with exactly one authorized device.
    // Only one-time public pins and redacted status cross the trusted USB link.
    @MainActor
    private func checkPair(_ id: UUID) async {
        let arguments = ProcessInfo.processInfo.arguments
        let client = arguments.contains("--usb-subscriber")
        guard client != arguments.contains("--usb-publisher") else { return }
        let folder = FileManager.default.temporaryDirectory
        let local = folder.appending(path: id.uuidString + ".local")
        let remote = folder.appending(path: id.uuidString + ".remote")
        let status = folder.appending(path: id.uuidString + ".status")
        func save(_ message: String) {
            result = message
            try? message.write(to: status, atomically: true, encoding: .utf8)
        }
        subscriber = client
        running = true
        UIApplication.shared.isIdleTimerDisabled = true
        defer {
            UIApplication.shared.isIdleTimerDisabled = false
            try? FileManager.default.removeItem(at: local)
            try? FileManager.default.removeItem(at: remote)
            check_cancel()
            host.selected = nil
            running = false
        }
        save("Checking authorized peer")
        guard host.supported,
              let peers = try? await WAPairedDevice.allDevices.current(),
              peers.count == 1, let device = peers.values.first else {
            save("Requires exactly one authorized device")
            return
        }
        let key = readText(check_pin())
        guard key.utf8.count == 64 else { save("Identity unavailable"); return }
        do {
            try key.write(to: local, atomically: true, encoding: .utf8)
            save("Waiting for USB pin")
            let deadline = ContinuousClock.now.advanced(by: .seconds(60))
            // Read live application state. A SwiftUI task can start while the
            // scene is inactive and retain that initial environment value.
            while UIApplication.shared.applicationState != .active ||
                    (try? remote.resourceValues(forKeys: [.fileSizeKey]).fileSize) != 64 {
                guard ContinuousClock.now < deadline, UIApplication.shared.applicationState != .background else {
                    save("USB exchange stopped")
                    return
                }
                try await Task.sleep(for: .milliseconds(100))
            }
            let input = try String(contentsOf: remote, encoding: .utf8)
            guard input.utf8.count == 64, input.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                  input.lowercased() != key else {
                save("Invalid USB pin")
                return
            }
            // Keep the input until the USB copy operation has acknowledged
            // delivery. The deferred cleanup removes both pins on every exit.
            host.selected = device
            check_start(input, client, false)
            repeat {
                try await Task.sleep(for: .milliseconds(250))
                let text = readText(check_status())
                if text != result { save(text) }
                if client && arguments.contains("--cancel-after-turns") && text.contains("Verified 4096 B turn") {
                    check_cancel()
                }
            } while check_running()
            save(readText(check_status()) + "\n" + host.diagnostic)
        } catch { save("USB trial cancelled or file unavailable") }
    }

    @MainActor
    private func checkHost() async {
        let service = "_foctet-nan._tcp"
        let file = URL.documentsDirectory.appending(path: "apple-host.txt")
        var lines = ["Wi-Fi Aware supported = \(host.supported)"]
        func save() {
            result = lines.joined(separator: "\n")
            try? result.write(to: file, atomically: true, encoding: .utf8)
        }
        save()
        guard host.supported else { return }
        lines.append("Publish declared = \(WAPublishableService.allServices[service] != nil)")
        lines.append("Subscribe declared = \(WASubscribableService.allServices[service] != nil)")
        save()
        do {
            let devices = try await WAPairedDevice.allDevices.current()
            lines.append("Paired list = \(devices.map { $0.isEmpty ? "empty" : "available" } ?? "unknown")")
        } catch { lines.append("Paired list unavailable") }
        save()
        for subscriber in [false, true] {
            let controller = host.pairingController(service: service, subscriber: subscriber)
            lines.append("\(subscriber ? "Picker" : "Pairing") controller created = \(controller != nil)")
            save()
        }
        guard !Task.isCancelled, phase != .background else { return }
        host.selected = nil
        check_apple_host()
        while check_running() && !Task.isCancelled {
            try? await Task.sleep(for: .milliseconds(100))
        }
        lines.append(readText(check_status()))
        save()
    }
    #endif
}

#else
private struct DiagnosticsView: View {
    @Environment(\.scenePhase) private var phase
    @State private var result = ""
    var body: some View {
        let capability = WACapabilities.supportedFeatures.contains(.wifiAware)
        let header = "Wi-Fi Aware feature reported: \(capability)\nDiagnostics only. No signed Aware roles."
        Form {
            Section("Foctet diagnostics") { Text(header) }
            Section("In-memory test") { Text(result) }
        }
        .task {
            UIApplication.shared.isIdleTimerDisabled = true
            defer { UIApplication.shared.isIdleTimerDisabled = false }
            check_offline()
            repeat {
                try? await Task.sleep(for: .milliseconds(250))
                result = readText(check_status())
            } while check_running() && !Task.isCancelled
            let file = URL.documentsDirectory.appending(path: "diagnostics.txt")
            try? (header + "\n" + result).write(to: file, atomically: true, encoding: .utf8)
        }
        .onChange(of: phase) { _, value in if value == .background { check_cancel() } }
    }
}
#endif
