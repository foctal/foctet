import SwiftUI

private func readText(_ text: UnsafeMutablePointer<CChar>) -> String {
    defer { check_free(text) }
    return String(cString: text)
}

@main
struct WifiCheck: App {
    init() { installFoctetWifi() }
    var body: some Scene {
        WindowGroup { TrialView() }
    }
}

private struct TrialView: View {
    @Environment(\.scenePhase) private var phase
    @State private var pin = ""
    @State private var peer = ""
    @State private var result = ""
    @State private var central = true
    @State private var stationFirst = false
    @State private var method = 1
    @State private var size = 0
    @State private var host = false
    private var options: Int32 {
        Int32(method | (method == 5 && host ? 8 : 0) | (stationFirst ? 128 : 0) | (size << 8))
    }
    @State private var running = false
    @FocusState private var editing: Bool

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
                Section("This device's public pin") {
                    Text(pin).font(.body.monospaced()).textSelection(.enabled)
                    Button("New pin", action: reset).disabled(running)
                }
                Section("Verified peer pin") {
                    TextField("64 hexadecimal digits", text: $peer, axis: .vertical)
                        .focused($editing)
                        .font(.body.monospaced())
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Picker("Role", selection: $central) {
                        Text("Central").tag(true)
                        Text("Peripheral").tag(false)
                    }.pickerStyle(.segmented)
                    Picker("Host method", selection: $method) {
                        Text("Android LOHS").tag(1)
                        Text("Android GO").tag(2)
                        Text("Windows GO").tag(3)
                        Text("Ubuntu AP").tag(4)
                        Text("Apple peer").tag(5)
                    }
                    if method == 5 {
                        Toggle("Listen", isOn: $host)
                        Text("Bonjour can appear on LAN. Direct routing cannot be guaranteed.")
                    }
                    Toggle("Station sends first", isOn: $stationFirst)
                    Picker("Workload", selection: $size) {
                        Text("64 MiB").tag(0)
                        Text("Benchmark").tag(1)
                        Text("1 GiB").tag(2)
                        Text("4097 MiB").tag(3)
                    }
                    Text("Wi-Fi may disconnect. Verify both pins before approval.")
                    Button("Approve and start") {
                        editing = false
                        guard !peer.utf8.contains(0) else {
                            peer = ""
                            return
                        }
                        check_start(peer, central, options)
                    }
                }.disabled(running)
                Section {
                    Button("Cancel", role: .destructive) { check_cancel() }
                }
                Section("Trial") {
                    Text(result).font(.callout.monospaced()).textSelection(.enabled)
                }
            }
            .navigationTitle("Foctet Wi-Fi")
            .navigationBarTitleDisplayMode(.inline)
            .scrollDismissesKeyboard(.interactively)
        }
        .onChange(of: phase) { value in
            UIApplication.shared.isIdleTimerDisabled = running && value == .active
            if value == .background { check_cancel() }
        }
        .onChange(of: running) { value in
            UIApplication.shared.isIdleTimerDisabled = value && phase == .active
        }
        .onDisappear { UIApplication.shared.isIdleTimerDisabled = false }
        .task {
            if pin.isEmpty { reset() }
            while !Task.isCancelled {
                running = check_running()
                result = readText(check_status())
                try? await Task.sleep(for: .milliseconds(250))
            }
        }
    }
}
