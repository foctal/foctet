import SwiftUI

private func readText(_ text: UnsafeMutablePointer<CChar>) -> String {
    defer { check_free(text) }
    return String(cString: text)
}

@main
struct BLECheck: App {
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
    @State private var extended = false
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
                    if central { Toggle("Extended", isOn: $extended) }
                    Button("Start") {
                        editing = false
                        guard !peer.utf8.contains(0) else {
                            peer = ""
                            return
                        }
                        check_start(peer, central, extended)
                    }
                }.disabled(running)
                Section {
                    Button("Cancel", role: .destructive) { check_cancel() }
                }
                Section("Trial") {
                    Text(result).font(.callout.monospaced()).textSelection(.enabled)
                }
            }
            .navigationTitle("Foctet BLE")
            .navigationBarTitleDisplayMode(.inline)
            .scrollDismissesKeyboard(.interactively)
        }
        .onChange(of: phase) { value in
            if value == .background {
                UIApplication.shared.isIdleTimerDisabled = false
                check_cancel()
            }
        }
        .task {
            if pin.isEmpty { reset() }
            while !Task.isCancelled {
                running = check_running()
                UIApplication.shared.isIdleTimerDisabled = running && phase == .active
                result = readText(check_status())
                try? await Task.sleep(for: .milliseconds(250))
            }
        }
    }
}
