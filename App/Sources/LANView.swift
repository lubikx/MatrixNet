import AppKit
import MatrixNetModel
import SwiftUI

/// The Local Network tab: opt-in Bonjour discovery of devices sharing the LAN
/// (printers, media receivers, smart-home hubs, file shares). Off by default —
/// enabling it triggers the macOS local-network permission prompt, so MatrixNet
/// only browses once the user asks.
struct LANView: View {
    @AppStorage(Preferences.Key.lanDiscoveryEnabled.rawValue, store: SharedMetricsStore.sharedDefaults)
    private var enabled = false
    @State private var browser = LANBrowser()

    var body: some View {
        Group {
            if !enabled {
                enablePrompt
            } else if browser.failed {
                failedState
            } else if browser.devices.isEmpty {
                searchingState
            } else {
                deviceList
            }
        }
        .navigationTitle("Local Network")
        .onChange(of: enabled) { _, isOn in
            isOn ? browser.start() : browser.stop()
        }
        .onAppear { if enabled { browser.start() } }
        .onDisappear { browser.stop() }
    }

    private var enablePrompt: some View {
        ContentUnavailableView {
            Label("Discover Local Devices", systemImage: "wifi.router")
        } description: {
            Text("""
            See the printers, speakers, smart-home hubs, and file shares on your network. \
            This uses Bonjour and asks for macOS local-network permission — it stays off until you enable it.
            """)
        } actions: {
            Button("Enable Discovery") { enabled = true }
                .buttonStyle(.borderedProminent).tint(Theme.accent)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var searchingState: some View {
        ContentUnavailableView {
            Label("Looking for Devices", systemImage: "antenna.radiowaves.left.and.right")
        } description: {
            Text("Browsing the local network for Bonjour services…")
        } actions: {
            Button("Turn Off Discovery") { enabled = false }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var failedState: some View {
        ContentUnavailableView {
            Label("Local Network Access Needed", systemImage: "wifi.exclamationmark")
        } description: {
            Text("""
            MatrixNet couldn't browse the local network. Grant Local Network access in \
            System Settings › Privacy & Security, then try again.
            """)
        } actions: {
            Button("Open Privacy Settings") {
                if let url =
                    URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork") {
                    NSWorkspace.shared.open(url)
                }
            }
            Button("Retry") { browser.stop()
                browser.start()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var deviceList: some View {
        List(browser.devices) { device in
            HStack(spacing: 12) {
                Image(systemName: icon(for: device.category))
                    .font(.title3)
                    .foregroundStyle(Theme.accent)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: device.name).font(.body.weight(.medium))
                    Text(verbatim: serviceSummary(device))
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.tail)
                }
                Spacer()
            }
            .padding(.vertical, 2)
        }
    }

    /// Localises each service's label (translatable ones have catalog entries;
    /// proper names like "AirPlay" fall through to the key) and joins them.
    private func serviceSummary(_ device: LANDevice) -> String {
        device.services
            .map { NSLocalizedString($0.label, comment: "Bonjour service label") }
            .joined(separator: " · ")
    }

    private func icon(for category: LANServiceCategory) -> String {
        switch category {
        case .media: "airplayvideo"
        case .printer: "printer"
        case .computer: "desktopcomputer"
        case .smartHome: "homekit"
        case .storage: "externaldrive.connected.to.line.below"
        case .other: "dot.radiowaves.left.and.right"
        }
    }
}
