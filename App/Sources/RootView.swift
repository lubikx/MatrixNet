import MatrixNetModel
import SwiftUI

/// Top-level navigation: a calm sidebar of sections beside the detail content.
struct RootView: View {
    @Environment(AppModel.self) private var model
    @State private var selection: Section = .connections
    @State private var packetSearchRequest: String?

    enum Section: String, CaseIterable, Identifiable {
        case overview
        case usage
        case connections
        case map
        case packets
        case encryption
        case lan
        case history

        var id: String {
            rawValue
        }

        var title: LocalizedStringKey {
            switch self {
            case .overview: "Overview"
            case .usage: "Usage"
            case .connections: "Connections"
            case .map: "Map"
            case .packets: "Packets"
            case .encryption: "Encryption"
            case .lan: "Local Network"
            case .history: "History"
            }
        }

        var symbol: String {
            switch self {
            case .overview: "chart.bar.xaxis.ascending"
            case .usage: "chart.bar.doc.horizontal"
            case .connections: "point.3.connected.trianglepath.dotted"
            case .map: "globe"
            case .packets: "scope"
            case .encryption: "checkmark.shield"
            case .lan: "wifi.router"
            case .history: "clock.arrow.circlepath"
            }
        }
    }

    var body: some View {
        NavigationSplitView {
            List(Section.allCases, selection: $selection) { section in
                Label(section.title, systemImage: section.symbol)
                    .tag(section)
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 240)
            .safeAreaInset(edge: .bottom) {
                MonitorStatusBar {
                    selection = .packets
                }
            }
        } detail: {
            switch selection {
            case .overview: OverviewView()
            case .usage: UsageView()
            case .connections:
                ConnectionsView { query in
                    packetSearchRequest = query
                    selection = .packets
                }
            case .map: GlobeView()
            case .packets: PacketsView(searchRequest: $packetSearchRequest)
            case .encryption: EncryptionView { selection = .packets }
            case .lan: LANView()
            case .history: HistoryView()
            }
        }
    }
}

private struct EncryptionView: View {
    @Environment(PacketCaptureModel.self) private var capture
    let openPackets: () -> Void

    var body: some View {
        EncryptionReportView(
            observations: capture.encryptionObservations, isCapturing: capture.isCapturing, openPackets: openPackets
        )
    }
}

/// Footer in the sidebar showing whether passive monitoring is live.
private struct MonitorStatusBar: View {
    @Environment(AppModel.self) private var model
    @Environment(PacketCaptureModel.self) private var capture
    @State private var isShowingStatus = false

    let openPackets: () -> Void

    var body: some View {
        Button {
            isShowingStatus.toggle()
        } label: {
            compactStatus
        }
        .buttonStyle(.plain)
        .background(.bar)
        .popover(isPresented: $isShowingStatus, arrowEdge: .bottom) {
            MonitoringStatusPopover(entries: entries) {
                isShowingStatus = false
                openPackets()
            }
        }
        .accessibilityLabel("Status")
        .accessibilityValue(accessibilityValue)
        .accessibilityHint("Opens monitoring status details.")
        // Actively announce a new leak: the accessibilityValue above is only
        // read when focus lands on this control, and a VoiceOver user working
        // elsewhere in the window would never hear it.
        .onChange(of: capture.dnsLeaks.count) { oldCount, newCount in
            guard newCount > oldCount else { return }
            AccessibilityNotification.Announcement(String(localized: "DNS leak detected")).post()
        }
    }

    private var compactStatus: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(compactDotColor)
                .frame(width: 8, height: 8)
                .shadow(
                    color: compactDotColor.opacity(model.isMonitoring || !capture.dnsLeaks.isEmpty ? 0.55 : 0),
                    radius: 4
                )
            Text(model.isMonitoring ? LocalizedStringKey("Monitoring") : LocalizedStringKey("Paused"))
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            HStack(spacing: 4) {
                Text(model.activeCount, format: .number)
                    .font(Theme.mono(11))
                    .monospacedDigit()
                Text("active")
                    .font(.caption2)
            }
            .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity)
        .contentShape(Rectangle())
    }

    private var compactDotColor: Color {
        if !capture.dnsLeaks.isEmpty {
            return Theme.danger
        }
        return model.isMonitoring ? Theme.accent : Color.secondary
    }

    private var entries: [MonitoringStatusEntry] {
        MonitoringStatusSummary.build(
            isMonitoring: model.isMonitoring,
            activeCount: model.activeCount,
            helperReady: capture.helperState == .enabled,
            isCapturing: capture.isCapturing,
            dnsLeakCount: capture.dnsLeaks.count
        )
    }

    private var accessibilityValue: Text {
        let dnsLeakCount = capture.dnsLeaks.count
        if dnsLeakCount > 0 {
            if model.isMonitoring {
                return Text("Monitoring, \(model.activeCount) active, DNS leaks: \(dnsLeakCount)")
            } else {
                return Text("Paused, \(model.activeCount) active, DNS leaks: \(dnsLeakCount)")
            }
        } else if model.isMonitoring {
            return Text("Monitoring, \(model.activeCount) active")
        } else {
            return Text("Paused, \(model.activeCount) active")
        }
    }
}

private struct MonitoringStatusPopover: View {
    let entries: [MonitoringStatusEntry]
    let openPackets: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Status")
                    .font(.headline)
                Spacer()
                statusBadge
            }

            VStack(alignment: .leading, spacing: 0) {
                ForEach(entries) { entry in
                    MonitoringStatusRow(entry: entry)
                    if entry.id != entries.last?.id {
                        Divider()
                            .padding(.leading, 28)
                    }
                }
            }

            Divider()

            Button {
                openPackets()
            } label: {
                Label("Open Packets", systemImage: "scope")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless)
        }
        .padding(14)
        .frame(width: 240, alignment: .leading)
    }

    private var statusBadge: some View {
        let severity = MonitoringStatusSummary.worstSeverity(entries)
        return Image(systemName: severity == .danger ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
            .foregroundStyle(tint(for: severity))
            .accessibilityHidden(true)
    }

    private func tint(for severity: MonitoringStatusSeverity) -> Color {
        switch severity {
        case .ok: Theme.accent
        case .info: Color.secondary
        case .advisory: Theme.advisory
        case .danger: Theme.danger
        }
    }
}

private struct MonitoringStatusRow: View {
    let entry: MonitoringStatusEntry

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: 18)
                .accessibilityHidden(true)

            Text(label)
                .font(.callout)
                .lineLimit(1)

            Spacer(minLength: 12)

            value
                .font(.caption.weight(.medium))
                .foregroundStyle(valueTint)
                .lineLimit(1)
        }
        .padding(.vertical, 8)
    }

    private var label: LocalizedStringKey {
        switch entry.id {
        case .passiveMonitor: "Passive Monitor"
        case .packetCapture: "Packet Capture"
        case .helper: "Helper"
        case .dnsLeaks: "DNS Leaks"
        case .activeConnections: "Active Connections"
        }
    }

    @ViewBuilder
    private var value: some View {
        switch entry.id {
        case .helper:
            if entry.isActive {
                Text("Ready")
            } else {
                Text("Not Ready")
            }
        case .dnsLeaks, .activeConnections:
            Text(entry.count ?? 0, format: .number)
                .font(Theme.mono(11, weight: .semibold))
                .monospacedDigit()
        case .passiveMonitor, .packetCapture:
            if entry.isActive {
                Text("On")
            } else {
                Text("Off")
            }
        }
    }

    private var icon: String {
        switch entry.id {
        case .passiveMonitor: "dot.radiowaves.left.and.right"
        case .packetCapture: "scope"
        case .helper: "gearshape"
        case .dnsLeaks: entry.isActive ? "exclamationmark.triangle.fill" : "checkmark.circle.fill"
        case .activeConnections: "point.3.connected.trianglepath.dotted"
        }
    }

    private var tint: Color {
        switch entry.severity {
        case .ok: Theme.accent
        case .info: Color.secondary
        case .advisory: Theme.advisory
        case .danger: Theme.danger
        }
    }

    private var valueTint: Color {
        entry.severity == .danger ? Theme.danger : Color.secondary
    }
}
