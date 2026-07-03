import MatrixNetDissection
import MatrixNetModel
import MatrixNetPcap
import SwiftUI
import UniformTypeIdentifiers

/// Wireshark-style deep packet analyzer: a live packet list, a protocol-detail
/// tree, and a hex view — fed by the privileged PKTAP helper. Opt-in: until the
/// helper is enabled, an explanatory call-to-action is shown instead.
struct PacketsView: View {
    @Environment(PacketCaptureModel.self) private var capture
    @Environment(AppModel.self) private var model
    @Binding private var searchRequest: String?
    @State private var selection: UInt64?
    /// A throttled, freeze-on-selection snapshot of the live list, so a fast
    /// capture stream doesn't shift rows out from under a click or drop the
    /// selection. Refreshed a few times per second while nothing is selected,
    /// and frozen while a packet is selected so it can be inspected.
    @State private var displayedPackets: [PacketRow] = []
    /// Tracks the live capture's last-seen size and newest packet id so the
    /// refresh loop can skip the (expensive) re-sort + table rebuild when no new
    /// packets have arrived — the table only re-renders when there's something new.
    @State private var lastRawCount = -1
    @State private var lastRawLastID: UInt64?
    @State private var rawPacketCount = 0
    @State private var search = ""
    @State private var quickFilter: PacketQuickFilter = .all
    @State private var followStream: FollowStreamData?
    @State private var sortOrder = [KeyPathComparator(\PacketRow.timestamp, order: .forward)]
    @State private var columns = TableColumnCustomization<PacketRow>()
    @AppStorage(Preferences.Key.showDomains.rawValue, store: SharedMetricsStore.sharedDefaults)
    private var showDomains = true

    init(searchRequest: Binding<String?> = .constant(nil)) {
        _searchRequest = searchRequest
    }

    /// A packet summary with IPs swapped for domain names when the toggle is on.
    private func displaySummary(_ packet: PacketRow) -> String {
        showDomains ? AddressDisplay.rewriteSummary(packet.summary, names: model.resolvedHostnames) : packet.summary
    }

    private var selectedPacket: PacketRow? {
        guard let selection else { return nil }
        return displayedPackets.first { $0.id == selection }
    }

    private var sortedPackets: [PacketRow] {
        let quickFiltered = capture.packets.filter {
            quickFilter.matches(protocolPath: $0.protocolPath, summary: $0.summary, processName: $0.processName)
        }
        let base = search.isEmpty ? quickFiltered : quickFiltered.filter { matches($0, search) }
        return base.sorted(using: sortOrder)
    }

    /// Matches a packet against the filter by process, protocol, or summary
    /// (which carries the addresses and ports).
    private func matches(_ packet: PacketRow, _ query: String) -> Bool {
        let terms = query
            .lowercased()
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        guard !terms.isEmpty else { return true }

        let fields = [
            packet.processName.lowercased(),
            packet.highestProtocol.lowercased(),
            displaySummary(packet).lowercased()
        ]
        return terms.allSatisfy { term in
            fields.contains { $0.contains(term) }
        }
    }

    var body: some View {
        Group {
            if capture.helperState != .enabled, !capture.isCapturing {
                enableState
            } else {
                analyzer
            }
        }
        .navigationTitle("Packets")
        .searchable(text: $search, placement: .toolbar, prompt: "Filter by process, protocol, or address")
        .toolbar { toolbarContent }
        .onAppear {
            capture.refreshState()
            applySearchRequest(searchRequest)
        }
        .onChange(of: searchRequest) { _, newValue in
            applySearchRequest(newValue)
        }
        .task(id: selection) {
            // While a packet is selected, freeze the list (the id change restarts
            // this task and the guard stops it). Otherwise refresh about once a
            // second — but only rebuild when packets actually arrived, so an idle
            // capture costs nothing (each rebuild re-sorts and forces NSTableView
            // to re-measure visible row heights, which is the expensive part).
            guard selection == nil else { return }
            while !Task.isCancelled {
                let rawCount = capture.packets.count
                let rawLastID = capture.packets.last?.id
                if rawCount != lastRawCount || rawLastID != lastRawLastID {
                    lastRawCount = rawCount
                    lastRawLastID = rawLastID
                    rawPacketCount = rawCount
                    displayedPackets = sortedPackets
                }
                try? await Task.sleep(for: .milliseconds(1000))
            }
        }
        .onChange(of: search) { _, _ in displayedPackets = sortedPackets }
        .onChange(of: quickFilter) { _, _ in displayedPackets = sortedPackets }
        .onChange(of: sortOrder) { _, _ in displayedPackets = sortedPackets }
        .sheet(item: $followStream) { FollowStreamView(stream: $0) }
    }

    private func applySearchRequest(_ request: String?) {
        guard let request, !request.isEmpty else { return }
        search = request
        searchRequest = nil
    }

    private var analyzer: some View {
        HSplitView {
            VStack(spacing: 0) {
                if let error = capture.lastError {
                    captureBanner(error)
                }
                if !capture.dnsLeaks.isEmpty {
                    dnsLeakBanner(capture.dnsLeaks)
                }
                if selection != nil {
                    pausedBanner
                }
                if displayedPackets.isEmpty {
                    waitingState
                } else {
                    packetList
                }
            }
            .frame(minWidth: 360)
            Group {
                if let packet = selectedPacket {
                    ScrollView { PacketDetail(packet: packet) }
                } else {
                    // Centered in the pane: a ContentUnavailableView only fills and
                    // centers when given the full frame — wrapping it in a
                    // ScrollView (unbounded height) would pin it to the top.
                    ContentUnavailableView("No Packet Selected", systemImage: "doc.text.magnifyingglass")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .frame(minWidth: 280)
        }
    }

    /// Shown inside the analyzer while capturing but before any packet arrives,
    /// or when capture is idle — with a way to (re)install the helper.
    private var waitingDescription: LocalizedStringKey {
        capture.isCapturing
            ? "Capturing — packets will appear as your apps use the network."
            : "Press Start to capture. If nothing shows up, reinstall the helper below."
    }

    private var waitingState: some View {
        CaptureSetupOnboardingView(
            state: captureOnboardingState,
            headingTitle: capture.isCapturing ? "Waiting for Packets" : "Capture Stopped",
            headingIcon: "scope",
            statusDescription: waitingDescription,
            fallbackSecondaryAction: .reinstallHelper
        ) { action in
            performCaptureOnboardingAction(action)
        }
    }

    private var pausedBanner: some View {
        HStack(spacing: 8) {
            Image(systemName: "pause.circle.fill").foregroundStyle(Theme.accent)
            Text("Live updates paused while a packet is selected.")
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Button("Resume") { selection = nil }.font(.caption)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(Theme.accent.opacity(0.10))
    }

    private func captureBanner(_ message: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.advisory)
            Text(message).font(.caption).lineLimit(2)
            Spacer()
            Button("Reinstall Helper") { capture.reinstallHelper() }.font(.caption)
        }
        .padding(8)
        .background(Theme.advisory.opacity(0.12))
    }

    /// Warns when cleartext DNS is escaping the system's VPN/proxy tunnel — a
    /// privacy hole even while everything else is tunnelled.
    private func dnsLeakBanner(_ leaks: [DNSLeakEvent]) -> some View {
        let apps = leaks.map(\.app).joined(separator: ", ")
        return HStack(spacing: 8) {
            Image(systemName: "drop.triangle.fill").foregroundStyle(Theme.danger)
            VStack(alignment: .leading, spacing: 1) {
                Text("DNS leaking past the VPN tunnel").font(.caption.weight(.medium))
                Text(verbatim: apps).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
        }
        .padding(8)
        .background(Theme.danger.opacity(0.12))
    }

    private var packetList: some View {
        Table(displayedPackets, selection: $selection, sortOrder: $sortOrder, columnCustomization: $columns) {
            TableColumn("Time", value: \.timestamp) {
                Text(verbatim: Format.preciseTime($0.timestamp)).font(Theme.mono(11))
            }
            .width(min: 96, ideal: 112, max: 150)
            .customizationID("time")
            TableColumn("Process", value: \.processName) {
                Text($0.processName)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .help($0.processName)
            }
            .width(min: 140, ideal: 220)
            .customizationID("process")
            TableColumn("Proto", value: \.highestProtocol) {
                Text($0.highestProtocol).font(Theme.mono(11)).foregroundStyle(Theme.accent)
            }
            .width(min: 48, ideal: 56, max: 90)
            .customizationID("proto")
            TableColumn("Summary", value: \.summary) { packet in
                Text(verbatim: displaySummary(packet))
                    .font(Theme.mono(11))
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .help(displaySummary(packet))
            }
            .customizationID("summary")
        }
        .persistTableColumns($columns, key: "table.packets.v2")
    }

    private var enableState: some View {
        CaptureSetupOnboardingView(state: captureOnboardingState) { action in
            performCaptureOnboardingAction(action)
        }
    }

    private var captureOnboardingState: CaptureOnboardingState {
        CaptureOnboardingStateBuilder.build(
            helper: capture.helperState.captureHelperAvailability,
            isCapturing: capture.isCapturing,
            hasError: capture.lastError != nil
        )
    }

    private func performCaptureOnboardingAction(_ action: CaptureOnboardingAction) {
        switch action {
        case .enableHelper, .openSystemSettings:
            capture.enableHelper()
        case .startCapture:
            capture.startCapture()
        case .stopCapture:
            capture.stopCapture()
        case .reinstallHelper:
            capture.reinstallHelper()
        }
    }

    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        let actions = ToolbarActionDescriptorBuilder.packetActions(
            isCapturing: capture.isCapturing,
            showDomains: showDomains,
            hasSelection: selectedPacket != nil,
            hasPackets: rawPacketCount > 0
        )
        let captureAction = actions[0]
        let domainAction = actions[1]
        let followAction = actions[2]
        let clearAction = actions[3]
        let exportAction = actions[4]

        ToolbarItem(placement: .primaryAction) {
            Button {
                capture.isCapturing ? capture.stopCapture() : capture.startCapture()
            } label: {
                Label(
                    LocalizedStringKey(captureAction.labelKey),
                    systemImage: captureAction.systemImage
                )
            }
            .help(Text(LocalizedStringKey(captureAction.helpKey)))
            .accessibilityLabel(Text(LocalizedStringKey(captureAction.labelKey)))
            .keyboardShortcut("r", modifiers: [.command])
            .tint(Theme.accent)
        }
        ToolbarItem(placement: .primaryAction) {
            Menu {
                Picker("Protocol Filter", selection: $quickFilter) {
                    ForEach(PacketQuickFilter.allCases, id: \.self) { filter in
                        Label(filter.title, systemImage: filter.systemImage)
                            .tag(filter)
                    }
                }
                .pickerStyle(.inline)
            } label: {
                Label(quickFilter.title, systemImage: quickFilter.systemImage)
            }
            .help(Text(quickFilter.helpText))
        }
        ToolbarItem(placement: .primaryAction) {
            Button { showDomains.toggle() } label: {
                Label(
                    LocalizedStringKey(domainAction.labelKey),
                    systemImage: domainAction.systemImage
                )
            }
            .help(Text(LocalizedStringKey(domainAction.helpKey)))
            .accessibilityLabel(Text(LocalizedStringKey(domainAction.labelKey)))
        }
        ToolbarItem(placement: .primaryAction) {
            Button { openFollowStream() } label: {
                Label(LocalizedStringKey(followAction.labelKey), systemImage: followAction.systemImage)
            }
                .help(Text(LocalizedStringKey(followAction.helpKey)))
                .accessibilityLabel(Text(LocalizedStringKey(followAction.labelKey)))
                .disabled(selectedPacket.map { !$0.protocolPath.contains("TCP") } ?? true)
        }
        ToolbarItem(placement: .primaryAction) {
            Button {
                capture.clear()
                selection = nil
                rawPacketCount = 0
                lastRawCount = 0
                lastRawLastID = nil
                displayedPackets = []
            } label: {
                Label(LocalizedStringKey(clearAction.labelKey), systemImage: clearAction.systemImage)
            }
            .help(Text(LocalizedStringKey(clearAction.helpKey)))
            .accessibilityLabel(Text(LocalizedStringKey(clearAction.labelKey)))
            .disabled(rawPacketCount == 0)
        }
        ToolbarItem(placement: .primaryAction) {
            Menu {
                Button("Save Last 60 Seconds…") { exportPcap(lastSeconds: 60) }
                Button("Save Last 5 Minutes…") { exportPcap(lastSeconds: 300) }
                Divider()
                Button("Export All…") { exportPcap(lastSeconds: nil) }
            } label: {
                Label(LocalizedStringKey(exportAction.labelKey), systemImage: exportAction.systemImage)
            } primaryAction: {
                exportPcap(lastSeconds: 60)
            }
            .help(Text(LocalizedStringKey(exportAction.helpKey)))
            .accessibilityLabel(Text(LocalizedStringKey(exportAction.labelKey)))
            .disabled(rawPacketCount == 0)
        }
    }

    /// Reassembles the selected packet's TCP flow (both directions) and presents
    /// it. Uses the full live buffer, not the filtered view, so a search filter
    /// doesn't truncate the reconstructed conversation.
    private func openFollowStream() {
        guard let selected = selectedPacket else { return }
        followStream = FollowStreamData.build(selected: selected, allPackets: capture.packets)
    }

    /// Writes a pcapng of the whole live buffer, or — the flight-recorder use —
    /// just the packets captured in the last `lastSeconds` seconds. The buffer is
    /// memory-resident and dropped by default; nothing touches disk until here.
    private func exportPcap(lastSeconds: TimeInterval?) {
        let all = capture.packets
        let selected: [PacketRow]
        if let lastSeconds, let end = all.map(\.timestamp).max() {
            let keep = Set(RetrospectiveWindow.indices(
                timestamps: all.map(\.timestamp), endingAt: end, seconds: lastSeconds
            ))
            selected = all.enumerated().filter { keep.contains($0.offset) }.map(\.element)
        } else {
            selected = all
        }
        guard !selected.isEmpty else { return }

        let panel = NSSavePanel()
        panel.nameFieldStringValue = lastSeconds
            .map { "capture-last-\(Int($0))s.pcapng" } ?? "capture.pcapng"
        panel.allowedContentTypes = [UTType(filenameExtension: "pcapng") ?? .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }

        // Carry each packet's real link type so utun (raw IP) and lo0 (loopback)
        // packets aren't exported as Ethernet — the writer emits one interface per
        // distinct link type and routes each packet to it. Serialize and write off
        // the main thread; a large buffer is multi-MB.
        let records = PacketCaptureModel.pcapngRecords(for: selected)
        Task.detached(priority: .utility) {
            try? Data(PcapNGWriter.pcapng(records: records)).write(to: url)
        }
    }
}

private extension PacketQuickFilter {
    var title: LocalizedStringKey {
        switch self {
        case .all: "All Packets"
        case .dns: "DNS"
        case .tls: "TLS"
        case .http: "HTTP"
        case .quic: "QUIC"
        case .tcp: "TCP"
        case .udp: "UDP"
        }
    }

    var systemImage: String {
        switch self {
        case .all: "line.3.horizontal.decrease.circle"
        case .dns: "network"
        case .tls: "lock.shield"
        case .http: "globe"
        case .quic: "bolt.horizontal.circle"
        case .tcp: "arrow.left.arrow.right"
        case .udp: "paperplane"
        }
    }

    var helpText: LocalizedStringKey {
        switch self {
        case .all: "Show all packet protocols"
        case .dns, .tls, .http, .quic, .tcp, .udp: title
        }
    }
}

private struct CaptureSetupOnboardingView: View {
    let state: CaptureOnboardingState
    var headingTitle: LocalizedStringKey = "Packet Capture Setup"
    var headingIcon = "scope"
    var statusDescription: LocalizedStringKey? = nil
    var fallbackSecondaryAction: CaptureOnboardingAction? = nil
    let perform: (CaptureOnboardingAction) -> Void

    var body: some View {
        let secondaryAction = state.secondaryAction ?? fallbackSecondaryAction

        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                Label(headingTitle, systemImage: headingIcon)
                    .font(.title3.weight(.semibold))
                Spacer()
                Text("Step \(state.stepIndex) of \(state.stepCount)")
                    .font(.caption)
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }

            progress

            if let statusDescription {
                Text(statusDescription)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Text("MatrixNet uses a privileged helper only for packet capture. Monitoring works without it.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if state.primaryAction == .openSystemSettings {
                Label("Approve MatrixNet in Login Items & Extensions, then return here.", systemImage: "gearshape")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else if state.isReady {
                Label("Helper ready", systemImage: "checkmark.circle.fill")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.accent)
            }

            HStack(spacing: 8) {
                Button {
                    perform(state.primaryAction)
                } label: {
                    Label(actionTitle(for: state.primaryAction), systemImage: actionIcon(for: state.primaryAction))
                }
                .buttonStyle(.borderedProminent)
                .tint(Theme.accent)

                if let secondaryAction {
                    Button {
                        perform(secondaryAction)
                    } label: {
                        Label(actionTitle(for: secondaryAction), systemImage: actionIcon(for: secondaryAction))
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
        .padding(24)
        .frame(maxWidth: 560, alignment: .leading)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var progress: some View {
        HStack(spacing: 6) {
            ForEach(1 ... state.stepCount, id: \.self) { step in
                Capsule()
                    .fill(step <= state.stepIndex ? Theme.accent : Color.primary.opacity(0.14))
                    .frame(width: step == state.stepIndex ? 28 : 16, height: 5)
                    .accessibilityHidden(true)
            }
        }
    }

    private func actionTitle(for action: CaptureOnboardingAction) -> LocalizedStringKey {
        switch action {
        case .enableHelper: "Install helper"
        case .openSystemSettings: "Approve in System Settings"
        case .startCapture: "Start capture"
        case .stopCapture: "Stop capture"
        case .reinstallHelper: "Reinstall helper"
        }
    }

    private func actionIcon(for action: CaptureOnboardingAction) -> String {
        switch action {
        case .enableHelper: "puzzlepiece.extension"
        case .openSystemSettings: "gearshape"
        case .startCapture: "play.fill"
        case .stopCapture: "stop.fill"
        case .reinstallHelper: "arrow.clockwise"
        }
    }
}

private extension PacketCaptureModel.HelperState {
    var captureHelperAvailability: CaptureHelperAvailability {
        switch self {
        case .notRegistered: .notRegistered
        case .requiresApproval: .requiresApproval
        case .enabled: .enabled
        }
    }
}

/// The protocol-detail tree and hex dump for one packet.
private struct PacketDetail: View {
    let packet: PacketRow

    var body: some View {
        // Build the full protocol field tree on demand for just this one selected
        // packet. The live list stores only light dissections (no field tree), so
        // this is where the detailed parse happens — cheap for a single packet.
        let layers = PacketDissector().dissect(packet.bytes, linkType: packet.linkType, detailed: true).layers
        VStack(alignment: .leading, spacing: 12) {
            ForEach(Array(layers.enumerated()), id: \.offset) { _, layer in
                DisclosureGroup {
                    ForEach(Array(layer.fields.enumerated()), id: \.offset) { _, field in
                        HStack(alignment: .top) {
                            Text(field.name).foregroundStyle(.secondary)
                            Spacer()
                            Text(field.value).font(Theme.mono(11)).textSelection(.enabled)
                                .multilineTextAlignment(.trailing)
                        }
                        .font(.caption)
                    }
                } label: {
                    Text(layer.label).font(.callout.weight(.medium))
                }
            }

            Divider()
            Text("Hex").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(hexDump(packet.bytes))
                .font(Theme.mono(10))
                .textSelection(.enabled)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func hexDump(_ bytes: [UInt8]) -> String {
        var lines = [String]()
        for offset in stride(from: 0, to: bytes.count, by: 16) {
            let chunk = bytes[offset ..< min(offset + 16, bytes.count)]
            let hex = chunk.map { String(format: "%02x", $0) }.joined(separator: " ")
            let ascii = chunk.map { (0x20 ... 0x7E).contains($0) ? String(UnicodeScalar($0)) : "." }.joined()
            lines.append(String(format: "%04x  %-47@  %@", offset, hex as NSString, ascii as NSString))
        }
        return lines.joined(separator: "\n")
    }
}
