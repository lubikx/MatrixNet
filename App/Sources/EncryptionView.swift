import MatrixNetDissection
import MatrixNetModel
import SwiftUI

struct EncryptionReportView: View {
    let observations: [EncryptionObservation]
    let isCapturing: Bool
    let openPackets: () -> Void

    @State private var mode: EncryptionGrouping = .cipher
    @State private var selection: EncryptionGroupID?
    @AppStorage(Preferences.Key.showDomains.rawValue, store: SharedMetricsStore.sharedDefaults)
    private var showDomains = true

    var body: some View {
        let groups = EncryptionReport.groups(observations, by: mode)
        VStack(alignment: .leading, spacing: 12) {
            advisory
            if groups.isEmpty {
                ContentUnavailableView {
                    Label(
                        isCapturing ? LocalizedStringKey("Waiting for connections") : "Packet capture is off",
                        systemImage: "waveform.path.ecg"
                    )
                } description: {
                    Text(isCapturing ? LocalizedStringKey("Open a new connection to capture its handshake.") :
                        "Start capture in Packets to inspect negotiated encryption.")
                } actions: {
                    if !isCapturing {
                        Button("Open Packets", action: openPackets)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                HStack {
                    Picker("Group connections by", selection: $mode) {
                        Text("Ciphers").tag(EncryptionGrouping.cipher)
                        Text("Applications").tag(EncryptionGrouping.application)
                        Text("Endpoints").tag(EncryptionGrouping.endpoint)
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                    Spacer()
                    Text("Recent connections (up to \(EncryptionInventory.defaultCapacity))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if !isCapturing {
                        Button("Open Packets", action: openPackets)
                    }
                }

                VSplitView {
                    table(groups)
                        .frame(minHeight: 110)
                    if let group = groups.first(where: { $0.id == selection }) ?? groups.first {
                        inspector(group)
                            .frame(minHeight: 145)
                    }
                }
            }
        }
        .padding(18)
        .navigationTitle("Encryption")
        .navigationSubtitle(subtitle)
        .onChange(of: groups.map(\.id), initial: true) { _, ids in
            if !ids.contains(where: { $0 == selection }) {
                selection = ids.first
            }
        }
    }

    private var subtitle: Text {
        let count = Set(observations.map(\.appName)).count
        let stats = Text("Connections: \(observations.count) · Apps: \(count)")
        if isCapturing {
            return stats
        }
        let paused = Text("Capture paused")
        return Text("\(stats) · \(paused)")
    }

    @ViewBuilder private var advisory: some View {
        let article = "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/"
            + "nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/"
        if let url = URL(string: article) {
            Link(destination: url) {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "antenna.radiowaves.left.and.right")
                        .foregroundStyle(Theme.advisory)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("NSA urges faster migration to post-quantum cryptography")
                            .font(.headline)
                        Text("December 2, 2026 · Guidance for U.S. National Security Systems (NSS)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: "arrow.up.right").font(.caption)
                }
                .padding(10)
                .background(Theme.advisory.opacity(0.10), in: RoundedRectangle(cornerRadius: 7))
            }
            .buttonStyle(.plain)
        }
    }

    private func table(_ groups: [EncryptionGroup]) -> some View {
        Table(groups, selection: $selection) {
            TableColumn(groupHeading) { group in
                VStack(alignment: .leading, spacing: 2) {
                    Text(title(group)).fontWeight(.medium)
                    Text(detailLine(group)).font(.caption).foregroundStyle(.secondary)
                }
                .lineLimit(1)
                .padding(.vertical, 3)
            }
            TableColumn("Data encryption") { group in
                Label(group.rating.label, systemImage: group.rating.symbol)
                    .foregroundStyle(group.rating.color)
            }
            TableColumn("Connections") { group in
                Text(group.observations.count, format: .number).monospacedDigit()
            }
            .width(min: 75, ideal: 90)
        }
    }

    private var groupHeading: Text {
        switch mode {
        case .cipher: Text("Cipher")
        case .application: Text("Application")
        case .endpoint: Text("Endpoint")
        }
    }

    private func title(_ group: EncryptionGroup) -> String {
        switch group.id {
        case let .cipher(cipher): return cipher ?? String(localized: "Undetermined cipher")
        case let .application(name): return Self.app(name)
        case let .endpoint(endpoint):
            if showDomains, let host = group.observations.compactMap(\.hostname).first {
                return endpoint.port == 0 ? host : "\(host):\(endpoint.port)"
            }
            return endpoint.encryptionAddress
        }
    }

    private func detailLine(_ group: EncryptionGroup) -> String {
        let values: [String]
        switch group.id {
        case .cipher:
            values = group.observations.map { $0.negotiation?.protocolName ?? String(localized: "Incomplete evidence") }
        case .application:
            values = group.observations.flatMap(EncryptionReport.ciphers)
                .map { $0 ?? String(localized: "Undetermined cipher") }
        case let .endpoint(endpoint):
            values = [endpoint.encryptionAddress] + Set(group.observations.map { Self.app($0.appName) }).sorted()
            return values.joined(separator: " · ")
        }
        return Set(values).sorted().joined(separator: " · ")
    }

    private func inspector(_ group: EncryptionGroup) -> some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 8) {
                Text("Selection details").font(.caption).foregroundStyle(.secondary)
                Text(title(group)).font(.title3.bold())
                Text("Data cipher ratings and key exchange are assessed separately.")
                    .font(.caption).foregroundStyle(.secondary)
                ForEach(group.observations) { observation in
                    Divider()
                    HStack(alignment: .top, spacing: 16) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(Self.app(observation.appName)).fontWeight(.semibold)
                            if showDomains, let hostname = observation.hostname {
                                Text(hostname)
                            }
                            Text(observation.endpoint.encryptionAddress).font(Theme.mono(11))
                            let transport = [observation.negotiation?.protocolName, observation.interfaceName]
                                .compactMap(\.self).filter { !$0.isEmpty }.joined(separator: " · ")
                            if !transport.isEmpty {
                                Text(transport).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        negotiationDetails(observation.negotiation)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                assessmentEvidence(group)
                    .padding(.top, 4)
            }
            .padding(14)
            .textSelection(.enabled)
        }
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 9))
    }

    private func assessmentEvidence(_ group: EncryptionGroup) -> some View {
        DisclosureGroup("Assessment evidence") {
            VStack(alignment: .leading, spacing: 5) {
                ForEach(group.observations) { observation in
                    if let value = observation.negotiation {
                        VStack(alignment: .leading, spacing: 2) {
                            let app = Self.app(observation.appName)
                            Text(verbatim: "\(app) · \(observation.endpoint.encryptionAddress)")
                                .fontWeight(.medium)
                            Text(value.evidence).font(Theme.mono(10))
                        }
                    }
                }
                if group.observations.contains(where: { $0.negotiation == nil }) {
                    Text("No supported negotiation was observed. Capture the start of a new connection.")
                }
                if group.observations.contains(where: { $0.negotiation?.protocolName == "SSH" &&
                        EncryptionReport.ciphers($0).contains("RC4")
                }),
                    let url = URL(string: "https://www.rfc-editor.org/rfc/rfc8758") {
                    Link("RFC 8758 · RC4 in SSH", destination: url)
                }
                Text("""
                NSS migration also covers authentication, signatures and firmware. \
                A captured key exchange alone cannot establish CNSA 2.0 compliance.
                """)
            }
            .font(.caption)
            .frame(maxWidth: .infinity, alignment: .leading)
            .textSelection(.enabled)
        }
    }

    private func negotiationDetails(_ value: CipherNegotiation?) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            if let value {
                if value.clientCipher == value.serverCipher {
                    Text(value.clientCipher).font(Theme.mono(11))
                        .foregroundStyle(DataCipherRating.classify(value.clientCipher).color)
                } else {
                    Text("Client → server: \(value.clientCipher)").font(Theme.mono(11))
                        .foregroundStyle(DataCipherRating.classify(value.clientCipher).color)
                    Text("Server → client: \(value.serverCipher)").font(Theme.mono(11))
                        .foregroundStyle(DataCipherRating.classify(value.serverCipher).color)
                }
                let rating = KeyExchangeRating.classify(value.keyExchange, protocolName: value.protocolName)
                Text(rating.label).font(.callout.weight(.medium)).foregroundStyle(rating.color)
                if let kex = value.keyExchange {
                    Text(kex).font(Theme.mono(11))
                }
            } else {
                Text("Undetermined cipher").fontWeight(.medium)
                Text("Incomplete evidence").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private static func app(_ name: String) -> String {
        name.isEmpty || name == "Unknown process" ? String(localized: "Unknown process") : name
    }
}

private extension DataCipherRating {
    var label: LocalizedStringKey {
        switch self {
        case .modernAEAD: "Modern AEAD"
        case .nonAEAD: "Non-AEAD cipher"
        case .avoid: "Avoid"
        case .unknown: "Undetermined"
        case .mixed: "Mixed results"
        }
    }

    var symbol: String {
        switch self {
        case .modernAEAD: "checkmark.circle.fill"
        case .nonAEAD: "exclamationmark.circle"
        case .avoid: "xmark.octagon.fill"
        case .unknown: "questionmark.circle"
        case .mixed: "circle.lefthalf.filled"
        }
    }

    var color: Color {
        switch self {
        case .modernAEAD: Theme.accent
        case .nonAEAD, .mixed: Theme.advisory
        case .avoid: Theme.danger
        case .unknown: .secondary
        }
    }
}

private extension KeyExchangeRating {
    var label: LocalizedStringKey {
        switch self {
        case .classical: "Classical key exchange"
        case .hybrid: "Hybrid key exchange"
        case .preShared: "Pre-shared key"
        case .suiteOnly: "Suite key exchange (resumption unknown)"
        case .wireGuard: "Pre-shared key unobservable"
        case .unknown: "Undetermined key exchange"
        }
    }

    var color: Color {
        switch self {
        case .classical: Theme.advisory
        case .hybrid: Theme.accent
        case .preShared, .wireGuard, .suiteOnly, .unknown: .secondary
        }
    }
}

#if DEBUG
    #Preview("Observed connections") {
        NavigationStack {
            EncryptionReportView(observations: EncryptionPreview.flows, isCapturing: true, openPackets: {})
        }
        .frame(width: 780, height: 600)
    }

    #Preview("Capture off") {
        EncryptionReportView(observations: [], isCapturing: false, openPackets: {})
    }

    #Preview("Waiting for connections") {
        EncryptionReportView(observations: [], isCapturing: true, openPackets: {})
    }

    private enum EncryptionPreview {
        static var flows: [EncryptionObservation] {
            [
                flow("ssh", "bastion", 22, ssh("curve25519-sha256")),
                flow("Termius", "build", 2222, ssh("mlkem768x25519-sha256")),
                flow("Safari", "console", 443, CipherNegotiation(
                    protocolName: "TLS 1.3",
                    clientCipher: "AES-256-GCM",
                    serverCipher: "AES-256-GCM",
                    keyExchange: "X25519",
                    evidence: "TLS · ServerHello · TLS_AES_256_GCM_SHA384"
                )),
                flow("Tailscale", "vpn", 41641, CipherNegotiation(
                    protocolName: "WireGuard",
                    clientCipher: "ChaCha20-Poly1305",
                    serverCipher: "ChaCha20-Poly1305",
                    keyExchange: "Curve25519 (WireGuard)",
                    evidence: "WireGuard · Initiation ↔ Response"
                )),
                flow("Termius", "legacy", 22, ssh("curve25519-sha256", client: "RC4", server: "AES-128-CTR")),
                EncryptionObservation(
                    appName: "Safari",
                    endpoint: Endpoint(address: .v6(high: 0x2001_0DB8_0000_0000, low: 1), port: 443),
                    hostname: "files.example"
                )
            ]
        }

        private static func ssh(
            _ kex: String,
            client: String = "AES-256-GCM",
            server: String = "AES-256-GCM"
        ) -> CipherNegotiation {
            CipherNegotiation(
                protocolName: "SSH",
                clientCipher: client,
                serverCipher: server,
                keyExchange: kex,
                evidence: "SSH · KEXINIT ↔ NEWKEYS"
            )
        }

        private static func flow(
            _ app: String,
            _ host: String,
            _ port: UInt16,
            _ negotiation: CipherNegotiation
        ) -> EncryptionObservation {
            let address: UInt32 = host == "legacy" ? 0xC000_0230 : 0xC000_0201
            return EncryptionObservation(
                appName: app,
                endpoint: Endpoint(address: .v4(address), port: port),
                hostname: "\(host).example",
                negotiation: negotiation
            )
        }
    }
#endif
