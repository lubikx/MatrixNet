import MatrixNetDissection
import MatrixNetModel
import SwiftUI

/// The reassembled cleartext of one TCP flow, ready to display, plus the labels
/// that identify its two endpoints. Built off a set of captured packet rows by
/// re-dissecting each to recover its sequence number, direction, and payload.
struct FollowStreamData: Identifiable {
    let id = UUID()
    let clientLabel: String
    let serverLabel: String
    let outbound: [UInt8]
    let inbound: [UInt8]
    let hasGaps: Bool

    var isEmpty: Bool {
        outbound.isEmpty && inbound.isEmpty
    }

    /// Builds the conversation for the flow the `selected` packet belongs to,
    /// gathering every TCP packet in the same (direction-insensitive) flow from
    /// `allPackets`. Returns `nil` if the selected packet is not a TCP flow.
    static func build(selected: PacketRow, allPackets: [PacketRow]) -> FollowStreamData? {
        let dissector = PacketDissector()
        // Light dissection + payload carve only — no field trees. Building the
        // full detailed tree for up to 5000 packets here would stall the click.
        let selectedDissected = dissector.dissect(selected.bytes, linkType: selected.linkType, detailed: false)
        guard let selectedTuple = selectedDissected.fiveTuple, selectedTuple.proto == .tcp else { return nil }
        let flowKey = selectedTuple.flowKey

        var segments: [TCPConversation.Segment] = []
        for packet in allPackets {
            // Two passes: a header-only parse decides flow membership first, so
            // the payload copy happens only for this flow's packets — carving
            // all ~5000 buffered packets up-front would memcpy every payload
            // (utun TSO segments run to 64 KB) just to discard most of them.
            let headers = dissector.dissect(packet.bytes, linkType: packet.linkType, detailed: false)
            guard let tuple = headers.fiveTuple, tuple.flowKey == flowKey else { continue }
            let dissected = dissector.dissect(
                packet.bytes,
                linkType: packet.linkType,
                detailed: false,
                carvePayload: true
            )
            guard let tcp = dissected.tcpSegment, let payload = dissected.applicationPayload else { continue }
            segments.append(TCPConversation.Segment(
                outbound: packet.direction == .outbound,
                sequence: tcp.sequence,
                payload: payload
            ))
        }

        let conversation = TCPConversation(segments: segments)
        // The client is the local (outbound source) endpoint; the server the remote.
        let localIsSource = selected.direction == .outbound
        let client = localIsSource ? selectedTuple.source : selectedTuple.destination
        let server = localIsSource ? selectedTuple.destination : selectedTuple.source
        return FollowStreamData(
            clientLabel: "\(client.address):\(client.port)",
            serverLabel: "\(server.address):\(server.port)",
            outbound: conversation.outbound,
            inbound: conversation.inbound,
            hasGaps: conversation.hasGaps
        )
    }
}

/// A Wireshark-style "Follow TCP Stream" sheet: the client→server and
/// server→client cleartext, colour-coded by direction, with an ASCII/hex toggle.
struct FollowStreamView: View {
    let stream: FollowStreamData
    @Environment(\.dismiss) private var dismiss
    @State private var showHex = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            if stream.isEmpty {
                ContentUnavailableView(
                    "No Stream Data",
                    systemImage: "text.alignleft",
                    description: Text("""
                    This flow carried no cleartext payload — it may be encrypted (TLS) \
                    or captured after its data had already passed.
                    """)
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    Text(rendered)
                        .font(Theme.mono(11))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                }
            }
        }
        .frame(minWidth: 560, minHeight: 420)
    }

    private var header: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Follow TCP Stream").font(.headline)
                HStack(spacing: 6) {
                    Circle().fill(Theme.outbound).frame(width: 8, height: 8)
                    Text(verbatim: stream.clientLabel).font(.caption).foregroundStyle(.secondary)
                    Image(systemName: "arrow.left.arrow.right").font(.caption2).foregroundStyle(.tertiary)
                    Circle().fill(Theme.inbound).frame(width: 8, height: 8)
                    Text(verbatim: stream.serverLabel).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if isCapped {
                Label("Truncated", systemImage: "scissors")
                    .font(.caption).foregroundStyle(Theme.advisory)
                    .help("Only the first part is shown; export the pcapng for the full stream.")
            }
            if stream.hasGaps {
                Label("Incomplete", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(Theme.advisory)
                    .help("Some segments were missing from the capture; the stream is partial.")
            }
            Picker("", selection: $showHex) {
                Text("ASCII").tag(false)
                Text("Hex").tag(true)
            }
            .pickerStyle(.segmented)
            .fixedSize()
            Button("Done") { dismiss() }
        }
        .padding(12)
    }

    /// Cap the bytes rendered per direction: a multi-MB stream would otherwise
    /// hand CoreText a single huge Text and freeze the sheet (worse in hex, which
    /// is ~4× larger). Beyond this the user should export the pcapng instead.
    private static let displayCap = 128 * 1024

    /// The two directions interleaved into one transcript: client bytes in the
    /// outbound colour, server bytes in the inbound colour. Directions are shown
    /// in blocks (client first) since precise wire interleaving isn't recoverable
    /// from reassembled streams without timestamps per byte.
    private var rendered: AttributedString {
        var result = AttributedString()
        if !stream.outbound.isEmpty {
            var client = AttributedString(format(capped(stream.outbound)))
            client.foregroundColor = Theme.outbound
            result += client
        }
        if !stream.inbound.isEmpty {
            if !stream.outbound.isEmpty { result += AttributedString("\n") }
            var server = AttributedString(format(capped(stream.inbound)))
            server.foregroundColor = Theme.inbound
            result += server
        }
        return result
    }

    /// Whether either direction exceeds the display cap.
    private var isCapped: Bool {
        stream.outbound.count > Self.displayCap || stream.inbound.count > Self.displayCap
    }

    private func capped(_ bytes: [UInt8]) -> [UInt8] {
        bytes.count > Self.displayCap ? Array(bytes.prefix(Self.displayCap)) : bytes
    }

    private func format(_ bytes: [UInt8]) -> String {
        showHex ? hexDump(bytes) : printableASCII(bytes)
    }

    /// Non-printable bytes become `.` so binary framing (e.g. TLS records) stays
    /// legible rather than corrupting the terminal-style view.
    private func printableASCII(_ bytes: [UInt8]) -> String {
        String(bytes.map { byte in
            if byte == 0x0A || byte == 0x0D || byte == 0x09 { return Character(UnicodeScalar(byte)) }
            return (0x20 ... 0x7E).contains(byte) ? Character(UnicodeScalar(byte)) : "."
        })
    }

    private func hexDump(_ bytes: [UInt8]) -> String {
        var lines = [String]()
        for offset in stride(from: 0, to: bytes.count, by: 16) {
            let chunk = bytes[offset ..< min(offset + 16, bytes.count)]
            let hex = chunk.map { String(format: "%02x", $0) }.joined(separator: " ")
            let ascii = chunk.map { (0x20 ... 0x7E).contains($0) ? String(UnicodeScalar($0)) : "." }.joined()
            // `%-47@` does not pad NSString, so a short final row's ASCII column
            // would misalign; pad the hex column ourselves.
            let paddedHex = hex.padding(toLength: 47, withPad: " ", startingAt: 0)
            lines.append(String(format: "%04x  %@  %@", offset, paddedHex, ascii))
        }
        return lines.joined(separator: "\n")
    }
}
