import AppKit
import MatrixNetModel
import SwiftUI
import XCTest

@MainActor
final class EncryptionInteractionTests: XCTestCase {
    func testSwitchGroupingAndInspectSelectedEndpoint() async throws {
        _ = NSApplication.shared
        let observations = [
            flow("Browser", 1, "AES-256-GCM", "X25519"),
            EncryptionObservation(
                appName: "Browser",
                endpoint: endpoint(2),
                negotiation: CipherNegotiation(
                    protocolName: "TLS 1.2",
                    clientCipher: "ChaCha20-Poly1305",
                    serverCipher: "ChaCha20-Poly1305",
                    keyExchange: "ECDHE",
                    evidence: "TLS ServerHello"
                ),
                interfaceName: "utun4"
            ),
            flow("Terminal", 3, "RC4", "curve25519-sha256"),
            EncryptionObservation(appName: "Terminal", endpoint: endpoint(3))
        ]
        let report = EncryptionReportView(observations: observations, isCapturing: true, openPackets: {})
        let host = NSHostingView(rootView: report)
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 900, height: 680),
            styleMask: .borderless,
            backing: .buffered,
            defer: false
        )
        window.contentView = host
        defer { window.contentView = nil }
        host.layoutSubtreeIfNeeded()

        let picker = try XCTUnwrap(views(host).compactMap { $0 as? NSSegmentedControl }.first)
        let table = try XCTUnwrap(views(host).compactMap { $0 as? NSTableView }.first)
        XCTAssertEqual(picker.segmentCount, 3)
        XCTAssertEqual(table.numberOfRows, 4)
        try await choose(1, on: picker, host: host, rowCount: 2)
        try await choose(2, on: picker, host: host, rowCount: 3)

        // The endpoint with two flows sorts first. The remaining peers sort by address.
        let endpointTable = try XCTUnwrap(views(host).compactMap { $0 as? NSTableView }.first)
        endpointTable.selectRowIndexes(IndexSet(integer: 2), byExtendingSelection: false)
        try await waitForLayout(host) { self.texts(in: host).contains("ECDHE") }
        let inspector = texts(in: host)
        XCTAssertTrue(inspector.contains("ECDHE"), "The selected endpoint's suite names ECDHE")
        XCTAssertTrue(inspector.contains("TLS 1.2 · utun4"), "Show the observed capture interface")
        XCTAssertTrue(inspector.contains("Suite key exchange (resumption unknown)"), "\(inspector)")
        XCTAssertFalse(inspector.contains("curve25519-sha256"))
        try await choose(0, on: picker, host: host, rowCount: 4)
    }

    private func choose(_ segment: Int, on picker: NSSegmentedControl, host: NSView, rowCount: Int) async throws {
        picker.selectedSegment = segment
        XCTAssertTrue(picker.sendAction(picker.action, to: picker.target))
        try await waitForLayout(host) {
            self.views(host).compactMap { $0 as? NSTableView }.first?.numberOfRows == rowCount
        }
        let table = try XCTUnwrap(views(host).compactMap { $0 as? NSTableView }.first)
        XCTAssertEqual(table.numberOfRows, rowCount)
    }

    private func waitForLayout(_ host: NSView, until matches: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(2)
        repeat {
            host.layoutSubtreeIfNeeded()
            if matches() {
                return
            }
            try await Task.sleep(for: .milliseconds(10))
        } while ContinuousClock.now < deadline
    }

    private func views(_ view: NSView) -> [NSView] {
        [view] + view.subviews.flatMap(views)
    }

    private func texts(in view: NSView) -> [String] {
        views(view).compactMap { item in
            if let text = item as? NSTextView {
                return text.string
            }
            if let field = item as? NSTextField {
                return field.stringValue
            }
            return item.accessibilityValue() as? String
        }
    }

    private func endpoint(_ suffix: UInt32) -> Endpoint {
        Endpoint(address: .v4(0xC000_0200 + suffix), port: 443)
    }

    private func flow(_ app: String, _ peer: UInt32, _ cipher: String, _ group: String) -> EncryptionObservation {
        EncryptionObservation(appName: app, endpoint: endpoint(peer), negotiation: CipherNegotiation(
            protocolName: app == "Terminal" ? "SSH" : "TLS 1.3",
            clientCipher: cipher,
            serverCipher: cipher,
            keyExchange: group,
            evidence: group
        ))
    }
}
