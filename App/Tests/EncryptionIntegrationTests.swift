import AppKit
import MatrixNetModel
import MatrixNetXPC
import SwiftUI
import XCTest

@MainActor
final class EncryptionIntegrationTests: XCTestCase {
    func testOrderedXPCDeliveryAndSessionIsolation() async {
        let first = WirePacketBatch.encode([wireGuardPacket(reply: false)])
        let second = WirePacketBatch.encode([wireGuardPacket(reply: true)])
        let delivered = expectation(description: "Both ordered XPC batches reached the main actor")
        delivered.expectedFulfillmentCount = 2
        let fresh = expectation(description: "New receiver starts with no prior handshake")
        var updates: [[EncryptionObservation]] = []
        let receiver = CaptureBatchReceiver { rows, _, observations in
            XCTAssertEqual(rows.count, 1)
            updates.append(observations ?? [])
            delivered.fulfill()
        }
        let newSession = CaptureBatchReceiver { _, _, observations in
            XCTAssertEqual(observations?.count, 1)
            XCTAssertNil(observations?.first?.negotiation)
            fresh.fulfill()
        }
        receiver.didCapture(first)
        receiver.didCapture(second)
        newSession.didCapture(second)
        await fulfillment(of: [delivered, fresh], timeout: 8)
        XCTAssertEqual(updates.count, 2)
        XCTAssertNil(updates.first?.first?.negotiation)
        let last = updates.last?.first
        XCTAssertEqual(last?.id, updates.first?.first?.id)
        XCTAssertEqual(last?.endpoint.address, .v4(0xC000_0202))
        XCTAssertEqual(last?.appName, "Tailscale")
        XCTAssertEqual(last?.negotiation?.protocolName, "WireGuard")
    }

    func testNativeReportLaysOutEmptyWaitingAndObservedStates() {
        _ = NSApplication.shared
        let peer = Endpoint(address: .v6(high: 0, low: 1), port: 2222)
        let flow = EncryptionObservation(appName: "ssh", endpoint: peer, negotiation: CipherNegotiation(
            protocolName: "SSH",
            clientCipher: "AES-256-GCM",
            serverCipher: "RC4",
            keyExchange: "curve25519-sha256",
            evidence: "KEXINIT + NEWKEYS"
        ))
        for (observations, capturing) in [([], false), ([], true), ([flow], true), ([flow], false)] {
            let frame = NSRect(x: 0, y: 0, width: 900, height: 640)
            let report = EncryptionReportView(observations: observations, isCapturing: capturing, openPackets: {})
            let host = NSHostingView(rootView: report)
            let window = NSWindow(contentRect: frame, styleMask: .borderless, backing: .buffered, defer: false)
            window.contentView = host
            host.layoutSubtreeIfNeeded()
            XCTAssertEqual(host.bounds.size, frame.size)
            let tables = descendants(of: host).compactMap { $0 as? NSTableView }
            if observations.isEmpty {
                XCTAssertTrue(tables.isEmpty)
            } else {
                XCTAssertEqual(tables.first?.numberOfRows, 2, "Different directional ciphers form two rows")
            }
        }
    }

    private func descendants(of view: NSView) -> [NSView] {
        view.subviews + view.subviews.flatMap { descendants(of: $0) }
    }

    private func wireGuardPacket(reply: Bool) -> WirePacket {
        let size = reply ? 92 : 148
        let local: [UInt8] = [192, 0, 2, 1]
        let remote: [UInt8] = [192, 0, 2, 2]
        var ip: [UInt8] = [0x45, 0, 0, UInt8(28 + size), 0, 0, 0, 0, 64, 17, 0, 0]
        ip += reply ? remote + local : local + remote
        var data = [UInt8](repeating: 1, count: size)
        data.replaceSubrange(0 ..< 8, with: [reply ? 2 : 1, 0, 0, 0, reply ? 8 : 9, 0, 0, 0])
        if reply {
            data.replaceSubrange(8 ..< 12, with: [9, 0, 0, 0])
        }
        ip += [0xA2, 0xA9, 0xA2, 0xA9, 0, UInt8(size + 8), 0, 0]
        ip += data
        return WirePacket(
            timestamp: reply ? 2 : 1,
            pid: 0,
            processName: "Tailscale",
            interfaceName: "en0",
            direction: reply ? 2 : 1,
            dlt: 12,
            originalLength: ip.count,
            data: Data(ip)
        )
    }
}
