import Foundation
import MatrixNetXPC
import XCTest

@MainActor
final class CaptureStartTests: XCTestCase {
    func testUnavailableHelperReportsAnErrorOnMainActor() async {
        let connection = NSXPCConnection(machServiceName: "org.matrixnet.test.\(UUID().uuidString)")
        connection.remoteObjectInterface = NSXPCInterface(with: CaptureControl.self)
        connection.resume()
        defer { connection.invalidate() }
        let done = expectation(description: "XPC transport error reaches the UI")
        CaptureXPC.start(on: connection) { started, message in
            MainActor.preconditionIsolated()
            XCTAssertFalse(started)
            XCTAssertFalse(message?.isEmpty ?? true)
            done.fulfill()
        }
        await fulfillment(of: [done], timeout: 8)
    }

    func testHelperRepliesOnMainActor() async {
        for started in [false, true] {
            let service = TestCaptureService(started: started)
            let listener = NSXPCListener.anonymous()
            listener.delegate = service
            listener.resume()
            let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
            connection.remoteObjectInterface = NSXPCInterface(with: CaptureControl.self)
            connection.resume()
            defer {
                connection.invalidate()
                listener.invalidate()
                withExtendedLifetime(service) {}
            }
            let done = expectation(description: "Capture start reply reaches the UI")
            CaptureXPC.start(on: connection) { result, message in
                MainActor.preconditionIsolated()
                XCTAssertEqual(result, started)
                XCTAssertEqual(message, started ? nil : "Capture unavailable")
                done.fulfill()
            }
            await fulfillment(of: [done], timeout: 8)
        }
    }
}

private final class TestCaptureService: NSObject, NSXPCListenerDelegate, CaptureControl {
    let started: Bool

    init(started: Bool) {
        self.started = started
    }

    func listener(_: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: CaptureControl.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func startCapture(bpfFilter _: String?, withReply reply: @escaping (Bool, String?) -> Void) {
        reply(started, started ? nil : "Capture unavailable")
    }

    func stopCapture() {}
    func handshake(withReply reply: @escaping (String) -> Void) {
        reply("test")
    }
}
