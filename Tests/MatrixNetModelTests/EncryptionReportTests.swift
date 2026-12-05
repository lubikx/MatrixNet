import Foundation
import Testing
@testable import MatrixNetModel

struct EncryptionReportTests {
    private let host = Endpoint(address: .v4(0xC000_0201), port: 443)
    private func flow(_ client: String, _ server: String, kex: String? = nil) -> EncryptionObservation {
        EncryptionObservation(appName: "Terminal", endpoint: host, negotiation: CipherNegotiation(
            protocolName: "SSH", clientCipher: client, serverCipher: server, keyExchange: kex, evidence: "SSH NEWKEYS"
        ))
    }

    @Test func cipherGroupsCountAFlowOncePerSelectedCipher() throws {
        let symmetric = flow("AES-256-GCM", "AES-256-GCM", kex: "curve25519-sha256")
        let asymmetric = flow("AES-256-GCM", "RC4", kex: "mlkem768x25519-sha256")
        let unknown = EncryptionObservation(appName: "Browser", endpoint: host)
        let groups = EncryptionReport.groups([symmetric, asymmetric, unknown], by: .cipher)
        let aes = try #require(groups.first { $0.id == .cipher("AES-256-GCM") })
        #expect(aes.observations.map(\.id) == [symmetric.id, asymmetric.id])
        #expect(aes.rating == .modernAEAD)
        let rc4 = try #require(groups.first { $0.id == .cipher("RC4") })
        #expect(rc4.observations.map(\.id) == [asymmetric.id])
        #expect(rc4.rating == .avoid)
        #expect(groups.first { $0.id == .cipher(nil) }?.rating == .unknown)
    }

    @Test func applicationAndEndpointGroupsKeepAllDirectionsAndUnknowns() {
        let uneven = flow("AES-256-GCM", "RC4")
        let unknown = EncryptionObservation(appName: "Browser", endpoint: host, hostname: "web.example")
        let otherPort = Endpoint(address: host.address, port: 8443)
        let other = EncryptionObservation(appName: "Browser", endpoint: otherPort, hostname: "web.example")
        let flows = [uneven, unknown, other]
        let apps = EncryptionReport.groups(flows, by: .application)
        #expect(apps.first { $0.id == .application("Terminal") }?.rating == .mixed)
        #expect(apps.first { $0.id == .application("Browser") }?.observations.count == 2)
        let endpoints = EncryptionReport.groups(flows, by: .endpoint)
        #expect(endpoints.count == 2)
        #expect(endpoints.first { $0.id == .endpoint(host) }?.observations.count == 2)
        #expect(endpoints.first { $0.id == .endpoint(host) }?.rating == .mixed)
    }

    @Test func endpointGroupingKeepsIPv6PortsUnambiguous() throws {
        let address = try #require(IPAddress("2001:db8::1"))
        let observations = [UInt16(443), 8443].map {
            EncryptionObservation(appName: "Browser", endpoint: Endpoint(address: address, port: $0))
        }
        let groups = EncryptionReport.groups(observations, by: .endpoint)
        #expect(groups.map(\.id.name) == ["[2001:db8::1]:443", "[2001:db8::1]:8443"])
    }

    @Test(arguments: ["TLS 1.0", "TLS 1.1", "TLS 1.2"])
    func legacySuiteDoesNotProveThisHandshakeExchangedKeys(_ version: String) {
        #expect(KeyExchangeRating.classify("ECDHE", protocolName: version) == .suiteOnly)
        #expect(KeyExchangeRating.classify("PSK", protocolName: version) == .suiteOnly)
        #expect(KeyExchangeRating.classify(nil, protocolName: version) == .unknown)
    }

    @Test func classificationsRequireRecognizedAlgorithms() {
        #expect(DataCipherRating.classify("AES-128-CTR") == .nonAEAD)
        #expect(DataCipherRating.classify("ChaCha20-Poly1305") == .modernAEAD)
        #expect(DataCipherRating.classify("made-up-AES-256-GCM") == .unknown)
        #expect(KeyExchangeRating.classify("X25519MLKEM768", protocolName: "TLS 1.3") == .hybrid)
        #expect(KeyExchangeRating.classify("mlkem768x25519-sha256", protocolName: "SSH") == .hybrid)
        #expect(KeyExchangeRating.classify("mlkem768nistp256-sha256", protocolName: "SSH") == .hybrid)
        #expect(KeyExchangeRating.classify("mlkem1024nistp384-sha384", protocolName: "SSH") == .hybrid)
        #expect(KeyExchangeRating.classify("X25519", protocolName: "TLS 1.3") == .classical)
        #expect(KeyExchangeRating.classify("PSK + X25519MLKEM768", protocolName: "TLS 1.3") == .hybrid)
        #expect(KeyExchangeRating.classify("PSK + X25519", protocolName: "TLS 1.3") == .classical)
        #expect(KeyExchangeRating.classify("PSK", protocolName: "TLS 1.3") == .preShared)
        #expect(KeyExchangeRating.classify("Curve25519 (WireGuard)", protocolName: "WireGuard") == .wireGuard)
        #expect(KeyExchangeRating.classify("unsupported-mlkem", protocolName: "TLS 1.3") == .unknown)
        #expect(KeyExchangeRating.classify("MLKEM768X25519-SHA256", protocolName: "SSH") == .unknown)
        #expect(KeyExchangeRating.classify("X25519MLKEM768", protocolName: "SSH") == .unknown)
        #expect(KeyExchangeRating.classify(nil, protocolName: "SSH") == .unknown)
    }
}
