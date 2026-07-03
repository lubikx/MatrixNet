import Testing
@testable import MatrixNetModel

@Suite("Connection action payload")
struct ConnectionActionPayloadTests {
    @Test("domain endpoint uses host and port")
    func domainEndpointUsesHostAndPort() {
        let payload = ConnectionActionPayloadBuilder.build(
            appName: "Safari",
            remoteHost: "example.com",
            remoteIP: "93.184.216.34",
            remotePort: 443
        )

        #expect(payload.endpointText == "example.com:443")
    }

    @Test("missing host falls back to IP")
    func missingHostFallsBackToIP() {
        for host in [nil, "", "   "] as [String?] {
            let payload = ConnectionActionPayloadBuilder.build(
                appName: "curl",
                remoteHost: host,
                remoteIP: "1.1.1.1",
                remotePort: 53
            )

            #expect(payload.remoteHost == "1.1.1.1")
            #expect(payload.endpointText == "1.1.1.1:53")
        }
    }

    @Test("port is preserved as UInt16")
    func portIsPreserved() {
        let payload = ConnectionActionPayloadBuilder.build(
            appName: "nc",
            remoteHost: nil,
            remoteIP: "203.0.113.9",
            remotePort: 65535
        )

        #expect(payload.remotePort == 65535)
    }

    @Test("packet search query combines app and display host")
    func packetSearchQueryCombinesAppAndDisplayHost() {
        let domainPayload = ConnectionActionPayloadBuilder.build(
            appName: "Mail",
            remoteHost: "imap.example.com",
            remoteIP: "198.51.100.10",
            remotePort: 993
        )
        let ipPayload = ConnectionActionPayloadBuilder.build(
            appName: "Mail",
            remoteHost: nil,
            remoteIP: "198.51.100.10",
            remotePort: 993
        )

        #expect(domainPayload.packetSearchQuery == "Mail imap.example.com")
        #expect(ipPayload.packetSearchQuery == "Mail 198.51.100.10")
    }
}
