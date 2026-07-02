import Testing
@testable import MatrixNetModel

@Suite("NetworkInterfaceClass")
struct NetworkInterfaceClassTests {
    @Test("recognises tunnel interfaces by prefix")
    func tunnels() {
        for name in ["utun0", "utun10", "ipsec0", "ppp0", "tun2", "tap1"] {
            #expect(NetworkInterfaceClass.isTunnel(name), "\(name) should be a tunnel")
        }
        for name in ["en0", "lo0", "awdl0", ""] {
            #expect(!NetworkInterfaceClass.isTunnel(name), "\(name) should not be a tunnel")
        }
    }

    @Test("physical egress means an enX interface")
    func physicalEgress() {
        for name in ["en0", "en1", "en12"] {
            #expect(NetworkInterfaceClass.isPhysicalEgress(name), "\(name) should be physical egress")
        }
        for name in ["utun2", "lo0", "awdl0", "llw0", "pktap0", "bridge0", "gif0", ""] {
            #expect(!NetworkInterfaceClass.isPhysicalEgress(name), "\(name) should not be physical egress")
        }
    }
}
