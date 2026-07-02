import Darwin
import Testing
@testable import MatrixNetCapture

/// The `_IOR`/`_IOW`/`_IOWR` macros are unavailable in Swift, so the request
/// codes are recomputed from their definitions. Pin them against the values the
/// C headers produce (captured from `<net/bpf.h>` / `<sys/sockio.h>` on macOS;
/// `BIOCSWANTPKTAP` is private, derived from xnu's `_IOWR('B', 127, u_int)`).
@Suite("BPF ioctl codes")
struct BPFIoctlTests {
    @Test("request codes match the C headers")
    func codesMatchHeaders() {
        #expect(IOCTL.bIOCGBLEN == 0x4004_4266)
        #expect(IOCTL.bIOCSBLEN == 0xC004_4266)
        #expect(IOCTL.bIOCGDLT == 0x4004_426A)
        #expect(IOCTL.bIOCSETIF == 0x8020_426C)
        #expect(IOCTL.bIOCIMMEDIATE == 0x8004_4270)
        #expect(IOCTL.bIOCSDLT == 0x8004_4278)
        #expect(IOCTL.bIOCSWantPKTAP == 0xC004_427F)
        #expect(IOCTL.siocIFCreate == 0xC020_6978)
        #expect(IOCTL.siocIFDestroy == 0x8020_6979)
    }

    @Test("ifreq name round-trips through the fixed-size field")
    func ifreqRoundTrip() {
        let request = ifreq(name: "pktap0")
        #expect(request.interfaceName == "pktap0")
    }

    @Test("ifreq truncates to IFNAMSIZ-1 and stays NUL-terminated")
    func ifreqTruncation() {
        let long = String(repeating: "x", count: 40)
        let request = ifreq(name: long)
        #expect(request.interfaceName == String(repeating: "x", count: 15))
    }

    @Test("an empty ifreq name reads back empty")
    func ifreqEmpty() {
        #expect(ifreq(name: "").interfaceName.isEmpty)
    }
}
