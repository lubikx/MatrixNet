import Foundation
import MatrixNetModel
import Testing
@testable import MatrixNetThreat

@Suite("ThreatDatabase")
struct ThreatDatabaseTests {
    private func value(_ text: String) -> UInt32 {
        (IPAddress(text)?.bytes ?? []).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
    }

    private func sample() -> ThreatDatabase {
        ThreatDatabase(addresses: [
            value("203.0.113.7"),
            value("8.8.8.8"),
            value("198.51.100.23")
        ])
    }

    @Test("flags listed addresses and clears unlisted ones")
    func membership() throws {
        let database = sample()
        #expect(try database.contains(#require(IPAddress("8.8.8.8"))))
        #expect(try database.contains(#require(IPAddress("203.0.113.7"))))
        #expect(try !database.contains(#require(IPAddress("1.1.1.1"))))
    }

    @Test("IPv6 addresses are never flagged (list is IPv4)")
    func ipv6Miss() throws {
        #expect(try !sample().contains(#require(IPAddress("2606:4700:4700::1111"))))
    }

    @Test("serialises and parses back to an equivalent database")
    func roundTrip() throws {
        let data = sample().serialized()
        let parsed = try #require(ThreatDatabase(data: data))
        #expect(parsed.count == 3)
        #expect(try parsed.contains(#require(IPAddress("198.51.100.23"))))
        #expect(try !parsed.contains(#require(IPAddress("10.0.0.1"))))
    }

    @Test("rejects truncated data")
    func truncated() {
        // Claims 5 records but carries none.
        #expect(ThreatDatabase(data: Data([0, 0, 0, 5])) == nil)
    }

    @Test("an empty database reports empty and matches nothing")
    func empty() throws {
        let database = ThreatDatabase(addresses: [])
        #expect(database.isEmpty)
        #expect(try !database.contains(#require(IPAddress("8.8.8.8"))))
    }

    // MARK: - Categories (format v2)

    private func categorised() -> ThreatDatabase {
        ThreatDatabase(
            addresses: [value("8.8.8.8"), value("203.0.113.7")],
            torExits: [value("203.0.113.7"), value("192.0.2.99")]
        )
    }

    @Test("categorises addresses as blocklist, tor exit, both, or neither")
    func categories() throws {
        let database = categorised()
        #expect(try database.categories(for: #require(IPAddress("8.8.8.8"))) == [.blocklist])
        #expect(try database.categories(for: #require(IPAddress("203.0.113.7"))) == [.blocklist, .torExit])
        #expect(try database.categories(for: #require(IPAddress("192.0.2.99"))) == [.torExit])
        #expect(try database.categories(for: #require(IPAddress("1.1.1.1"))).isEmpty)
        #expect(try database.categories(for: #require(IPAddress("2606:4700:4700::1111"))).isEmpty)
    }

    @Test("a tor-only address is not a blocklist threat")
    func torOnlyIsNotBlocklist() throws {
        let database = categorised()
        #expect(try !database.contains(#require(IPAddress("192.0.2.99"))))
        #expect(database.hasTorExits)
        #expect(!sample().hasTorExits)
    }

    @Test("v2 round-trip preserves both sections")
    func v2RoundTrip() throws {
        let parsed = try #require(ThreatDatabase(data: categorised().serialized()))
        #expect(try parsed.categories(for: #require(IPAddress("203.0.113.7"))) == [.blocklist, .torExit])
        #expect(try parsed.categories(for: #require(IPAddress("192.0.2.99"))) == [.torExit])
        #expect(parsed.count == 2)
        #expect(parsed.hasTorExits)
    }

    @Test("legacy v1 bytes parse with an empty tor section")
    func v1Compatibility() throws {
        // A true v1 file is exactly the blocklist head with no tail at all.
        var v1 = Data()
        func append(_ value: UInt32) {
            for shift in stride(from: 24, through: 0, by: -8) {
                v1.append(UInt8(value >> UInt32(shift) & 0xFF))
            }
        }
        let sorted = [value("203.0.113.7"), value("8.8.8.8"), value("198.51.100.23")].sorted()
        append(UInt32(sorted.count))
        sorted.forEach(append)

        let parsed = try #require(ThreatDatabase(data: v1))
        #expect(try parsed.contains(#require(IPAddress("8.8.8.8"))))
        #expect(!parsed.hasTorExits)
        #expect(try parsed.categories(for: #require(IPAddress("8.8.8.8"))) == [.blocklist])
    }

    @Test("v1 readers see only the sorted blocklist head of a v2 file")
    func v1ReaderForwardCompatibility() {
        let bytes = [UInt8](categorised().serialized())
        /// Parse the head exactly the way the shipped v1 reader does.
        func readUInt32(_ offset: Int) -> UInt32 {
            (0 ..< 4).reduce(UInt32(0)) { $0 << 8 | UInt32(bytes[offset + $1]) }
        }
        let count = Int(readUInt32(0))
        #expect(count == 2)
        #expect(bytes.count >= 4 + count * 4) // the v1 guard the old reader applies
        let head = (0 ..< count).map { readUInt32(4 + $0 * 4) }
        #expect(head == head.sorted())
        #expect(head.contains(value("8.8.8.8")))
        #expect(!head.contains(value("192.0.2.99"))) // tor-only stays out of the v1 head
    }

    @Test("rejects a truncated tor tail")
    func truncatedTorTail() {
        let good = categorised().serialized()
        #expect(ThreatDatabase(data: good.prefix(good.count - 1)) == nil)
        // A v1 head whose appended tail claims records it does not carry.
        let claimed = Data([0, 0, 0, 1, 0, 0, 0, 42, 0, 0, 0, 5])
        #expect(ThreatDatabase(data: claimed) == nil)
    }
}

@Suite("ThreatUpdatePolicy")
struct ThreatUpdatePolicyTests {
    @Test("never-checked always checks")
    func neverChecked() {
        #expect(ThreatUpdatePolicy.shouldCheck(now: Date(), lastChecked: nil))
    }

    @Test("checks again only after the interval elapses")
    func interval() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        let recent = now.addingTimeInterval(-3600)
        let old = now.addingTimeInterval(-ThreatUpdatePolicy.checkInterval - 1)
        #expect(!ThreatUpdatePolicy.shouldCheck(now: now, lastChecked: recent))
        #expect(ThreatUpdatePolicy.shouldCheck(now: now, lastChecked: old))
    }

    @Test("validates only well-formed v2 databases carrying both sections")
    func validation() {
        let good = ThreatDatabase(addresses: [1, 2, 3], torExits: [9]).serialized()
        #expect(ThreatUpdatePolicy.isValidDatabase(good))
        // A tor-less file is a stale v1 build: rejecting it keeps the rolling
        // asset from erasing tor-exit coverage after the format upgrade.
        #expect(!ThreatUpdatePolicy.isValidDatabase(ThreatDatabase(addresses: [1, 2, 3]).serialized()))
        #expect(!ThreatUpdatePolicy.isValidDatabase(ThreatDatabase(addresses: []).serialized()))
        #expect(!ThreatUpdatePolicy.isValidDatabase(Data([0, 1])))
    }

    @Test("with no database, download regardless of the throttle")
    func downloadWhenEmpty() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        let recent = now.addingTimeInterval(-60)
        #expect(ThreatUpdatePolicy.shouldDownload(hasDatabase: false, force: false, now: now, lastChecked: recent))
    }

    @Test("with a database, respect the throttle unless forced")
    func downloadThrottle() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        let recent = now.addingTimeInterval(-60)
        #expect(!ThreatUpdatePolicy.shouldDownload(hasDatabase: true, force: false, now: now, lastChecked: recent))
        #expect(ThreatUpdatePolicy.shouldDownload(hasDatabase: true, force: true, now: now, lastChecked: recent))
        let old = now.addingTimeInterval(-ThreatUpdatePolicy.checkInterval - 1)
        #expect(ThreatUpdatePolicy.shouldDownload(hasDatabase: true, force: false, now: now, lastChecked: old))
    }

    @Test("record the check on success; on failure only when a database exists")
    func recordCheck() {
        #expect(ThreatUpdatePolicy.shouldRecordCheck(succeeded: true, hasDatabase: false))
        #expect(ThreatUpdatePolicy.shouldRecordCheck(succeeded: false, hasDatabase: true))
        #expect(!ThreatUpdatePolicy.shouldRecordCheck(succeeded: false, hasDatabase: false))
    }
}
