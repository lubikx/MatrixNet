import Foundation
import MatrixNetModel
import Testing
@testable import MatrixNetASN

@Suite("ASNDatabase")
struct ASNDatabaseTests {
    private func address(_ text: String) -> IPAddress {
        IPAddress(text) ?? .v4(0)
    }

    private func sample() -> ASNDatabase {
        ASNDatabase(records: [
            ASNDatabase.Record(
                start: address("1.0.0.0"),
                end: address("1.0.0.255"),
                number: 13335,
                organization: "Cloudflare, Inc."
            ),
            ASNDatabase.Record(
                start: address("8.8.8.0"),
                end: address("8.8.8.255"),
                number: 15169,
                organization: "Google LLC"
            ),
            ASNDatabase.Record(
                start: address("2606:4700::"),
                end: address("2606:4700:ffff:ffff:ffff:ffff:ffff:ffff"),
                number: 13335,
                organization: "Cloudflare, Inc."
            )
        ])
    }

    @Test("looks up IPv4 addresses inside a range, including its boundaries")
    func ipv4Lookup() {
        let database = sample()
        #expect(database.lookup(address("8.8.8.8")) == ASNInfo(number: 15169, organization: "Google LLC"))
        #expect(database.lookup(address("1.0.0.0"))?.number == 13335)
        #expect(database.lookup(address("1.0.0.255"))?.number == 13335)
        #expect(database.lookup(address("9.9.9.9")) == nil)
        #expect(database.lookup(address("1.0.1.0")) == nil)
    }

    @Test("looks up IPv6 addresses")
    func ipv6Lookup() {
        let database = sample()
        let hit = database.lookup(address("2606:4700:4700::1111"))
        #expect(hit == ASNInfo(number: 13335, organization: "Cloudflare, Inc."))
        #expect(database.lookup(address("2001:db8::1")) == nil)
    }

    @Test("normalises IPv4-mapped IPv6 addresses to the IPv4 table")
    func mappedIPv4() {
        #expect(sample().lookup(address("::ffff:8.8.8.8"))?.number == 15169)
    }

    @Test("serialises and parses back to an equivalent database")
    func roundTrip() throws {
        let data = sample().serialized()
        let parsed = try #require(ASNDatabase(data: data))
        #expect(parsed.lookup(address("8.8.8.8")) == ASNInfo(number: 15169, organization: "Google LLC"))
        #expect(parsed.lookup(address("2606:4700::1")) == ASNInfo(number: 13335, organization: "Cloudflare, Inc."))
        #expect(parsed.hasIPv6)
        #expect(parsed.hasIPv4)
        #expect(!parsed.isEmpty)
    }

    @Test("round-trips non-ASCII and long organisation names")
    func organisationEncoding() throws {
        let longName = String(repeating: "ü", count: 300)
        let database = ASNDatabase(records: [
            ASNDatabase.Record(
                start: address("5.0.0.0"), end: address("5.0.0.255"), number: 9121, organization: "Türk Telekom"
            ),
            ASNDatabase.Record(
                start: address("6.0.0.0"), end: address("6.0.0.255"), number: 7, organization: longName
            )
        ])
        let parsed = try #require(ASNDatabase(data: database.serialized()))
        #expect(parsed.lookup(address("5.0.0.1"))?.organization == "Türk Telekom")
        #expect(parsed.lookup(address("6.0.0.1"))?.organization == longName)
    }

    @Test("an empty database reports empty, has no IPv6, and matches nothing")
    func empty() {
        let database = ASNDatabase(records: [])
        #expect(database.isEmpty)
        #expect(!database.hasIPv6)
        #expect(database.lookup(address("8.8.8.8")) == nil)
    }

    @Test("rejects truncated data")
    func truncated() {
        let good = sample().serialized()
        // Chop the file at various points: inside the organisation table, the
        // IPv4 table, and the IPv6 table. All must fail to parse.
        for keep in [3, 8, good.count / 2, good.count - 1] {
            #expect(ASNDatabase(data: good.prefix(keep)) == nil, "prefix(\(keep)) should be rejected")
        }
        #expect(ASNDatabase(data: Data()) == nil)
    }

    @Test("rejects a corrupt count field without a giant allocation")
    func rejectsHugeCount() {
        // orgCount = 0xFFFFFFFF with no data behind it. The parser must fail the
        // guard cheaply, not try to reserve ~68 GB of capacity first.
        #expect(ASNDatabase(data: Data([0xFF, 0xFF, 0xFF, 0xFF])) == nil)
        // A valid org table but a bogus v4 count.
        var data = Data([0, 0, 0, 0]) // 0 orgs
        data.append(contentsOf: [0xFF, 0xFF, 0xFF, 0xFF]) // v4Count = 4.29e9
        #expect(ASNDatabase(data: data) == nil)
    }

    @Test("rejects records whose organisation index is out of bounds")
    func corruptOrganisationIndex() {
        // One org, one v4 record pointing at org index 7 (out of bounds).
        var data = Data()
        func u16(_ value: UInt16) {
            data.append(UInt8(value >> 8))
            data.append(UInt8(value & 0xFF))
        }
        func u32(_ value: UInt32) {
            for shift in stride(from: 24, through: 0, by: -8) {
                data.append(UInt8(value >> UInt32(shift) & 0xFF))
            }
        }
        u32(1) // orgCount
        u16(2)
        data.append(contentsOf: Array("ok".utf8))
        u32(1) // v4count
        u32(0x0100_0000) // start 1.0.0.0
        u32(0x0100_00FF) // end 1.0.0.255
        u32(13335) // asn
        u32(7) // orgIndex — out of bounds
        u32(0) // v6count
        #expect(ASNDatabase(data: data) == nil)
    }

    @Test("drops records whose families are mixed")
    func mixedFamilyRecord() {
        let database = ASNDatabase(records: [
            ASNDatabase.Record(
                start: address("1.0.0.0"), end: address("2606:4700::"), number: 1, organization: "broken"
            )
        ])
        #expect(database.isEmpty)
    }
}

@Suite("ASNLiteCSV")
struct ASNLiteCSVTests {
    @Test("parses a quoted organisation containing commas")
    func quotedOrganisation() throws {
        let line = try #require(ASNLiteCSV.parseLine(#"1.0.0.0,1.0.0.255,13335,"Cloudflare, Inc.""#))
        #expect(line.start == "1.0.0.0")
        #expect(line.end == "1.0.0.255")
        #expect(line.number == 13335)
        #expect(line.organization == "Cloudflare, Inc.")
    }

    @Test("parses an unquoted organisation")
    func unquotedOrganisation() throws {
        let line = try #require(ASNLiteCSV.parseLine("8.8.8.0,8.8.8.255,15169,Google LLC"))
        #expect(line.organization == "Google LLC")
        #expect(line.number == 15169)
    }

    @Test("unescapes doubled quotes inside a quoted organisation")
    func escapedQuotes() throws {
        let line = try #require(ASNLiteCSV.parseLine(#"9.9.9.0,9.9.9.255,19281,"Quad9 ""PCH""""#))
        #expect(line.organization == #"Quad9 "PCH""#)
    }

    @Test("parses IPv6 rows")
    func ipv6Row() throws {
        let line = try #require(ASNLiteCSV.parseLine(#"2606:4700::,2606:4700::ffff,13335,"Cloudflare, Inc.""#))
        #expect(line.start == "2606:4700::")
        #expect(line.end == "2606:4700::ffff")
    }

    @Test("rejects malformed rows and AS0 placeholders")
    func rejects() {
        #expect(ASNLiteCSV.parseLine("") == nil)
        #expect(ASNLiteCSV.parseLine("not,a,row") == nil)
        #expect(ASNLiteCSV.parseLine("1.0.0.0,1.0.0.255,zero,Org") == nil)
        #expect(ASNLiteCSV.parseLine("1.0.0.0,1.0.0.255,0,Not routed") == nil)
    }
}

@Suite("ASNUpdatePolicy")
struct ASNUpdatePolicyTests {
    @Test("never-checked always checks; recent check throttles; stale check re-checks")
    func schedule() {
        let now = Date()
        #expect(ASNUpdatePolicy.shouldCheck(now: now, lastChecked: nil))
        #expect(!ASNUpdatePolicy.shouldCheck(now: now, lastChecked: now.addingTimeInterval(-3600)))
        #expect(ASNUpdatePolicy.shouldCheck(now: now, lastChecked: now.addingTimeInterval(-8 * 24 * 3600)))
    }

    @Test("valid databases are non-empty and carry IPv6; garbage and empty are rejected")
    func validation() {
        func record(_ start: String, _ end: String) -> ASNDatabase.Record {
            ASNDatabase.Record(
                start: IPAddress(start) ?? .v4(0),
                end: IPAddress(end) ?? .v4(0),
                number: 13335,
                organization: "CF"
            )
        }
        let full = ASNDatabase(records: [
            record("1.0.0.0", "1.0.0.255"),
            record("2606:4700::", "2606:4700::ffff")
        ])
        #expect(ASNUpdatePolicy.isValidDatabase(full.serialized()))

        let v4Only = ASNDatabase(records: [record("1.0.0.0", "1.0.0.255")])
        #expect(!ASNUpdatePolicy.isValidDatabase(v4Only.serialized()))
        let v6Only = ASNDatabase(records: [record("2606:4700::", "2606:4700::ffff")])
        #expect(!ASNUpdatePolicy.isValidDatabase(v6Only.serialized()))
        #expect(!ASNUpdatePolicy.isValidDatabase(Data([0, 0, 0, 9])))
        #expect(!ASNUpdatePolicy.isValidDatabase(ASNDatabase(records: []).serialized()))
    }

    @Test("downloads when forced or missing, throttles otherwise")
    func downloadDecision() {
        let now = Date()
        #expect(ASNUpdatePolicy.shouldDownload(hasDatabase: false, force: false, now: now, lastChecked: now))
        #expect(ASNUpdatePolicy.shouldDownload(hasDatabase: true, force: true, now: now, lastChecked: now))
        #expect(!ASNUpdatePolicy.shouldDownload(hasDatabase: true, force: false, now: now, lastChecked: now))
        #expect(ASNUpdatePolicy.shouldDownload(hasDatabase: true, force: false, now: now, lastChecked: nil))
    }

    @Test("records the check on success, or on failure only with a usable database")
    func recordDecision() {
        #expect(ASNUpdatePolicy.shouldRecordCheck(succeeded: true, hasDatabase: false))
        #expect(ASNUpdatePolicy.shouldRecordCheck(succeeded: false, hasDatabase: true))
        #expect(!ASNUpdatePolicy.shouldRecordCheck(succeeded: false, hasDatabase: false))
    }
}
