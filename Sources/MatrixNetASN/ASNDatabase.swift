import Foundation
import MatrixNetModel

/// The autonomous-system attribution for an address: the AS number and the
/// operating organisation's name (e.g. 13335 / "Cloudflare, Inc.").
public struct ASNInfo: Equatable, Sendable {
    public let number: UInt32
    public let organization: String

    public init(number: UInt32, organization: String) {
        self.number = number
        self.organization = organization
    }
}

/// ASN lookup over sorted range tables, using binary search. The table is a
/// compact binary blob (built from the CC-BY DB-IP ASN Lite dataset by
/// `scripts/build-asn.sh`).
///
/// Format (all integers big-endian):
///   - `[orgCount: UInt32]` then `orgCount` × `[len: UInt16][UTF-8 bytes]` —
///     the deduplicated organisation-name table;
///   - `[v4count: UInt32]` then `v4count` records of
///     `[start: UInt32][end: UInt32][asn: UInt32][orgIndex: UInt32]` (16 B);
///   - `[v6count: UInt32]` then `v6count` records of
///     `[start: 16 B][end: 16 B][asn: UInt32][orgIndex: UInt32]` (40 B).
public struct ASNDatabase: Sendable {
    /// A builder input row: one address range attributed to one AS.
    public struct Record: Sendable {
        public let start: IPAddress
        public let end: IPAddress
        public let number: UInt32
        public let organization: String

        public init(start: IPAddress, end: IPAddress, number: UInt32, organization: String) {
            self.start = start
            self.end = end
            self.number = number
            self.organization = organization
        }
    }

    struct V4Range {
        let start: UInt32
        let end: UInt32
        let number: UInt32
        let orgIndex: Int
    }

    /// An IPv6 range, stored as the big-endian high/low 64-bit halves of the
    /// start and end addresses so lookups compare lexicographically without a
    /// 128-bit integer type.
    struct V6Range {
        let startHigh: UInt64
        let startLow: UInt64
        let endHigh: UInt64
        let endLow: UInt64
        let number: UInt32
        let orgIndex: Int
    }

    private let organizations: [String]
    private let v4Ranges: [V4Range]
    private let v6Ranges: [V6Range]

    /// Whether the database carries no ranges in either family.
    public var isEmpty: Bool {
        v4Ranges.isEmpty && v6Ranges.isEmpty
    }

    /// Whether the database carries an IPv6 section. The in-app updater
    /// requires this so a malformed or gutted file can never replace a
    /// complete one and erase IPv6 coverage.
    public var hasIPv6: Bool {
        !v6Ranges.isEmpty
    }

    /// Whether the database carries an IPv4 section — required alongside
    /// `hasIPv6` so a file gutted the *other* way (IPv6-only) can't replace a
    /// complete one either.
    public var hasIPv4: Bool {
        !v4Ranges.isEmpty
    }

    /// Builds from raw records, splitting them by family, deduplicating the
    /// organisation names, and sorting each table for binary search. Records
    /// mixing address families are dropped.
    public init(records: [Record]) {
        var organizations = [String]()
        var indexByOrg = [String: Int]()
        func orgIndex(_ name: String) -> Int {
            if let existing = indexByOrg[name] { return existing }
            organizations.append(name)
            indexByOrg[name] = organizations.count - 1
            return organizations.count - 1
        }

        var v4Ranges = [V4Range]()
        var v6Ranges = [V6Range]()
        for record in records {
            switch (record.start, record.end) {
            case let (.v4(start), .v4(end)):
                v4Ranges.append(V4Range(
                    start: start, end: end, number: record.number, orgIndex: orgIndex(record.organization)
                ))
            case let (.v6(startHigh, startLow), .v6(endHigh, endLow)):
                v6Ranges.append(V6Range(
                    startHigh: startHigh,
                    startLow: startLow,
                    endHigh: endHigh,
                    endLow: endLow,
                    number: record.number,
                    orgIndex: orgIndex(record.organization)
                ))
            default:
                continue
            }
        }
        v4Ranges.sort { $0.start < $1.start }
        v6Ranges.sort { ($0.startHigh, $0.startLow) < ($1.startHigh, $1.startLow) }

        self.organizations = organizations
        self.v4Ranges = v4Ranges
        self.v6Ranges = v6Ranges
    }

    /// Loads the compact binary table. Returns `nil` if truncated or if any
    /// record points at a missing organisation entry.
    public init?(data: Data) {
        let bytes = [UInt8](data)
        var cursor = 0

        func readUInt16() -> UInt16? {
            guard bytes.count >= cursor + 2 else { return nil }
            defer { cursor += 2 }
            return UInt16(bytes[cursor]) << 8 | UInt16(bytes[cursor + 1])
        }
        func readUInt32() -> UInt32? {
            guard bytes.count >= cursor + 4 else { return nil }
            defer { cursor += 4 }
            return (0 ..< 4).reduce(UInt32(0)) { $0 << 8 | UInt32(bytes[cursor + $1]) }
        }
        func readUInt64() -> UInt64? {
            guard bytes.count >= cursor + 8 else { return nil }
            defer { cursor += 8 }
            return (0 ..< 8).reduce(UInt64(0)) { $0 << 8 | UInt64(bytes[cursor + $1]) }
        }

        guard let orgCount = readUInt32().map(Int.init) else { return nil }
        // Cap every reservation by what the remaining bytes could possibly
        // hold: a corrupt/hostile count field (e.g. 0xFFFFFFFF) must fail the
        // parse cheaply, not attempt a multi-gigabyte allocation first.
        var organizations = [String]()
        organizations.reserveCapacity(min(orgCount, (bytes.count - cursor) / 2))
        for _ in 0 ..< orgCount {
            guard let length = readUInt16().map(Int.init), bytes.count >= cursor + length,
                  let name = String(bytes: bytes[cursor ..< cursor + length], encoding: .utf8)
            else { return nil }
            organizations.append(name)
            cursor += length
        }

        guard let v4Count = readUInt32().map(Int.init) else { return nil }
        var v4Ranges = [V4Range]()
        v4Ranges.reserveCapacity(min(v4Count, (bytes.count - cursor) / 16))
        for _ in 0 ..< v4Count {
            guard let start = readUInt32(), let end = readUInt32(),
                  let number = readUInt32(), let orgIndex = readUInt32().map(Int.init),
                  orgIndex < orgCount else { return nil }
            v4Ranges.append(V4Range(start: start, end: end, number: number, orgIndex: orgIndex))
        }

        guard let v6Count = readUInt32().map(Int.init) else { return nil }
        var v6Ranges = [V6Range]()
        v6Ranges.reserveCapacity(min(v6Count, (bytes.count - cursor) / 40))
        for _ in 0 ..< v6Count {
            guard let startHigh = readUInt64(), let startLow = readUInt64(),
                  let endHigh = readUInt64(), let endLow = readUInt64(),
                  let number = readUInt32(), let orgIndex = readUInt32().map(Int.init),
                  orgIndex < orgCount else { return nil }
            v6Ranges.append(V6Range(
                startHigh: startHigh,
                startLow: startLow,
                endHigh: endHigh,
                endLow: endLow,
                number: number,
                orgIndex: orgIndex
            ))
        }

        self.organizations = organizations
        self.v4Ranges = v4Ranges
        self.v6Ranges = v6Ranges
    }

    /// Encodes the table to the compact binary format `init?(data:)` reads.
    public func serialized() -> Data {
        var data = Data()
        func appendU16(_ value: UInt16) {
            data.append(UInt8(value >> 8))
            data.append(UInt8(value & 0xFF))
        }
        func appendU32(_ value: UInt32) {
            for shift in stride(from: 24, through: 0, by: -8) {
                data.append(UInt8(value >> UInt32(shift) & 0xFF))
            }
        }
        func appendU64(_ value: UInt64) {
            for shift in stride(from: 56, through: 0, by: -8) {
                data.append(UInt8(truncatingIfNeeded: value >> UInt64(shift)))
            }
        }

        appendU32(UInt32(organizations.count))
        for name in organizations {
            let utf8 = Array(name.utf8.prefix(Int(UInt16.max)))
            appendU16(UInt16(utf8.count))
            data.append(contentsOf: utf8)
        }

        appendU32(UInt32(v4Ranges.count))
        for range in v4Ranges {
            appendU32(range.start)
            appendU32(range.end)
            appendU32(range.number)
            appendU32(UInt32(range.orgIndex))
        }

        appendU32(UInt32(v6Ranges.count))
        for range in v6Ranges {
            appendU64(range.startHigh)
            appendU64(range.startLow)
            appendU64(range.endHigh)
            appendU64(range.endLow)
            appendU32(range.number)
            appendU32(UInt32(range.orgIndex))
        }
        return data
    }

    /// Looks up the AS attribution for an address, or `nil` when the address
    /// falls outside every known range. IPv4-mapped IPv6 addresses are
    /// normalised to IPv4 first.
    public func lookup(_ address: IPAddress) -> ASNInfo? {
        switch address.unmappedIPv4 {
        case let .v4(value):
            lookupV4(value)
        case let .v6(high, low):
            lookupV6(high: high, low: low)
        }
    }

    private func lookupV4(_ value: UInt32) -> ASNInfo? {
        var low = 0
        var high = v4Ranges.count - 1
        while low <= high {
            let mid = (low + high) / 2
            let range = v4Ranges[mid]
            if value < range.start {
                high = mid - 1
            } else if value > range.end {
                low = mid + 1
            } else {
                return ASNInfo(number: range.number, organization: organizations[range.orgIndex])
            }
        }
        return nil
    }

    private func lookupV6(high: UInt64, low: UInt64) -> ASNInfo? {
        var lower = 0
        var upper = v6Ranges.count - 1
        while lower <= upper {
            let mid = (lower + upper) / 2
            let range = v6Ranges[mid]
            if (high, low) < (range.startHigh, range.startLow) {
                upper = mid - 1
            } else if (high, low) > (range.endHigh, range.endLow) {
                lower = mid + 1
            } else {
                return ASNInfo(number: range.number, organization: organizations[range.orgIndex])
            }
        }
        return nil
    }
}
