import Foundation
import MatrixNetModel

/// What kind of list a remote address appears on. `blocklist` is the IPsum
/// malicious-IP aggregate; `torExit` marks Tor exit nodes (advisory context,
/// not maliciousness — `contains(_:)` deliberately ignores it).
public enum ThreatCategory: UInt8, CaseIterable, Sendable {
    case blocklist = 0
    case torExit = 1
}

/// Membership test over sorted tables of flagged IPv4 addresses, using binary
/// search. The table is a compact binary blob built by
/// `scripts/build-threatlist.sh`.
///
/// Format v2 is the v1 blocklist table followed by an appended Tor-exit
/// section (both `UInt32` count + `count` big-endian `UInt32` IPv4 addresses,
/// sorted ascending). The tail is appended *after* the v1 table, so the format
/// is both backward compatible (older readers stop after the blocklist and
/// ignore the tail) and forward compatible (a legacy v1 file with no tail
/// loads with an empty Tor section).
public struct ThreatDatabase: Sendable {
    /// IPsum blocklist addresses as 32-bit integers, sorted ascending.
    private let addresses: [UInt32]
    /// Tor exit-node addresses as 32-bit integers, sorted ascending.
    private let torExits: [UInt32]

    /// How many blocklist addresses the database holds.
    public var count: Int {
        addresses.count
    }

    /// Whether the database carries no addresses in either section.
    public var isEmpty: Bool {
        addresses.isEmpty && torExits.isEmpty
    }

    /// Whether the database carries a Tor-exit section (format v2). The in-app
    /// updater requires this so a stale v1 file can never replace a current
    /// bundle and erase Tor-exit coverage.
    public var hasTorExits: Bool {
        !torExits.isEmpty
    }

    /// Whether the database carries blocklist addresses.
    public var hasBlocklist: Bool {
        !addresses.isEmpty
    }

    /// Builds from raw addresses (sorted defensively so lookups are correct).
    public init(addresses: [UInt32], torExits: [UInt32] = []) {
        self.addresses = addresses.sorted()
        self.torExits = torExits.sorted()
    }

    /// Loads the compact binary table. Returns `nil` if truncated/invalid.
    public init?(data: Data) {
        let bytes = [UInt8](data)
        guard bytes.count >= 4 else { return nil }
        func readUInt32(_ offset: Int) -> UInt32 {
            (0 ..< 4).reduce(UInt32(0)) { $0 << 8 | UInt32(bytes[offset + $1]) }
        }
        func readTable(_ offset: Int) -> (values: [UInt32], end: Int)? {
            guard bytes.count >= offset + 4 else { return nil }
            let count = Int(readUInt32(offset))
            guard count >= 0, bytes.count >= offset + 4 + count * 4 else { return nil }
            var values = [UInt32]()
            values.reserveCapacity(count)
            var cursor = offset + 4
            for _ in 0 ..< count {
                values.append(readUInt32(cursor))
                cursor += 4
            }
            return (values, cursor)
        }

        guard let head = readTable(0) else { return nil }
        // The builder writes sorted addresses; sort defensively all the same.
        addresses = head.values.sorted()

        if head.end == bytes.count {
            torExits = [] // legacy v1 file with no tail
        } else if let tail = readTable(head.end) {
            torExits = tail.values.sorted()
        } else {
            return nil
        }
    }

    /// Encodes the table to the compact binary format `init?(data:)` reads.
    public func serialized() -> Data {
        var data = Data(capacity: 8 + (addresses.count + torExits.count) * 4)
        func append(_ value: UInt32) {
            data.append(UInt8((value >> 24) & 0xFF))
            data.append(UInt8((value >> 16) & 0xFF))
            data.append(UInt8((value >> 8) & 0xFF))
            data.append(UInt8(value & 0xFF))
        }
        append(UInt32(addresses.count))
        for address in addresses {
            append(address)
        }
        append(UInt32(torExits.count))
        for address in torExits {
            append(address)
        }
        return data
    }

    /// Whether the address is on the malicious-IP blocklist. IPv4 only (the
    /// IPsum dataset); IPv6 always returns `false`. Tor-exit membership does
    /// not count — being a Tor exit is context, not maliciousness.
    public func contains(_ address: IPAddress) -> Bool {
        guard let value = v4Value(address) else { return false }
        return found(value, in: addresses)
    }

    /// Every list the address appears on (empty when it is on none).
    public func categories(for address: IPAddress) -> Set<ThreatCategory> {
        guard let value = v4Value(address) else { return [] }
        var result = Set<ThreatCategory>()
        if found(value, in: addresses) { result.insert(.blocklist) }
        if found(value, in: torExits) { result.insert(.torExit) }
        return result
    }

    private func v4Value(_ address: IPAddress) -> UInt32? {
        let bytes = address.unmappedIPv4.bytes
        guard bytes.count == 4 else { return nil }
        return bytes.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
    }

    private func found(_ value: UInt32, in table: [UInt32]) -> Bool {
        var low = 0
        var high = table.count - 1
        while low <= high {
            let mid = (low + high) / 2
            let candidate = table[mid]
            if value < candidate {
                high = mid - 1
            } else if value > candidate {
                low = mid + 1
            } else {
                return true
            }
        }
        return false
    }
}
