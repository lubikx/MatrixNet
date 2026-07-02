import Foundation
import MatrixNetModel
import MatrixNetThreat

// Converts the public-domain IPsum aggregate plus the Tor bulk exit list into
// MatrixNet's compact binary threat table (format v2: the v1 blocklist table
// with an appended Tor-exit section; format documented on `ThreatDatabase`).
// Run via `scripts/build-threatlist.sh`.
//
// IPsum (https://github.com/stamparm/ipsum) is released under the Unlicense
// (public domain). The Tor exit list comes from check.torproject.org.
//
// Usage: ThreatConvert <ipsum.txt> <torexits.txt> <output.dat>

let arguments = CommandLine.arguments
guard arguments.count == 4 else {
    FileHandle.standardError.write(Data("usage: ThreatConvert <ipsum.txt> <torexits.txt> <output.dat>\n".utf8))
    exit(2)
}

/// Parses one-IPv4-per-line text (optional trailing columns; `#` comments),
/// returning the addresses as sorted 32-bit values. IPv6 lines are skipped.
func parseAddresses(path: String) -> [UInt32]? {
    guard let content = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
    var addresses = Set<UInt32>()
    for rawLine in content.split(separator: "\n") {
        let line = rawLine.trimmingCharacters(in: .whitespaces)
        guard !line.isEmpty, !line.hasPrefix("#") else { continue }
        // Lines are "IP" or "IP<TAB>count"; take the first whitespace field.
        let first = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).first.map(String.init) ?? line
        guard case let .v4(value)? = IPAddress(first) else { continue }
        addresses.insert(value)
    }
    return addresses.sorted()
}

guard let blocklist = parseAddresses(path: arguments[1]) else {
    FileHandle.standardError.write(Data("cannot read \(arguments[1])\n".utf8))
    exit(1)
}

guard let torExits = parseAddresses(path: arguments[2]) else {
    FileHandle.standardError.write(Data("cannot read \(arguments[2])\n".utf8))
    exit(1)
}

guard !blocklist.isEmpty, !torExits.isEmpty else {
    FileHandle.standardError.write(Data("error: a source parsed to zero addresses; refusing to write\n".utf8))
    exit(1)
}

let data = ThreatDatabase(addresses: blocklist, torExits: torExits).serialized()
do {
    try data.write(to: URL(fileURLWithPath: arguments[3]))
    print("wrote \(blocklist.count) blocklist + \(torExits.count) tor-exit IPv4 addresses "
        + "(\(data.count) bytes) to \(arguments[3])")
} catch {
    FileHandle.standardError.write(Data("write failed: \(error)\n".utf8))
    exit(1)
}
