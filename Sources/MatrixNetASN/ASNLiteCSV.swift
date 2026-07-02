import Foundation

/// Parses rows of the DB-IP ASN Lite CSV (`start,end,asn,"organisation"`).
/// Only the organisation field is ever quoted (it may contain commas and
/// doubled quotes); the address and number fields never are.
public enum ASNLiteCSV {
    public struct Line: Equatable, Sendable {
        public let start: String
        public let end: String
        public let number: UInt32
        public let organization: String
    }

    /// Parses one CSV row, or returns `nil` for malformed rows and AS0
    /// placeholders (unrouted space).
    public static func parseLine(_ line: String) -> Line? {
        let fields = line.split(separator: ",", maxSplits: 3, omittingEmptySubsequences: false)
        guard fields.count == 4 else { return nil }
        guard let number = UInt32(fields[2]), number != 0 else { return nil }
        let start = fields[0].trimmingCharacters(in: .whitespacesAndNewlines)
        let end = fields[1].trimmingCharacters(in: .whitespacesAndNewlines)
        guard !start.isEmpty, !end.isEmpty else { return nil }
        return Line(start: start, end: end, number: number, organization: unquoted(String(fields[3])))
    }

    /// Strips a surrounding quote pair and unescapes doubled quotes; unquoted
    /// values pass through trimmed.
    private static func unquoted(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2, trimmed.hasPrefix("\""), trimmed.hasSuffix("\"") else { return trimmed }
        return String(trimmed.dropFirst().dropLast()).replacingOccurrences(of: "\"\"", with: "\"")
    }
}
