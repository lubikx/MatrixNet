/// Multi-term packet-list search: splits the query on whitespace and requires
/// every term to substring-match at least one field (case-insensitive). Callers
/// pass both the raw and the display form of an address-bearing field, so a
/// query in either form — "8.8.8.8:53" from the DNS-leak banner, or the domain
/// the user reads on screen — keeps matching regardless of the domains toggle.
public enum PacketSearch {
    public static func matches(query: String, fields: [String]) -> Bool {
        let terms = query
            .lowercased()
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        guard !terms.isEmpty else { return true }

        let lowered = fields.map { $0.lowercased() }
        return terms.allSatisfy { term in
            lowered.contains { $0.contains(term) }
        }
    }
}
