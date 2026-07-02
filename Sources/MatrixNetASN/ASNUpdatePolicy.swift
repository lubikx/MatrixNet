import Foundation

/// Pure, testable policy for the ASN auto-updater. The actual download and
/// file I/O live in the app; this type holds only the decisions so they can be
/// unit-tested without the network or filesystem.
public enum ASNUpdatePolicy {
    /// DB-IP publishes the ASN Lite dataset monthly, so a weekly check is
    /// ample to pick up a new month shortly after it lands.
    public static let checkInterval: TimeInterval = 7 * 24 * 60 * 60

    /// Whether an update check is due. A `nil` `lastChecked` (never checked)
    /// always returns `true`.
    public static func shouldCheck(
        now: Date,
        lastChecked: Date?,
        interval: TimeInterval = checkInterval
    ) -> Bool {
        guard let lastChecked else { return true }
        return now.timeIntervalSince(lastChecked) >= interval
    }

    /// Validates that downloaded bytes are a well-formed ASN database before
    /// they are allowed to replace the current one. Guards against truncated
    /// downloads or error pages served as `asn.dat`, and requires the IPv6
    /// section: the rolling `asn-latest` asset is always built with IPv6, so a
    /// file lacking it is malformed and must not erase IPv6 coverage.
    public static func isValidDatabase(_ data: Data) -> Bool {
        guard let database = ASNDatabase(data: data) else { return false }
        // Require *both* families: a file gutted either way (v4- or v6-only,
        // e.g. an upstream format change parsing to zero rows in one family)
        // must not replace a complete database and erase that family's coverage.
        return database.hasIPv4 && database.hasIPv6
    }

    /// Whether to attempt a download now. Downloads when forced, when no usable
    /// database exists yet (ignore the throttle so a fresh or mis-packaged
    /// install self-heals on launch), or when the throttle window has elapsed.
    public static func shouldDownload(
        hasDatabase: Bool,
        force: Bool,
        now: Date,
        lastChecked: Date?,
        interval: TimeInterval = checkInterval
    ) -> Bool {
        if force || !hasDatabase { return true }
        return shouldCheck(now: now, lastChecked: lastChecked, interval: interval)
    }

    /// Whether to record this check time (and thus throttle the next one). Record
    /// on success, or on failure only when a usable database already exists — an
    /// install with no database must keep retrying every launch until it gets one.
    public static func shouldRecordCheck(succeeded: Bool, hasDatabase: Bool) -> Bool {
        succeeded || hasDatabase
    }
}
