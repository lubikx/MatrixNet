import Foundation

/// Remembers apps whose code-signature verdict wasn't ready while they still
/// had an active connection, so a verdict that arrives *after* a short-lived
/// process exited can still fire the advisory unsigned-process watchpoint.
///
/// Signature evaluation runs in the background and can take seconds for large
/// binaries; a one-shot process's connections are usually gone by then, and a
/// live-connections-only check would never alert on exactly the processes the
/// rule exists for. Entries expire after `ttl` so an evaluation that never
/// completes (e.g. the binary was deleted) can't pin memory.
public struct PendingSignatureChecks: Sendable {
    public struct Entry: Sendable, Equatable {
        public let key: String
        public let app: String

        public init(key: String, app: String) {
            self.key = key
            self.app = app
        }
    }

    private var recorded: [String: (app: String, firstSeen: Date)] = [:]
    private let ttl: TimeInterval

    public init(ttl: TimeInterval = 30) {
        self.ttl = ttl
    }

    /// Remembers that `app` (cache key `key`, e.g. its executable path) awaits
    /// a verdict. Re-recording an existing key does not restart its TTL clock:
    /// the entry expires `ttl` after the first sighting.
    public mutating func record(key: String, app: String, now: Date) {
        guard recorded[key] == nil else { return }
        recorded[key] = (app, now)
    }

    /// Removes the entry for `key` and returns its app name, or `nil` when the
    /// key wasn't pending. Call when a verdict lands (whatever it says).
    @discardableResult
    public mutating func resolve(key: String) -> String? {
        recorded.removeValue(forKey: key)?.app
    }

    /// The entries still awaiting a verdict, pruning any past the TTL.
    public mutating func entries(now: Date) -> [Entry] {
        recorded = recorded.filter { now.timeIntervalSince($0.value.firstSeen) <= ttl }
        return recorded.map { Entry(key: $0.key, app: $0.value.app) }.sorted { $0.key < $1.key }
    }
}
