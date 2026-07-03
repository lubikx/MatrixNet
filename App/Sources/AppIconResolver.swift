import AppKit
import MatrixNetModel

/// Resolves and caches process icons by PID. Resolution (a synchronous
/// `NSRunningApplication` lookup) happens only in `prewarm`, called off the
/// scroll path during the periodic refresh; cell rendering reads the cache only,
/// so scrolling never blocks the main thread. A negative cache avoids repeated
/// lookups for daemons that have no icon.
@MainActor
final class AppIconResolver {
    static let shared = AppIconResolver()

    /// Keyed by PID *and* display name: the kernel recycles PIDs, and a cache
    /// keyed by PID alone kept showing the previous process's icon under the
    /// new process's name for the rest of the session. A reused PID with the
    /// same name resolves to the same executable, where the icon matches anyway.
    private struct Key: Hashable {
        let pid: Int32
        let name: String
    }

    private var cache: [Key: NSImage?] = [:]
    /// Dead processes' entries are never evicted individually; past this many
    /// the whole cache resets (live icons re-resolve on the next prewarm).
    private let maxEntries = 2048

    /// Cached icon for a process, or `nil` if unknown/uncached. Never performs a
    /// lookup, so it is safe to call during view rendering.
    func cachedIcon(for app: AppIdentity) -> NSImage? {
        cache[Key(pid: app.pid, name: app.displayName)].flatMap(\.self)
    }

    /// Resolves icons for any not-yet-seen processes. Call from the periodic
    /// refresh, not from rendering.
    func prewarm(_ apps: [AppIdentity]) {
        if cache.count > maxEntries {
            cache.removeAll(keepingCapacity: true)
        }
        for app in apps {
            let key = Key(pid: app.pid, name: app.displayName)
            if cache[key] == nil {
                cache[key] = NSRunningApplication(processIdentifier: app.pid)?.icon
            }
        }
    }
}
