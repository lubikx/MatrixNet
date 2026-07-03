import Foundation
import MatrixNetModel
import UserNotifications

/// One observed DNS leak: a process sending cleartext DNS out a physical
/// interface while the system routes through a tunnel.
struct DNSLeakEvent: Identifiable, Equatable {
    var id: String {
        evidence.id
    }

    let app: String
    let destination: String
    let interfaceName: String
    let lastSeen: Date

    var evidence: DNSLeakEvidence {
        DNSLeakEvidence(app: app, destination: destination, interfaceName: interfaceName, lastSeen: lastSeen)
    }
}

/// Posts a system notification when a DNS leak is observed. Advisory only —
/// MatrixNet never blocks. Gated by a preference and rate-limited by
/// `ThreatNotificationPolicy` so a chatty leaker does not flood Notification
/// Center.
@MainActor
final class DNSLeakNotifier {
    private var policy = ThreatNotificationPolicy()
    private var authorizationRequested = false

    /// Ask for notification authorization the first time the feature is enabled.
    func requestAuthorizationIfNeeded() {
        guard !authorizationRequested else { return }
        authorizationRequested = true
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    /// Posts a DNS-leak notification if the rate-limit policy allows it. Returns
    /// whether one was actually posted.
    @discardableResult
    func notify(_ leak: DNSLeakEvent, enabled: Bool, now: Date = Date()) -> Bool {
        guard enabled else { return false }
        guard policy.shouldNotify(key: leak.app + "\u{1F}" + leak.interfaceName, now: now) else { return false }
        requestAuthorizationIfNeeded()
        let content = UNMutableNotificationContent()
        content.title = String(localized: "DNS leak detected")
        content.body = String(
            localized: "\(leak.app) sent cleartext DNS to \(leak.destination) outside the VPN tunnel."
        )
        content.sound = .default
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
        return true
    }
}
