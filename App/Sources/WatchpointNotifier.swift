import Foundation
import MatrixNetModel
import UserNotifications

/// Posts a system notification for a watchpoint firing. The engine already
/// rate-limits, so this just formats and delivers.
@MainActor
final class WatchpointNotifier {
    private var authorizationRequested = false

    func notify(_ firing: WatchpointFiring) {
        requestAuthorizationIfNeeded()
        let content = UNMutableNotificationContent()
        content.title = title(for: firing.trigger)
        // The app + detail are already-localized/verbatim values; a bare "app:
        // detail" needs no catalog key (and a `%@: %@` key would be a phantom).
        content.body = "\(firing.app): \(firing.detail)"
        content.sound = .default
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }

    private func requestAuthorizationIfNeeded() {
        guard !authorizationRequested else { return }
        authorizationRequested = true
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    private func title(for trigger: WatchpointTrigger) -> String {
        switch trigger {
        case .threatConnection: String(localized: "Watchpoint: threat connection")
        case .torExit: String(localized: "Watchpoint: Tor exit")
        case .newCountry: String(localized: "Watchpoint: new country")
        case .unsignedProcess: String(localized: "Watchpoint: unsigned process")
        case .dnsLeak: String(localized: "Watchpoint: DNS leak")
        case .highUpload: String(localized: "Watchpoint: high upload")
        }
    }
}
