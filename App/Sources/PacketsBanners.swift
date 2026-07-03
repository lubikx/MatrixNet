import MatrixNetModel
import SwiftUI

/// Warns when cleartext DNS is escaping the system's VPN/proxy tunnel — a
/// privacy hole even while everything else is tunnelled. Extracted from
/// `PacketsView` (which is at its type-length budget); the parent owns the
/// filter state and passes the reactions in.
struct PacketsDNSLeakBanner: View {
    let leaks: [DNSLeakEvent]
    let onShowPackets: (DNSLeakBannerSummary) -> Void
    let onDismiss: () -> Void

    var body: some View {
        if let summary = DNSLeakBannerSummary.build(from: leaks.map(\.evidence)) {
            let evidence = summary.primary
            let appName = evidence.app.isEmpty ? String(localized: "Unknown") : evidence.app
            let evidenceText = String(
                localized: "\(appName) sent DNS to \(evidence.destination) via \(evidence.interfaceName)."
            )
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.danger)
                    .frame(width: 18)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("DNS leak detected")
                            .font(.caption.weight(.semibold))
                            .lineLimit(1)
                        if summary.extraCount > 0 {
                            Text(verbatim: "+\(summary.extraCount)")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Text(verbatim: evidenceText)
                        .font(.caption2)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text("Route this app's DNS through the VPN/proxy, or disable DNS leak alerts in Settings.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .layoutPriority(1)
                Spacer(minLength: 8)
                Button {
                    onShowPackets(summary)
                } label: {
                    Label("Show packets", systemImage: "line.3.horizontal.decrease.circle")
                }
                .controlSize(.small)
                .help("Filter the packet list to this DNS flow.")
                Button {
                    onDismiss()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .help("Hide this warning")
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(Theme.danger.opacity(0.12))
        }
    }
}

/// Shown when a search or filter hides every row of a list (packets,
/// connections, history), with a one-click way back to the full list.
struct FilteredResultsEmptyState: View {
    let title: LocalizedStringKey
    let message: LocalizedStringKey
    let onClearFilters: () -> Void

    var body: some View {
        VStack(spacing: 12) {
            Image(systemName: "line.3.horizontal.decrease.circle")
                .font(.system(size: 34))
                .foregroundStyle(.secondary)
            Text(title)
                .font(.title3.weight(.semibold))
            Text(message)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button {
                onClearFilters()
            } label: {
                Label("Clear filters", systemImage: "xmark.circle")
            }
            .buttonStyle(.bordered)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }
}
