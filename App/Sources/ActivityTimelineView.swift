import Foundation
import MatrixNetModel
import SwiftUI

/// The Usage tab's "Timeline" mode: one heat strip per app showing when it was
/// active over the selected window — hourly cells for Today, daily cells for
/// multi-day windows. Built from the persisted hourly usage (no packet capture).
struct ActivityTimelineView: View {
    let timeline: ActivityTimeline
    @Environment(AppModel.self) private var model

    private static let topApps = 30
    private static let appColumnWidth: CGFloat = 190
    private static let totalColumnWidth: CGFloat = 72
    private static let iconSize: CGFloat = 16
    private static let cellHeight: CGFloat = 16
    private static let axisLabelWidth: CGFloat = 56

    /// Best-effort app-name → icon from the live connection set; a historical app
    /// that is no longer running falls back to a generic mark.
    private var icons: [String: NSImage] {
        var result: [String: NSImage] = [:]
        for connection in model.connections {
            let name = connection.app.displayName
            if result[name] == nil, let icon = AppIconResolver.shared.cachedIcon(for: connection.app) {
                result[name] = icon
            }
        }
        return result
    }

    private var scale: ActivityTimelineScale {
        ActivityTimelineScale.build(hours: timeline.hours)
    }

    var body: some View {
        if timeline.rows.isEmpty {
            ContentUnavailableView(
                "No Activity Yet",
                systemImage: "chart.bar.xaxis",
                description: Text("Activity will appear here, by hour or day, as your apps use the network.")
            )
            .frame(maxWidth: .infinity, minHeight: 240)
        } else {
            Panel {
                let icons = icons
                let maxBucket = timeline.rows.flatMap(\.buckets).max() ?? 1

                VStack(alignment: .leading, spacing: 12) {
                    header(scale)
                    axisHeader(scale)
                    Divider().opacity(0.55)
                    VStack(alignment: .leading, spacing: 7) {
                        ForEach(timeline.rows.prefix(Self.topApps), id: \.app) { row in
                            rowView(row, icons: icons, maxBucket: maxBucket, scale: scale)
                        }
                    }
                }
            }
        }
    }

    private func header(_ scale: ActivityTimelineScale) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("Activity by Time")
                        .font(.headline)
                    Text(bucketUnitTitle(scale.bucketUnit))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Theme.accent.opacity(0.12), in: Capsule())
                }
                Text("Each column is a time bucket. Empty cells mean no recorded traffic.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }

            Spacer(minLength: 12)

            legend
        }
    }

    private var legend: some View {
        HStack(spacing: 8) {
            legendItem("No traffic", color: Color.primary.opacity(0.06), stroke: Color.primary.opacity(0.12))
            HStack(spacing: 3) {
                ForEach([0.28, 0.52, 0.82], id: \.self) { opacity in
                    RoundedRectangle(cornerRadius: 2, style: .continuous)
                        .fill(Theme.accent.opacity(opacity))
                        .frame(width: 14, height: 10)
                }
            }
            Text("More data")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .fixedSize()
    }

    private func legendItem(_ title: LocalizedStringKey, color: Color, stroke: Color) -> some View {
        HStack(spacing: 4) {
            RoundedRectangle(cornerRadius: 2, style: .continuous)
                .fill(color)
                .overlay(
                    RoundedRectangle(cornerRadius: 2, style: .continuous)
                        .strokeBorder(stroke)
                )
                .frame(width: 14, height: 10)
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private func bucketUnitTitle(_ unit: ActivityTimelineScale.BucketUnit) -> LocalizedStringKey {
        switch unit {
        case .hour: "Hourly buckets"
        case .day: "Daily buckets"
        }
    }

    private func axisHeader(_ scale: ActivityTimelineScale) -> some View {
        HStack(spacing: 8) {
            Text("App")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: Self.appColumnWidth, alignment: .leading)

            axisLabels(scale)
                .frame(height: 16)

            Text("Total")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: Self.totalColumnWidth, alignment: .trailing)
        }
    }

    private func axisLabels(_ scale: ActivityTimelineScale) -> some View {
        GeometryReader { proxy in
            ZStack(alignment: .leading) {
                ForEach(scale.guideIndexes, id: \.self) { index in
                    Text(axisLabel(index: index, scale: scale))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .frame(
                            width: Self.axisLabelWidth,
                            alignment: axisAlignment(index: index, count: timeline.hours.count)
                        )
                        .position(
                            x: axisX(index: index, count: timeline.hours.count, width: proxy.size.width),
                            y: 8
                        )
                }
            }
        }
    }

    private func rowView(
        _ row: AppActivityRow,
        icons: [String: NSImage],
        maxBucket: UInt64,
        scale: ActivityTimelineScale
    ) -> some View {
        HStack(spacing: 8) {
            iconView(row.app, icons: icons)
            Text(row.app)
                .font(.callout)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(width: Self.appColumnWidth - Self.iconSize - 8, alignment: .leading)
            HStack(spacing: 2) {
                ForEach(Array(row.buckets.enumerated()), id: \.offset) { index, bytes in
                    RoundedRectangle(cornerRadius: 1)
                        .fill(cellColor(bytes, max: maxBucket))
                        .overlay(
                            RoundedRectangle(cornerRadius: 1)
                                .strokeBorder(cellStroke(bytes))
                        )
                        .frame(height: Self.cellHeight)
                        .frame(maxWidth: .infinity)
                        .help(cellHelp(app: row.app, index: index, bytes: bytes, scale: scale))
                }
            }
            Text(Format.bytes(row.total))
                .font(Theme.mono(10))
                .monospacedDigit()
                .foregroundStyle(.secondary)
                .frame(width: Self.totalColumnWidth, alignment: .trailing)
        }
    }

    @ViewBuilder
    private func iconView(_ app: String, icons: [String: NSImage]) -> some View {
        if let image = icons[app] {
            Image(nsImage: image).resizable().frame(width: Self.iconSize, height: Self.iconSize)
        } else {
            Image(systemName: "app.dashed")
                .foregroundStyle(.secondary)
                .frame(width: Self.iconSize, height: Self.iconSize)
        }
    }

    /// Log-scaled intensity so a few heavy buckets don't wash out lighter activity.
    private func cellColor(_ bytes: UInt64, max: UInt64) -> Color {
        guard bytes > 0, max > 0 else { return Color.primary.opacity(0.06) }
        let intensity = log(Double(bytes) + 1) / log(Double(max) + 1)
        return Theme.accent.opacity(0.20 + 0.80 * intensity)
    }

    private func cellStroke(_ bytes: UInt64) -> Color {
        bytes == 0 ? Color.primary.opacity(0.08) : Color.clear
    }

    private func axisLabel(index: Int, scale: ActivityTimelineScale) -> String {
        guard index < timeline.hours.count else { return "" }
        return bucketLabel(timeline.hours[index], scale: scale)
    }

    private func bucketLabel(_ date: Date, scale: ActivityTimelineScale) -> String {
        switch scale.bucketUnit {
        case .hour:
            date.formatted(date: .omitted, time: .shortened)
        case .day:
            date.formatted(.dateTime.month(.defaultDigits).day(.defaultDigits))
        }
    }

    private func axisAlignment(index: Int, count: Int) -> Alignment {
        guard count > 1 else { return .center }
        if index == 0 { return .leading }
        if index == count - 1 { return .trailing }
        return .center
    }

    private func axisX(index: Int, count: Int, width: CGFloat) -> CGFloat {
        guard count > 1 else { return width / 2 }
        let raw = width * CGFloat(index) / CGFloat(count - 1)
        let inset = Self.axisLabelWidth / 2
        return min(max(raw, inset), max(inset, width - inset))
    }

    private func cellHelp(app: String, index: Int, bytes: UInt64, scale: ActivityTimelineScale) -> String {
        guard index < timeline.hours.count else { return Format.bytes(bytes) }
        let value = bytes == 0 ? String(localized: "No traffic") : Format.bytes(bytes)
        return "\(app) - \(bucketLabel(timeline.hours[index], scale: scale)): \(value)"
    }
}
