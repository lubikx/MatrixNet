import Foundation

/// A weekly network "health report": the traffic summary, the busiest apps,
/// countries and domains, and what is new this week versus last — turning the
/// silently-accumulated usage history into something worth opening each week.
public struct WeeklyReport: Equatable, Sendable, Identifiable {
    public var id: Date {
        end
    }

    public let start: Date
    public let end: Date
    public let totalBytes: UInt64
    public let previousTotalBytes: UInt64
    public let totalBytesIn: UInt64
    public let totalBytesOut: UInt64
    public let topApps: [AppUsage]
    public let topCountries: [CountryUsage]
    public let topDomains: [DomainUsage]
    /// Apps that sent/received traffic this week but not last week.
    public let newApps: [String]
    /// Countries reached this week but not last week.
    public let newCountries: [String]
}

/// Builds a `WeeklyReport` from two windows of hourly usage rows.
public enum WeeklyReportBuilder {
    /// Placeholder host/country markers that are not real destinations.
    private static let placeholders: Set<String> = ["", "—", "·other", "ZZ", "XX", "??"]

    public static func build(
        current: [UsageRow],
        previous: [UsageRow],
        start: Date,
        end: Date,
        topN: Int = 5
    ) -> WeeklyReport {
        let totals = UsageReport.totals(current)
        let previousTotals = UsageReport.totals(previous)

        let currentApps = Set(current.map(\.app))
        let previousApps = Set(previous.map(\.app))
        let currentCountries = Set(current.map(\.country).filter { !placeholders.contains($0) })
        let previousCountries = Set(previous.map(\.country))

        return WeeklyReport(
            start: start,
            end: end,
            totalBytes: totals.bytesIn + totals.bytesOut,
            previousTotalBytes: previousTotals.bytesIn + previousTotals.bytesOut,
            totalBytesIn: totals.bytesIn,
            totalBytesOut: totals.bytesOut,
            topApps: Array(UsageReport.byApp(current).prefix(topN)),
            topCountries: Array(
                UsageReport.byCountry(current).filter { !placeholders.contains($0.country) }.prefix(topN)
            ),
            topDomains: Array(
                UsageReport.byDomain(current, app: nil).filter { !placeholders.contains($0.host) }.prefix(topN)
            ),
            newApps: currentApps.subtracting(previousApps).sorted(),
            newCountries: currentCountries.subtracting(previousCountries).sorted()
        )
    }
}

/// Renders a `WeeklyReport` as a Markdown document for display and export.
public enum WeeklyReportMarkdown {
    /// The localizable section labels, injected by the app (the pure model has
    /// no access to the app's string catalog). Defaults are English.
    public struct Labels: Sendable {
        public var title = "Network Report"
        public var summary = "Summary"
        public var totalTraffic = "Total traffic"
        public var vsLastWeek = "vs last week"
        public var downloaded = "Downloaded"
        public var uploaded = "Uploaded"
        public var newApps = "New apps online this week"
        public var newCountries = "New countries reached"
        public var topApps = "Top apps"
        public var topCountries = "Top countries"
        public var topDomains = "Top domains"

        public init() {}
    }

    public static func render(
        _ report: WeeklyReport,
        labels: Labels = Labels(),
        byteFormat: (UInt64) -> String = defaultBytes,
        countryFormat: (String) -> String = { $0 }
    ) -> String {
        var lines: [String] = []
        lines.append("# \(labels.title)")
        lines.append("")
        lines.append("**\(isoDate(report.start)) – \(isoDate(report.end))**")
        lines.append("")

        let delta = deltaDescription(current: report.totalBytes, previous: report.previousTotalBytes)
        lines.append("## \(labels.summary)")
        lines.append("- \(labels.totalTraffic): \(byteFormat(report.totalBytes)) (\(delta) \(labels.vsLastWeek))")
        lines.append("- \(labels.downloaded): \(byteFormat(report.totalBytesIn))")
        lines.append("- \(labels.uploaded): \(byteFormat(report.totalBytesOut))")
        lines.append("")

        if !report.newApps.isEmpty {
            lines.append("## \(labels.newApps)")
            for app in report.newApps {
                lines.append("- \(app)")
            }
            lines.append("")
        }
        if !report.newCountries.isEmpty {
            lines.append("## \(labels.newCountries)")
            lines.append("- " + report.newCountries.map(countryFormat).joined(separator: ", "))
            lines.append("")
        }

        appendTable(&lines, title: labels.topApps, rows: report.topApps.map {
            ($0.app, byteFormat($0.totals.bytesIn + $0.totals.bytesOut))
        })
        appendTable(&lines, title: labels.topCountries, rows: report.topCountries.map {
            (countryFormat($0.country), byteFormat($0.totals.bytesIn + $0.totals.bytesOut))
        })
        appendTable(&lines, title: labels.topDomains, rows: report.topDomains.map {
            ($0.host, byteFormat($0.totals.bytesIn + $0.totals.bytesOut))
        })
        return lines.joined(separator: "\n")
    }

    private static func appendTable(_ lines: inout [String], title: String, rows: [(String, String)]) {
        guard !rows.isEmpty else { return }
        lines.append("## \(title)")
        for (name, value) in rows {
            lines.append("- \(name): \(value)")
        }
        lines.append("")
    }

    private static func deltaDescription(current: UInt64, previous: UInt64) -> String {
        guard previous > 0 else { return current > 0 ? "new" : "±0%" }
        let change = (Double(current) - Double(previous)) / Double(previous) * 100
        let sign = change >= 0 ? "+" : ""
        return "\(sign)\(Int(change.rounded()))%"
    }

    private static func isoDate(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withFullDate]
        return formatter.string(from: date)
    }

    public static func defaultBytes(_ bytes: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(bytes)
        var index = 0
        while value >= 1024, index < units.count - 1 {
            value /= 1024
            index += 1
        }
        return index == 0 ? "\(bytes) B" : String(format: "%.1f %@", value, units[index])
    }
}
