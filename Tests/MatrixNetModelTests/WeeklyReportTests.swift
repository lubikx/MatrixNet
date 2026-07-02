import Foundation
import Testing
@testable import MatrixNetModel

@Suite("WeeklyReportBuilder")
struct WeeklyReportBuilderTests {
    private func row(_ app: String, _ country: String, _ host: String, _ out: UInt64) -> UsageRow {
        UsageRow(
            periodStart: Date(timeIntervalSince1970: 0),
            app: app,
            host: host,
            country: country,
            bytesIn: 0,
            bytesOut: out
        )
    }

    @Test("summarises totals, top apps, countries, and domains")
    func summary() {
        let current = [
            row("Safari", "US", "apple.com", 100),
            row("Safari", "US", "icloud.com", 50),
            row("Backup", "DE", "backblaze.com", 400)
        ]
        let report = WeeklyReportBuilder.build(
            current: current,
            previous: [],
            start: Date(timeIntervalSince1970: 0),
            end: Date(timeIntervalSince1970: 604_800)
        )
        #expect(report.totalBytesOut == 550)
        #expect(report.topApps.first?.app == "Backup")
        #expect(report.topCountries.first?.country == "DE")
        #expect(report.topDomains.first?.host == "backblaze.com")
    }

    @Test("flags apps and countries new this week versus the previous week")
    func newThisWeek() {
        let previous = [row("Safari", "US", "apple.com", 10)]
        let current = [
            row("Safari", "US", "apple.com", 10),
            row("Sketchy", "RU", "unknown.example", 999)
        ]
        let report = WeeklyReportBuilder.build(
            current: current,
            previous: previous,
            start: Date(timeIntervalSince1970: 0),
            end: Date(timeIntervalSince1970: 604_800)
        )
        #expect(report.newApps == ["Sketchy"])
        #expect(report.newCountries == ["RU"])
    }

    @Test("computes week-over-week total delta")
    func delta() {
        let previous = [row("A", "US", "a.com", 100)]
        let current = [row("A", "US", "a.com", 250)]
        let report = WeeklyReportBuilder.build(
            current: current,
            previous: previous,
            start: Date(timeIntervalSince1970: 0),
            end: Date(timeIntervalSince1970: 604_800)
        )
        #expect(report.totalBytes == 250)
        #expect(report.previousTotalBytes == 100)
    }

    @Test("ignores empty/placeholder countries and hosts in the 'new' lists")
    func ignoresPlaceholders() {
        let current = [
            row("A", "", "", 100),
            row("A", "—", "·other", 100)
        ]
        let report = WeeklyReportBuilder.build(
            current: current,
            previous: [],
            start: Date(timeIntervalSince1970: 0),
            end: Date(timeIntervalSince1970: 604_800)
        )
        #expect(report.newCountries.isEmpty)
    }

    @Test("renders a non-empty Markdown document")
    func markdown() {
        let report = WeeklyReportBuilder.build(
            current: [row("Safari", "US", "apple.com", 100)],
            previous: [],
            start: Date(timeIntervalSince1970: 0),
            end: Date(timeIntervalSince1970: 604_800)
        )
        let markdown = WeeklyReportMarkdown.render(report)
        #expect(markdown.contains("# "))
        #expect(markdown.contains("Safari"))
        #expect(markdown.contains("apple.com"))
    }
}
