import MatrixNetModel
import SwiftUI
import UniformTypeIdentifiers

/// A sheet presenting the weekly network report as rendered Markdown, with an
/// export action. Built from the persisted usage history — no capture required.
struct WeeklyReportView: View {
    let report: WeeklyReport
    @Environment(\.dismiss) private var dismiss

    private var markdown: String {
        var labels = WeeklyReportMarkdown.Labels()
        labels.title = String(localized: "Network Report")
        labels.summary = String(localized: "Summary")
        labels.totalTraffic = String(localized: "Total traffic")
        labels.vsLastWeek = String(localized: "vs last week")
        labels.downloaded = String(localized: "Downloaded")
        labels.uploaded = String(localized: "Uploaded")
        labels.newApps = String(localized: "New apps online this week")
        labels.newCountries = String(localized: "New countries reached")
        labels.topApps = String(localized: "Top apps")
        labels.topCountries = String(localized: "Top countries")
        labels.topDomains = String(localized: "Top domains")
        return WeeklyReportMarkdown.render(
            report,
            labels: labels,
            byteFormat: { Format.bytes($0) },
            countryFormat: { Locale.current.localizedString(forRegionCode: $0) ?? $0 }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Label("Weekly Report", systemImage: "doc.text.magnifyingglass").font(.headline)
                Spacer()
                Button("Export…") { export() }
                Button("Done") { dismiss() }
            }
            .padding(12)
            Divider()
            ScrollView {
                Text(attributed)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
            }
        }
        .frame(minWidth: 480, minHeight: 460)
    }

    /// Renders the Markdown into a styled AttributedString. Parses each line
    /// *inline-only* (so `#`/`##`/`-` block markers aren't consumed into block
    /// intents that SwiftUI's `Text` then drops), and applies heading fonts and
    /// bullet glyphs by prefix so the report reads as a document, not flat text.
    private var attributed: AttributedString {
        var result = AttributedString()
        for (index, rawLine) in markdown.components(separatedBy: "\n").enumerated() {
            if index > 0 { result += AttributedString("\n") }
            if rawLine.hasPrefix("## ") {
                var heading = inline(String(rawLine.dropFirst(3)))
                heading.font = .headline
                result += heading
            } else if rawLine.hasPrefix("# ") {
                var heading = inline(String(rawLine.dropFirst(2)))
                heading.font = .title2.bold()
                result += heading
            } else if rawLine.hasPrefix("- ") {
                result += inline("•  " + rawLine.dropFirst(2))
            } else {
                result += inline(rawLine)
            }
        }
        return result
    }

    /// Inline-only Markdown parse (keeps **bold**, ignores block structure).
    private func inline(_ text: String) -> AttributedString {
        (try? AttributedString(
            markdown: text,
            options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        )) ?? AttributedString(text)
    }

    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "network-report.md"
        panel.allowedContentTypes = [UTType(filenameExtension: "md") ?? .plainText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? markdown.write(to: url, atomically: true, encoding: .utf8)
    }
}
