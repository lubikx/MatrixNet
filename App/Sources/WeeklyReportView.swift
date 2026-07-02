import MatrixNetModel
import SwiftUI
import UniformTypeIdentifiers

/// A sheet presenting the weekly network report as rendered Markdown, with an
/// export action. Built from the persisted usage history — no capture required.
struct WeeklyReportView: View {
    let report: WeeklyReport
    @Environment(\.dismiss) private var dismiss

    private var markdown: String {
        WeeklyReportMarkdown.render(report) { Format.bytes($0) }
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

    /// Renders the Markdown into an AttributedString, preserving line breaks
    /// (the report is a bullet list, which the inline-only parser would collapse).
    private var attributed: AttributedString {
        var result = AttributedString()
        for (index, line) in markdown.components(separatedBy: "\n").enumerated() {
            if index > 0 { result += AttributedString("\n") }
            if let parsed = try? AttributedString(markdown: line) {
                result += parsed
            } else {
                result += AttributedString(line)
            }
        }
        return result
    }

    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "network-report.md"
        panel.allowedContentTypes = [UTType(filenameExtension: "md") ?? .plainText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? markdown.write(to: url, atomically: true, encoding: .utf8)
    }
}
