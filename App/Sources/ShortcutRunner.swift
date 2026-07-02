import Foundation

/// Runs a macOS Shortcut by name via the `shortcuts` CLI. Used only to carry out
/// a watchpoint action the user configured themselves — MatrixNet never runs a
/// shortcut from any other source. The app is not sandboxed, so it can launch
/// the tool directly; failures are swallowed (the action is best-effort).
enum ShortcutRunner {
    static func run(_ name: String) {
        let shortcuts = "/usr/bin/shortcuts"
        guard FileManager.default.isExecutableFile(atPath: shortcuts) else { return }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: shortcuts)
        process.arguments = ["run", name]
        try? process.run()
    }
}
