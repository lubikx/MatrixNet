# MatrixNet UI Interaction Improvements Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Improve MatrixNet's interaction layer for privacy/security power users, network debugging users, and lightweight IT/audit users: make the current state more actionable, make packet capture onboarding clearer, make filtering and row actions faster, and make watchpoints easier to start from. Existing monitoring, capture, attribution, persistence, and packet-dissection behavior stay functionally unchanged.

**Architecture:** Add small, pure, testable UI-support models in `MatrixNetModel`, then wire them into the existing SwiftUI views (`OverviewView`, `PacketsView`, `ConnectionsView`, `WatchpointsSettingsView`, `RootView`). SwiftUI changes are presentation/state-routing only. No changes to `NetworkStatisticsMonitor`, `ConnectionAggregator`, packet/NStat source selection, PKTAP/BPF capture, XPC contracts, packet parsers, watchpoint firing semantics, or database schemas.

**Tech Stack:** Swift 6, Swift Testing, SwiftUI, XcodeGen, String Catalogs (`.xcstrings`), existing release scripts.

---

## Scope

### In Scope

- Overview: add a compact "Needs Attention" / "All Clear" summary derived from existing state.
- Packets: replace the one-shot helper explanation with a stepwise capture readiness/onboarding state, and add quick protocol filters.
- Connections: add row context actions and a route from a connection/app to a matching packet search without changing table data.
- Watchpoints: add templates for common rules, preserving the existing editable `Watchpoint` model and persistence.
- Sidebar/status: expand the passive monitoring status bar into a small status center.
- Accessibility/keyboard polish: add stable labels, help text, and shortcuts where they reduce friction.
- Multilingual quality: all user-visible strings are catalogued and translated before each UI task is considered complete.

### Out of Scope

- No change to the "packet-derived data overlays NStat while capture is active" design decision.
- No new capture source, packet parser, protocol decoder, helper entitlement, XPC message, network request, or blocking/filtering behavior.
- No change to historical storage, usage bucketing, watchpoint rate limiting, or notification side effects.
- No redesign of visual identity, navigation sections, or existing feature set.

## Release Target

- Proposed version if all interaction tasks ship together: **1.10.0 / build 60**.
- If only accessibility/localization polish ships without new interaction surfaces, release as **1.9.4 / build 60** instead.
- Make the version choice before the documentation/release task. Do not bump versions in feature commits.

## Hard Gates

- TDD discipline: for every non-trivial behavior, write a failing Swift test first, run it, implement the smallest passing change, then refactor.
- UI glue without unit-testable logic must still have a written acceptance check before code, then pass build + signed smoke.
- Every new user-facing string must be in `App/Resources/Localizable.xcstrings` with English source plus `de`, `es`, `fr`, `ja`, `ko`, `zh-Hans`, `zh-Hant`.
- `scripts/check-localizations.py` must pass after every task that adds or changes UI text. It scans `App/Sources`, `Widget/Sources`, `App/Resources/Localizable.xcstrings`, and `Widget/Resources/Localizable.xcstrings`.
- Do not use `Text(verbatim:)` for UI labels, button titles, help text, accessibility labels, empty states, or menu items. Reserve it for dynamic data values.
- Prefer existing string keys where wording already matches. Do not create near-duplicate keys such as "Start capture" and "Start Capture" unless the UI intentionally needs different casing.
- Validate long-language layout with German/Spanish and dense CJK layout with Japanese/Korean/Chinese before release.

## Current Code Anchors

- `App/Sources/RootView.swift`: sidebar sections and `MonitorStatusBar`.
- `App/Sources/OverviewView.swift`: KPI strip and top dashboard panels.
- `App/Sources/ConnectionsView.swift`: app-grouped table, flat flow table, search, inspector, monitor/domain toolbar.
- `App/Sources/PacketsView.swift`: helper enable state, packet list, search, capture toolbar, Follow Stream, export.
- `App/Sources/PacketCaptureModel.swift`: `PacketRow`, `PacketCaptureModel.HelperState`, packet buffer, capture lifecycle.
- `App/Sources/WatchpointsSettingsView.swift`: watchpoint editor and `newRule()`.
- `Sources/MatrixNetModel/Watchpoint.swift`: persisted watchpoint model and engine.
- `App/Resources/Localizable.xcstrings`: app string catalog; source language `en`, required localizations `de/es/fr/ja/ko/zh-Hans/zh-Hant`.
- README translations: `README.md`, `README.de.md`, `README.es.md`, `README.fr.md`, `README.ja.md`, `README.ko.md`, `README.zh-CN.md`, `README.zh-Hant.md`.

---

## Task 0: Baseline And Branch Hygiene

**Purpose:** Start from a clean, reproducible baseline before changing UI behavior.

**Files:** None.

- [ ] Confirm clean worktree:
  - Run: `git status --short`
  - Expected: no output.
- [ ] Create a focused branch:
  - Run: `git switch -c feat/ui-interaction-improvements`
- [ ] Run baseline tests:
  - Run: `swift test --enable-code-coverage`
  - Expected: all tests pass.
- [ ] Run localization guard:
  - Run: `python3 scripts/check-localizations.py`
  - Expected: `All catalog keys translated into: de, es, fr, ja, ko, zh-Hans, zh-Hant; every referenced LocalizedStringKey is catalogued.`
- [ ] Run app build:
  - Run: `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Debug -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
  - Expected: `BUILD SUCCEEDED`.
- [ ] Run signed smoke before and after the UI work:
  - Run: `./scripts/smoke.sh Debug`
  - Expected: signed app launches without the App Group TCC prompt.
- [ ] Capture baseline screenshots manually for Overview, Connections, Packets, Watchpoints Settings, and sidebar status. These are comparison artifacts only; do not commit screenshots unless the repo already has a screenshot policy for them.

Commit: none unless branch metadata is required by the workflow.

---

## Task 1: Localization Contract And Key Ledger

**Purpose:** Prevent the localization regressions that have already appeared in recent releases. This task creates the guardrail before UI strings are added.

**Files:**

- Create: `docs/superpowers/notes/2026-07-03-ui-interaction-localization-ledger.md`
- Modify during later tasks: `App/Resources/Localizable.xcstrings`

**Ledger format:**

```markdown
# UI Interaction Localization Ledger

Supported catalog languages: en source + de/es/fr/ja/ko/zh-Hans/zh-Hant.

| Task | Source key | Context | de | es | fr | ja | ko | zh-Hans | zh-Hant | Checked |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
```

- [ ] Create the ledger with the table above.
- [ ] For each implementation task below, add the source key and all translations to the ledger before adding the SwiftUI reference.
- [ ] Add keys to `App/Resources/Localizable.xcstrings` in the same commit as the SwiftUI code that references them.
- [ ] Confirm no task introduces strings outside the catalog:
  - Run: `python3 scripts/check-localizations.py`
  - Expected: pass.
- [ ] Review `README*.md` names explicitly before docs work. The Simplified Chinese README is `README.zh-CN.md`; the String Catalog language code is `zh-Hans`.

Commit: `docs(ui): add interaction localization ledger`

---

## Task 2: Overview Attention Summary

**Purpose:** The Overview should answer "is anything worth my attention?" without making users scan six KPI tiles. It must derive only from existing data.

**Files:**

- Create: `Sources/MatrixNetModel/InteractionStatusSummary.swift`
- Create: `Tests/MatrixNetModelTests/InteractionStatusSummaryTests.swift`
- Modify: `App/Sources/OverviewView.swift`
- Modify: `App/Resources/Localizable.xcstrings`
- Update ledger: `docs/superpowers/notes/2026-07-03-ui-interaction-localization-ledger.md`

**Model shape:**

- `public enum InteractionSeverity: Int, Sendable, Comparable { case info, advisory, danger }`
- `public enum InteractionStatusKind: String, Sendable { case threats, dnsLeaks, proxyMetering, monitoringPaused, allClear }`
- `public struct InteractionStatusInput: Sendable, Equatable`
  - `activeCount: Int`
  - `threatCount: Int`
  - `dnsLeakCount: Int`
  - `proxyShare: Double`
  - `isMonitoring: Bool`
  - `isCapturing: Bool`
- `public struct InteractionStatusItem: Identifiable, Sendable, Equatable`
  - `id: InteractionStatusKind`
  - `severity: InteractionSeverity`
  - `count: Int?`
- `public enum InteractionStatusSummary`
  - `public static func build(_ input: InteractionStatusInput) -> [InteractionStatusItem]`

**Rules:**

- Threats are `.danger`, first when `threatCount > 0`.
- DNS leaks are `.danger`, second when `dnsLeakCount > 0`.
- Proxied traffic without capture is `.advisory` when `proxyShare > 0` and `isCapturing == false`.
- Monitoring paused is `.info` when `isMonitoring == false`.
- If no issue items exist, emit one `.allClear` item.
- This model only ranks and describes state. It must not query threat lists, DNS leaks, proxy routes, or packet buffers.

- [ ] Red: add tests for ordering, all-clear fallback, proxy-without-capture advisory, and paused monitoring.
  - Run: `swift test --filter InteractionStatusSummary`
  - Expected: fail because symbols do not exist.
- [ ] Green: implement `InteractionStatusSummary.swift`.
  - Run: `swift test --filter InteractionStatusSummary`
  - Expected: pass.
- [ ] Refactor: keep source independent of SwiftUI, AppKit, and app-only types.
- [ ] UI: add an attention panel near the top of `OverviewView`, below `ThroughputChart` and above the KPI strip.
  - Use `@Environment(PacketCaptureModel.self)` only for existing `capture.isCapturing` and `capture.dnsLeaks.count`.
  - Use `model.threatCount`, `model.proxyShare`, `model.isMonitoring`, and `model.activeCount`.
  - Do not change any metric calculation.
- [ ] Localization keys to add before UI code references them:
  - `Needs Attention`
  - `All Clear`
  - `No urgent network issues detected.`
  - `Threat destinations`
  - `DNS leaks`
  - `Proxy traffic needs packet capture for byte volume.`
  - `Monitoring is paused.`
- [ ] Verify:
  - `swift test --filter InteractionStatusSummary`
  - `python3 scripts/check-localizations.py`
  - `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Debug -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
- [ ] Signed smoke: `./scripts/smoke.sh Debug`, then visually check Overview in English, German, Simplified Chinese, and Japanese.

Commit: `feat(ui): add overview attention summary`

---

## Task 3: Packet Capture Onboarding State Machine

**Purpose:** Packet capture setup should feel like a clear macOS permission flow, not a single static empty state. Behavior stays the same: same helper registration, same `startCapture()`, same `enableHelper()`.

**Files:**

- Create: `Sources/MatrixNetModel/CaptureOnboardingState.swift`
- Create: `Tests/MatrixNetModelTests/CaptureOnboardingStateTests.swift`
- Modify: `App/Sources/PacketsView.swift`
- Modify: `App/Resources/Localizable.xcstrings`
- Update ledger.

**Model shape:**

- `public enum CaptureHelperAvailability: Sendable, Equatable { case notRegistered, requiresApproval, enabled }`
- `public enum CaptureOnboardingAction: String, Sendable, Equatable { case enableHelper, openSystemSettings, startCapture, stopCapture, reinstallHelper }`
- `public struct CaptureOnboardingState: Sendable, Equatable`
  - `stepIndex: Int`
  - `stepCount: Int`
  - `primaryAction: CaptureOnboardingAction`
  - `secondaryAction: CaptureOnboardingAction?`
  - `isReady: Bool`
  - `showsErrorRecovery: Bool`
- `public enum CaptureOnboardingStateBuilder`
  - `public static func build(helper: CaptureHelperAvailability, isCapturing: Bool, hasError: Bool) -> CaptureOnboardingState`

**Rules:**

- `.notRegistered` -> primary `.enableHelper`, not ready.
- `.requiresApproval` -> primary `.openSystemSettings`, secondary `.startCapture`, not ready.
- `.enabled` and not capturing -> primary `.startCapture`, ready.
- `.enabled` and capturing -> primary `.stopCapture`, ready.
- Any `hasError == true` -> secondary `.reinstallHelper` unless the primary is already reinstall.

- [ ] Red: add tests for every helper state, active capture, and error recovery.
  - Run: `swift test --filter CaptureOnboardingState`
  - Expected: fail because symbols do not exist.
- [ ] Green: implement the builder in `MatrixNetModel`.
  - Run: `swift test --filter CaptureOnboardingState`
  - Expected: pass.
- [ ] UI: replace `PacketsView.enableState` with a compact step-based onboarding view.
  - Keep `capture.enableHelper()`, `capture.startCapture()`, `capture.stopCapture()`, `capture.reinstallHelper()` as the only side effects.
  - Do not change `PacketCaptureModel.HelperState` values or capture lifecycle.
  - Keep current `waitingState`, `captureBanner`, and `dnsLeakBanner` semantics.
- [ ] Localization keys to add before UI code references them:
  - `Packet Capture Setup`
  - `Install helper`
  - `Approve in System Settings`
  - `Start capture`
  - `Stop capture`
  - `Helper ready`
  - `Reinstall helper`
  - `Step %lld of %lld`
  - `MatrixNet uses a privileged helper only for packet capture. Monitoring works without it.`
  - `Approve MatrixNet in Login Items & Extensions, then return here.`
- [ ] Verify:
  - `swift test --filter CaptureOnboardingState`
  - `python3 scripts/check-localizations.py`
  - `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Debug -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
- [ ] Smoke the Packets tab in three states if locally available: helper not registered, requires approval, helper enabled. If a state cannot be produced without disrupting the machine, document that limitation in the implementation notes.

Commit: `feat(ui): clarify packet capture setup flow`

---

## Task 4: Packet Quick Filters

**Purpose:** Packet analysis users should be able to narrow the live list by common protocol families without typing exact protocol strings. This is a UI filter layered on the existing packet buffer.

**Files:**

- Create: `Sources/MatrixNetModel/PacketQuickFilter.swift`
- Create: `Tests/MatrixNetModelTests/PacketQuickFilterTests.swift`
- Modify: `App/Sources/PacketsView.swift`
- Modify: `App/Resources/Localizable.xcstrings`
- Update ledger.

**Model shape:**

- `public enum PacketQuickFilter: String, CaseIterable, Sendable, Equatable`
  - `case all`
  - `case dns`
  - `case tls`
  - `case http`
  - `case quic`
  - `case tcp`
  - `case udp`
- `public func matches(protocolPath: [String], summary: String, processName: String) -> Bool`

**Rules:**

- `.all` always matches.
- Protocol matching is case-insensitive.
- `dns`, `tls`, `http`, `quic`, `tcp`, `udp` match if any `protocolPath` element equals or contains the family name.
- `http` also matches summaries containing `HTTP/`.
- `quic` also matches summaries containing `QUIC` or `HTTP/3`.
- The filter must not parse packet bytes or inspect payloads.

- [ ] Red: add tests for each filter, case-insensitivity, `.all`, and summary fallback.
  - Run: `swift test --filter PacketQuickFilter`
  - Expected: fail because symbols do not exist.
- [ ] Green: implement `PacketQuickFilter.swift`.
  - Run: `swift test --filter PacketQuickFilter`
  - Expected: pass.
- [ ] UI: add `@State private var quickFilter: PacketQuickFilter = .all` in `PacketsView`.
  - Apply quick filter before text search in `sortedPackets`.
  - Add a segmented control or menu in the toolbar. Use icons where available.
  - Preserve current search prompt and freeze-on-selection refresh behavior.
- [ ] Localization keys to add before UI code references them:
  - `All Packets`
  - `DNS`
  - `TLS`
  - `HTTP`
  - `QUIC`
  - `TCP`
  - `UDP`
  - `Protocol Filter`
  - `Show all packet protocols`
- [ ] Verify:
  - `swift test --filter PacketQuickFilter`
  - `python3 scripts/check-localizations.py`
  - `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Debug -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
- [ ] Smoke with capture running if available: filters should only hide/show rows; no packet buffer mutation, no capture restart, no export behavior change.

Commit: `feat(ui): add packet quick filters`

---

## Task 5: Connection Context Actions And Packet Handoff

**Purpose:** Right-clicking a connection or app group should provide common actions: copy app/remote/endpoint and show related packets. This reduces navigation friction without changing connection rows or packet attribution.

**Files:**

- Create: `Sources/MatrixNetModel/ConnectionActionPayload.swift`
- Create: `Tests/MatrixNetModelTests/ConnectionActionPayloadTests.swift`
- Modify: `App/Sources/RootView.swift`
- Modify: `App/Sources/ConnectionsView.swift`
- Modify: `App/Sources/PacketsView.swift`
- Modify: `App/Resources/Localizable.xcstrings`
- Update ledger.

**Model shape:**

- `public struct ConnectionActionPayload: Sendable, Equatable`
  - `appName: String`
  - `remoteHost: String`
  - `remoteIP: String`
  - `remotePort: UInt16`
  - `endpointText: String`
  - `packetSearchQuery: String`
- `public enum ConnectionActionPayloadBuilder`
  - `public static func build(appName: String, remoteHost: String?, remoteIP: String, remotePort: UInt16) -> ConnectionActionPayload`

**Rules:**

- `endpointText` is `remoteHostOrIP:port`.
- `packetSearchQuery` prefers the display host when present, but must include enough stable data to match packet summary or process name: `"<appName> <hostOrIP>"`.
- Empty/unknown host falls back to IP.
- No AppKit pasteboard or SwiftUI navigation dependency in the model.

- [ ] Red: add tests for domain endpoint, IP fallback, port preservation, and packet search query construction.
  - Run: `swift test --filter ConnectionActionPayload`
  - Expected: fail because symbols do not exist.
- [ ] Green: implement `ConnectionActionPayload.swift`.
  - Run: `swift test --filter ConnectionActionPayload`
  - Expected: pass.
- [ ] UI state routing:
  - In `RootView`, add `@State private var packetSearchRequest: String?`.
  - Pass a binding or closure into `ConnectionsView` to set `packetSearchRequest` and switch `selection = .packets`.
  - Pass the request into `PacketsView`; when it changes, set the existing `search` field.
  - Do not introduce a global singleton or alter `AppModel`.
- [ ] Add context menus:
  - Flat connection rows: Copy App Name, Copy Remote, Copy Endpoint, Show Matching Packets.
  - App group rows: Copy App Name, Show App Packets.
  - Use `NSPasteboard.general` only inside the view action.
- [ ] Preserve current left-click drill-down and row selection behavior.
- [ ] Localization keys to add before UI code references them:
  - `Copy App Name`
  - `Copy Remote`
  - `Copy Endpoint`
  - `Show Matching Packets`
  - `Show App Packets`
  - `Connection Actions`
  - `Copied`
- [ ] Verify:
  - `swift test --filter ConnectionActionPayload`
  - `python3 scripts/check-localizations.py`
  - `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Debug -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
- [ ] Smoke:
  - Right-click a flat flow: copy actions produce expected pasteboard values.
  - Choose Show Matching Packets: navigation switches to Packets and the search field is populated.
  - Existing app-group drill-down still works on normal click.

Commit: `feat(ui): add connection context actions`

---

## Task 6: Watchpoint Templates

**Purpose:** Watchpoints are powerful but currently start from one generic rule. Templates should create editable defaults for common use cases while preserving the existing `Watchpoint` data model.

**Files:**

- Create: `Sources/MatrixNetModel/WatchpointTemplate.swift`
- Create: `Tests/MatrixNetModelTests/WatchpointTemplateTests.swift`
- Modify: `App/Sources/WatchpointsSettingsView.swift`
- Modify: `App/Resources/Localizable.xcstrings`
- Update ledger.

**Model shape:**

- `public enum WatchpointTemplate: String, CaseIterable, Sendable, Equatable`
  - `case threatConnection`
  - `case torExit`
  - `case dnsLeak`
  - `case unsignedProcess`
  - `case highUpload`
  - `case custom`
- `public func makeRule(id: UUID) -> Watchpoint`

**Rules:**

- `threatConnection`: trigger `.threatConnection`, action `.notify`, threshold `10`.
- `torExit`: trigger `.torExit`, action `.notify`, threshold `10`.
- `dnsLeak`: trigger `.dnsLeak`, action `.notify`, threshold `10`.
- `unsignedProcess`: trigger `.unsignedProcess`, action `.notify`, threshold `10`.
- `highUpload`: trigger `.highUpload`, action `.notify`, threshold `50`.
- `custom`: same behavior as current `WatchpointsSettings.newRule()` to preserve existing default.
- All templates create `enabled == true`, `appScope == nil`, `shortcutName == nil`.

- [ ] Red: add tests for every template's trigger/action/threshold/default fields.
  - Run: `swift test --filter WatchpointTemplate`
  - Expected: fail because symbols do not exist.
- [ ] Green: implement `WatchpointTemplate.swift`.
  - Run: `swift test --filter WatchpointTemplate`
  - Expected: pass.
- [ ] UI: replace the single Add Watchpoint button with a `Menu`.
  - Primary visible command remains `Add Watchpoint`.
  - Menu entries create a rule from the selected template and append it to `controller.rules`.
  - Do not change `WatchpointStore`, `WatchpointController`, `WatchpointEngine`, save debounce, or notification behavior.
- [ ] Localization keys to add before UI code references them:
  - `Add Watchpoint`
  - `Threat connection`
  - `Tor exit`
  - `DNS leak`
  - `Unsigned process`
  - `High upload`
  - `Custom watchpoint`
  - `Template`
- [ ] Verify:
  - `swift test --filter WatchpointTemplate`
  - `python3 scripts/check-localizations.py`
  - `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Debug -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
- [ ] Smoke Settings in German and Japanese to confirm the fixed-width Settings panel still fits long menu labels.

Commit: `feat(ui): add watchpoint templates`

---

## Task 7: Sidebar Status Center

**Purpose:** Users need one place to understand passive monitoring, packet capture, helper readiness, and advisory states. Expand the existing `MonitorStatusBar` into an interactive status center while keeping the same sidebar footprint.

**Files:**

- Create: `Sources/MatrixNetModel/MonitoringStatusSummary.swift`
- Create: `Tests/MatrixNetModelTests/MonitoringStatusSummaryTests.swift`
- Modify: `App/Sources/RootView.swift`
- Modify: `App/Resources/Localizable.xcstrings`
- Update ledger.

**Model shape:**

- `public enum MonitoringStatusSeverity: Int, Sendable, Comparable { case ok, info, advisory, danger }`
- `public enum MonitoringStatusKind: String, Sendable { case passiveMonitor, packetCapture, helper, dnsLeaks, activeConnections }`
- `public struct MonitoringStatusEntry: Identifiable, Sendable, Equatable`
  - `id: MonitoringStatusKind`
  - `severity: MonitoringStatusSeverity`
  - `isActive: Bool`
  - `count: Int?`
- `public enum MonitoringStatusSummary`
  - `public static func build(isMonitoring: Bool, activeCount: Int, helperReady: Bool, isCapturing: Bool, dnsLeakCount: Int) -> [MonitoringStatusEntry]`
  - `public static func worstSeverity(_ entries: [MonitoringStatusEntry]) -> MonitoringStatusSeverity`

**Rules:**

- Passive monitor active -> `.ok`; paused -> `.info`.
- Helper ready -> `.ok`; not ready -> `.info`.
- Packet capture active -> `.ok`; inactive -> `.info`.
- DNS leak count > 0 -> `.danger`.
- Active connections count is informational.

- [ ] Red: add tests for worst severity, paused monitor, helper not ready, active capture, and DNS leaks.
  - Run: `swift test --filter MonitoringStatusSummary`
  - Expected: fail because symbols do not exist.
- [ ] Green: implement `MonitoringStatusSummary.swift`.
  - Run: `swift test --filter MonitoringStatusSummary`
  - Expected: pass.
- [ ] UI: convert `MonitorStatusBar` into a button-like status row with a popover.
  - Keep current compact display: dot + Monitoring/Paused + active count.
  - Popover lists passive monitor, packet capture, helper, DNS leaks, active connections.
  - Popover actions may navigate to Packets only if routing is already introduced in Task 5; otherwise no action.
  - Do not make the sidebar wider than the current `navigationSplitViewColumnWidth` max.
- [ ] Localization keys to add before UI code references them:
  - `Status`
  - `Passive Monitor`
  - `Packet Capture`
  - `Helper`
  - `DNS Leaks`
  - `Ready`
  - `Not Ready`
  - `On`
  - `Off`
  - `Open Packets`
- [ ] Verify:
  - `swift test --filter MonitoringStatusSummary`
  - `python3 scripts/check-localizations.py`
  - `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Debug -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
- [ ] Smoke sidebar at minimum and ideal widths, and in German/Spanish for text expansion.

Commit: `feat(ui): add sidebar status center`

---

## Task 8: Accessibility And Keyboard Polish

**Purpose:** Improve usability for macOS power users without redesigning flows.

**Files:**

- Create: `Sources/MatrixNetModel/ToolbarActionDescriptor.swift`
- Create: `Tests/MatrixNetModelTests/ToolbarActionDescriptorTests.swift`
- Modify as needed: `App/Sources/PacketsView.swift`, `App/Sources/ConnectionsView.swift`, `App/Sources/RootView.swift`, `App/Sources/MatrixNetApp.swift`
- Modify: `App/Resources/Localizable.xcstrings`
- Update ledger.

**Model shape:**

- `public enum ToolbarActionID: String, Sendable, Equatable`
  - `case startCapture`
  - `case stopCapture`
  - `case clearPackets`
  - `case exportPackets`
  - `case followStream`
  - `case toggleDomains`
  - `case toggleInspector`
- `public struct ToolbarActionDescriptor: Sendable, Equatable`
  - `id: ToolbarActionID`
  - `labelKey: String`
  - `helpKey: String`
  - `systemImage: String`
- `public enum ToolbarActionDescriptorBuilder`
  - `public static func packetActions(isCapturing: Bool, showDomains: Bool, hasSelection: Bool, hasPackets: Bool) -> [ToolbarActionDescriptor]`

**Rules:**

- Descriptor tests pin user-facing labels and help keys, so future toolbar changes do not silently add uncatalogued copy.
- SwiftUI still owns actual actions and disabled states.

- [ ] Red: add tests for capture start/stop descriptor swap, domain/IP label swap, and disabled-sensitive action presence.
  - Run: `swift test --filter ToolbarActionDescriptor`
  - Expected: fail because symbols do not exist.
- [ ] Green: implement descriptor builder.
  - Run: `swift test --filter ToolbarActionDescriptor`
  - Expected: pass.
- [ ] UI: use descriptors only where they simplify existing toolbar labels/help. Do not over-abstract view code.
- [ ] Add or confirm `.help` and `.accessibilityLabel` for icon-only/destructive actions.
- [ ] Add keyboard shortcuts only for commands that are already safe and reversible:
  - Start/stop monitoring or capture: only if current toolbar action already performs it.
  - Clear packets: must remain protected by existing disabled state; add confirmation only if product wants it, otherwise do not change behavior.
- [ ] Localization keys to add before UI code references them:
  - `Start packet capture`
  - `Stop packet capture`
  - `Clear packets`
  - `Export packets`
  - `Follow selected TCP stream`
  - `Show domains`
  - `Show IP addresses`
  - `Toggle inspector`
- [ ] Verify:
  - `swift test --filter ToolbarActionDescriptor`
  - `python3 scripts/check-localizations.py`
  - `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Debug -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
- [ ] Smoke keyboard navigation with Full Keyboard Access style usage: toolbar buttons reachable, popovers dismiss, packet table selection remains stable.

Commit: `feat(ui): improve toolbar accessibility`

---

## Task 9: Integration Review And Regression Pass

**Purpose:** Verify the interaction work is additive and does not alter monitoring/capture behavior.

**Files:** No required source files unless review finds defects.

- [ ] Run all pure tests:
  - `swift test --enable-code-coverage`
- [ ] Run concurrency guard:
  - `swift test --sanitize=thread --filter "FlowCorrelator|ConnectionAggregator"`
- [ ] Run localization guard:
  - `python3 scripts/check-localizations.py`
- [ ] Run format/lint:
  - `swiftformat --lint .`
  - `swiftlint lint --strict`
- [ ] Generate project and build app:
  - `xcodegen generate`
  - `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Debug -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
- [ ] Signed smoke:
  - `./scripts/smoke.sh Debug`
- [ ] Manual UI smoke checklist:
  - Overview attention panel reflects threats/DNS leaks/proxy capture advisory without changing KPIs.
  - Connections grouping, drill-down, search, inspector, and domain/IP toggle still work.
  - Connection context menu actions do not change selection unless explicitly choosing packet handoff.
  - Packets capture start/stop, helper enable, search, quick filters, Follow Stream, Clear, and Export still work.
  - Watchpoint templates create editable rules and save through existing controller/store behavior.
  - Sidebar status center does not widen or destabilize the split view.
  - No English fallback in German, Spanish, French, Japanese, Korean, Simplified Chinese, or Traditional Chinese.
- [ ] Code-review checkpoint:
  - Confirm no changes under helper/XPC/capture/parser modules unless a task explicitly required import-only compile fixes.
  - Confirm no packet/NStat business logic changes.
  - Confirm no new main-thread blocking work in SwiftUI actions.
  - Confirm all user-visible strings have ledger rows and catalog entries.

Commit: `test(ui): cover interaction integration gates` if any test-only or docs-only changes are needed.

---

## Task 10: Documentation, Version, And Release

**Purpose:** Follow the established MatrixNet release process exactly.

**Files:**

- Modify: `CHANGELOG.md`
- Modify if user-visible feature descriptions changed: `README.md`, `README.de.md`, `README.es.md`, `README.fr.md`, `README.ja.md`, `README.ko.md`, `README.zh-CN.md`, `README.zh-Hant.md`
- Modify for release only: `project.yml`

- [ ] Decide release version:
  - Full interaction feature set: `1.10.0 / 60`.
  - Polish-only subset: `1.9.4 / 60`.
- [ ] Update `CHANGELOG.md` with an entry dated `2026-07-03`.
  - Include Added/Changed bullets for the shipped interaction surfaces.
  - Mention localization coverage only if user-visible or if a localization guard changed.
- [ ] Update README feature bullets in all 8 README files if the shipped interaction work changes public product value.
  - English: `README.md`
  - German: `README.de.md`
  - Spanish: `README.es.md`
  - French: `README.fr.md`
  - Japanese: `README.ja.md`
  - Korean: `README.ko.md`
  - Simplified Chinese: `README.zh-CN.md`
  - Traditional Chinese: `README.zh-Hant.md`
- [ ] Bump `project.yml` in all six version locations:
  - `settings.base.MARKETING_VERSION`
  - `settings.base.CURRENT_PROJECT_VERSION`
  - app `CFBundleShortVersionString`
  - app `CFBundleVersion`
  - widget `CFBundleShortVersionString`
  - widget `CFBundleVersion`
- [ ] Regenerate Xcode project:
  - `xcodegen generate`
- [ ] Final local gates:
  - `swiftformat --lint .`
  - `swiftlint lint --strict`
  - `swift test --enable-code-coverage`
  - `swift test --sanitize=thread --filter "FlowCorrelator|ConnectionAggregator"`
  - `python3 scripts/check-localizations.py`
  - `xcodebuild -project MatrixNet.xcodeproj -scheme MatrixNet -configuration Release -destination 'platform=macOS' build CODE_SIGNING_ALLOWED=NO`
  - `./scripts/smoke.sh Release`
- [ ] Commit release metadata with no AI/Claude authorship trailers:
  - Example: `git commit -m "release: MatrixNet 1.10.0"`
- [ ] Push branch and open PR. PR description must include:
  - Interaction scope.
  - Explicit non-goals: no capture/NStat/helper/parser semantic changes.
  - TDD test list.
  - Localization proof: `python3 scripts/check-localizations.py` output and list of README files touched.
  - Signed smoke result.
- [ ] After review and merge, create/tag release according to current project practice.
- [ ] Run release workflow:
  - `gh workflow run release.yml -f version=v1.10.0`
  - Replace version if releasing a patch.
- [ ] Watch workflow to completion:
  - `gh run watch`
- [ ] Verify release artifacts:
  - DMG exists on GitHub Release.
  - `dist/appcast.xml` or release appcast advertises the expected `sparkle:version` build number.
  - Local Developer-ID install launches and shows the new UI in at least English, German, Japanese, and Simplified Chinese.

Commit: `release: MatrixNet 1.10.0` or `release: MatrixNet 1.9.4`, matching the chosen scope.

---

## Implementation Order

1. Task 0 baseline.
2. Task 1 localization ledger.
3. Task 2 Overview attention summary.
4. Task 3 Packet capture onboarding.
5. Task 4 Packet quick filters.
6. Task 5 Connection context actions and packet handoff.
7. Task 6 Watchpoint templates.
8. Task 7 Sidebar status center.
9. Task 8 Accessibility/keyboard polish.
10. Task 9 integration review.
11. Task 10 docs/version/release.

Tasks 2 through 8 are independently shippable after Task 1. If implementation risk or release timing is tight, ship Tasks 2, 3, 4, and 6 first; they provide the clearest user value with minimal routing complexity. Task 5 and Task 7 touch cross-view routing and should be reviewed more carefully.

## Review Checklist

- [ ] Every new behavior has a failing test committed before implementation.
- [ ] Every UI-only change has a written smoke acceptance check.
- [ ] No changes to monitoring/capture/core attribution semantics.
- [ ] No new uncatalogued user-facing strings.
- [ ] All catalog keys translated into `de/es/fr/ja/ko/zh-Hans/zh-Hant`.
- [ ] README translations updated when public feature descriptions change.
- [ ] German/Spanish expansion and CJK wrapping checked visually.
- [ ] Signed smoke test run; ad-hoc build alone is not enough.
- [ ] Release workflow verifies appcast and local Developer-ID install before the release is called done.
