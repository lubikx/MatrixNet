public enum ToolbarActionID: String, Sendable, Equatable {
    case startCapture
    case stopCapture
    case clearPackets
    case exportPackets
    case followStream
    case toggleDomains
    case toggleInspector
}

public struct ToolbarActionDescriptor: Sendable, Equatable {
    public let id: ToolbarActionID
    public let labelKey: String
    public let helpKey: String
    public let systemImage: String

    public init(id: ToolbarActionID, labelKey: String, helpKey: String, systemImage: String) {
        self.id = id
        self.labelKey = labelKey
        self.helpKey = helpKey
        self.systemImage = systemImage
    }
}

public enum ToolbarActionDescriptorBuilder {
    public static func packetActions(
        isCapturing: Bool,
        showDomains: Bool,
        hasSelection: Bool,
        hasPackets: Bool
    ) -> [ToolbarActionDescriptor] {
        _ = (hasSelection, hasPackets)

        let capture = isCapturing
            ? ToolbarActionDescriptor(
                id: .stopCapture,
                labelKey: "Stop packet capture",
                helpKey: "Stop packet capture",
                systemImage: "stop.fill"
            )
            : ToolbarActionDescriptor(
                id: .startCapture,
                labelKey: "Start packet capture",
                helpKey: "Start packet capture",
                systemImage: "play.fill"
            )

        let domainToggle = showDomains
            ? ToolbarActionDescriptor(
                id: .toggleDomains,
                labelKey: "Show IP addresses",
                helpKey: "Show IP addresses",
                systemImage: "number"
            )
            : ToolbarActionDescriptor(
                id: .toggleDomains,
                labelKey: "Show domains",
                helpKey: "Show domains",
                systemImage: "globe"
            )

        return [
            capture,
            domainToggle,
            ToolbarActionDescriptor(
                id: .followStream,
                labelKey: "Follow selected TCP stream",
                helpKey: "Follow selected TCP stream",
                systemImage: "text.alignleft"
            ),
            ToolbarActionDescriptor(
                id: .clearPackets,
                labelKey: "Clear packets",
                helpKey: "Clear packets",
                systemImage: "trash"
            ),
            ToolbarActionDescriptor(
                id: .exportPackets,
                labelKey: "Export packets",
                helpKey: "Export packets",
                systemImage: "square.and.arrow.up"
            )
        ]
    }
}
