import Testing
@testable import MatrixNetModel

@Suite("ToolbarActionDescriptor")
struct ToolbarActionDescriptorTests {
    @Test("capture action swaps between start and stop")
    func captureActionSwapsBetweenStartAndStop() {
        let stoppedActions = ToolbarActionDescriptorBuilder.packetActions(
            isCapturing: false,
            showDomains: true,
            hasSelection: false,
            hasPackets: false
        )
        let capturingActions = ToolbarActionDescriptorBuilder.packetActions(
            isCapturing: true,
            showDomains: true,
            hasSelection: false,
            hasPackets: false
        )

        #expect(stoppedActions.first == ToolbarActionDescriptor(
            id: .startCapture,
            labelKey: "Start packet capture",
            helpKey: "Start packet capture",
            systemImage: "play.fill"
        ))
        #expect(capturingActions.first == ToolbarActionDescriptor(
            id: .stopCapture,
            labelKey: "Stop packet capture",
            helpKey: "Stop packet capture",
            systemImage: "stop.fill"
        ))
    }

    @Test("domain toggle labels the action to switch the displayed address style")
    func domainToggleLabelsNextAddressStyle() {
        let domainActions = ToolbarActionDescriptorBuilder.packetActions(
            isCapturing: false,
            showDomains: true,
            hasSelection: false,
            hasPackets: false
        )
        let ipActions = ToolbarActionDescriptorBuilder.packetActions(
            isCapturing: false,
            showDomains: false,
            hasSelection: false,
            hasPackets: false
        )

        #expect(domainActions[1] == ToolbarActionDescriptor(
            id: .toggleDomains,
            labelKey: "Show IP addresses",
            helpKey: "Show IP addresses",
            systemImage: "number"
        ))
        #expect(ipActions[1] == ToolbarActionDescriptor(
            id: .toggleDomains,
            labelKey: "Show domains",
            helpKey: "Show domains",
            systemImage: "globe"
        ))
    }

    @Test("disabled-sensitive packet actions remain present for SwiftUI to disable")
    func disabledSensitivePacketActionsRemainPresent() {
        let actions = ToolbarActionDescriptorBuilder.packetActions(
            isCapturing: false,
            showDomains: true,
            hasSelection: false,
            hasPackets: false
        )

        #expect(actions.map(\.id) == [
            .startCapture,
            .toggleDomains,
            .followStream,
            .clearPackets,
            .exportPackets
        ])
        #expect(actions[2] == ToolbarActionDescriptor(
            id: .followStream,
            labelKey: "Follow selected TCP stream",
            helpKey: "Follow selected TCP stream",
            systemImage: "text.alignleft"
        ))
        #expect(actions[3] == ToolbarActionDescriptor(
            id: .clearPackets,
            labelKey: "Clear packets",
            helpKey: "Clear packets",
            systemImage: "trash"
        ))
        #expect(actions[4] == ToolbarActionDescriptor(
            id: .exportPackets,
            labelKey: "Export packets",
            helpKey: "Export packets",
            systemImage: "square.and.arrow.up"
        ))
    }
}
