import Testing
@testable import MatrixNetModel

@Suite("LANServiceCatalog")
struct LANServiceCatalogTests {
    @Test("maps well-known Bonjour service types to a friendly label and category")
    func knownTypes() {
        #expect(LANServiceCatalog.describe("_airplay._tcp").category == .media)
        #expect(LANServiceCatalog.describe("_raop._tcp").category == .media)
        #expect(LANServiceCatalog.describe("_ipp._tcp").category == .printer)
        #expect(LANServiceCatalog.describe("_ssh._tcp").category == .computer)
        #expect(LANServiceCatalog.describe("_homekit._tcp").category == .smartHome)
        #expect(LANServiceCatalog.describe("_googlecast._tcp").category == .media)
    }

    @Test("gives an unknown type a generic label but keeps the raw type")
    func unknownType() {
        let described = LANServiceCatalog.describe("_madeup._tcp")
        #expect(described.category == .other)
        #expect(described.rawType == "_madeup._tcp")
        #expect(!described.label.isEmpty)
    }

    @Test("the browse list is non-empty and covers common home devices")
    func browseList() {
        let types = LANServiceCatalog.browsableTypes
        #expect(types.contains("_airplay._tcp"))
        #expect(types.contains("_ipp._tcp"))
        #expect(types.contains("_ssh._tcp"))
        #expect(types.allSatisfy { $0.hasPrefix("_") })
    }

    @Test("every browsable type has a non-generic description")
    func allBrowsableDescribed() {
        for type in LANServiceCatalog.browsableTypes {
            #expect(LANServiceCatalog.describe(type).category != .other, "\(type) should be described")
        }
    }
}
