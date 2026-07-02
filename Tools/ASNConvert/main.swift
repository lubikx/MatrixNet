import Foundation
import MatrixNetASN
import MatrixNetModel

// Converts the DB-IP ASN Lite CSV (CC-BY-4.0) into MatrixNet's compact binary
// ASN table (organisation string table + sorted IPv4/IPv6 range tables; format
// documented on `ASNDatabase`). Run via `scripts/build-asn.sh`.
//
// Usage: ASNConvert <input.csv> <output.dat>

let arguments = CommandLine.arguments
guard arguments.count == 3 else {
    FileHandle.standardError.write(Data("usage: ASNConvert <input.csv> <output.dat>\n".utf8))
    exit(2)
}

let inputPath = arguments[1]
let outputPath = arguments[2]

guard let content = try? String(contentsOfFile: inputPath, encoding: .utf8) else {
    FileHandle.standardError.write(Data("cannot read \(inputPath)\n".utf8))
    exit(1)
}

var records = [ASNDatabase.Record]()
var skipped = 0
for rawLine in content.split(separator: "\n") {
    guard let line = ASNLiteCSV.parseLine(String(rawLine)) else {
        skipped += 1
        continue
    }
    guard let start = IPAddress(line.start), let end = IPAddress(line.end) else {
        skipped += 1
        continue
    }
    records.append(ASNDatabase.Record(
        start: start, end: end, number: line.number, organization: line.organization
    ))
}

let database = ASNDatabase(records: records)
guard database.hasIPv6, !database.isEmpty else {
    FileHandle.standardError.write(Data("error: parsed table is missing a family (rows skipped: \(skipped))\n".utf8))
    exit(1)
}

let data = database.serialized()
do {
    try data.write(to: URL(fileURLWithPath: outputPath))
    print("wrote \(records.count) ASN ranges (\(data.count) bytes, \(skipped) rows skipped) to \(outputPath)")
} catch {
    FileHandle.standardError.write(Data("write failed: \(error)\n".utf8))
    exit(1)
}
