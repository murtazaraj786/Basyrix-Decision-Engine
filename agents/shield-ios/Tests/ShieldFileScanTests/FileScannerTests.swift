import Foundation
import XCTest
@testable import ShieldFileScan

final class FileScannerTests: XCTestCase {
    private let signatures = [
        "8780255fb4cd6813c31937b48229117bb13dc5b22e06300e6b15da7fb35894eb": "benign-test"
    ]

    func testExactFixtureAndScope() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("fixture.txt")
        let contents = Data("Shield scanner benign positive fixture\n".utf8)
        try contents.write(to: file)

        XCTAssertEqual(FileScanner(signatures: signatures, byteLimit: contents.count).scan(file),
                       .knownMatch(identifier: "benign-test"))
        XCTAssertEqual(FileScanner(signatures: signatures, byteLimit: contents.count - 1).scan(file),
                       .incomplete(.byteLimit))
        XCTAssertEqual(FileScanner(signatures: [:]).scan(file), .incomplete(.noCatalog))
        XCTAssertEqual(FileScanner(signatures: signatures).scan(folder), .incomplete(.unsupported))
        let symlink = folder.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: file)
        XCTAssertEqual(FileScanner(signatures: signatures).scan(symlink), .incomplete(.unsupported))

        try Data("Not in the test catalogue".utf8).write(to: file)
        XCTAssertEqual(FileScanner(signatures: signatures).scan(file), .noKnownMatch)
        try FileManager.default.removeItem(at: file)
        XCTAssertEqual(FileScanner(signatures: signatures).scan(file), .readError)
    }
}
