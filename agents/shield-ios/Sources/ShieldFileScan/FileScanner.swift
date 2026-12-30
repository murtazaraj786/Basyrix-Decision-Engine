import CryptoKit
import Foundation

public enum FileVerdict: Sendable, Equatable {
    case knownMatch(identifier: String)
    case noKnownMatch
    case incomplete(Reason)
    case readError

    public enum Reason: Sendable, Equatable {
        case unsupported, byteLimit, noCatalog, cancelled
    }
}

/// Exact digest matching. Does not interpret, extract, execute or upload files.
public struct FileScanner: Sendable {
    private let signatures: [String: String]
    private let byteLimit: Int

    public init(signatures: [String: String], byteLimit: Int = 32 * 1024 * 1024) {
        self.signatures = signatures.filter {
            $0.key.utf8.count == 64 &&
            $0.key.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
        self.byteLimit = max(0, min(byteLimit, 128 * 1024 * 1024))
    }

    public func scan(_ url: URL) -> FileVerdict {
        guard !signatures.isEmpty else { return .incomplete(.noCatalog) }
        guard url.isFileURL else { return .incomplete(.unsupported) }
        do {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
            guard values.isRegularFile == true, values.isSymbolicLink == false else {
                return .incomplete(.unsupported)
            }
            if let size = values.fileSize, size > byteLimit { return .incomplete(.byteLimit) }
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            var remaining = byteLimit
            var hash = SHA256()
            while true {
                if Task.isCancelled { return .incomplete(.cancelled) }
                guard let data = try file.read(upToCount: min(64 * 1024, remaining + 1)),
                      !data.isEmpty else { break }
                guard data.count <= remaining else { return .incomplete(.byteLimit) }
                remaining -= data.count
                hash.update(data: data)
            }
            let digest = hash.finalize().map { String(format: "%02x", $0) }.joined()
            if let identifier = signatures[digest] { return .knownMatch(identifier: identifier) }
            return .noKnownMatch
        } catch {
            return .readError
        }
    }
}
