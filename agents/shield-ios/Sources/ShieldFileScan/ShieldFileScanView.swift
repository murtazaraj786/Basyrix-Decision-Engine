#if os(iOS)
import SwiftUI
import UniformTypeIdentifiers

public struct ShieldFileScanView: View {
    private let scanner: FileScanner
    @State private var choosing = false
    @State private var busy = false
    @State private var verdict: FileVerdict?

    public init(scanner: FileScanner) {
        self.scanner = scanner
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Scan a file").font(.title2.bold())
            Text("Choose one file in Files. Shield checks its fingerprint locally; it cannot scan this iPhone or open other apps’ private data.")
                .foregroundStyle(.secondary)
            Button("Choose a file") { choosing = true }.disabled(busy)
            if busy { ProgressView("Checking file…") }
            if let verdict { Text(label(for: verdict)) }
        }
        .padding()
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.data]) { result in
            guard case .success(let url) = result else {
                verdict = .readError
                return
            }
            busy = true
            verdict = nil
            let engine = scanner
            Task {
                verdict = await Task.detached(priority: .userInitiated) {
                    guard url.startAccessingSecurityScopedResource() else { return FileVerdict.readError }
                    defer { url.stopAccessingSecurityScopedResource() }
                    var result = FileVerdict.readError
                    var error: NSError?
                    NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &error) {
                        result = engine.scan($0)
                    }
                    return error == nil ? result : .readError
                }.value
                busy = false
            }
        }
    }

    private func label(for verdict: FileVerdict) -> String {
        switch verdict {
        case .knownMatch(let identifier): return "Fingerprint matched: \(identifier)"
        case .noKnownMatch: return "No known fingerprint match. This does not mean the file is safe."
        case .incomplete(.byteLimit): return "Not scanned: the file exceeds the scan limit."
        case .incomplete(.noCatalog): return "Not scanned: fingerprint catalogue unavailable."
        case .incomplete(.unsupported): return "Not scanned: choose a regular file."
        case .incomplete(.cancelled): return "Scan cancelled."
        case .readError: return "Could not read this file."
        }
    }
}
#endif
