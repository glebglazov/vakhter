import Foundation

/// Where the app keeps its Book. iOS lets no other app read or write this file.
enum BookStore {
    private static let url = URL.applicationSupportDirectory.appending(path: "book.json")

    static func read() throws -> Data? {
        FileManager.default.fileExists(atPath: url.path) ? try Data(contentsOf: url) : nil
    }

    static func write(_ data: Data) throws {
        try FileManager.default.createDirectory(at: .applicationSupportDirectory, withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
    }

    static func delete() { try? FileManager.default.removeItem(at: url) }
}
