import Foundation

/// JSONL writer for synthesized sessions. Independent of Nobel's
/// `VPNEventLog` (which holds a global file handle for the live
/// session) so writing a mock can't corrupt or disturb the real
/// session in flight.
///
/// One mock = one directory under `<group>/eventlog/` containing one
/// `event.log`. The directory name should be `mock-*` so consumers
/// can tell mocks apart by listing.
public enum MockEventWriter {
    public enum Error: Swift.Error {
        case createDirectoryFailed(URL, underlying: Swift.Error)
        case encodeFailed(Swift.Error)
        case writeFailed(URL, underlying: Swift.Error)
    }

    /// Atomically write `events` to `<sessionDirectory>/event.log`,
    /// creating the directory if needed. Returns the file URL written.
    @discardableResult
    public static func write(events: [MockEvent], to sessionDirectory: URL) throws -> URL {
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: sessionDirectory, withIntermediateDirectories: true)
        } catch {
            throw Error.createDirectoryFailed(sessionDirectory, underlying: error)
        }

        let eventFileURL = sessionDirectory.appendingPathComponent("event.log", isDirectory: false)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]

        var buffer = Data()
        buffer.reserveCapacity(events.count * 256)
        for event in events {
            do {
                let line = try encoder.encode(event)
                buffer.append(line)
                buffer.append(0x0A)
            } catch {
                throw Error.encodeFailed(error)
            }
        }

        do {
            try buffer.write(to: eventFileURL, options: .atomic)
        } catch {
            throw Error.writeFailed(eventFileURL, underlying: error)
        }
        return eventFileURL
    }
}
