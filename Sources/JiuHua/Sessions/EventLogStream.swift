import Foundation

/// Live tail of `Nobel.VPNEventLog`'s JSONL event file, replacing the
/// 1Hz full-file rescan in `LatchMacApp/EventLogTailModel.swift`.
///
/// Backed by `DispatchSource.makeFileSystemObjectSource(eventMask: .extend)`
/// so consumers wake on actual writes rather than on a clock. Cold start
/// is served by `snapshot()`; live updates flow through `subscribe()`'s
/// `AsyncStream<EventLogEntry>`.
///
/// Session-rotation policy: `EventLogStream` follows the session
/// directory it was constructed against; if a new session starts, build
/// a fresh stream. This matches Mac AppKit phase 1's
/// "newest-dir-at-launch" behavior and avoids racing the writer's
/// dir-create + open sequence.
public actor EventLogStream {

    /// File system layout:
    ///   <root>/eventlog/<session-timestamp>/event.log
    /// `root` is the *eventlog* dir (already includes the "eventlog"
    /// segment). Use `EventLogStream.locateLatestEventFile(under:)` for
    /// the App-Group-container case.
    public init(eventFile: URL) {
        self.eventFile = eventFile
    }

    /// Convenience: given a group-container directory, find the newest
    /// `eventlog/<session>/event.log` under it. Returns nil if no
    /// session has been written yet.
    public static func locateLatestEventFile(
        underGroupContainer groupContainer: URL
    ) -> URL? {
        let eventlogRoot = groupContainer.appendingPathComponent("eventlog", isDirectory: true)
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: eventlogRoot,
            includingPropertiesForKeys: [.isDirectoryKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return nil }

        let dirs: [(URL, Date)] = entries.compactMap { url in
            let v = try? url.resourceValues(forKeys: [.isDirectoryKey, .contentModificationDateKey])
            guard v?.isDirectory == true else { return nil }
            return (url, v?.contentModificationDate ?? .distantPast)
        }
        guard let newest = dirs.max(by: { $0.1 < $1.1 })?.0 else { return nil }
        return newest.appendingPathComponent("event.log")
    }

    /// Cold-load every entry currently on disk. Cheap (~50KB scan
    /// per typical session). Call once on view appear, before
    /// `subscribe()`, to populate the initial table state.
    public func snapshot() -> [EventLogEntry] {
        guard let data = try? Data(contentsOf: eventFile) else { return [] }
        let entries = EventLogParser.decodeEntries(from: data)
        readOffset = Int64(data.count)
        return entries
    }

    /// Live tail. Each subscriber gets every entry written *after*
    /// the call. Pair with `snapshot()` for the cold-start window.
    /// Cancelling the consuming Task removes the subscription.
    public func subscribe() -> AsyncStream<EventLogEntry> {
        AsyncStream { continuation in
            let id = UUID()
            Task.detached { [weak self] in
                await self?.register(id: id, continuation: continuation)
            }
            continuation.onTermination = { @Sendable _ in
                Task.detached { [weak self] in
                    await self?.unregister(id: id)
                }
            }
        }
    }

    // MARK: - Internals

    private let eventFile: URL
    private var readOffset: Int64 = 0
    private var continuations: [UUID: AsyncStream<EventLogEntry>.Continuation] = [:]
    // Live-update file watcher uses Apple-only Dispatch types
    // (`DispatchSourceFileSystemObject`, `O_EVTONLY`). On non-Apple
    // platforms `register` / `unregister` no-op the watcher arming
    // and subscribers only see the initial snapshot until inotify
    // (Linux) / ReadDirectoryChangesW (Windows) ports land.
    #if canImport(Darwin)
    private var watcher: DispatchSourceFileSystemObject?
    private var watchedFD: Int32 = -1
    #endif

    private func register(id: UUID, continuation: AsyncStream<EventLogEntry>.Continuation) {
        continuations[id] = continuation
        #if canImport(Darwin)
        if watcher == nil {
            startWatching()
        }
        #endif
    }

    private func unregister(id: UUID) {
        continuations[id] = nil
        #if canImport(Darwin)
        if continuations.isEmpty {
            stopWatching()
        }
        #endif
    }

    #if canImport(Darwin)
    private func startWatching() {
        let path = eventFile.path
        let fd = open(path, O_EVTONLY)
        guard fd >= 0 else { return }
        watchedFD = fd

        let queue = DispatchQueue(label: "jiuhua.eventlog.stream")
        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.extend, .write, .delete, .rename],
            queue: queue
        )
        source.setEventHandler { [weak self] in
            Task { await self?.drainAppendedBytes() }
        }
        source.setCancelHandler { [weak self] in
            Task { await self?.closeFD() }
        }
        source.resume()
        watcher = source

        // First wake-up reads anything that arrived between snapshot()
        // and the watcher arming, so subscribers don't lose those rows.
        drainAppendedBytes()
    }

    private func stopWatching() {
        watcher?.cancel()
        watcher = nil
    }

    private func closeFD() {
        if watchedFD >= 0 {
            close(watchedFD)
            watchedFD = -1
        }
    }
    #endif // canImport(Darwin)

    private func drainAppendedBytes() {
        let attrs = try? FileManager.default.attributesOfItem(atPath: eventFile.path)
        let size = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
        guard size > readOffset else { return }

        guard let handle = try? FileHandle(forReadingFrom: eventFile) else { return }
        defer { try? handle.close() }

        do {
            try handle.seek(toOffset: UInt64(readOffset))
        } catch {
            return
        }

        let data: Data
        if let chunk = try? handle.readToEnd() {
            data = chunk
        } else {
            return
        }
        readOffset = size

        guard !data.isEmpty else { return }
        let appended = EventLogParser.decodeEntries(from: data)
        for entry in appended {
            for (_, continuation) in continuations {
                continuation.yield(entry)
            }
        }
    }
}
