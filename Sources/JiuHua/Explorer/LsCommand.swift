import Foundation

/// `ls` — walks the App-Group container root and reports size + mtime
/// per entry. Originally lived in LogListView's `lsMessage`; moved to
/// the engine so the remote shell can inspect the sandbox too.
struct LsCommand: ExplorerCommand {
    let names: [String] = ["ls", "container", "group container ls"]
    let help: String = "list every file in the App Group container"

    func run(args: String, host: ExplorerHost) async -> CommandResult {
        guard let url = await host.groupContainerURL else {
            return CommandResult(
                header: "ls · ✗ no group container",
                sections: [.init(title: "Status", lines: [
                    "This host doesn't expose an App Group container."
                ])]
            )
        }

        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: url,
            includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey, .isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return CommandResult(
                header: "ls · ✗ cannot read \(url.path)",
                sections: []
            )
        }

        let sorted = entries.sorted { $0.lastPathComponent < $1.lastPathComponent }
        let rows = sorted.map { item -> String in
            let values = try? item.resourceValues(forKeys: [
                .fileSizeKey, .contentModificationDateKey, .isDirectoryKey
            ])
            let isDir = values?.isDirectory ?? false
            let size = values?.fileSize.map { ByteCountFormatter().string(fromByteCount: Int64($0)) } ?? "—"
            let mtime = values?.contentModificationDate.map { ISO8601DateFormatter().string(from: $0) } ?? "—"
            let name = item.lastPathComponent + (isDir ? "/" : "")
            let paddedName = name.padding(toLength: 40, withPad: " ", startingAt: 0)
            let paddedSize = size.padding(toLength: 12, withPad: " ", startingAt: 0)
            return "\(paddedName) \(paddedSize) \(mtime)"
        }

        return CommandResult(
            header: "ls \(url.path) · \(rows.count) entr\(rows.count == 1 ? "y" : "ies")",
            sections: [.init(title: "Entries", lines: rows.isEmpty ? ["(empty)"] : rows)]
        )
    }
}
