#if canImport(Network)
import Foundation
import Network
import OSLog

private extension Logger {
    static let shell = Logger(subsystem: "change.latch.jiuhua", category: "shell")
}

/// Remote Explorer shell — `NWListener` + per-connection line-based
/// state machine. Runs inside the PacketTunnel extension (the NE
/// survives app backgrounding; a listener in the main app would die
/// on home-button press). One token authenticates a session; every
/// subsequent line is dispatched through `ExplorerEngine`.
///
/// Protocol:
///   → <banner> (server → client on accept)
///   ← AUTH <token>\n              (client must send as first line)
///   → +OK\n     or     -ERR …\n
///   ← <command>\n                  (any Explorer keyword)
///   → <header>\n\n<sections>\n$ \n (server prints result + prompt)
///   → goodbye\n                   (client QUIT / EOF)
///
/// Everything is ASCII + UTF-8 text; no ANSI escapes so plain `nc`
/// works. Clients that want fancier UX wrap this TCP port with an
/// HTTP→TCP bridge of their own making.
public final class ShellListener: @unchecked Sendable {

    public let engine: ExplorerEngine
    public let settings: ShellSettings
    private let handshakeTimeoutSec: TimeInterval = 10
    private let idleTimeoutSec: TimeInterval = 300

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "latch.jiuhua.shell", qos: .userInitiated)

    /// Strong refs to in-flight sessions keyed by their object
    /// identity. NWConnection's stateUpdateHandler is `[weak self]`;
    /// without us retaining the session here, `handleNew` returns,
    /// the local `session` dealloc'd, and the .ready handler never
    /// fires (TCP accepts but no banner ever lands). Sessions self-
    /// remove via `onClose` when the connection terminates.
    private var sessions: [ObjectIdentifier: ShellSession] = [:]
    private let sessionsLock = NSLock()

    public init(engine: ExplorerEngine, settings: ShellSettings) {
        self.engine = engine
        self.settings = settings
    }

    public enum StartError: Error {
        case notEnabled
        case invalidPort
        case listenerFailed(String)
    }

    /// Start accepting inbound connections. Safe to call repeatedly —
    /// `stop` first if already running.
    public func start() throws {
        guard settings.enabled else { throw StartError.notEnabled }
        guard let port = NWEndpoint.Port(rawValue: settings.port) else { throw StartError.invalidPort }

        let params = NWParameters.tcp
        if settings.bind == .loopback {
            params.requiredLocalEndpoint = NWEndpoint.hostPort(
                host: .ipv4(.loopback),
                port: port
            )
        }
        let l: NWListener
        do {
            l = try NWListener(using: params, on: port)
        } catch {
            throw StartError.listenerFailed("\(error)")
        }

        l.stateUpdateHandler = { _ in }
        l.newConnectionHandler = { [weak self] conn in
            guard let self else { conn.cancel(); return }
            self.handleNew(conn)
        }
        l.start(queue: queue)
        listener = l
    }

    public func stop() {
        listener?.cancel()
        listener = nil
    }

    // MARK: - Per-connection state machine

    private func handleNew(_ conn: NWConnection) {
        let session = ShellSession(
            connection: conn,
            engine: engine,
            expectedToken: settings.token,
            handshakeTimeoutSec: handshakeTimeoutSec,
            idleTimeoutSec: idleTimeoutSec
        )
        let key = ObjectIdentifier(session)
        sessionsLock.lock()
        sessions[key] = session
        sessionsLock.unlock()
        session.onClose = { [weak self] in
            guard let self else { return }
            self.sessionsLock.lock()
            self.sessions.removeValue(forKey: key)
            self.sessionsLock.unlock()
        }
        session.start(on: queue)
    }
}

// MARK: - ShellSession

/// One accepted connection. Drives: banner → AUTH → command loop →
/// close. No external callers — owned by `ShellListener`.
final class ShellSession: @unchecked Sendable {
    private let connection: NWConnection
    private let engine: ExplorerEngine
    private let expectedToken: String
    private let handshakeTimeoutSec: TimeInterval
    private let idleTimeoutSec: TimeInterval

    private var authed = false
    private var incoming = Data()
    private var handshakeDeadline: DispatchWorkItem?
    private var idleDeadline: DispatchWorkItem?
    private var queue: DispatchQueue?

    /// Output format. `text` renders human-friendly bubbles + prompt;
    /// `json` emits one CommandResult per line with no prompt — used
    /// by the Mac-side acceptance harness so a Python/Swift driver
    /// can parse and assert on structured fields.
    enum OutputMode: String { case text, json }
    private var outputMode: OutputMode = .text

    /// Set by `ShellListener.handleNew` so the session can self-remove
    /// from the listener's retain map when its connection terminates.
    var onClose: (@Sendable () -> Void)?

    init(
        connection: NWConnection,
        engine: ExplorerEngine,
        expectedToken: String,
        handshakeTimeoutSec: TimeInterval,
        idleTimeoutSec: TimeInterval
    ) {
        self.connection = connection
        self.engine = engine
        self.expectedToken = expectedToken
        self.handshakeTimeoutSec = handshakeTimeoutSec
        self.idleTimeoutSec = idleTimeoutSec
    }

    func start(on q: DispatchQueue) {
        self.queue = q
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.sendBanner()
                self.armHandshakeDeadline()
                self.receive()
            case .failed, .cancelled:
                // Sole site that releases the listener's strong ref.
                // Both `gracefulClose` (peer half-close / explicit
                // close) and `closeAfterSend` (auth fail) eventually
                // route here via NWConnection.cancel() → .cancelled.
                self.cleanup()
            default: break
            }
        }
        connection.start(queue: q)
    }

    // MARK: Banner + auth

    private func sendBanner() {
        let banner = """
        latch-explorer/1.0  type 'AUTH <token>' to begin

        """
        send(banner)
    }

    private func armHandshakeDeadline() {
        let item = DispatchWorkItem { [weak self] in
            guard let self, !self.authed else { return }
            self.send("-ERR auth timeout\n")
            self.closeAfterSend()
        }
        handshakeDeadline = item
        queue?.asyncAfter(deadline: .now() + handshakeTimeoutSec, execute: item)
    }

    private func armIdleDeadline() {
        idleDeadline?.cancel()
        let item = DispatchWorkItem { [weak self] in
            self?.send("-ERR idle timeout\n")
            self?.closeAfterSend()
        }
        idleDeadline = item
        queue?.asyncAfter(deadline: .now() + idleTimeoutSec, execute: item)
    }

    // MARK: Receive loop

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, err in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.incoming.append(data)
                self.drainLines()
            }
            if let err {
                Logger.shell.notice("recv error: \(err.debugDescription)")
                self.connection.cancel()      // → .cancelled → cleanup
                return
            }
            if isComplete {
                // Peer half-closed (`echo … | nc -w 5` does this as
                // soon as stdin EOF). Stop reading, but keep the send
                // side open until in-flight writes (banner / +OK /
                // command output) flush, then send our own FIN. The
                // .cancelled state callback releases retention.
                self.gracefulClose()
                return
            }
            self.receive()
        }
    }

    /// Flush in-flight sends, then close. Used when the peer
    /// half-closes or we voluntarily end an authenticated session.
    private func gracefulClose() {
        connection.send(
            content: nil,
            contentContext: .finalMessage,
            isComplete: true,
            completion: .contentProcessed { [weak self] _ in
                self?.connection.cancel()
            }
        )
    }

    private func drainLines() {
        while let newlineIdx = incoming.firstIndex(of: 0x0A) {
            // take everything up to (but not including) the LF
            let lineData = incoming[..<newlineIdx]
            incoming.removeSubrange(...newlineIdx)

            // Strip trailing \r (CRLF-friendly)
            var trimmed = lineData
            if trimmed.last == 0x0D { trimmed = trimmed.dropLast() }
            let line = String(data: trimmed, encoding: .utf8) ?? ""

            if authed {
                armIdleDeadline()
                handleCommand(line)
            } else {
                handleAuthLine(line)
            }
        }
    }

    private func handleAuthLine(_ line: String) {
        let parts = line.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
        guard parts.count == 2, parts[0].uppercased() == "AUTH" else {
            send("-ERR expected 'AUTH <token>'\n")
            closeAfterSend()
            return
        }
        let got = String(parts[1])
        // constant-time compare
        guard constantTimeEqual(got, expectedToken) else {
            send("-ERR invalid token\n")
            closeAfterSend()
            return
        }
        authed = true
        handshakeDeadline?.cancel()
        armIdleDeadline()
        send("+OK\n")
        sendPrompt()
    }

    private func handleCommand(_ line: String) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            sendPrompt()
            return
        }
        if trimmed.lowercased() == "quit" || trimmed.lowercased() == "exit" {
            send(outputMode == .json ? "{\"goodbye\":true}\n" : "goodbye\n")
            closeAfterSend()
            return
        }
        // Output-mode toggle: `MODE json` / `MODE text`. Acknowledged
        // in the *current* mode (so a JSON client can parse the
        // ack), then subsequent results render in the new mode.
        if trimmed.uppercased().hasPrefix("MODE ") {
            let arg = String(trimmed.dropFirst(5)).lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
            if let new = OutputMode(rawValue: arg) {
                if outputMode == .json {
                    send("{\"mode\":\"\(new.rawValue)\",\"ok\":true}\n")
                } else {
                    send("+OK mode=\(new.rawValue)\n")
                }
                outputMode = new
                if outputMode == .text { sendPrompt() }
                return
            }
            if outputMode == .json {
                send("{\"mode\":\"\(arg)\",\"ok\":false,\"error\":\"unknown mode\"}\n")
            } else {
                send("-ERR unknown mode '\(arg)' (try: text | json)\n")
                sendPrompt()
            }
            return
        }
        Task { [weak self] in
            guard let self else { return }
            if let result = await self.engine.execute(trimmed) {
                if self.outputMode == .json {
                    self.send(result.asJSONLine() + "\n")
                } else {
                    self.send(result.asPlainText())
                }
            } else {
                if self.outputMode == .json {
                    self.send("{\"header\":\"unknown command: \(trimmed)\",\"isError\":true,\"sections\":[]}\n")
                } else {
                    self.send("unknown command: \(trimmed) — type 'help' for options\n\n")
                }
            }
            self.sendPrompt()
        }
    }

    /// Prompt is suppressed in JSON mode — every line is one
    /// complete JSON object, no shell decoration.
    private func sendPrompt() {
        guard outputMode == .text else { return }
        send("$ ")
    }

    // MARK: I/O helpers

    private func send(_ text: String) {
        let data = text.data(using: .utf8) ?? Data()
        connection.send(content: data, completion: .contentProcessed { _ in })
    }

    private func closeAfterSend() {
        connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] _ in
            self?.connection.cancel()
        })
    }

    private func cleanup() {
        handshakeDeadline?.cancel()
        idleDeadline?.cancel()
        onClose?()
        onClose = nil
    }

    /// Constant-time string compare — defends against side-channel
    /// token extraction. Both sides pad to the longer length and
    /// XOR-accumulate.
    private func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8), bb = Array(b.utf8)
        let len = max(ab.count, bb.count)
        var diff: UInt8 = UInt8(truncatingIfNeeded: (ab.count ^ bb.count))
        for i in 0 ..< len {
            let x: UInt8 = i < ab.count ? ab[i] : 0
            let y: UInt8 = i < bb.count ? bb[i] : 0
            diff |= (x ^ y)
        }
        return diff == 0
    }
}

#endif // canImport(Network)
