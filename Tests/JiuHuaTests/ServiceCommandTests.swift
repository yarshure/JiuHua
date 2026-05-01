import XCTest
@testable import JiuHua

final class ServiceCommandTests: XCTestCase {

    func test_status_noController_explainsContext() async {
        let cmd = ServiceCommand()
        let result = await cmd.run(args: "", host: NullExplorerHost())
        XCTAssertTrue(result.header.contains("not controllable"))
    }

    func test_status_idleController() async {
        let host = StubServiceHost(controller: StubController(running: false))
        let cmd = ServiceCommand()
        let result = await cmd.run(args: "", host: host)
        XCTAssertTrue(result.header.contains("idle"), "got: \(result.header)")
        XCTAssertTrue(result.sections.first?.lines.contains(where: { $0.contains("running:  false") }) == true)
    }

    func test_status_runningController_showsUptime() async {
        let started = Date(timeIntervalSinceNow: -120)
        let host = StubServiceHost(controller: StubController(
            running: true,
            startedAt: started,
            endpoint: "http://127.0.0.1:4591"
        ))
        let cmd = ServiceCommand()
        let result = await cmd.run(args: "", host: host)
        XCTAssertTrue(result.header.contains("running"))
        let lines = result.sections.first?.lines ?? []
        XCTAssertTrue(lines.contains(where: { $0.hasPrefix("uptime:") }))
        XCTAssertTrue(lines.contains(where: { $0.contains("4591") }))
    }

    func test_start_flipsRunning() async {
        let controller = StubController(running: false)
        let host = StubServiceHost(controller: controller)
        let cmd = ServiceCommand()
        let result = await cmd.run(args: "start", host: host)
        XCTAssertTrue(result.header.contains("started"))
        let isRunning = await controller.status.isRunning
        XCTAssertTrue(isRunning)
    }

    func test_stop_flipsIdle() async {
        let controller = StubController(running: true, startedAt: Date())
        let host = StubServiceHost(controller: controller)
        let cmd = ServiceCommand()
        let result = await cmd.run(args: "stop", host: host)
        XCTAssertTrue(result.header.contains("stopped"))
        let isRunning = await controller.status.isRunning
        XCTAssertFalse(isRunning)
    }

    func test_unknownSubCommand_explainsUsage() async {
        let host = StubServiceHost(controller: StubController(running: false))
        let cmd = ServiceCommand()
        let result = await cmd.run(args: "nuke", host: host)
        XCTAssertTrue(result.header.contains("unknown sub-command"))
        XCTAssertEqual(result.sections.first?.title, "Usage")
    }

    func test_startError_propagated() async {
        let host = StubServiceHost(controller: StubController(running: false, startError: TestError.boom))
        let cmd = ServiceCommand()
        let result = await cmd.run(args: "start", host: host)
        XCTAssertTrue(result.header.contains("failed"))
    }

    // MARK: - stubs

    enum TestError: Error { case boom }

    struct StubServiceHost: ExplorerHost {
        let controller: ServiceController
        var groupContainerURL: URL? { get async { nil } }
        var vpnConnectedSince: Date? { get async { nil } }
        var vpnIsConnected: Bool { get async { false } }
        var tunnelMemoryBytes: UInt64? { get async { nil } }
        var serviceController: ServiceController? { get async { controller } }
    }

    final actor StubController: ServiceController {
        private var running: Bool
        private var startedAt: Date?
        private let endpoint: String?
        private let startError: Error?

        init(running: Bool,
             startedAt: Date? = nil,
             endpoint: String? = nil,
             startError: Error? = nil) {
            self.running = running
            self.startedAt = startedAt
            self.endpoint = endpoint
            self.startError = startError
        }

        var status: ServiceStatus {
            ServiceStatus(isRunning: running, startedAt: startedAt, endpoint: endpoint)
        }

        func start() async throws {
            if let startError { throw startError }
            running = true
            if startedAt == nil { startedAt = Date() }
        }

        func stop() async throws {
            running = false
            startedAt = nil
        }
    }
}
