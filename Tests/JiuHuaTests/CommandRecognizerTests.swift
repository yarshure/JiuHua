import XCTest
@testable import JiuHua

final class CommandRecognizerTests: XCTestCase {

    func test_unknownCommand_returnsNil() {
        XCTAssertNil(CommandRecognizer.recognizeEngineCommand("hello world"))
        XCTAssertNil(CommandRecognizer.recognizeEngineCommand(""))
    }

    func test_ls_aliases() {
        for q in ["ls", "container", "LS", "Group Container LS", "Group Container Path LS"] {
            let cmd = CommandRecognizer.recognizeEngineCommand(q)
            XCTAssertEqual(cmd?.input, "ls", "alias \(q)")
        }
    }

    func test_ping_passthroughArgs() {
        let cmd = CommandRecognizer.recognizeEngineCommand("ping 1.1.1.1")
        XCTAssertEqual(cmd?.input, "ping 1.1.1.1")
    }

    func test_traceroute_aliasesAllNormaliseToOriginalForm() {
        for (input, expected) in [
            ("trace 8.8.8.8", "trace 8.8.8.8"),
            ("tracert 8.8.8.8", "tracert 8.8.8.8"),
            ("traceroute 8.8.8.8", "traceroute 8.8.8.8")
        ] {
            let cmd = CommandRecognizer.recognizeEngineCommand(input)
            XCTAssertEqual(cmd?.input, expected, "alias \(input)")
        }
    }

    func test_traceroute_chineseAlias() {
        let cmd = CommandRecognizer.recognizeEngineCommand("路由跟踪")
        XCTAssertNotNil(cmd)
    }

    func test_nc_bareCommandFillsDefault() {
        let cmd = CommandRecognizer.recognizeEngineCommand("nc")
        XCTAssertEqual(cmd?.input, "nc 1.1.1.1 80")
    }

    func test_probe_rewritesToNc() {
        let cmd = CommandRecognizer.recognizeEngineCommand("probe 8.8.8.8 443 tls")
        XCTAssertEqual(cmd?.input, "nc 8.8.8.8 443 tls")
    }

    func test_edgeAliases_normaliseToEdge() {
        for q in ["edge", "egress", "exit", "ip", "出口"] {
            XCTAssertEqual(CommandRecognizer.recognizeEngineCommand(q)?.input, "edge",
                           "alias \(q)")
        }
    }

    func test_netAliases_normaliseToNet() {
        for q in ["net", "net check", "connectivity", "204", "网络"] {
            XCTAssertEqual(CommandRecognizer.recognizeEngineCommand(q)?.input, "net",
                           "alias \(q)")
        }
    }

    func test_route_variants() {
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("route")?.input, "route")
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("route ipv4")?.input, "route ipv4")
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("route ipv6")?.input, "route ipv6")
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("route default")?.input, "route default")
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("route 6")?.input, "route ipv6")
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("default route")?.input, "route default")
    }

    func test_tlsAndNslookup() {
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("tls google.com")?.input,
                       "tls google.com")
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("nslookup google.com")?.input,
                       "nslookup google.com")
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("nslook -s 1.1.1.1 google.com")?.input,
                       "nslook -s 1.1.1.1 google.com")
    }

    func test_scenario_aliases() {
        XCTAssertNotNil(CommandRecognizer.recognizeEngineCommand("scenario"))
        XCTAssertNotNil(CommandRecognizer.recognizeEngineCommand("scn"))
        XCTAssertEqual(CommandRecognizer.recognizeEngineCommand("scenario list")?.input,
                       "scenario list")
    }

    func test_spinnerStringsIncludeOriginalQueryWhereApplicable() {
        let cmd = CommandRecognizer.recognizeEngineCommand("ping 8.8.8.8 -c 5")
        XCTAssertEqual(cmd?.spinner, "📡 ping 8.8.8.8 -c 5…")
    }
}
