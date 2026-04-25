import Foundation

/// Built-in scenarios shipped with JiuHua. Each is a small bundle
/// of probes targeting one well-known service. Custom scenarios for
/// any host go via `BuiltinScenarios.custom(host:)`.
///
/// All built-ins follow the same skeleton (Reachability → Path →
/// TLS → TCP probe), with optional service-specific extras (e.g.,
/// Teams' media edge). The skeleton is what the explainer's
/// rule-based pass keys off — having the same `step.id` across
/// scenarios lets the explainer compare results without per-scenario
/// special-casing.
public enum BuiltinScenarios {

    public static var teams: Scenario {
        Scenario(
            name: "teams",
            displayName: "Microsoft Teams",
            target: "teams.microsoft.com",
            steps: [
                .init(id: "ping",  label: "Reachability",  command: "ping teams.microsoft.com 8"),
                .init(id: "trace", label: "Path",          command: "traceroute teams.microsoft.com 15"),
                .init(id: "tls",   label: "TLS handshake", command: "tls teams.microsoft.com 443"),
                .init(id: "nc",    label: "TCP probe",     command: "nc teams.microsoft.com 443 -t"),
                // Optional — Teams' media plane lives on edge.skype.com / *.teams.microsoft.com;
                // hitting `edge.skype.com` is a rough proxy for "can my media path reach Microsoft".
                .init(id: "media", label: "Media edge",    command: "tls edge.skype.com 443", optional: true)
            ]
        )
    }

    public static var zoom: Scenario {
        Scenario(
            name: "zoom",
            displayName: "Zoom",
            target: "zoom.us",
            steps: [
                .init(id: "ping",  label: "Reachability",  command: "ping zoom.us 8"),
                .init(id: "trace", label: "Path",          command: "traceroute zoom.us 15"),
                .init(id: "tls",   label: "TLS handshake", command: "tls zoom.us 443"),
                .init(id: "nc",    label: "TCP probe",     command: "nc zoom.us 443 -t"),
                // Zoom routes media through `*.zoom.us` regional edges. `edgemcap` is one
                // of the public-facing media caps; if it's reachable the AWS-hosted relay
                // most users hit is healthy enough.
                .init(id: "media", label: "Media edge",    command: "tls edgemcap.us04web.zoom.us 443", optional: true)
            ]
        )
    }

    public static var web: Scenario {
        Scenario(
            name: "web",
            displayName: "Generic web (google.com)",
            target: "www.google.com",
            steps: [
                .init(id: "ping",  label: "Reachability",  command: "ping www.google.com 4"),
                .init(id: "trace", label: "Path",          command: "traceroute www.google.com 12"),
                .init(id: "tls",   label: "TLS handshake", command: "tls www.google.com 443"),
                .init(id: "nc",    label: "HTTPS probe",   command: "nc www.google.com 443 -t \"GET / HTTP/1.0\\r\\nHost: www.google.com\\r\\n\"")
            ]
        )
    }

    public static var slack: Scenario {
        Scenario(
            name: "slack",
            displayName: "Slack",
            target: "slack.com",
            steps: [
                .init(id: "ping",  label: "Reachability",  command: "ping slack.com 4"),
                .init(id: "trace", label: "Path",          command: "traceroute slack.com 12"),
                .init(id: "tls",   label: "TLS handshake", command: "tls slack.com 443"),
                .init(id: "nc",    label: "TCP probe",     command: "nc slack.com 443 -t"),
                .init(id: "rtm",   label: "RTM endpoint",  command: "tls wss-primary.slack.com 443", optional: true)
            ]
        )
    }

    public static var github: Scenario {
        Scenario(
            name: "github",
            displayName: "GitHub API",
            target: "api.github.com",
            steps: [
                .init(id: "ping",  label: "Reachability",  command: "ping api.github.com 4"),
                .init(id: "trace", label: "Path",          command: "traceroute api.github.com 12"),
                .init(id: "tls",   label: "TLS handshake", command: "tls api.github.com 443"),
                .init(id: "nc",    label: "API probe",     command: "nc api.github.com 443 -t \"GET /zen HTTP/1.0\\r\\nHost: api.github.com\\r\\nUser-Agent: latch-jiuhua\\r\\n\"")
            ]
        )
    }

    public static var all: [Scenario] {
        [teams, zoom, web, slack, github]
    }

    /// Build an ad-hoc scenario for any host. Sticks to the standard
    /// 4-step skeleton (no optional extras — we don't know what
    /// "media edge" means for an arbitrary service).
    public static func custom(host: String) -> Scenario {
        Scenario(
            name: "custom-\(host)",
            displayName: "Custom: \(host)",
            target: host,
            steps: [
                .init(id: "ping",  label: "Reachability",  command: "ping \(host) 4"),
                .init(id: "trace", label: "Path",          command: "traceroute \(host) 12"),
                .init(id: "tls",   label: "TLS handshake", command: "tls \(host) 443"),
                .init(id: "nc",    label: "TCP probe",     command: "nc \(host) 443 -t")
            ]
        )
    }

    /// Look up a built-in by name. Custom scenarios resolve via
    /// `custom(host:)` — the chat command falls through to that path
    /// when no built-in matches.
    public static func lookup(_ name: String) -> Scenario? {
        let lower = name.lowercased()
        return all.first { $0.name == lower }
    }
}
