import Foundation

/// Four canonical fault models for `SessionMock`. Each pattern is a
/// deterministic function of the tick index (0-based, one per second)
/// and the total session duration, so the same `(pattern, duration)`
/// always produces the same numbers — handy for snapshot tests and
/// repeatable demos.
///
/// **Why these four**: they cover the explainer's interesting axes —
/// loss, jitter, RTT, and TLS handshake. The RuleExplainer (D4-6)
/// trains its thresholds against these.
public enum MockPattern: String, CaseIterable, Sendable {
    case clean
    case lossyLastMile = "lossy_last_mile"
    case ispCongested = "isp_congested"
    case slowOrigin = "slow_origin"

    public var displayName: String {
        switch self {
        case .clean: return "Clean baseline"
        case .lossyLastMile: return "Lossy last mile"
        case .ispCongested: return "ISP egress congested"
        case .slowOrigin: return "Slow origin / TLS"
        }
    }

    public var summary: String {
        switch self {
        case .clean:
            return "no loss, RTT 22ms, jitter 4ms, TLS 180ms"
        case .lossyLastMile:
            return "1.5–2.5% loss after the 4:30 mark, RTT 35→60ms"
        case .ispCongested:
            return "RTT stable but jitter 80→340ms, mid-path queueing"
        case .slowOrigin:
            return "TLS handshake 820ms, first-byte > 1.4s, otherwise clean"
        }
    }
}

/// Per-tick numbers fed into the synthesized `session.tick` event.
/// `up`/`downBytesDelta` are this-tick deltas; SessionMock turns them
/// into cumulative `total_up_bytes` / `total_down_bytes`.
public struct MockTick: Sendable {
    public let upBytesDelta: UInt64
    public let downBytesDelta: UInt64
    public let lossPct: Double          // 0.0..1.0
    public let rttMs: Double            // smoothed median RTT
    public let jitterMs: Double         // running jitter window

    public init(upBytesDelta: UInt64, downBytesDelta: UInt64, lossPct: Double, rttMs: Double, jitterMs: Double) {
        self.upBytesDelta = upBytesDelta
        self.downBytesDelta = downBytesDelta
        self.lossPct = lossPct
        self.rttMs = rttMs
        self.jitterMs = jitterMs
    }
}

extension MockPattern {
    /// `tlsHandshakeMs` for the `session.open` event of this pattern.
    /// The slow_origin variant is the only one with a degraded TLS;
    /// others return a healthy 180ms baseline.
    public var tlsHandshakeMs: Double {
        switch self {
        case .slowOrigin: return 820
        default: return 180
        }
    }

    /// First-byte-time estimate, lands in `session.open` metadata so
    /// the explainer can tell apart "TLS slow" vs. "origin slow"
    /// (handshake fast but TTFB long).
    public var firstByteMs: Double {
        switch self {
        case .slowOrigin: return 1450
        default: return 220
        }
    }

    /// Compute a tick at `index` (0-based, one per second) given
    /// `durationSec` total ticks. Pure function — same input, same
    /// output. The pattern is shaped like a real call: ramp-up at the
    /// start (~5s of small bytes), steady mid (large symmetric bytes),
    /// trailing tail.
    public func tick(at index: Int, durationSec: Int) -> MockTick {
        let progress = Double(index) / Double(max(durationSec, 1))
        let baseUp: UInt64 = bytesPerTick(progress: progress, kind: .up)
        let baseDown: UInt64 = bytesPerTick(progress: progress, kind: .down)

        switch self {
        case .clean:
            return MockTick(
                upBytesDelta: baseUp,
                downBytesDelta: baseDown,
                lossPct: 0.0,
                rttMs: 22.0,
                jitterMs: 4.0
            )

        case .lossyLastMile:
            // Clean for the first 4:30 (270 ticks at 1/s); then loss
            // ramps from 0% to 2.5% over the remaining ~30s. Real
            // last-mile flaps look like exactly this.
            let degradationStartTick = 270
            if index < degradationStartTick {
                return MockTick(upBytesDelta: baseUp, downBytesDelta: baseDown,
                                lossPct: 0.0, rttMs: 35.0, jitterMs: 6.0)
            }
            let degradeIndex = Double(index - degradationStartTick)
            let span = max(Double(durationSec - degradationStartTick), 1.0)
            let ramp = min(degradeIndex / span, 1.0)
            return MockTick(
                upBytesDelta: baseUp,
                downBytesDelta: baseDown,
                lossPct: 0.015 + 0.010 * ramp,         // 1.5% → 2.5%
                rttMs: 35.0 + 25.0 * ramp,             // 35 → 60 ms
                jitterMs: 6.0 + 12.0 * ramp
            )

        case .ispCongested:
            // RTT stays bounded; jitter is the tell — climbs steadily
            // through the call as the egress queue fills. No packet
            // loss, which separates this from .lossyLastMile.
            let jitter = 80.0 + 260.0 * progress      // 80 → 340 ms
            return MockTick(
                upBytesDelta: baseUp,
                downBytesDelta: baseDown,
                lossPct: 0.0,
                rttMs: 48.0,
                jitterMs: jitter
            )

        case .slowOrigin:
            // The handshake / first-byte penalty lives on `session.open`;
            // ticks themselves look healthy. This is exactly what makes
            // the explainer reach for "origin/TLS-slow" rather than a
            // path-level diagnosis.
            return MockTick(
                upBytesDelta: baseUp,
                downBytesDelta: baseDown,
                lossPct: 0.0,
                rttMs: 28.0,
                jitterMs: 5.0
            )
        }
    }

    private enum Direction { case up, down }

    /// Rough Teams-call-shaped byte rates. Up-link is voice-dominated
    /// (~80 KB/s); down-link bursts to ~250 KB/s during shared screen
    /// frames. Numbers are deliberately blunt — RuleExplainer doesn't
    /// gate on absolute bandwidth, only on quality signals.
    private func bytesPerTick(progress: Double, kind: Direction) -> UInt64 {
        // Ramp-up over first 5% of the call, steady mid, slight taper.
        let envelope: Double
        if progress < 0.02 {
            envelope = progress / 0.02
        } else if progress > 0.95 {
            envelope = max(0.6, (1.0 - progress) / 0.05)
        } else {
            envelope = 1.0
        }
        switch kind {
        case .up:
            return UInt64(80_000 * envelope)
        case .down:
            // Slight oscillation so consecutive ticks aren't identical
            // — gives the bw command something more interesting than
            // a flat line in demos.
            let phase = sin(progress * .pi * 6)
            return UInt64(220_000 * envelope * (1.0 + 0.18 * phase))
        }
    }
}
