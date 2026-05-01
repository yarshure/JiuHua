#if canImport(Network)
import Foundation
import Network
import Security

/// TLS handshake inspector. Given a host + port, reports:
/// - what we sent (SNI, ALPN offers)
/// - what we got back (cert chain, negotiated version / cipher / ALPN)
/// - whether the default trust evaluator would accept the chain
/// - timings: connect, handshake, total
///
/// The connection is "diagnose and close" — we capture the chain in
/// a verify block, always accept so the connection reaches `.ready`
/// and we can pull session metadata, then cancel. "trusted" is
/// reported from an independent `SecTrustEvaluateWithError` call
/// inside the verify block, not from whether the connection
/// succeeded.
public enum TLSInspect {

    public struct CertInfo: Sendable, Codable {
        public let commonName: String?
        public let summary: String?          // SecCertificateCopySubjectSummary
        public let issuerSummary: String?
        public let notBefore: Date?
        public let notAfter: Date?
        public let sans: [String]            // DNS names, from SAN extension
        public let serial: String?           // hex
        public let derBase64: String         // the full encoded cert, for later inspection

        public init(
            commonName: String?,
            summary: String?,
            issuerSummary: String?,
            notBefore: Date?,
            notAfter: Date?,
            sans: [String],
            serial: String?,
            derBase64: String
        ) {
            self.commonName = commonName
            self.summary = summary
            self.issuerSummary = issuerSummary
            self.notBefore = notBefore
            self.notAfter = notAfter
            self.sans = sans
            self.serial = serial
            self.derBase64 = derBase64
        }
    }

    public struct Report: Sendable, Codable {
        public let host: String
        public let port: UInt16
        public let resolved: String?
        public let sni: String
        public let alpnOffered: [String]
        public let alpnPicked: String?
        public let tlsVersion: String?
        public let cipher: String?
        public let connectMs: Double?        // total to reach .ready
        public let tlsHandshakeMs: Double?   // verify-block fire → .ready
        public let chain: [CertInfo]
        public let trusted: Bool             // system trust evaluation result
        public let trustError: String?       // nil on success
        public let error: String?            // connection-level error (nil on success)

        public init(
            host: String,
            port: UInt16,
            resolved: String?,
            sni: String,
            alpnOffered: [String],
            alpnPicked: String?,
            tlsVersion: String?,
            cipher: String?,
            connectMs: Double?,
            tlsHandshakeMs: Double?,
            chain: [CertInfo],
            trusted: Bool,
            trustError: String?,
            error: String?
        ) {
            self.host = host
            self.port = port
            self.resolved = resolved
            self.sni = sni
            self.alpnOffered = alpnOffered
            self.alpnPicked = alpnPicked
            self.tlsVersion = tlsVersion
            self.cipher = cipher
            self.connectMs = connectMs
            self.tlsHandshakeMs = tlsHandshakeMs
            self.chain = chain
            self.trusted = trusted
            self.trustError = trustError
            self.error = error
        }
    }

    /// Kick off a TLS handshake diagnostic.
    ///
    /// `alpn` determines the ALPN protocols offered in ClientHello —
    /// pass [] to skip ALPN entirely.
    public static func inspect(
        host: String,
        port: UInt16,
        alpn: [String] = ["h2", "http/1.1"],
        timeoutSec: Double = 8.0
    ) async -> Report {
        let state = InspectState()

        let params = NWParameters(tls: makeTLSOptions(sni: host, alpn: alpn, state: state))
        params.defaultProtocolStack.internetProtocol.map { _ in () } // no-op; default is fine

        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host(host),
            port: NWEndpoint.Port(rawValue: port) ?? .https
        )
        let connection = NWConnection(to: endpoint, using: params)
        defer { connection.cancel() }

        let startedAt = Date()

        return await withTaskGroup(of: Report.self, returning: Report.self) { group in
            group.addTask {
                await runInspect(
                    connection: connection,
                    host: host,
                    port: port,
                    alpn: alpn,
                    state: state,
                    startedAt: startedAt
                )
            }
            group.addTask {
                try? await Task.sleep(nanoseconds: UInt64(timeoutSec * 1_000_000_000))
                let (chain, trusted, trustErr, verifyAt) = state.snapshot()
                return Report(
                    host: host,
                    port: port,
                    resolved: nil,
                    sni: host,
                    alpnOffered: alpn,
                    alpnPicked: nil,
                    tlsVersion: nil,
                    cipher: nil,
                    connectMs: nil,
                    tlsHandshakeMs: verifyAt.map { Date().timeIntervalSince($0) * 1000 },
                    chain: chain,
                    trusted: trusted,
                    trustError: trustErr,
                    error: "timeout after \(timeoutSec)s"
                )
            }
            let first = await group.next() ?? Self.failure(host: host, port: port, sni: host, alpn: alpn, error: "no result")
            group.cancelAll()
            return first
        }
    }

    // MARK: - Implementation

    private static func runInspect(
        connection: NWConnection,
        host: String,
        port: UInt16,
        alpn: [String],
        state: InspectState,
        startedAt: Date
    ) async -> Report {
        let once = SingleShot()
        return await withCheckedContinuation { (cont: CheckedContinuation<Report, Never>) in
            connection.stateUpdateHandler = { newState in
                switch newState {
                case .ready:
                    let readyAt = Date()
                    let (chain, trusted, trustErr, verifyAt) = state.snapshot()
                    let (version, cipher, alpnPicked) = extractSessionMetadata(connection: connection)
                    let resolved = describeRemote(connection: connection)

                    let report = Report(
                        host: host,
                        port: port,
                        resolved: resolved,
                        sni: host,
                        alpnOffered: alpn,
                        alpnPicked: alpnPicked,
                        tlsVersion: version,
                        cipher: cipher,
                        connectMs: readyAt.timeIntervalSince(startedAt) * 1000,
                        tlsHandshakeMs: verifyAt.map { readyAt.timeIntervalSince($0) * 1000 },
                        chain: chain,
                        trusted: trusted,
                        trustError: trustErr,
                        error: nil
                    )
                    if once.take() { cont.resume(returning: report) }
                case .failed(let err):
                    let (chain, trusted, trustErr, verifyAt) = state.snapshot()
                    let report = Report(
                        host: host,
                        port: port,
                        resolved: describeRemote(connection: connection),
                        sni: host,
                        alpnOffered: alpn,
                        alpnPicked: nil,
                        tlsVersion: nil,
                        cipher: nil,
                        connectMs: nil,
                        tlsHandshakeMs: verifyAt.map { Date().timeIntervalSince($0) * 1000 },
                        chain: chain,
                        trusted: trusted,
                        trustError: trustErr,
                        error: "\(err)"
                    )
                    if once.take() { cont.resume(returning: report) }
                case .cancelled:
                    let (chain, trusted, trustErr, _) = state.snapshot()
                    let report = Report(
                        host: host,
                        port: port,
                        resolved: nil,
                        sni: host,
                        alpnOffered: alpn,
                        alpnPicked: nil,
                        tlsVersion: nil,
                        cipher: nil,
                        connectMs: nil,
                        tlsHandshakeMs: nil,
                        chain: chain,
                        trusted: trusted,
                        trustError: trustErr,
                        error: "cancelled"
                    )
                    if once.take() { cont.resume(returning: report) }
                default:
                    break
                }
            }
            connection.start(queue: .global(qos: .userInitiated))
        }
    }

    /// Single-shot latch — `take()` returns true for exactly one
    /// caller. Used to guard `CheckedContinuation.resume` against
    /// re-entry (state handler fires repeatedly during teardown).
    private final class SingleShot: @unchecked Sendable {
        private let lock = NSLock()
        private var taken = false
        func take() -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard !taken else { return false }
            taken = true
            return true
        }
    }

    private static func makeTLSOptions(sni: String, alpn: [String], state: InspectState) -> NWProtocolTLS.Options {
        let tls = NWProtocolTLS.Options()
        let sec = tls.securityProtocolOptions

        // SNI — NWConnection sets this from the endpoint host by default,
        // but being explicit avoids surprises if the caller ever passes
        // a raw IP and still wants a specific hostname in ClientHello.
        sec_protocol_options_set_tls_server_name(sec, sni)

        // ALPN
        for proto in alpn {
            sec_protocol_options_add_tls_application_protocol(sec, proto)
        }

        // Verify block — capture chain + run system trust evaluation,
        // then always accept so the connection proceeds to .ready.
        sec_protocol_options_set_verify_block(sec, { _, secTrust, completion in
            let firedAt = Date()
            let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()

            var cfError: CFError?
            let trusted = SecTrustEvaluateWithError(trust, &cfError)
            let trustErr: String? = cfError.map { CFErrorCopyDescription($0) as String }

            let chain = readChain(from: trust)
            state.commit(chain: chain, trusted: trusted, trustError: trustErr, at: firedAt)

            // Accept unconditionally — diagnostic tool, not a browser.
            completion(true)
        }, DispatchQueue.global(qos: .userInitiated))

        return tls
    }

    private static func readChain(from trust: SecTrust) -> [CertInfo] {
        guard let rawChain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] else {
            return []
        }
        return rawChain.map(certInfo(from:))
    }

    /// Build a `CertInfo` from one `SecCertificate`. High-level
    /// fields (CN, subject summary, DER) come from Security.framework
    /// APIs that exist on both iOS and macOS; SAN / validity / serial
    /// / issuer come from the `X509Mini` DER walker — Apple's
    /// `SecCertificateCopyValues` + `kSecOID*` dictionary API is
    /// **macOS only**, so we can't depend on it.
    static func certInfo(from cert: SecCertificate) -> CertInfo {
        var cn: CFString?
        SecCertificateCopyCommonName(cert, &cn)

        let summary = SecCertificateCopySubjectSummary(cert) as String?
        let der = SecCertificateCopyData(cert) as Data

        let parsed = X509Mini.summarize(der: der)

        // Issuer summary: on iOS we don't have a direct API, and
        // parsing the issuer Name requires decoding an RDNSequence
        // of AttributeTypeAndValue — beyond what X509Mini currently
        // walks. Leave nil for now (iOS) / the DER parser could be
        // extended later. Users still see per-cert CN in the chain,
        // which is the common ask.
        return CertInfo(
            commonName: cn as String?,
            summary: summary,
            issuerSummary: nil,
            notBefore: parsed.notBefore,
            notAfter: parsed.notAfter,
            sans: parsed.sansDNS,
            serial: parsed.serialHex,
            derBase64: der.base64EncodedString()
        )
    }

    // MARK: Session metadata

    private static func extractSessionMetadata(connection: NWConnection) -> (version: String?, cipher: String?, alpn: String?) {
        guard let md = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else {
            return (nil, nil, nil)
        }
        let sec = md.securityProtocolMetadata

        let version = tlsVersionName(sec_protocol_metadata_get_negotiated_tls_protocol_version(sec))

        let suite = sec_protocol_metadata_get_negotiated_tls_ciphersuite(sec)
        let cipher = cipherSuiteName(UInt16(suite.rawValue))

        var alpn: String?
        if let cstr = sec_protocol_metadata_get_negotiated_protocol(sec) {
            let s = String(cString: cstr)
            alpn = s.isEmpty ? nil : s
        }

        return (version, cipher, alpn)
    }

    private static func describeRemote(connection: NWConnection) -> String? {
        guard let path = connection.currentPath,
              let remote = path.remoteEndpoint else { return nil }
        switch remote {
        case .hostPort(let host, _):
            return "\(host)"
        default:
            return "\(remote)"
        }
    }

    // MARK: Enum → string

    static func tlsVersionName(_ v: tls_protocol_version_t) -> String {
        switch v {
        case .TLSv10: return "TLS 1.0"
        case .TLSv11: return "TLS 1.1"
        case .TLSv12: return "TLS 1.2"
        case .TLSv13: return "TLS 1.3"
        case .DTLSv10: return "DTLS 1.0"
        case .DTLSv12: return "DTLS 1.2"
        @unknown default:
            return String(format: "0x%04x", v.rawValue)
        }
    }

    /// Map of well-known TLS 1.3 + modern TLS 1.2 suites. Unknowns
    /// fall back to hex.
    static func cipherSuiteName(_ suite: UInt16) -> String {
        switch suite {
        case 0x1301: return "TLS_AES_128_GCM_SHA256"
        case 0x1302: return "TLS_AES_256_GCM_SHA384"
        case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256"
        case 0x1304: return "TLS_AES_128_CCM_SHA256"
        case 0x1305: return "TLS_AES_128_CCM_8_SHA256"
        case 0xC02B: return "ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        case 0xC02C: return "ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        case 0xC02F: return "ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        case 0xC030: return "ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        case 0xCCA8: return "ECDHE_RSA_WITH_CHACHA20_POLY1305"
        case 0xCCA9: return "ECDHE_ECDSA_WITH_CHACHA20_POLY1305"
        case 0xCCAA: return "DHE_RSA_WITH_CHACHA20_POLY1305"
        case 0x009C: return "RSA_WITH_AES_128_GCM_SHA256"
        case 0x009D: return "RSA_WITH_AES_256_GCM_SHA384"
        default: return String(format: "0x%04x", suite)
        }
    }

    static func failure(host: String, port: UInt16, sni: String, alpn: [String], error: String) -> Report {
        Report(
            host: host, port: port, resolved: nil, sni: sni,
            alpnOffered: alpn, alpnPicked: nil, tlsVersion: nil, cipher: nil,
            connectMs: nil, tlsHandshakeMs: nil, chain: [],
            trusted: false, trustError: nil, error: error
        )
    }
}

// MARK: - Mutable state shared with verify block

/// Shared scratch for the verify block to stash certs + the trust
/// evaluation result. Plain NSLock — the block fires exactly once
/// per handshake on a dispatch queue, and state handler reads once
/// from the main task; contention is trivial.
final class InspectState: @unchecked Sendable {
    private let lock = NSLock()
    private var chain: [TLSInspect.CertInfo] = []
    private var trusted: Bool = false
    private var trustError: String?
    private var verifyAt: Date?

    func commit(chain: [TLSInspect.CertInfo], trusted: Bool, trustError: String?, at: Date) {
        lock.lock(); defer { lock.unlock() }
        self.chain = chain
        self.trusted = trusted
        self.trustError = trustError
        self.verifyAt = at
    }

    func snapshot() -> (chain: [TLSInspect.CertInfo], trusted: Bool, trustError: String?, at: Date?) {
        lock.lock(); defer { lock.unlock() }
        return (chain, trusted, trustError, verifyAt)
    }
}

#endif // canImport(Network)
