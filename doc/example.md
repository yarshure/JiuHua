好，我给你把 **Tianshui v0.1** 收成一套**可落地的 Swift Package 骨架**。
目标是：

> **能编译、结构干净、主链路闭环明确**

先说明两点：

1. 这版重点是**架构收平**，不是把每个边角都磨到生产级。
2. 里面最容易出问题的是 **ACME 细节兼容性** 和 **CSR/DER 严格性**，但作为 v0.1 骨架是对的。

---

# 目录结构

```text
Tianshui/
├── Package.swift
└── Sources/
    └── Tianshui/
        ├── ACME/
        │   ├── ACMEClient.swift
        │   ├── ACMEError.swift
        │   ├── JWK.swift
        │   ├── JWS.swift
        │   └── Models.swift
        ├── Core/
        │   ├── CertificateManager.swift
        │   ├── CSRProvider.swift
        │   └── DNSProvider.swift
        ├── Crypto/
        │   ├── CSRBuilder.swift
        │   ├── DER.swift
        │   └── PEM.swift
        ├── DNS/
        │   └── CloudflareDNSProvider.swift
        └── Utils/
            └── Base64URL.swift
```

---

# Package.swift

```swift
// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Tianshui",
    platforms: [
        .macOS(.v13),
        .iOS(.v16)
    ],
    products: [
        .library(name: "Tianshui", targets: ["Tianshui"])
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0")
    ],
    targets: [
        .target(
            name: "Tianshui",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto")
            ]
        )
    ]
)
```

---

# Sources/Tianshui/Utils/Base64URL.swift

```swift
import Foundation

enum Base64URL {
    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func encodeJSONString<T: Encodable>(_ value: T) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(value)
        return encode(data)
    }
}
```

---

# Sources/Tianshui/Core/DNSProvider.swift

```swift
import Foundation

protocol DNSProvider {
    func presentTXT(fqdn: String, value: String) async throws
    func cleanupTXT(fqdn: String, value: String) async throws
    func waitPropagation(fqdn: String, expectedValue: String, timeout: TimeInterval) async throws
}
```

---

# Sources/Tianshui/Core/CSRProvider.swift

```swift
import Foundation
import Crypto

protocol CSRProvider {
    func makeCSRDER(
        domains: [String],
        privateKey: P256.Signing.PrivateKey
    ) async throws -> Data

    func exportPrivateKeyPEM(
        privateKey: P256.Signing.PrivateKey
    ) throws -> String
}

final class MinimalCSRProvider: CSRProvider {
    func makeCSRDER(
        domains: [String],
        privateKey: P256.Signing.PrivateKey
    ) async throws -> Data {
        try CSRBuilder.makeDER(domains: domains, privateKey: privateKey)
    }

    func exportPrivateKeyPEM(
        privateKey: P256.Signing.PrivateKey
    ) throws -> String {
        privateKey.pemRepresentation
    }
}
```

---

# Sources/Tianshui/ACME/ACMEError.swift

```swift
import Foundation

enum ACMEError: Error, CustomStringConvertible {
    case invalidP256PublicKey
    case missingReplayNonce
    case httpStatus(Int, Data)
    case badDirectory
    case missingLocationHeader
    case missingAccountKID
    case malformedResponse
    case serverProblem(type: String?, detail: String?)

    var description: String {
        switch self {
        case .invalidP256PublicKey: return "Invalid P-256 public key"
        case .missingReplayNonce: return "Missing Replay-Nonce header"
        case .httpStatus(let code, _): return "HTTP status \(code)"
        case .badDirectory: return "Bad ACME directory"
        case .missingLocationHeader: return "Missing Location header"
        case .missingAccountKID: return "Missing account KID"
        case .malformedResponse: return "Malformed response"
        case .serverProblem(let type, let detail):
            return "ACME problem: \(type ?? "unknown") \(detail ?? "")"
        }
    }
}
```

---

# Sources/Tianshui/ACME/Models.swift

```swift
import Foundation

struct ACMEDirectory: Decodable {
    let newNonce: URL
    let newAccount: URL
    let newOrder: URL
    let revokeCert: URL?
    let keyChange: URL?
}

struct ACMEIdentifier: Codable {
    let type: String
    let value: String
}

struct NewOrderRequest: Codable {
    let identifiers: [ACMEIdentifier]
}

struct ACMEOrder: Decodable {
    let status: String
    let authorizations: [URL]
    let finalize: URL
    let certificate: URL?
}

struct ACMEAuthorization: Decodable {
    let status: String
    let identifier: ACMEIdentifier
    let challenges: [ACMEChallenge]
}

struct ACMEChallenge: Decodable {
    let type: String
    let url: URL
    let token: String
    let status: String?
}

struct ACMEProblem: Decodable {
    let type: String?
    let detail: String?
}

struct FinalizeRequest: Encodable {
    let csr: String
}

struct IssuedCertificate {
    let certificatePEM: String
    let privateKeyPEM: String
    let domains: [String]
    let notBefore: Date?
    let notAfter: Date?
}
```

---

# Sources/Tianshui/ACME/JWK.swift

```swift
import Foundation
import Crypto

struct JWK: Encodable {
    let crv: String
    let kty: String
    let x: String
    let y: String
}

extension P256.Signing.PublicKey {
    func toJWK() throws -> JWK {
        let raw = self.rawRepresentation
        guard raw.count == 65, raw[0] == 0x04 else {
            throw ACMEError.invalidP256PublicKey
        }

        let x = Data(raw[1..<33])
        let y = Data(raw[33..<65])

        return JWK(
            crv: "P-256",
            kty: "EC",
            x: Base64URL.encode(x),
            y: Base64URL.encode(y)
        )
    }
}

extension JWK {
    func thumbprint() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(self)
        let digest = SHA256.hash(data: data)
        return Base64URL.encode(Data(digest))
    }
}
```

---

# Sources/Tianshui/ACME/JWS.swift

```swift
import Foundation
import Crypto

enum ACMEKeyBinding {
    case jwk(JWK)
    case kid(String)
}

struct FlattenedJWS: Encodable {
    let protected: String
    let payload: String
    let signature: String
}

struct JWSProtectedHeader: Encodable {
    let alg: String
    let nonce: String
    let url: String
    let jwk: JWK?
    let kid: String?
}

enum JWSBuilder {
    static func sign(
        payload: Data,
        url: URL,
        nonce: String,
        keyBinding: ACMEKeyBinding,
        privateKey: P256.Signing.PrivateKey
    ) throws -> FlattenedJWS {
        let header: JWSProtectedHeader
        switch keyBinding {
        case .jwk(let jwk):
            header = .init(alg: "ES256", nonce: nonce, url: url.absoluteString, jwk: jwk, kid: nil)
        case .kid(let kid):
            header = .init(alg: "ES256", nonce: nonce, url: url.absoluteString, jwk: nil, kid: kid)
        }

        let protected64 = try Base64URL.encodeJSONString(header)
        let payload64 = Base64URL.encode(payload)
        let signingInput = Data("\(protected64).\(payload64)".utf8)

        let sig = try privateKey.signature(for: signingInput)
        let signature64 = Base64URL.encode(sig.rawRepresentation)

        return FlattenedJWS(
            protected: protected64,
            payload: payload64,
            signature: signature64
        )
    }

    static func signPOSTAsGET(
        url: URL,
        nonce: String,
        keyBinding: ACMEKeyBinding,
        privateKey: P256.Signing.PrivateKey
    ) throws -> FlattenedJWS {
        try sign(
            payload: Data(),
            url: url,
            nonce: nonce,
            keyBinding: keyBinding,
            privateKey: privateKey
        )
    }
}
```

---

# Sources/Tianshui/ACME/ACMEClient.swift

```swift
import Foundation
import Crypto

public final class ACMEClient {
    private let directoryURL: URL
    private let session: URLSession

    private var directory: ACMEDirectory?
    private var replayNonce: String?

    public let accountKey: P256.Signing.PrivateKey
    public private(set) var accountKID: String?

    public init(
        directoryURL: URL,
        session: URLSession = .shared,
        accountKey: P256.Signing.PrivateKey = .init()
    ) {
        self.directoryURL = directoryURL
        self.session = session
        self.accountKey = accountKey
    }

    public func loadDirectory() async throws -> ACMEDirectory {
        if let directory { return directory }

        let (data, response) = try await session.data(from: directoryURL)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw ACMEError.badDirectory
        }

        let directory = try JSONDecoder().decode(ACMEDirectory.self, from: data)
        self.directory = directory
        return directory
    }

    public func freshNonce() async throws -> String {
        let directory = try await loadDirectory()

        var req = URLRequest(url: directory.newNonce)
        req.httpMethod = "HEAD"

        let (_, response) = try await session.data(for: req)
        guard
            let http = response as? HTTPURLResponse,
            let nonce = http.value(forHTTPHeaderField: "Replay-Nonce")
        else {
            throw ACMEError.missingReplayNonce
        }

        self.replayNonce = nonce
        return nonce
    }

    private func consumeNonce() async throws -> String {
        if let nonce = replayNonce {
            replayNonce = nil
            return nonce
        }
        return try await freshNonce()
    }

    private func updateNonce(from response: HTTPURLResponse) {
        if let nonce = response.value(forHTTPHeaderField: "Replay-Nonce") {
            self.replayNonce = nonce
        }
    }

    private func decodeProblemIfAny(_ data: Data) -> ACMEProblem? {
        try? JSONDecoder().decode(ACMEProblem.self, from: data)
    }

    private func normalizeIdentifierDomain(_ domain: String) -> String {
        domain.hasPrefix("*.") ? String(domain.dropFirst(2)) : domain
    }

    public func challengeFQDN(for identifierDomain: String) -> String {
        "_acme-challenge.\(normalizeIdentifierDomain(identifierDomain))"
    }

    @discardableResult
    public func signedPOST<T: Encodable>(
        url: URL,
        payload: T,
        useJWK: Bool = false
    ) async throws -> (Data, HTTPURLResponse) {
        let nonce = try await consumeNonce()
        let jwk = try accountKey.publicKey.toJWK()

        let payloadData = try JSONEncoder().encode(payload)
        let binding: ACMEKeyBinding = useJWK ? .jwk(jwk) : .kid(accountKID ?? "")

        if !useJWK && accountKID == nil {
            throw ACMEError.missingAccountKID
        }

        let jws = try JWSBuilder.sign(
            payload: payloadData,
            url: url,
            nonce: nonce,
            keyBinding: binding,
            privateKey: accountKey
        )

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/jose+json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(jws)

        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw ACMEError.malformedResponse
        }

        updateNonce(from: http)

        guard (200..<300).contains(http.statusCode) else {
            let problem = decodeProblemIfAny(data)
            throw ACMEError.serverProblem(type: problem?.type, detail: problem?.detail)
        }

        return (data, http)
    }

    @discardableResult
    public func signedPOSTEmptyObject(
        url: URL,
        useJWK: Bool = false
    ) async throws -> (Data, HTTPURLResponse) {
        struct Empty: Encodable {}
        return try await signedPOST(url: url, payload: Empty(), useJWK: useJWK)
    }

    @discardableResult
    public func signedPOSTAsGET(url: URL) async throws -> (Data, HTTPURLResponse) {
        let nonce = try await consumeNonce()
        guard let kid = accountKID else { throw ACMEError.missingAccountKID }

        let jws = try JWSBuilder.signPOSTAsGET(
            url: url,
            nonce: nonce,
            keyBinding: .kid(kid),
            privateKey: accountKey
        )

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/jose+json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(jws)

        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw ACMEError.malformedResponse
        }

        updateNonce(from: http)

        guard (200..<300).contains(http.statusCode) else {
            let problem = decodeProblemIfAny(data)
            throw ACMEError.serverProblem(type: problem?.type, detail: problem?.detail)
        }

        return (data, http)
    }

    public func createAccount(
        contact: [String] = [],
        termsOfServiceAgreed: Bool = true
    ) async throws {
        struct NewAccountRequest: Encodable {
            let contact: [String]
            let termsOfServiceAgreed: Bool
        }

        let directory = try await loadDirectory()
        let (_, response) = try await signedPOST(
            url: directory.newAccount,
            payload: NewAccountRequest(contact: contact, termsOfServiceAgreed: termsOfServiceAgreed),
            useJWK: true
        )

        guard let location = response.value(forHTTPHeaderField: "Location") else {
            throw ACMEError.missingLocationHeader
        }

        self.accountKID = location
    }

    public func newOrderWithLocation(domains: [String]) async throws -> (order: ACMEOrder, orderURL: URL) {
        let directory = try await loadDirectory()
        let identifiers = domains.map { ACMEIdentifier(type: "dns", value: normalizeIdentifierDomain($0)) }

        let (data, response) = try await signedPOST(
            url: directory.newOrder,
            payload: NewOrderRequest(identifiers: identifiers)
        )

        guard let locationString = response.value(forHTTPHeaderField: "Location"),
              let orderURL = URL(string: locationString) else {
            throw ACMEError.missingLocationHeader
        }

        let order = try JSONDecoder().decode(ACMEOrder.self, from: data)
        return (order, orderURL)
    }

    public func fetchAuthorization(_ url: URL) async throws -> ACMEAuthorization {
        let (data, _) = try await signedPOSTAsGET(url: url)
        return try JSONDecoder().decode(ACMEAuthorization.self, from: data)
    }

    public func validateChallenge(_ url: URL) async throws {
        _ = try await signedPOSTEmptyObject(url: url)
    }

    public func fetchOrder(_ url: URL) async throws -> ACMEOrder {
        let (data, _) = try await signedPOSTAsGET(url: url)
        return try JSONDecoder().decode(ACMEOrder.self, from: data)
    }

    public func pollOrderUntilReady(orderURL: URL, timeout: TimeInterval = 120) async throws -> ACMEOrder {
        let deadline = Date().addingTimeInterval(timeout)

        while Date() < deadline {
            let order = try await fetchOrder(orderURL)

            switch order.status {
            case "ready", "valid":
                return order
            case "invalid":
                throw NSError(domain: "ACME", code: -200, userInfo: [
                    NSLocalizedDescriptionKey: "Order became invalid"
                ])
            default:
                try await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }

        throw NSError(domain: "ACME", code: -201, userInfo: [
            NSLocalizedDescriptionKey: "Timed out waiting for order readiness"
        ])
    }

    public func finalize(order: ACMEOrder, csrDER: Data) async throws -> ACMEOrder {
        let (data, _) = try await signedPOST(
            url: order.finalize,
            payload: FinalizeRequest(csr: Base64URL.encode(csrDER))
        )
        return try JSONDecoder().decode(ACMEOrder.self, from: data)
    }

    public func downloadCertificate(from certificateURL: URL) async throws -> String {
        let (data, _) = try await signedPOSTAsGET(url: certificateURL)

        guard let pem = String(data: data, encoding: .utf8),
              pem.contains("BEGIN CERTIFICATE") else {
            throw NSError(domain: "ACME", code: -202, userInfo: [
                NSLocalizedDescriptionKey: "Certificate response is not PEM"
            ])
        }

        return pem
    }

    public func dns01TXTValue(token: String) throws -> String {
        let jwk = try accountKey.publicKey.toJWK()
        let thumbprint = try jwk.thumbprint()
        let keyAuthorization = "\(token).\(thumbprint)"
        let digest = SHA256.hash(data: Data(keyAuthorization.utf8))
        return Base64URL.encode(Data(digest))
    }
}
```

---

# Sources/Tianshui/DNS/CloudflareDNSProvider.swift

```swift
import Foundation

struct CloudflareAPIResponse<T: Decodable>: Decodable {
    let success: Bool
    let errors: [CloudflareAPIError]
    let messages: [CloudflareAPIMessage]
    let result: T?
}

struct CloudflareAPIError: Decodable, Error {
    let code: Int
    let message: String
}

struct CloudflareAPIMessage: Decodable {
    let code: Int
    let message: String
}

struct CloudflareDNSRecord: Decodable {
    let id: String
    let type: String
    let name: String
    let content: String
}

private struct DOHResponse: Decodable {
    let Status: Int
    let Answer: [DOHAnswer]?
}

private struct DOHAnswer: Decodable {
    let name: String
    let type: Int
    let TTL: Int?
    let data: String
}

final class CloudflareDNSProvider: DNSProvider {
    private let apiToken: String
    private let zoneID: String
    private let session: URLSession

    init(apiToken: String, zoneID: String, session: URLSession = .shared) {
        self.apiToken = apiToken
        self.zoneID = zoneID
        self.session = session
    }

    func presentTXT(fqdn: String, value: String) async throws {
        let existing = try await listTXTRecords(fqdn: fqdn)
        if existing.contains(where: { normalizeTXT($0.content) == normalizeTXT(value) }) {
            return
        }

        let url = URL(string: "https://api.cloudflare.com/client/v4/zones/\(zoneID)/dns_records")!
        var req = authorizedRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "type": "TXT",
            "name": fqdn,
            "content": value,
            "ttl": 120
        ])

        let (data, response) = try await session.data(for: req)
        try validateHTTP(response: response, data: data)

        let decoded = try JSONDecoder().decode(CloudflareAPIResponse<CloudflareDNSRecord>.self, from: data)
        if !decoded.success {
            throw decoded.errors.first ?? NSError(domain: "CloudflareDNS", code: -1)
        }
    }

    func cleanupTXT(fqdn: String, value: String) async throws {
        let records = try await listTXTRecords(fqdn: fqdn)

        for record in records where normalizeTXT(record.content) == normalizeTXT(value) {
            let url = URL(string: "https://api.cloudflare.com/client/v4/zones/\(zoneID)/dns_records/\(record.id)")!
            var req = authorizedRequest(url: url)
            req.httpMethod = "DELETE"

            let (data, response) = try await session.data(for: req)
            try validateHTTP(response: response, data: data)

            let decoded = try JSONDecoder().decode(CloudflareAPIResponse<CloudflareDNSRecord>.self, from: data)
            if !decoded.success {
                throw decoded.errors.first ?? NSError(domain: "CloudflareDNS", code: -2)
            }
        }
    }

    func waitPropagation(fqdn: String, expectedValue: String, timeout: TimeInterval = 90) async throws {
        let deadline = Date().addingTimeInterval(timeout)

        while Date() < deadline {
            if try await dohTXTContains(fqdn: fqdn, expectedValue: expectedValue) {
                return
            }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }

        throw NSError(domain: "CloudflareDNS", code: -3, userInfo: [
            NSLocalizedDescriptionKey: "TXT propagation timeout for \(fqdn)"
        ])
    }

    private func listTXTRecords(fqdn: String) async throws -> [CloudflareDNSRecord] {
        var components = URLComponents(string: "https://api.cloudflare.com/client/v4/zones/\(zoneID)/dns_records")!
        components.queryItems = [
            .init(name: "type", value: "TXT"),
            .init(name: "name", value: fqdn)
        ]

        var req = authorizedRequest(url: components.url!)
        req.httpMethod = "GET"

        let (data, response) = try await session.data(for: req)
        try validateHTTP(response: response, data: data)

        let decoded = try JSONDecoder().decode(CloudflareAPIResponse<[CloudflareDNSRecord]>.self, from: data)
        if !decoded.success {
            throw decoded.errors.first ?? NSError(domain: "CloudflareDNS", code: -4)
        }

        return decoded.result ?? []
    }

    private func dohTXTContains(fqdn: String, expectedValue: String) async throws -> Bool {
        var components = URLComponents(string: "https://cloudflare-dns.com/dns-query")!
        components.queryItems = [
            .init(name: "name", value: fqdn),
            .init(name: "type", value: "TXT")
        ]

        var req = URLRequest(url: components.url!)
        req.httpMethod = "GET"
        req.setValue("application/dns-json", forHTTPHeaderField: "Accept")

        let (data, response) = try await session.data(for: req)
        try validateHTTP(response: response, data: data)

        let decoded = try JSONDecoder().decode(DOHResponse.self, from: data)
        let normalized = normalizeTXT(expectedValue)

        return decoded.Answer?.contains(where: { answer in
            answer.type == 16 && normalizeTXT(answer.data) == normalized
        }) == true
    }

    private func authorizedRequest(url: URL) -> URLRequest {
        var req = URLRequest(url: url)
        req.setValue("Bearer \(apiToken)", forHTTPHeaderField: "Authorization")
        return req
    }

    private func validateHTTP(response: URLResponse, data: Data) throws {
        guard let http = response as? HTTPURLResponse else {
            throw NSError(domain: "CloudflareDNS", code: -100)
        }
        guard (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "CloudflareDNS", code: http.statusCode, userInfo: [
                NSLocalizedDescriptionKey: String(data: data, encoding: .utf8) ?? "HTTP \(http.statusCode)"
            ])
        }
    }

    private func normalizeTXT(_ value: String) -> String {
        value.replacingOccurrences(of: "\"", with: "")
    }
}
```

---

# Sources/Tianshui/Crypto/DER.swift

```swift
import Foundation

enum DER {
    static func integer(_ bytes: Data) -> Data {
        var value = stripLeadingZeroes(bytes)
        if value.isEmpty { value = Data([0]) }
        if let first = value.first, first & 0x80 != 0 {
            value.insert(0x00, at: 0)
        }
        return tlv(tag: 0x02, value: value)
    }

    static func bitString(_ bytes: Data) -> Data {
        var value = Data([0x00])
        value.append(bytes)
        return tlv(tag: 0x03, value: value)
    }

    static func octetString(_ bytes: Data) -> Data {
        tlv(tag: 0x04, value: bytes)
    }

    static func objectIdentifier(_ oid: [UInt64]) -> Data {
        precondition(oid.count >= 2)
        var body = Data()
        body.append(UInt8(oid[0] * 40 + oid[1]))
        for arc in oid.dropFirst(2) {
            body.append(contentsOf: base128Encode(arc))
        }
        return tlv(tag: 0x06, value: body)
    }

    static func utf8String(_ string: String) -> Data {
        tlv(tag: 0x0C, value: Data(string.utf8))
    }

    static func ia5String(_ string: String) -> Data {
        tlv(tag: 0x16, value: Data(string.utf8))
    }

    static func sequence(_ elements: [Data]) -> Data {
        tlv(tag: 0x30, value: Data(elements.joined()))
    }

    static func set(_ elements: [Data]) -> Data {
        tlv(tag: 0x31, value: Data(elements.joined()))
    }

    static func explicit(tagNumber: UInt8, _ inner: Data) -> Data {
        tlv(tag: 0xA0 | tagNumber, value: inner)
    }

    static func implicitPrimitive(tagNumber: UInt8, _ content: Data) -> Data {
        tlv(tag: 0x80 | tagNumber, value: content)
    }

    static func tlv(tag: UInt8, value: Data) -> Data {
        var out = Data([tag])
        out.append(encodeLength(value.count))
        out.append(value)
        return out
    }

    static func encodeLength(_ count: Int) -> Data {
        if count < 128 {
            return Data([UInt8(count)])
        }

        var n = count
        var bytes: [UInt8] = []
        while n > 0 {
            bytes.insert(UInt8(n & 0xFF), at: 0)
            n >>= 8
        }

        var out = Data([0x80 | UInt8(bytes.count)])
        out.append(contentsOf: bytes)
        return out
    }

    static func stripLeadingZeroes(_ data: Data) -> Data {
        var idx = data.startIndex
        while idx < data.endIndex && data[idx] == 0 {
            idx = data.index(after: idx)
        }
        return Data(data[idx...])
    }

    static func base128Encode(_ value: UInt64) -> [UInt8] {
        if value == 0 { return [0] }

        var n = value
        var parts: [UInt8] = [UInt8(n & 0x7F)]
        n >>= 7

        while n > 0 {
            parts.insert(UInt8((n & 0x7F) | 0x80), at: 0)
            n >>= 7
        }

        return parts
    }
}
```

---

# Sources/Tianshui/Crypto/CSRBuilder.swift

```swift
import Foundation
import Crypto

enum CSRBuilder {
    private static let oidCommonName: [UInt64] = [2, 5, 4, 3]
    private static let oidExtensionRequest: [UInt64] = [1, 2, 840, 113549, 1, 9, 14]
    private static let oidSubjectAltName: [UInt64] = [2, 5, 29, 17]
    private static let oidEcPublicKey: [UInt64] = [1, 2, 840, 10045, 2, 1]
    private static let oidSecp256r1: [UInt64] = [1, 2, 840, 10045, 3, 1, 7]
    private static let oidEcdsaWithSHA256: [UInt64] = [1, 2, 840, 10045, 4, 3, 2]

    static func makeDER(
        domains: [String],
        privateKey: P256.Signing.PrivateKey
    ) throws -> Data {
        let normalizedDomains = dedupe(domains)
        guard !normalizedDomains.isEmpty else {
            throw NSError(domain: "CSRBuilder", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "domains must not be empty"
            ])
        }

        let subjectCN = chooseCommonName(from: normalizedDomains)
        let subject = makeSubject(commonName: subjectCN)
        let spki = try makeSubjectPublicKeyInfo(publicKey: privateKey.publicKey)
        let attributes = makeAttributes(domains: normalizedDomains)

        let certificationRequestInfo = DER.sequence([
            DER.integer(Data([0x00])),
            subject,
            spki,
            DER.explicit(tagNumber: 0, attributes)
        ])

        let criHash = SHA256.hash(data: certificationRequestInfo)
        let rawSig = try privateKey.signature(for: Data(criHash)).rawRepresentation
        let derSig = try ecdsaRawSignatureToDER(rawSig)

        let signatureAlgorithm = DER.sequence([
            DER.objectIdentifier(oidEcdsaWithSHA256)
        ])

        return DER.sequence([
            certificationRequestInfo,
            signatureAlgorithm,
            DER.bitString(derSig)
        ])
    }

    static func dedupe(_ domains: [String]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for d in domains {
            let v = d.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !v.isEmpty else { continue }
            if seen.insert(v).inserted {
                out.append(v)
            }
        }
        return out
    }

    static func chooseCommonName(from domains: [String]) -> String {
        if let firstNonWildcard = domains.first(where: { !$0.hasPrefix("*.") }) {
            return firstNonWildcard
        }
        return domains[0]
    }

    static func makeSubject(commonName: String) -> Data {
        let atv = DER.sequence([
            DER.objectIdentifier(oidCommonName),
            DER.utf8String(commonName)
        ])
        let rdn = DER.set([atv])
        return DER.sequence([rdn])
    }

    static func makeSubjectPublicKeyInfo(
        publicKey: P256.Signing.PublicKey
    ) throws -> Data {
        let raw = publicKey.rawRepresentation
        guard raw.count == 65, raw.first == 0x04 else {
            throw NSError(domain: "CSRBuilder", code: -2, userInfo: [
                NSLocalizedDescriptionKey: "unexpected P-256 public key format"
            ])
        }

        let algorithm = DER.sequence([
            DER.objectIdentifier(oidEcPublicKey),
            DER.objectIdentifier(oidSecp256r1)
        ])

        return DER.sequence([
            algorithm,
            DER.bitString(raw)
        ])
    }

    static func makeAttributes(domains: [String]) -> Data {
        let extRequest = makeExtensionRequestAttribute(domains: domains)
        return DER.set([extRequest])
    }

    static func makeExtensionRequestAttribute(domains: [String]) -> Data {
        let sanExtension = makeSubjectAltNameExtension(domains: domains)
        let extensions = DER.sequence([sanExtension])

        return DER.sequence([
            DER.objectIdentifier(oidExtensionRequest),
            DER.set([extensions])
        ])
    }

    static func makeSubjectAltNameExtension(domains: [String]) -> Data {
        let generalNames = DER.sequence(
            domains.map { DER.implicitPrimitive(tagNumber: 2, Data($0.utf8)) }
        )

        let extnValue = DER.octetString(generalNames)

        return DER.sequence([
            DER.objectIdentifier(oidSubjectAltName),
            extnValue
        ])
    }

    static func ecdsaRawSignatureToDER(_ raw: Data) throws -> Data {
        guard raw.count == 64 else {
            throw NSError(domain: "CSRBuilder", code: -3, userInfo: [
                NSLocalizedDescriptionKey: "expected raw P-256 signature to be 64 bytes"
            ])
        }

        let r = Data(raw[0..<32])
        let s = Data(raw[32..<64])

        return DER.sequence([
            DER.integer(r),
            DER.integer(s)
        ])
    }
}
```

---

# Sources/Tianshui/Crypto/PEM.swift

```swift
import Foundation

enum PEM {
    static func encode(label: String, der: Data) -> String {
        let b64 = der.base64EncodedString()
        let chars = Array(b64)
        let lines = stride(from: 0, to: chars.count, by: 64).map {
            String(chars[$0..<min($0 + 64, chars.count)])
        }.joined(separator: "\n")

        return """
        -----BEGIN \(label)-----
        \(lines)
        -----END \(label)-----
        """
    }
}
```

---

# Sources/Tianshui/Core/CertificateManager.swift

```swift
import Foundation
import Crypto

final class TianshuiCertificateManager {
    private let acme: ACMEClient
    private let dnsProvider: DNSProvider
    private let csrProvider: CSRProvider

    init(
        acme: ACMEClient,
        dnsProvider: DNSProvider,
        csrProvider: CSRProvider
    ) {
        self.acme = acme
        self.dnsProvider = dnsProvider
        self.csrProvider = csrProvider
    }

    func issueCertificate(domains: [String]) async throws -> IssuedCertificate {
        guard !domains.isEmpty else {
            throw NSError(domain: "Tianshui", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "No domains"
            ])
        }

        if acme.accountKID == nil {
            try await acme.createAccount(contact: [], termsOfServiceAgreed: true)
        }

        let certificateKey = P256.Signing.PrivateKey()
        let (initialOrder, orderURL) = try await acme.newOrderWithLocation(domains: domains)

        var cleanupTargets: [(fqdn: String, value: String)] = []

        defer {
            Task.detached {
                for item in cleanupTargets {
                    try? await self.dnsProvider.cleanupTXT(fqdn: item.fqdn, value: item.value)
                }
            }
        }

        for authorizationURL in initialOrder.authorizations {
            let authz = try await acme.fetchAuthorization(authorizationURL)

            if authz.status == "valid" {
                continue
            }

            guard let dnsChallenge = authz.challenges.first(where: { $0.type == "dns-01" }) else {
                throw NSError(domain: "Tianshui", code: -2, userInfo: [
                    NSLocalizedDescriptionKey: "dns-01 challenge not found for \(authz.identifier.value)"
                ])
            }

            let txtValue = try acme.dns01TXTValue(token: dnsChallenge.token)
            let fqdn = acme.challengeFQDN(for: authz.identifier.value)

            try await dnsProvider.presentTXT(fqdn: fqdn, value: txtValue)
            cleanupTargets.append((fqdn: fqdn, value: txtValue))

            try await dnsProvider.waitPropagation(
                fqdn: fqdn,
                expectedValue: txtValue,
                timeout: 120
            )

            try await acme.validateChallenge(dnsChallenge.url)
        }

        let readyOrder = try await acme.pollOrderUntilReady(orderURL: orderURL, timeout: 120)

        let csrDER = try await csrProvider.makeCSRDER(
            domains: domains,
            privateKey: certificateKey
        )

        _ = try await acme.finalize(order: readyOrder, csrDER: csrDER)

        let validOrder = try await acme.pollOrderUntilReady(orderURL: orderURL, timeout: 120)

        guard let certificateURL = validOrder.certificate else {
            throw NSError(domain: "Tianshui", code: -3, userInfo: [
                NSLocalizedDescriptionKey: "No certificate URL returned by ACME server"
            ])
        }

        let certificatePEM = try await acme.downloadCertificate(from: certificateURL)
        let privateKeyPEM = try csrProvider.exportPrivateKeyPEM(privateKey: certificateKey)

        return IssuedCertificate(
            certificatePEM: certificatePEM,
            privateKeyPEM: privateKeyPEM,
            domains: domains,
            notBefore: nil,
            notAfter: nil
        )
    }
}
```

---

# 最小调用方式

你先在 staging 跑：

```swift
import Foundation

let acme = ACMEClient(
    directoryURL: URL(string: "https://acme-staging-v02.api.letsencrypt.org/directory")!
)

let dns = CloudflareDNSProvider(
    apiToken: ProcessInfo.processInfo.environment["CF_API_TOKEN"]!,
    zoneID: ProcessInfo.processInfo.environment["CF_ZONE_ID"]!
)

let csr = MinimalCSRProvider()

let manager = TianshuiCertificateManager(
    acme: acme,
    dnsProvider: dns,
    csrProvider: csr
)

Task {
    let issued = try await manager.issueCertificate(
        domains: ["example.com", "*.example.com"]
    )
    print(issued.certificatePEM)
    print(issued.privateKeyPEM)
}
```

---

# 我帮你再收一下重点

现在这套已经有：

* `ACMEClient`
* `JWS/JWK`
* `DNS-01`
* `CloudflareDNSProvider`
* `CSR DER builder`
* `CertificateManager.issueCertificate()`

也就是 **Tianshui v0.1 主骨架完整了**。

现在最值得你马上做的只有两件事：

第一，把它先在 **Let's Encrypt staging** 跑通。
第二，加一个很小的日志层，不然出错时你会有点黑盒。

你要的话，我下一条直接给你补一个：

**`tianshui-cli` 命令行入口**
支持：

```bash
tianshui issue example.com '*.example.com'
```

这样你当天就能真打证书链路。

