行，直接上 **纯 Swift、最小可用版 CSR DER 编码器**。

这版只做：

* `P-256`
* `ecdsa-with-SHA256`
* `subjectAltName` 里放 `dNSName`
* 通过 `extensionRequest` 把 SAN 带进 CSR

CSR 的外层结构来自 PKCS#10；EC 公钥的 `SubjectPublicKeyInfo` 用 `id-ecPublicKey + secp256r1`；`dNSName` 在 SAN 里是 `IA5String`；把扩展塞进 CSR 时，用的是 `extensionRequest` 属性 `1.2.840.113549.1.9.14`。([IETF 数据跟踪器][1])

下面这套你可以直接塞进 `Tianshui`。

---

## 1. CSRProvider 的纯 Swift 实现

```swift
import Foundation
import Crypto

final class MinimalCSRProvider: CSRProvider {
    func makeCSRDER(
        domains: [String],
        privateKey: P256.Signing.PrivateKey
    ) async throws -> Data {
        try CSRBuilder.makeDER(
            domains: domains,
            privateKey: privateKey
        )
    }

    func exportPrivateKeyPEM(
        privateKey: P256.Signing.PrivateKey
    ) throws -> String {
        privateKey.pemRepresentation
    }
}
```

---

## 2. ASN.1 / DER 最小编码器

```swift
import Foundation

enum DER {
    // MARK: - Primitive tags
    static func integer(_ bytes: Data) -> Data {
        var value = stripLeadingZeroes(bytes)
        if value.isEmpty { value = Data([0]) }

        // INTEGER is signed in ASN.1, so prepend 0x00 if high bit is set
        if let first = value.first, first & 0x80 != 0 {
            value.insert(0x00, at: 0)
        }

        return tlv(tag: 0x02, value: value)
    }

    static func bitString(_ bytes: Data) -> Data {
        // first byte = number of unused bits
        var value = Data([0x00])
        value.append(bytes)
        return tlv(tag: 0x03, value: value)
    }

    static func octetString(_ bytes: Data) -> Data {
        tlv(tag: 0x04, value: bytes)
    }

    static func null() -> Data {
        tlv(tag: 0x05, value: Data())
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

    static func printableString(_ string: String) -> Data {
        tlv(tag: 0x13, value: Data(string.utf8))
    }

    static func ia5String(_ string: String) -> Data {
        tlv(tag: 0x16, value: Data(string.utf8))
    }

    // MARK: - Constructed
    static func sequence(_ elements: [Data]) -> Data {
        tlv(tag: 0x30, value: Data(elements.joined()))
    }

    static func set(_ elements: [Data]) -> Data {
        tlv(tag: 0x31, value: Data(elements.joined()))
    }

    // explicit context-specific, constructed
    static func explicit(tagNumber: UInt8, _ inner: Data) -> Data {
        tlv(tag: 0xA0 | tagNumber, value: inner)
    }

    // context-specific primitive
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
        precondition(count >= 0)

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

## 3. CSRBuilder.swift

这个就是核心了。

```swift
import Foundation
import Crypto

enum CSRBuilder {
    // OIDs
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
            DER.integer(Data([0x00])),   // version = 0
            subject,
            spki,
            DER.explicit(tagNumber: 0, attributes) // [0] Attributes
        ])

        let criHash = SHA256.hash(data: certificationRequestInfo)
        let rawSig = try privateKey.signature(for: Data(criHash)).rawRepresentation
        let derSig = try ecdsaRawSignatureToDER(rawSig)

        let signatureAlgorithm = DER.sequence([
            DER.objectIdentifier(oidEcdsaWithSHA256)
            // no parameters for ecdsa-with-SHA256
        ])

        return DER.sequence([
            certificationRequestInfo,
            signatureAlgorithm,
            DER.bitString(derSig)
        ])
    }
}
```

---

## 4. CSRBuilder 的辅助方法

```swift
import Foundation
import Crypto

extension CSRBuilder {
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
        // Name ::= SEQUENCE OF RelativeDistinguishedName
        // RDN ::= SET OF AttributeTypeAndValue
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

        let extensions = DER.sequence([
            sanExtension
        ])

        let attr = DER.sequence([
            DER.objectIdentifier(oidExtensionRequest),
            DER.set([extensions])
        ])

        return attr
    }

    static func makeSubjectAltNameExtension(domains: [String]) -> Data {
        let generalNames = DER.sequence(
            domains.map { domain in
                // GeneralName dNSName is [2] IA5String
                DER.implicitPrimitive(tagNumber: 2, Data(domain.utf8))
            }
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

## 5. PEM 导出

ACME `finalize` 要的是 **CSR DER 的 base64url**，但调试时你大概率还想看 PEM。

```swift
import Foundation

enum PEM {
    static func encode(label: String, der: Data) -> String {
        let b64 = der.base64EncodedString()
        let lines = stride(from: 0, to: b64.count, by: 64).map { start -> String in
            let s = b64.index(b64.startIndex, offsetBy: start)
            let e = b64.index(s, offsetBy: min(64, b64.distance(from: s, to: b64.endIndex)))
            return String(b64[s..<e])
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

## 6. 把它接进你现有的 `finalize(order:)`

你前面那版 `CertificateManager` 里，直接换成这个：

```swift
let certificateKey = P256.Signing.PrivateKey()

let csrDER = try await csrProvider.makeCSRDER(
    domains: domains,
    privateKey: certificateKey
)

_ = try await acme.finalize(order: readyOrder, csrDER: csrDER)

let privateKeyPEM = try csrProvider.exportPrivateKeyPEM(
    privateKey: certificateKey
)
```

这才是正确的分层：
**ACME account key** 只签 ACME 请求，**certificate key** 只进 CSR。RFC 2986 里 CSR 本身就是“subject name + public key + attributes，再由请求方签名”的结构。([IETF 数据跟踪器][1])

---

## 7. 一个最小测试

```swift
import Foundation
import Crypto

func smokeTestCSR() throws {
    let key = P256.Signing.PrivateKey()

    let der = try CSRBuilder.makeDER(
        domains: ["example.com", "*.example.com"],
        privateKey: key
    )

    let pem = PEM.encode(label: "CERTIFICATE REQUEST", der: der)
    print(pem)
}
```

如果你本机有 OpenSSL，可以这样验：

```bash
openssl req -in csr.pem -text -noout -verify
```

---

## 8. 这版的编码点

这版做的是：

* `CertificationRequestInfo`
* `Subject = CN=<first non-wildcard>`
* `SubjectPublicKeyInfo = id-ecPublicKey + secp256r1`
* `attributes = [ extensionRequest( SAN ) ]`
* `signatureAlgorithm = ecdsa-with-SHA256`
* `signature = DER(SEQUENCE { r, s })` 再塞进 BIT STRING

这些对应 PKCS#10 的 CSR 结构、EC 公钥标识、以及 `extensionRequest`/SAN 的标准位置。`subjectAltName` 里的 `dNSName` 是 `IA5String`，而 `extensionRequest` 的 OID 是 `1.2.840.113549.1.9.14`。([IETF 数据跟踪器][1])

---

## 9. 这版刻意没做的

为了保持 **Tianshui v0.1 最小可用**，这版没加：

* 其他 subject 字段
* IP SAN / email SAN
* critical 标志
* IDN punycode 归一化
* 空 subject + SAN-only 模式
* DER 解析回读自校验

不过已经足够给 ACME `finalize` 喂一个正常的 P-256 CSR 了。RFC 5280 里 `dNSName` 用的是 `IA5String`；如果你后面要支持 IDN，最好先转成 A-label 再放进去。([IETF 数据跟踪器][2])

---

## 10. 我建议你下一步就做一件事

把这个 `MinimalCSRProvider` 接进你前面的 `CloudflareDNSProvider + ACMEClient + CertificateManager`，先在 **Let's Encrypt staging** 跑一张：

* `example.com`
* `*.example.com`

如果你愿意，我下一条直接把这些文件拼成一个 **可编译的 Swift Package 目录树**，把缺的 import、协议、文件名和调用关系一次性收平。

[1]: https://datatracker.ietf.org/doc/html/rfc2986?utm_source=chatgpt.com "RFC 2986 - PKCS #10: Certification Request Syntax ..."
[2]: https://datatracker.ietf.org/doc/html/rfc5280?utm_source=chatgpt.com "RFC 5280 - Internet X.509 Public Key Infrastructure ..."

