import Foundation

/// Minimal DER / ASN.1 walker — extracts just the fields the TLS
/// handshake inspector needs: validity dates, SAN DNS names, serial.
/// Not a general-purpose X.509 parser (no public key, no signature
/// verification, no extensions other than SAN). Works on iOS + macOS;
/// doesn't depend on Security.framework's OID dictionary API (which
/// is macOS-only).
///
/// Tolerant: parser errors result in nil fields, not crashes. The
/// rest of `TLSInspect.CertInfo` (commonName, summary, issuerSummary,
/// derBase64) comes from the Security-framework high-level copies
/// that work on both platforms.
enum X509Mini {

    struct Summary {
        var notBefore: Date?
        var notAfter: Date?
        var sansDNS: [String]
        var serialHex: String?
    }

    static func summarize(der: Data) -> Summary {
        var s = Summary(notBefore: nil, notAfter: nil, sansDNS: [], serialHex: nil)
        do {
            var r = DERReader(bytes: Array(der))

            // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
            try r.expect(tag: 0x30)
            _ = try r.readLength()

            // TBSCertificate ::= SEQUENCE
            try r.expect(tag: 0x30)
            let tbsLen = try r.readLength()
            let tbsEnd = r.cursor + tbsLen

            // Optional [0] EXPLICIT Version
            if r.peekTag() == 0xA0 {
                try r.skipElement()
            }
            // CertificateSerialNumber ::= INTEGER
            if r.peekTag() == 0x02 {
                let intBytes = try r.readContents(tag: 0x02)
                // Trim leading 0x00 padding that DER INTEGER requires
                // for positive-valued MSB-set values.
                var b = intBytes
                if b.first == 0x00, b.count > 1 { b.removeFirst() }
                s.serialHex = b.map { String(format: "%02x", $0) }.joined(separator: ":")
            }
            // signature AlgorithmIdentifier ::= SEQUENCE
            try r.skipElement()
            // issuer Name
            try r.skipElement()

            // Validity ::= SEQUENCE { notBefore Time, notAfter Time }
            try r.expect(tag: 0x30)
            let valLen = try r.readLength()
            let valEnd = r.cursor + valLen
            s.notBefore = try parseTime(reader: &r)
            s.notAfter = try parseTime(reader: &r)
            r.cursor = valEnd

            // subject Name
            try r.skipElement()
            // subjectPublicKeyInfo
            try r.skipElement()

            // Optional [1] / [2] / [3]
            while r.cursor < tbsEnd, r.hasMore {
                let tag = r.peekTag()
                if tag == 0xA3 {
                    // extensions [3] EXPLICIT Extensions ::= SEQUENCE OF Extension
                    _ = try r.readTag()
                    _ = try r.readLength()
                    try r.expect(tag: 0x30)
                    let extLen = try r.readLength()
                    let extEnd = r.cursor + extLen
                    while r.cursor < extEnd {
                        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN?, extnValue OCTET STRING }
                        try r.expect(tag: 0x30)
                        let oneLen = try r.readLength()
                        let oneEnd = r.cursor + oneLen

                        let oid = try r.readOID()
                        if r.peekTag() == 0x01 { // optional BOOLEAN critical
                            try r.skipElement()
                        }
                        let extnValue = try r.readContents(tag: 0x04) // OCTET STRING

                        if oid == "2.5.29.17" { // subjectAltName
                            s.sansDNS = parseSANDNS(der: extnValue)
                        }
                        r.cursor = oneEnd
                    }
                    break
                } else {
                    try r.skipElement()
                }
            }
        } catch {
            // Best-effort; return whatever we gathered.
        }
        return s
    }

    // MARK: - SAN

    /// SubjectAltName ::= GeneralNames
    /// GeneralNames ::= SEQUENCE OF GeneralName
    /// dNSName is [2] IMPLICIT IA5String — context-specific primitive,
    /// tag byte 0x82.
    static func parseSANDNS(der: [UInt8]) -> [String] {
        var r = DERReader(bytes: der)
        var out: [String] = []
        do {
            try r.expect(tag: 0x30)
            let total = try r.readLength()
            let end = r.cursor + total
            while r.cursor < end {
                let tag = try r.readTag()
                let len = try r.readLength()
                let bytes = Array(r.bytes[r.cursor ..< r.cursor + len])
                r.cursor += len
                if tag == 0x82 {
                    if let s = String(bytes: bytes, encoding: .ascii) ?? String(bytes: bytes, encoding: .utf8) {
                        out.append(s)
                    }
                }
            }
        } catch {}
        return out
    }

    // MARK: - Time

    /// Time ::= CHOICE { UTCTime (0x17), GeneralizedTime (0x18) }.
    static func parseTime(reader r: inout DERReader) throws -> Date? {
        let tag = try r.readTag()
        let len = try r.readLength()
        let bytes = Array(r.bytes[r.cursor ..< r.cursor + len])
        r.cursor += len
        guard let s = String(bytes: bytes, encoding: .ascii) else { return nil }
        if tag == 0x17 {
            return parseUTCTime(s)
        } else if tag == 0x18 {
            return parseGeneralizedTime(s)
        } else {
            return nil
        }
    }

    /// UTCTime: "YYMMDDhhmm(ss)?Z" or with ±hhmm offset.
    /// YY >= 50 is 19YY, else 20YY (RFC 5280).
    static func parseUTCTime(_ s: String) -> Date? {
        let cs = Array(s)
        guard cs.count >= 11 else { return nil }
        guard let yy = Int(String(cs[0..<2])),
              let mm = Int(String(cs[2..<4])),
              let dd = Int(String(cs[4..<6])),
              let hh = Int(String(cs[6..<8])),
              let mi = Int(String(cs[8..<10])) else { return nil }
        let year = yy >= 50 ? 1900 + yy : 2000 + yy
        var ss = 0
        var idx = 10
        if cs.count >= 13, cs[10].isNumber {
            ss = Int(String(cs[10..<12])) ?? 0
            idx = 12
        }
        // Timezone handling — 'Z' means UTC; offsets are rare in practice.
        let tz: TimeZone = parseTZ(Array(cs[idx...]))
        return makeDate(year: year, month: mm, day: dd, hour: hh, minute: mi, second: ss, tz: tz)
    }

    /// GeneralizedTime: "YYYYMMDDhhmm(ss)?(.fff)?Z"
    static func parseGeneralizedTime(_ s: String) -> Date? {
        let cs = Array(s)
        guard cs.count >= 13 else { return nil }
        guard let year = Int(String(cs[0..<4])),
              let mm = Int(String(cs[4..<6])),
              let dd = Int(String(cs[6..<8])),
              let hh = Int(String(cs[8..<10])),
              let mi = Int(String(cs[10..<12])) else { return nil }
        var ss = 0
        var idx = 12
        if cs.count >= 15, cs[12].isNumber {
            ss = Int(String(cs[12..<14])) ?? 0
            idx = 14
        }
        // Skip optional fractional seconds ".xxx"
        if idx < cs.count, cs[idx] == "." {
            idx += 1
            while idx < cs.count, cs[idx].isNumber { idx += 1 }
        }
        let tz: TimeZone = parseTZ(Array(cs[idx...]))
        return makeDate(year: year, month: mm, day: dd, hour: hh, minute: mi, second: ss, tz: tz)
    }

    private static func parseTZ(_ cs: [Character]) -> TimeZone {
        if cs.first == "Z" { return TimeZone(secondsFromGMT: 0) ?? .current }
        if cs.count >= 5, cs[0] == "+" || cs[0] == "-" {
            let sign = cs[0] == "-" ? -1 : 1
            if let h = Int(String(cs[1..<3])), let m = Int(String(cs[3..<5])) {
                return TimeZone(secondsFromGMT: sign * (h * 3600 + m * 60)) ?? .current
            }
        }
        return TimeZone(secondsFromGMT: 0) ?? .current
    }

    private static func makeDate(year: Int, month: Int, day: Int, hour: Int, minute: Int, second: Int, tz: TimeZone) -> Date? {
        var comps = DateComponents()
        comps.year = year; comps.month = month; comps.day = day
        comps.hour = hour; comps.minute = minute; comps.second = second
        comps.timeZone = tz
        return Calendar(identifier: .gregorian).date(from: comps)
    }
}

// MARK: - DER reader

struct DERReader {
    let bytes: [UInt8]
    var cursor: Int = 0

    var hasMore: Bool { cursor < bytes.count }

    mutating func readTag() throws -> UInt8 {
        guard cursor < bytes.count else { throw ParseErr.eof }
        defer { cursor += 1 }
        return bytes[cursor]
    }

    func peekTag() -> UInt8 {
        guard cursor < bytes.count else { return 0 }
        return bytes[cursor]
    }

    mutating func readLength() throws -> Int {
        guard cursor < bytes.count else { throw ParseErr.eof }
        let first = bytes[cursor]
        cursor += 1
        if first < 0x80 { return Int(first) }
        let count = Int(first & 0x7F)
        guard count <= 4, cursor + count <= bytes.count else { throw ParseErr.badLength }
        var len = 0
        for _ in 0 ..< count {
            len = (len << 8) | Int(bytes[cursor])
            cursor += 1
        }
        return len
    }

    mutating func expect(tag expected: UInt8) throws {
        let t = try readTag()
        guard t == expected else { throw ParseErr.badTag(expected: expected, got: t) }
    }

    /// Read the contents of a TLV that has the given tag. Cursor ends
    /// past the end of the contents.
    mutating func readContents(tag expected: UInt8) throws -> [UInt8] {
        try expect(tag: expected)
        let len = try readLength()
        guard cursor + len <= bytes.count else { throw ParseErr.eof }
        let out = Array(bytes[cursor ..< cursor + len])
        cursor += len
        return out
    }

    mutating func skipElement() throws {
        _ = try readTag()
        let len = try readLength()
        guard cursor + len <= bytes.count else { throw ParseErr.eof }
        cursor += len
    }

    /// Read an OBJECT IDENTIFIER as dotted decimal string.
    mutating func readOID() throws -> String {
        let raw = try readContents(tag: 0x06)
        guard !raw.isEmpty else { return "" }
        var out: [String] = []
        // First byte encodes two components: byte = 40*a + b.
        out.append(String(Int(raw[0]) / 40))
        out.append(String(Int(raw[0]) % 40))
        var value = 0
        for i in 1 ..< raw.count {
            value = (value << 7) | Int(raw[i] & 0x7F)
            if raw[i] & 0x80 == 0 {
                out.append(String(value))
                value = 0
            }
        }
        return out.joined(separator: ".")
    }

    enum ParseErr: Error {
        case eof
        case badLength
        case badTag(expected: UInt8, got: UInt8)
    }
}
