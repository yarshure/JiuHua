#if canImport(Network)
import Darwin
import Foundation

/// Pure-Swift routing-table reader. Replaces the Obj-C `Route.h/.m`
/// pattern from Surf/DarwinCore (which shelled out to Apple's internal
/// `routepr()` netstat C helper) — that path bundles Apple-authored
/// C source we don't want to carry, and `Process` isn't usable from
/// the iOS sandbox anyway.
///
/// We talk to the kernel directly via
/// `sysctl(CTL_NET, PF_ROUTE, NET_RT_DUMP, …)` and walk the resulting
/// buffer: each entry is an `rt_msghdr` header followed by a packed
/// array of `sockaddr`s, one per bit set in `rtm_addrs`. Destination /
/// gateway / netmask get decoded via `inet_ntop` (or interface index /
/// MAC via the `sockaddr_dl` layout for `AF_LINK` gateways); the
/// interface index is resolved via `if_indextoname`.
///
/// `<net/route.h>` and `<net/if_dl.h>` are kernel-private on iOS — the
/// public SDK ships the sysctl ABI but not the struct / constant
/// declarations — so we re-declare the minimum we need below. Values
/// come straight from Darwin's open headers and have been stable for
/// the lifetime of the platform.
public enum RouteTable {
    // MARK: - BSD wire format (re-declared; iOS SDK doesn't expose net/route.h)

    /// `PF_ROUTE` sysctl message header. Layout matches Darwin's
    /// `<net/route.h>` `struct rt_msghdr` byte-for-byte on 64-bit ARM.
    /// The tail (`rmx`) is omitted — we only read fields up through
    /// `rtm_addrs`; the kernel's `rtm_msglen` still points past the
    /// full header so sockaddr walking is unaffected.
    private struct RTMsgHdr {
        var rtm_msglen: UInt16
        var rtm_version: UInt8
        var rtm_type: UInt8
        var rtm_index: UInt16
        var rtm_flags: Int32
        var rtm_addrs: Int32
        var rtm_pid: pid_t
        var rtm_seq: Int32
        var rtm_errno: Int32
        var rtm_use: Int32
        var rtm_inits: UInt32
        // rt_metrics rmx  — 14 uint32_t's on Darwin. We only care
        // about the fixed prefix so we just advance past
        // `rtm_msglen - offsetof(rmx)` worth of bytes when walking
        // sockaddrs. Kept out of the Swift struct to keep the BSD
        // mirror tiny.
    }

    /// `sockaddr_dl` from `<net/if_dl.h>`. Used for `AF_LINK` gateway
    /// entries (directly-attached subnets and ARP cache). The trailing
    /// `sdl_data` is a variable-length buffer of name + MAC bytes; we
    /// walk it via raw pointer below rather than mirror the C tuple.
    private struct SockaddrDL {
        var sdl_len: UInt8
        var sdl_family: UInt8
        var sdl_index: UInt16
        var sdl_type: UInt8
        var sdl_nlen: UInt8
        var sdl_alen: UInt8
        var sdl_slen: UInt8
        // sdl_data[12] — variable length; accessed via raw pointer.
    }

    // Message version + type constants (`<net/route.h>`). `RTM_VERSION`
    // has been 5 since 10.6; `RTM_GET` is reported by `NET_RT_DUMP` for
    // each live route in the table.
    private static let RTM_VERSION: UInt8 = 5
    private static let RTM_GET: UInt8 = 4

    // Route-flag bits (`RTF_*`) — order matches netstat's output so the
    // flagsLabel below reads naturally for anyone used to `netstat -rn`.
    private static let RTF_UP:         Int32 = 0x1
    private static let RTF_GATEWAY:    Int32 = 0x2
    private static let RTF_HOST:       Int32 = 0x4
    private static let RTF_REJECT:     Int32 = 0x8
    private static let RTF_DYNAMIC:    Int32 = 0x10
    private static let RTF_MODIFIED:   Int32 = 0x20
    private static let RTF_DONE:       Int32 = 0x40
    private static let RTF_CLONING:    Int32 = 0x100
    private static let RTF_XRESOLVE:   Int32 = 0x200
    private static let RTF_LLINFO:     Int32 = 0x400
    private static let RTF_STATIC:     Int32 = 0x800
    private static let RTF_BLACKHOLE:  Int32 = 0x1000
    private static let RTF_PROTO2:     Int32 = 0x4000
    private static let RTF_PROTO1:     Int32 = 0x8000
    private static let RTF_PRCLONING:  Int32 = 0x10000
    private static let RTF_WASCLONED:  Int32 = 0x20000
    private static let RTF_PROTO3:     Int32 = 0x40000
    private static let RTF_BROADCAST:  Int32 = 0x400000
    private static let RTF_MULTICAST:  Int32 = 0x800000
    private static let RTF_IFSCOPE:    Int32 = 0x1000000
    private static let RTF_IFREF:      Int32 = 0x4000000

    // Sockaddr slot indices (`RTAX_*`). Order in the per-entry packed
    // sockaddr stream matches the bitmap bit order.
    private static let RTAX_DST: Int32 = 0
    private static let RTAX_GATEWAY: Int32 = 1
    private static let RTAX_NETMASK: Int32 = 2
    private static let RTAX_MAX: Int32 = 8

    // `NET_RT_DUMP` — sysctl subcommand for the full routing table.
    // Defined in `<sys/socket.h>` on macOS but iOS's SDK doesn't
    // export it either, so pin the constant here too.
    private static let NET_RT_DUMP: Int32 = 1

    /// `AF_LINK` — `<sys/socket.h>` exports `AF_INET`/`AF_INET6`/etc
    /// but link-layer's family isn't pinned in iOS SDK. Value is 18
    /// across all Darwin platforms.
    private static let AF_LINK_RAW: Int32 = 18

    // MARK: - Public API

    public enum Family: Sendable {
        case inet
        case inet6

        var sysctlFamily: Int32 {
            switch self {
            case .inet: return AF_INET
            case .inet6: return AF_INET6
            }
        }

        public var maxPrefixLen: Int {
            switch self {
            case .inet: return 32
            case .inet6: return 128
            }
        }

        public var label: String {
            switch self {
            case .inet: return "IPv4"
            case .inet6: return "IPv6"
            }
        }
    }

    public struct Entry: Hashable, Sendable {
        public var family: Family
        public var destination: String
        public var gateway: String
        /// Bit length of the netmask sockaddr; `nil` for host routes
        /// that didn't include `RTAX_NETMASK`.
        public var prefixLength: Int?
        /// Raw `rtm_flags` bitmap. Rendered via `flagsLabel`.
        public var flags: Int32
        /// Resolved from `rtm_index`; empty when `if_indextoname` fails
        /// (rare, usually means the interface was torn down mid-dump).
        public var interfaceName: String

        public var isDefault: Bool { destination == "default" }

        public var flagsLabel: String { RouteTable.formatFlags(flags) }

        /// For display: destination + `/prefix` when the prefix is a
        /// real subnet (not host-route max or the default 0).
        public var destinationPretty: String {
            guard let prefix = prefixLength,
                  prefix > 0,
                  prefix < family.maxPrefixLen else {
                return destination
            }
            return "\(destination)/\(prefix)"
        }
    }

    /// Dump every route for `family`. `defaultOnly` narrows to the
    /// 0.0.0.0/0 (or ::/0) entries so callers asking "what's my
    /// gateway" don't have to re-filter.
    public static func dump(family: Family, defaultOnly: Bool = false) -> [Entry] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, family.sysctlFamily, NET_RT_DUMP, 0]

        // Two-call sysctl: first call with a nil buffer asks the
        // kernel for the payload size; second call fills it.
        var length = 0
        guard sysctl(&mib, UInt32(mib.count), nil, &length, nil, 0) == 0, length > 0 else {
            return []
        }

        var buffer = Data(count: length)
        let ok = buffer.withUnsafeMutableBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return -1 }
            return sysctl(&mib, UInt32(mib.count), base, &length, nil, 0)
        }
        guard ok == 0 else { return [] }

        return buffer.withUnsafeBytes { rawBuf -> [Entry] in
            parse(rawBuf, length: length, family: family, defaultOnly: defaultOnly)
        }
    }

    public static func defaultGateway(family: Family) -> Entry? {
        dump(family: family, defaultOnly: true).first
    }

    // MARK: - Parsing

    private static func parse(
        _ buf: UnsafeRawBufferPointer,
        length: Int,
        family: Family,
        defaultOnly: Bool
    ) -> [Entry] {
        var entries: [Entry] = []
        var offset = 0
        let headerSize = MemoryLayout<RTMsgHdr>.size

        while offset + headerSize <= length {
            guard let base = buf.baseAddress else { break }
            let hdr = base.advanced(by: offset)
                .assumingMemoryBound(to: RTMsgHdr.self).pointee
            let msgLen = Int(hdr.rtm_msglen)
            guard msgLen >= headerSize, offset + msgLen <= length else { break }
            defer { offset += msgLen }

            guard hdr.rtm_version == RTM_VERSION else { continue }
            guard hdr.rtm_type == RTM_GET else { continue }

            // Sockaddrs follow the full rt_msghdr (header + rt_metrics
            // tail). We can't size the tail from RTMsgHdr alone, so
            // trust the kernel's msglen minus a best-effort header
            // extent: netstat hard-codes `sizeof(struct rt_msghdr)`
            // which on Darwin includes the metrics. The metrics block
            // is 14 uint32_t's (56 bytes on 64-bit). Add it back in.
            let metricsSize = 14 * MemoryLayout<UInt32>.size
            let sockaddrStart = offset + headerSize + metricsSize
            let sockaddrEnd = offset + msgLen

            guard sockaddrStart <= sockaddrEnd else { continue }

            guard let entry = parseEntry(
                buf: buf,
                sockaddrStart: sockaddrStart,
                sockaddrEnd: sockaddrEnd,
                addrMask: hdr.rtm_addrs,
                flags: hdr.rtm_flags,
                ifIndex: hdr.rtm_index,
                family: family
            ) else { continue }

            if defaultOnly && !entry.isDefault { continue }
            entries.append(entry)
        }

        return entries
    }

    private static func parseEntry(
        buf: UnsafeRawBufferPointer,
        sockaddrStart: Int,
        sockaddrEnd: Int,
        addrMask: Int32,
        flags: Int32,
        ifIndex: UInt16,
        family: Family
    ) -> Entry? {
        var cursor = sockaddrStart
        var destination: String?
        var gateway: String?
        var prefixLength: Int?

        for slot in 0..<RTAX_MAX {
            guard (addrMask & (1 << slot)) != 0 else { continue }
            guard cursor + 1 <= sockaddrEnd, let base = buf.baseAddress else { break }

            let saPtr = base.advanced(by: cursor)
                .assumingMemoryBound(to: sockaddr.self)
            let saLen = Int(saPtr.pointee.sa_len)
            let step = roundup(saLen)
            guard cursor + step <= sockaddrEnd else { break }
            defer { cursor += step }

            guard saLen > 0 else { continue }

            switch slot {
            case RTAX_DST:
                destination = formatSockaddr(saPtr, family: family)
            case RTAX_GATEWAY:
                gateway = formatSockaddr(saPtr, family: family)
            case RTAX_NETMASK:
                prefixLength = maskBitCount(saPtr, family: family, saLen: saLen)
            default:
                // RTAX_IFP / RTAX_IFA / RTAX_BRD / RTAX_AUTHOR exist
                // but aren't surfaced in the chat view to keep rows
                // compact.
                break
            }
        }

        guard var destStr = destination else { return nil }
        let prefix = prefixLength

        let isDefault: Bool = {
            if destStr == "0.0.0.0" && (prefix == 0 || prefix == nil) { return true }
            if destStr == "::" && (prefix == 0 || prefix == nil) { return true }
            return false
        }()
        if isDefault { destStr = "default" }

        var nameBuf = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        var ifaceName = ""
        if if_indextoname(UInt32(ifIndex), &nameBuf) != nil {
            ifaceName = String(cString: nameBuf)
        }

        return Entry(
            family: family,
            destination: destStr,
            gateway: gateway ?? "",
            prefixLength: prefix,
            flags: flags,
            interfaceName: ifaceName
        )
    }

    // MARK: - Helpers

    /// sockaddrs inside route messages are padded to
    /// `sizeof(uint32_t)` (4 bytes on Darwin). An empty sockaddr still
    /// consumes one slot.
    private static func roundup(_ len: Int) -> Int {
        let align = MemoryLayout<UInt32>.size
        return len == 0 ? align : ((len + align - 1) & ~(align - 1))
    }

    private static func formatSockaddr(_ sa: UnsafePointer<sockaddr>, family: Family) -> String {
        let saFamily = Int32(sa.pointee.sa_family)

        if saFamily == AF_INET {
            let sin = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self)
            var addr = sin.pointee.sin_addr
            var out = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &addr, &out, socklen_t(INET_ADDRSTRLEN)) != nil else { return "?" }
            return String(cString: out)
        }

        if saFamily == AF_INET6 {
            let sin6 = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in6.self)
            var addr = sin6.pointee.sin6_addr
            var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &out, socklen_t(INET6_ADDRSTRLEN)) != nil else { return "?" }
            return String(cString: out)
        }

        if saFamily == AF_LINK_RAW {
            let sdl = UnsafeRawPointer(sa).assumingMemoryBound(to: SockaddrDL.self)
            return formatLinkAddr(sdl)
        }

        return "?"
    }

    /// Count contiguous high bits in a netmask sockaddr. The sockaddr
    /// may be truncated (Darwin trims trailing zero bytes), so we stop
    /// at `saLen` rather than the full `sockaddr_in` / `sockaddr_in6`
    /// footprint.
    private static func maskBitCount(
        _ sa: UnsafePointer<sockaddr>,
        family: Family,
        saLen: Int
    ) -> Int {
        // `sa_family` on netmask sockaddrs is often 0 — the kernel
        // trims the family byte along with the trailing zero payload.
        // Fall back to the family the dump was requested for.
        let inetOffset = MemoryLayout<sockaddr_in>.offset(of: \.sin_addr) ?? 4
        let inet6Offset = MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr) ?? 8
        let offset = family == .inet ? inetOffset : inet6Offset
        guard saLen > offset else { return 0 }

        let bytes = UnsafeRawPointer(sa).advanced(by: offset).assumingMemoryBound(to: UInt8.self)
        let remaining = saLen - offset
        var bits = 0
        for i in 0..<remaining {
            let b = bytes[i]
            if b == 0xFF {
                bits += 8
                continue
            }
            if b == 0 {
                break
            }
            var v = b
            while v & 0x80 != 0 {
                bits += 1
                v <<= 1
            }
            break
        }
        return min(bits, family.maxPrefixLen)
    }

    /// `AF_LINK` sockaddrs carry either an interface name ("link#N")
    /// for directly-attached subnets or a MAC address for ARP'd
    /// neighbors. The layout is `sdl_data[sdl_nlen][sdl_alen]`.
    private static func formatLinkAddr(_ sdl: UnsafePointer<SockaddrDL>) -> String {
        let nlen = Int(sdl.pointee.sdl_nlen)
        let alen = Int(sdl.pointee.sdl_alen)

        if alen == 0 {
            // No MAC — directly attached subnet / pseudo-route.
            // Show the interface index so the row matches netstat's
            // "link#N" convention.
            return "link#\(sdl.pointee.sdl_index)"
        }

        // `sdl_data` starts at byte offset 8 (len/family/index/type/
        // nlen/alen/slen = 8 bytes). Walk it as raw UInt8.
        let dataStart = UnsafeRawPointer(sdl)
            .advanced(by: 8)
            .assumingMemoryBound(to: UInt8.self)

        var mac: [String] = []
        for i in 0..<alen {
            mac.append(String(format: "%02x", dataStart[nlen + i]))
        }
        return mac.joined(separator: ":")
    }

    /// `netstat -rn` style short flag letters.
    private static func formatFlags(_ raw: Int32) -> String {
        let mapping: [(Int32, Character)] = [
            (RTF_UP,        "U"),
            (RTF_GATEWAY,   "G"),
            (RTF_HOST,      "H"),
            (RTF_REJECT,    "R"),
            (RTF_DYNAMIC,   "D"),
            (RTF_MODIFIED,  "M"),
            (RTF_DONE,      "d"),
            (RTF_CLONING,   "C"),
            (RTF_XRESOLVE,  "X"),
            (RTF_LLINFO,    "L"),
            (RTF_STATIC,    "S"),
            (RTF_BLACKHOLE, "B"),
            (RTF_PROTO1,    "1"),
            (RTF_PROTO2,    "2"),
            (RTF_PROTO3,    "3"),
            (RTF_BROADCAST, "b"),
            (RTF_MULTICAST, "m"),
            (RTF_WASCLONED, "W"),
            (RTF_PRCLONING, "c"),
            (RTF_IFSCOPE,   "I"),
            (RTF_IFREF,     "i")
        ]
        var out = ""
        for (flag, letter) in mapping where (raw & flag) != 0 {
            out.append(letter)
        }
        return out
    }
}

#endif // canImport(Network)
