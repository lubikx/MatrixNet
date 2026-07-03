import Darwin
import Foundation

/// Resolves the egress interface the kernel would use to reach a destination,
/// via a `PF_ROUTE` `RTM_GET` query — the same mechanism as `route -n get <ip>`.
///
/// This is stronger than reading `State:/Network/Global/IPv4`'s
/// `PrimaryInterface`: a split-default VPN/proxy (sing-box, tun2socks) installs
/// `0.0.0.0/1` + `128.0.0.0/1` routes over a `utun` interface **without** changing
/// the default route, so `PrimaryInterface` stays `en0` while real internet
/// traffic rides the tunnel. `route get` follows those `/1` overrides and returns
/// the true egress, so DNS-leak detection sees the tunnel in both the NE-style
/// (Loon/Surge) and manual split-default cases.
enum RouteResolver {
    /// The interface a packet to `address` would leave through, or `nil` if the
    /// query fails. Blocking but bounded: the kernel answers an RTM_GET
    /// synchronously during `write`, so `read` normally returns immediately; a
    /// lost reply (route-table churn, ENOBUFS) is cut off by the 250 ms receive
    /// timeout. Call from a background queue — see `ProxyInfo.refreshAsync()`.
    static func egressInterface(forIPv4 address: String) -> String? {
        let sock = socket(PF_ROUTE, SOCK_RAW, AF_INET)
        guard sock >= 0 else { return nil }
        defer { close(sock) }
        var timeout = timeval(tv_sec: 0, tv_usec: 250_000)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var dest = sockaddr_in()
        dest.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dest.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, address, &dest.sin_addr) == 1 else { return nil }

        let seq: Int32 = 0x4D4E // "MN"
        let headerLength = MemoryLayout<rt_msghdr>.stride
        let addrLength = Int(dest.sin_len)
        let messageLength = headerLength + addrLength

        var header = rt_msghdr()
        header.rtm_msglen = UInt16(messageLength)
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_flags = RTF_UP | RTF_GATEWAY
        header.rtm_addrs = RTA_DST | RTA_IFP
        header.rtm_pid = getpid()
        header.rtm_seq = seq

        var message = [UInt8](repeating: 0, count: messageLength)
        withUnsafeBytes(of: &header) { message.replaceSubrange(0 ..< headerLength, with: $0.prefix(headerLength)) }
        withUnsafeBytes(of: &dest) {
            message.replaceSubrange(headerLength ..< messageLength, with: $0.prefix(addrLength))
        }
        guard write(sock, message, messageLength) == messageLength else { return nil }

        var reply = [UInt8](repeating: 0, count: 2048)
        for _ in 0 ..< 16 {
            let count = read(sock, &reply, reply.count)
            if count < headerLength { return nil }
            let replyHeader = reply.withUnsafeBytes { $0.load(as: rt_msghdr.self) }
            guard replyHeader.rtm_seq == seq, replyHeader.rtm_pid == getpid() else { continue }
            return interfaceName(in: reply, count: count, addrs: replyHeader.rtm_addrs, from: headerLength)
        }
        return nil
    }

    /// Walks the sockaddr list in an RTM_GET reply and returns the RTA_IFP
    /// interface name.
    private static func interfaceName(in reply: [UInt8], count: Int, addrs: Int32, from start: Int) -> String? {
        var cursor = start
        for bit in 0 ..< 8 {
            let flag = Int32(1 << bit)
            guard addrs & flag != 0, cursor < count else { continue }
            let rawLength = Int(reply[cursor])
            let padded = rawLength == 0 ? 4 : (rawLength + 3) & ~3
            if flag == RTA_IFP, cursor + 6 <= count {
                // sockaddr_dl: sdl_nlen at byte 5, sdl_data (the name) at byte 8.
                let nameLength = Int(reply[cursor + 5])
                let nameOffset = cursor + 8
                if nameLength > 0, nameOffset + nameLength <= count {
                    return String(bytes: reply[nameOffset ..< nameOffset + nameLength], encoding: .utf8)
                }
            }
            cursor += padded
        }
        return nil
    }
}
