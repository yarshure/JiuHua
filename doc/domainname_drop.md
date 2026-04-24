针对 **WebProxy (HTTP)** 和 **Socks5** 代理协议入站流量的转发与过滤，逻辑与 TUN 网卡（IP 层）有所不同。在代理协议层，你处于**应用层/传输层**，可以直接获取到目标域名（Domain Name），处理起来比 IP 层更直关。

以下是针对代理流量的设计扩展：

---

## 1. 代理入站数据结构 (Proxy Inbound)

你需要为每种代理协议实现一个 `Inbound` 处理器。每个连接（Connection）对象应包含目标元数据。

```swift
struct Metadata {
    let targetHost: String   // 可能是域名 "google.com" 或 IP "1.1.1.1"
    let targetPort: Int
    let sourceAddress: String
    let type: AddressType    // .domain, .ipv4, .ipv6
}

enum AddressType {
    case domain, ipv4, ipv6
}
```

---

## 2. 代理服务逻辑原型

由于 `NEPacketTunnelProvider` 本身不直接提供 Socket Server，你需要在 Tunnel 进程内启动一个本地轻量级服务器（通常使用 `Network.framework`）。

### A. 核心连接处理器 (Connection Handler)
这个类负责处理从 iOS 系统应用发送过来的代理请求。

```swift
class ProxyConnection {
    let ruleEngine: RuleEngine
    let tcpConnection: NWConnection
    
    init(connection: NWConnection, engine: RuleEngine) {
        self.tcpConnection = connection
        self.ruleEngine = engine
    }

    func process() {
        // 1. 协议握手 (以 Socks5 为例)
        // 读取客户端请求的目标 Host 和 Port
        self.readSocks5Header { metadata in
            
            // 2. 匹配规则 (复用之前的 RuleEngine)
            let isIP = (metadata.type != .domain)
            let action = self.ruleEngine.match(destination: metadata.targetHost, isIP: isIP)
            
            switch action {
            case .forward(let groupName):
                // 3. 匹配成功，选择服务器组并建立上行连接
                let group = self.ruleEngine.groups[groupName]
                self.establishUpstream(to: group, target: metadata)
                
            case .drop:
                // 4. 不在规则组内，直接断开连接 (Drop)
                print("Rules mismatch: Dropping proxy request to \(metadata.targetHost)")
                self.tcpConnection.forceCancel()
            }
        }
    }
}
```

---

## 3. 分流架构：TUN + Proxy 并行

在 iOS 的 `TunnelProvider` 中，你通常会采用以下架构：

1.  **TUN 拦截**: 拦截那些不支持代理的 App 流量（通过虚拟网卡）。
2.  **Local Proxy (Socks5/HTTP)**: 在 `127.0.0.1:1080` 启动服务，让系统或特定 App 通过代理协议连接。
3.  **统一分流器 (Unified Dispatcher)**: 无论是来自 TUN 的 IP 包，还是来自 Proxy 的数据流，最终都汇总到 `RuleEngine` 进行判定。



---

## 4. 关键点：域名过滤的优势

在 WebProxy/Socks5 下，你不需要做 Fake IP 映射，因为协议头里直接带着域名：

* **HTTP Proxy**: 解析 `CONNECT` 请求或 `GET` 里的完整 URL。
* **Socks5**: 在 `CMD` 阶段，地址类型（ATYP）如果是 `0x03`，后面紧跟的就是域名。

**这就意味着你的 `RuleEngine` 在处理代理流量时精度更高：**
* **规则组匹配**: 如果规则是 `.domainSuffix("apple.com")` 对应 `ServiceGroup1`，代理流量可以直接秒配。
* **默认 Drop 行为**: 如果代理请求的是 `malicious-site.com`，且它不在你的任何 `ServiceGroup` 白名单里，在握手阶段直接 `close(socket)`，数据包根本不会发出去，节省了电量和流量。

---

## 5. 实现建议

1.  **Network.framework**: iOS 上推荐使用 `NWListener` 来监听本地代理端口，性能比传统的 `BSD Sockets` 更好，且能更好地处理移动端网络切换。
2.  **状态机**: 代理协议处理是一个典型的状态机过程（Handshaking -> Relaying -> Closing）。建议为每个连接维护一个状态模型，防止内存泄漏。
3.  **并发限制**: iOS 对 `PacketTunnelProvider` 有 **15MB-50MB** 的严格内存限制。如果是高并发的代理转发，务必控制缓存区（Buffer）大小，并及时释放断开的连接。
