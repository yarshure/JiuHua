这是一个非常务实的设计思路：**在用户端使用 YAML 以保证易读性，而在底层处理时转换为 JSON 以保证性能。**

这种“**前端 YAML，后端 JSON**”的架构能完美解决 iOS `Network Extension` 的内存限制问题（JSON 解析器是系统原生的，内存占用极低）。

### 1. 完整的数据流设计

1.  **UI/用户层**: 用户编辑或粘贴 YAML 文本。
2.  **App 主程序**: 验证 YAML 语法，并将其序列化为 `Data` (JSON 格式)。
3.  **共享层 (App Group)**: 将 JSON 文件写入 `UserDefaults` 或共享沙盒目录。
4.  **Tunnel 进程**: 收到启动或刷新通知，读取 JSON 并使用 `JSONDecoder` 映射到模型。

---

### 2. YAML 配置示例 (用户编辑)

用户只需维护这个结构，逻辑非常清晰。

```yaml
# 这里的配置适合人类阅读
server_groups:
  - name: "Service_A"
    nodes:
      - { host: "hk1.node.com", port: 443, type: "ss", password: "xxx" }
  - name: "Service_B"
    nodes:
      - { host: "us1.node.com", port: 80, type: "trojan", password: "yyy" }

routing:
  # 默认策略：不在规则内的全部丢弃
  default_action: "DROP"
  rules:
    - { match: "SUFFIX", value: "google.com", target: "Service_A" }
    - { match: "KEYWORD", value: "youtube", target: "Service_A" }
    - { match: "CIDR", value: "192.168.0.0/16", target: "Service_B" }
```

---

### 3. Tunnel 进程加载 (Swift 代码原型)

在 Tunnel 内部，我们使用原生 `Codable`。为了性能，建议在加载时直接构建 **查找表 (Lookup Table)**。

#### 定义数据模型
```swift
struct Config: Codable {
    let serverGroups: [Group]
    let routing: Routing
}

struct Routing: Codable {
    let defaultAction: String
    let rules: [Rule]
}

struct Rule: Codable {
    let match: String // SUFFIX, KEYWORD, CIDR
    let value: String
    let target: String
}
```

#### 加载与预处理
```swift
class RuleMatcher {
    private var suffixMap: [String: String] = [:]
    private var keywordRules: [(String, String)] = []
    private var defaultAction: String = "DROP"

    func load(fromJson data: Data) {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase // 处理 YAML 转过来的下划线命名
        
        guard let config = try? decoder.decode(Config.self, from: data) else { return }
        
        self.defaultAction = config.routing.defaultAction
        
        // 预处理规则提高匹配效率
        for rule in config.routing.rules {
            switch rule.match {
            case "SUFFIX":
                suffixMap[rule.value] = rule.target
            case "KEYWORD":
                keywordRules.append((rule.value, rule.target))
            default: break
            }
        }
    }

    // 核心判定逻辑
    func findTarget(host: String) -> String {
        // 1. 匹配后缀 (如 google.com)
        for (suffix, target) in suffixMap where host.hasSuffix(suffix) {
            return target
        }
        
        // 2. 匹配关键字
        for (keyword, target) in keywordRules where host.contains(keyword) {
            return target
        }
        
        // 3. 兜底逻辑：不在规则里则 DROP
        return defaultAction
    }
}
```

---

### 4. 为什么这样做是最佳实践？

* **内存安全**: `PacketTunnelProvider` 只有 **15MB-50MB** 内存。如果你在里面运行一个复杂的 YAML 解析库（如 Yams），在处理几千行规则时可能会导致内存溢出 (OOM) 崩溃。而 `JSONDecoder` 是苹果高度优化的 C 级别解析，非常轻量。
* **校验前置**: 所有的语法检查（YAML 格式对不对、服务器地址合不合法）都在 App 主程序完成。Tunnel 进程拿到的永远是“干净”的 JSON。
* **原子更新**: 你可以把整个 JSON 序列化后存入 `NSData`，通过 `NETunnelProviderProtocol` 的 `providerConfiguration` 传递，系统会自动处理跨进程同步。

### 💡 小贴士
如果你需要支持成千上万条规则（比如广告屏蔽列表），建议在 JSON 加载后，将 `SUFFIX` 存入 **Trie (字典树)** 结构，这样匹配时间复杂度会从 $O(n)$ 降低到 $O(L)$（L 为域名长度），即使规则再多也不会发烫掉电。
