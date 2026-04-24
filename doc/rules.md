对于 `iOS TunnelProvider` 而言，设计规则更新格式需要平衡 **易读性**、**解析性能**（iOS 扩展有内存限制）以及 **扩展性**。

以下是三种推荐的格式方案，以及针对你的“多组转发 + 默认 Drop”需求的最佳实践。

---

### 方案 1：YAML 格式（最推荐，兼顾人类阅读和逻辑表达）
YAML 极适合表达层级关系（Server Groups），且比 JSON 冗余少，非常适合手动编辑规则。

**格式示例：**
```yaml
# 全局设置
general:
  default_action: drop  # 不在规则里的全部丢弃

# 服务器组定义
groups:
  - name: "service1_group"
    nodes:
      - { name: "HK_01", address: "1.2.3.4", port: 443, proto: "vmess" }
      - { name: "HK_02", address: "1.2.3.5", port: 443, proto: "ss" }
  
  - name: "server2_group"
    nodes:
      - { name: "US_01", address: "9.8.7.6", port: 8080, proto: "trojan" }

# 规则匹配逻辑
rules:
  - domain_suffix: "google.com"
    action: "service1_group"
  - domain_keyword: "netflix"
    action: "server2_group"
  - ip_cidr: "192.168.1.0/24"
    action: "DIRECT" # 假设也允许直连
```
* **优点**：结构非常清晰，用户一眼就能看出哪个域名走哪个组。
* **iOS 实现**：可以使用 `Yams` 库进行解析。

---

### 方案 2：JSON 格式（跨平台、解析速度最快）
如果你打算做一个 App 界面来配置这些规则，或者从服务器同步，JSON 是首选，因为 iOS 原生的 `Codable` 解析性能极高且内存占用极低（这对 50MB 限制的 Network Extension 很重要）。

**格式示例：**
```json
{
  "groups": [
    {
      "name": "service1",
      "servers": [...]
    }
  ],
  "rules": [
    ["DOMAIN-SUFFIX", "apple.com", "service1"],
    ["IP-CIDR", "114.114.114.114/32", "drop"],
    ["GEOIP", "CN", "DIRECT"]
  ]
}
```

---

### 方案 3：类 Clash/Surge 的类文本格式（用户基础广）
这种格式在代理软件社区（如 Shadowrocket, Clash）非常流行，很多高级用户习惯这种“一行一个规则”的写法。

**格式示例：**
```text
[Group]
Service1 = vmess, 1.2.3.4, 443, uuid=xxx
Server2 = ss, 5.6.7.8, 8388, method=aes-256-gcm, password=yyy

[Rule]
DOMAIN-SUFFIX,google.com,Service1
DOMAIN-KEYWORD,youtube,Service1
IP-CIDR,192.168.0.0/16,Server2
# 最终匹配，不在上面的全部丢弃
FINAL,DROP
```

---

### 建议实现的规则优先级与匹配逻辑

为了实现你的 **“不在规则里的全部 drop”**，在设计解析器（Parser）时，建议采用以下数据结构处理：

1.  **分组映射表 (Group Map)**: `[String: GroupObject]`。
2.  **树形规则查找**:
    * **Domain Tree**: 把 `apple.com` 拆成 `com -> apple` 存入 Trie 树。
    * **IP Radix Tree**: 用于 CIDR 快速匹配。
3.  **默认出口 (Default Final)**:
    在代码逻辑的最后一步强制设置：
    ```swift
    func decide(packet: Packet) -> Action {
        if let match = tree.search(packet.destination) {
            return match.action
        }
        return .drop // 强制默认行为
    }
    ```

### 用户如何更新？

1.  **远程 URL 订阅**：用户在 iOS App 主程序里输入一个 URL，App 下载配置文件。
2.  **App Group 共享**：主程序下载并解析好规则后，通过 `App Group` (Shared Container) 写入一个二进制文件（或 JSON），并调用 `NETunnelProviderManager.saveToPreferences`。
3.  **发送通知**：通过 `NCPostNotification` 通知 TunnelProvider 进程重新加载内存里的规则树。

**总结推荐：** 如果是给**普通用户**，用带有图形界面的 **JSON**（隐藏在 UI 后面）；如果是给**高级用户**，提供一个 **YAML** 编辑框或订阅链接。
