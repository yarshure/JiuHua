在 iOS 的 `Network Extension` (NE) 开发中，`PacketTunnelProvider` 进程由于安全和隐私限制，处于高度沙盒化的状态。它**不能直接**通过 `UNUserNotificationCenter` 弹出通知，也不能直接操作 UI。

如果你想在流量被拦截（Drop）时提示用户，你需要一套“**跨进程通信 + 异步通知**”的机制。

### 1. 核心挑战：为什么不能直接弹通知？
* **权限限制**：`PacketTunnelProvider` 运行在独立的扩展进程中，它不拥有 UI 权限。
* **内存与性能**：如果在高频拦截时不断触发通知，会瞬间耗尽 50MB 的内存限额并导致扩展崩溃。

---

### 2. 推荐的实现方案：分布式通知 (NC)

这是最通用的架构：**扩展检测拦截 -> 发送跨进程通知 -> 主程序接收并推送。**

#### 第一步：在 Tunnel 扩展中发送通知
当规则引擎返回 `drop` 时，发送一个 `DarwinNotificationCenter` 通知。

```swift
// 在 TunnelProvider 内部匹配到 Drop 时
let notificationName = "com.yourapp.packet.dropped" as CFString
CFNotificationCenterPostNotification(
    CFNotificationCenterGetDarwinNotifyCenter(),
    CFNotificationCenterStringIdentifier(notificationName),
    nil,
    nil,
    true // 传递给主 App
)
```

#### 第二步：在 App 主程序中监听并弹窗
主程序在后台或前台接收通知，并使用 `UserNotifications` 库提示用户。

```swift
// 在 AppDelegate 或 MainViewController 中
let center = CFNotificationCenterGetDarwinNotifyCenter()
let notificationName = "com.yourapp.packet.dropped" as CFString

CFNotificationCenterAddObserver(center, Unmanaged.passUnretained(self).toOpaque(), { (_, observer, name, _, _) in
    // 收到拦截信号
    let content = UNMutableNotificationContent()
    content.title = "访问被拦截"
    content.body = "检测到不在规则组内的请求，已自动丢弃。点击查看规则配置。"
    
    let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
    UNUserNotificationCenter.current().add(request)
}, notificationName, nil, .deliverImmediately)
```

---

### 3. 更高级的 API：IPC (跨进程通信)

如果你想告诉用户**具体是哪个域名**被拦截了，`DarwinNotification` 无法传递数据（它只是一声“哨声”）。这时你需要使用 `NESystemSession` 的自定义通信：

1.  **Tunnel 端**：将拦截的域名写入 `App Group` 的共享日志文件或数据库（如 SQLite/Realm）。
2.  **通信方法**：
    * **方法 A (Message)**: 使用 `setProtocolConfiguration` 中的 `providerBundleIdentifier` 进行简单的消息传递。
    * **方法 B (XPC)**: 虽然 NE 限制多，但你可以通过 `App Group` 里的共享文件做内存映射。

---

### 4. 交互设计：如何提示用户修改？

为了让用户能“去修改”，通知应该包含 **Deep Link (深度链接)**。

* **URL Scheme**: 在通知的响应中，设置 `content.userInfo = ["target": "rule_settings"]`。
* **跳转逻辑**: 用户点击通知进入 App 后，根据 `userInfo` 直接跳转到 YAML 编辑界面，并根据拦截日志（存储在 App Group）高亮显示最近被 Drop 的域名。

---

### 5. 重要：防止“通知风暴” (Notification Storm)

一个网页可能会产生几十个请求。如果全部弹通知，用户会疯掉，系统也会封禁你的通知权限。

**优化策略：**
* **频率限制 (Throttling)**：在 Tunnel 内部，同一个域名 5 分钟内只触发一次通知。
* **静默记录**：大多数拦截应该只记录在“拦截日志”界面，只有特定级别（比如用户手动标记为重要的组）才触发系统通知。
* **聚合通知**：主程序收到多个信号后，只弹一个“发现 10 个未匹配请求”的汇总通知。

### 总结
你不能在转发代码里直接写 `presentAlert`。
* **底层**：负责 **Drop + 记录日志 (App Group) + 发送 Darwin 通知**。
* **上层 (App)**：负责 **监听通知 + 读取日志 + 弹出 UNNotification + 引导修改 YAML**。
