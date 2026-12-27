# SnapRelay 传输与去重协议说明（0.6.0）

## 传输层

| 通道 | 端口 / 协议 | 认证与加密 |
|---|---|---|
| `LAN` | `https://<lan-ip>:18766` | 叶证书 SHA-256 固定（`PinnedLan`）+ `Authorization: Bearer <token>`（常数时间比较） |
| `TS-TLS` | `https://<tailscale-ip>:18766` | 同上；旧明文端口 `18765` 已停用，缺 `pin` 时拒绝静默降级并引导重新配对 |
| `Relay` | `https://<relay-host>`（公网仅 HTTPS） | `X-Relay-Auth` 访问中继 + `SR1` AES-256-GCM 端到端加密（中继仅见 128-bit `room` 与密文）；HTTP 仅限 `127.0.0.1` / `::1` 回环测试 |
| `Bluetooth` | Classic RFCOMM（SDP UUID 发现，轮换 CH 23–29） | `SR1` AES-256-GCM 端到端加密；4 字节大端长度前缀帧，含单通道缓冲上限、全局缓冲上限及 15 秒未完成帧超时；Mac 应用重启时轮换通道规避 macOS `bluetoothd` status 916 |

所有客户端请求均禁用 HTTP 重定向（`instanceFollowRedirects = false` / `RelaySessionDelegate.willPerformHTTPRedirection` 返回 `nil`），遇到 `300..399` 明确拒绝且不重试。

## 配对协议（v2）

- Mac 仅生成 **v2 一次性配对码**：`SecRandomCopyBytes` 生成 32 字节（64 hex），有效期 **120 秒**，使用一次立即作废。已移除生成含长期密钥二维码的入口。
- 兑换接口 `POST /pair` 仅在 `LAN` 与 `TS-TLS`（固定证书 HTTPS）上开放，使用 `timingsafe_bcmp` 常数时间比较。
- **失败限流**：60 秒窗口内连续失败 5 次即临时锁定 60 秒（返回 `429 Too Many Requests` + `Retry-After: 60`）并撤销当前配对码。
- **Bonjour 匿名别名**：默认广播 `SnapRelay-<UUID前4位大写>`，不再读取真实电脑名；保留既有 `receiverID`，允许用户在设置中自定义别名。

## 统一去重与已提交高水位状态机

`LAN`、`TS-TLS`、蓝牙和中继全部复用 Mac 端 `DeliveryCoordinator`：

- **传输 ID vs 逻辑请求 ID**：
  - `id`（HTTP `X-Snap-Id` / `SR1` `"id"`）：单张截图的全局唯一 UUID，跨重试、跨错峰竞速多路径保持不变。
  - `client` + `seq`（HTTP `X-Snap-Client`, `X-Snap-Seq` / `SR1` `"client"`, `"seq"`）：Android 本地持久化于 `identity` SharedPreferences，同一次竞速与重试复用同一 `(client, seq)`。
  - `req`（中继 URL 参数）：单次中继投递跳（hop）的唯一 ID，用于中继队列去重与 `ack` 匹配，重试时可重新生成。
  - `ts`（可选 HTTP `X-Snap-Ts` / `SR1` `"ts"`）：发送端墙钟毫秒；接收端对存在 `ts` 的包校验时钟偏差（默认窗口 ±10 分钟，超窗返回 `400`），同时向后兼容不含 `ts` 的旧包。
- **两阶段状态分离**：
  1. **预留（reserve）**：校验字段与时钟偏差；若 `id` 已提交返回幂等 `200 Skipped`；若相同 `id` 正在处理中，挂接合并回调（coalesced）；若 `seq <= committedHighWater[client]`（或 `<= evictedFloorSeq`）返回 `200 Skipped`。此阶段**绝不修改** `committedHighWater` 或 `recentIDs`。
  2. **解码与复核（decode & recheck）**：在有界并发解码队列（上限 4）完成后回到主队列复核；若解码失败（`415`）或剪贴板写入失败（`500`），仅释放预留，**不推进高水位**，保证后续重试和较早有效截图不被误丢弃。
  3. **串行提交与持久化（commit）**：写入剪贴板成功后才更新 `committedHighWater`、`recentIDs` 并原子写入 `~/.snaprelay/delivery_state.json`（`0600`）。
- **状态有界与淘汰保护**：最多跟踪 64 个客户端、512 个最近请求 ID。仅允许淘汰闲置超过 30 天的客户端，淘汰时将其 `highWater` 合入 `evictedFloorSeq`，避免淘汰后直接接受过期包；若无闲置项可淘汰，新客户端返回 `503`。
- **已知边界**：macOS 系统剪贴板写入与本地磁盘持久化无法跨子系统实现原子事务。若剪贴板写入成功但落盘失败，接收端记录告警并保持内存态防重放状态（进程重启前仍可阻止重放），不会虚假回滚剪贴板。

## 兼容迁移说明

- 自 `0.6.0` 起，Mac 端停止监听明文 `18765` 端口。旧版 `0.5.0` Android 若仍配置 `port=18765`，需升级并重新扫码配对（或改至 `18766` 且保有有效 `pin`）。
- 升级验证未完成前，不要先卸载旧版本或自动降级回不安全明文传输。
