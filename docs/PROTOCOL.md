# SnapRelay 传输与去重协议说明（0.7.0）

## 传输层总览

| 通道 | 端口 / 协议 | 认证与加密 |
|---|---|---|
| `LAN` | `https://<lan-ip>:18766` | 叶证书 SHA-256 固定（`PinnedLan`）+ `Authorization: Bearer <token>`（常数时间比较） |
| `TS-TLS` | `https://<tailscale-ip>:18766` | 同上；旧明文端口 `18765` 已停用，缺 `pin` 时拒绝静默降级并引导重新配对 |
| `Relay`（0.7.0 混合传输） | Android → VPS：按需 HTTPS `POST /v1/push`<br>Mac → VPS：每节点主动建立 WSS 双向长连接 `GET /v1/ws`（旧服务端自动回退 HTTPS 长轮询 `/v1/pull` + `/v1/ack`） | `X-Relay-Auth` / `Authorization: Bearer` 鉴权 + `SR1` AES-256-GCM 端到端加密（中继仅见 128-bit `room` 与密文）；有 `pin` 时校验叶证书有效期与 SHA-256 指纹，无 `pin` 时使用系统 TLS 校验；公网仅 HTTPS/WSS，明文 HTTP/WS 仅限 `127.0.0.1` / `::1` 回环测试 |
| `Bluetooth` | Classic RFCOMM（SDP UUID 发现，轮换 CH 23–29） | `SR1` AES-256-GCM 端到端加密；4 字节大端长度前缀帧，含单通道缓冲上限、全局缓冲上限及 15 秒未完成帧超时；Mac 应用重启时轮换通道规避 macOS `bluetoothd` status 916 |

所有客户端请求（含 HTTPS 与 WebSocket 握手）均禁用 HTTP 重定向（`instanceFollowRedirects = false` / `willPerformHTTPRedirection` 返回 `nil` / `NWProtocolWebSocket` 拒绝重定向），遇到 `300..399` 明确拒绝且不重试、不回退。

## 中继 WebSocket 混合传输协议（v0.7.0）

### 架构与兼容矩阵

- **Android → VPS / 直连（LAN & TS-TLS）**：保持按需 HTTPS 上传（中继 `POST /v1/push?room=<32-hex>&req=<req-id>&wait=<sec>`，直连 `POST /upload`），并通过共享 `PinnedLan` 会话配置（`PinnedLan.configureShared`）与 HTTP/1.1 `Connection: keep-alive` 在 30 秒后台探测与实际传图之间复用同一条 TLS 长连接（空闲超时：Mac 直连 `60s`、中继 `75s`，均大于 30 秒探测周期）。Android 端无需额外 WebSocket 客户端，保留现有多路径成本路由与错峰竞速。
- **Mac → VPS**：每个已启用的中继节点由独立 `RelayWorker` 主动建立一条持久双向 WSS 长连接 `GET /v1/ws?room=<32-hex>`（`X-Relay-Auth` 仅通过 HTTP 升级请求头发送，绝不放入 URL 查询参数）。
  - **有证书指纹（`pin` 非空）**：使用 Apple `Network.framework`（`NWProtocolTLS` + `NWProtocolWebSocket`），在 TLS 握手阶段校验叶证书 `NotBefore`/`NotAfter` 有效期与常数时间 SHA-256 指纹，保持 `Info.plist` 严格 ATS。
  - **无证书指纹（`pin` 为空）**：使用 `URLSessionWebSocketTask` + `SystemWSDelegate`，执行系统 CA 证书链与主机名校验并拒绝重定向。
- **跨版本双向兼容**：
  - **0.7.0 Mac ↔ 0.6.0 Relay**：当 `/v1/ws` 握手返回 `404`、`405`、`501` 或 `426`（旧版服务端不支持 WebSocket 或反代未开启升级）时，自动在同一 HTTPS/TLS/pin/auth 配置下回退至 `/v1/pull` + `/v1/ack` 长轮询（状态显示 `长轮询（兼容）`），并每 5 分钟（或手动重启时）重新探测一次 WSS 升级。
  - **0.6.0 Mac ↔ 0.7.0 Relay**：服务端完整保留 `GET /v1/pull` 与 `POST /v1/ack`，并修复了 0.6.0 `handlePull` 5 秒读超时导致长轮询每 5 秒重连的问题。
  - **严格禁止安全降级**：凭据/鉴权错误（`401`/`403`）、证书有效期/指纹/系统 TLS 错误、以及重定向拒绝（`300..399`）**绝不**触发 HTTPS 长轮询回退，也**绝不**降级至明文 `ws://` 或 `http://`。

### `SRW1` 二进制 WebSocket 帧格式

所有应用消息均使用 WebSocket **Binary** 帧（禁止 Text 帧；禁用 `permessage-deflate` 以避免对不可压缩 AES-GCM 密文浪费 CPU）：

| 偏移 | 长度 | 字段 | 说明 |
|---|---:|---|---|
| `0..3` | 4 B | `Magic` | 固定 ASCII `"SRW1"`（`0x53 0x52 0x57 0x31`） |
| `4` | 1 B | `Type` | `0x01` = 服务端 → Mac 投递帧；`0x02` = Mac → 服务端加密 ACK |
| `5` | 1 B | `Flags / Kind` | `Type=0x01` 时：`0x01` = `image`，`0x02` = `probe`；`Type=0x02` 时必须为 `0x00` |
| `6..7` | 2 B | `ReqIDLen` | 无符号 16 位大端整数，必须位于 `8..64` |
| `8..8+ReqIDLen-1` | `ReqIDLen` | `ReqID` | ASCII 请求跳 ID（仅允许 `[0-9a-fA-F-]`） |
| `8+ReqIDLen..end` | 变长 | `Payload` | `Type=0x01`：`32..maxBytes` 字节 `SR1` 密文；`Type=0x02`：`0..4096` 字节 `SR1` 加密 ACK |

### 心跳、断线重连、网络切换与资源限制

- **双向 RFC 6455 心跳**：
  - 服务端每 `25s` 发送 Ping，等待 Pong 上限 `10s`；超时即主动断开死连接并标记房间离线（使 Android 立即收到 `503` 快速切换备用路径）。
  - Mac 客户端每 `30s` 发送 Ping，等待 Pong 上限 `10s`；超时即关闭僵死连接并进入退避重连。
- **退避、抖动与网络切换**：
  - 重连采用指数退避（`0.5s → 1s → 2s → 4s → 8s → 15s`）加 `±25%` 随机抖动；连接稳定持续 `5s` 以上重置退避。
  - `NWPathMonitor` 检测到网络可达性或活动接口指纹变化（250 ms 去抖）时，立刻唤醒处于退避休眠中的工作协程，并对已有 WSS 连接发出 3 秒快速 Ping 探测，若探测失败立即重连；系统唤醒（`didWakeNotification`）触发完整重启。
  - 若 WSS 在图片解码期间瞬断，Mac 解码并写入剪贴板后若 WSS 发送 ACK 失败，自动通过同 HTTPS/TLS/auth 配置补发一次 `POST /v1/ack`，减少已送达截图的无效重试。
- **服务端与客户端资源边界**：
  - 服务端鉴权（常数时间比较）严格先于房间创建与 WebSocket 升级；默认拒绝跨源浏览器 `Origin` 请求（防 CSWSH）；禁用 `X-Forwarded-For`/`X-Real-IP` 限流绕过。
  - 服务端并发上限：`maxWSConns = 128`、`maxWSPerIP = 8`、`maxWSReadBytes = 16 KiB`、`wsWriteTimeout = 30s`、`maxRoomInFlight = 16`、`maxRooms = 64`、`maxGlobalBytes = 96 MiB`；房间接管遵循同 room 最新连接生效，并向旧连接发送 `GoingAway`。
  - 房间内语义与 0.6.0 完全一致：严格按认证连接的 `room` 隔离 ACK、探测帧（`probe`）优先于图片帧投递、图片槽与在途图片遵循 `latest-wins`（被替代返回 `409`；WSS 写失败返回 `503` 触发发送端切换）。
  - Mac 客户端：`maximumMessageSize = 32 MiB + 64 KiB`、单节点在途处理上限 `maxInFlightFrames = 8`、全局解码并发上限 `4`；停止/删除/暂停节点立即取消任务并关闭连接。
- **健康检查**：`GET /v1/status` 返回 `{"ok":true,"v":1,"ws":true}`（向后兼容旧版 `ok`/`v` 字段）。

## 配对协议（v2）

- Mac 仅生成 **v2 一次性配对码**：`SecRandomCopyBytes` 生成 32 字节（64 hex），有效期 **120 秒**，使用一次立即作废。已移除生成含长期密钥二维码的入口。
- 兑换接口 `POST /pair` 仅在 `LAN` 与 `TS-TLS`（固定证书 HTTPS）上开放，使用 `timingsafe_bcmp` 常数时间比较。
- **失败限流**：60 秒窗口内连续失败 5 次即临时锁定 60 秒（返回 `429 Too Many Requests` + `Retry-After: 60`）并撤销当前配对码。
- **Bonjour 匿名别名**：默认广播 `SnapRelay-<UUID前4位大写>`，不再读取真实电脑名；保留既有 `receiverID`，允许用户在设置中自定义别名。

## 统一去重与已提交高水位状态机

`LAN`、`TS-TLS`、蓝牙和中继（WSS 与长轮询回退）全部复用 Mac 端 `DeliveryCoordinator`：

- **传输 ID vs 逻辑请求 ID**：
  - `id`（HTTP `X-Snap-Id` / `SR1` `"id"`）：单张截图的全局唯一 UUID，跨重试、跨错峰竞速多路径保持不变。
  - `client` + `seq`（HTTP `X-Snap-Client`, `X-Snap-Seq` / `SR1` `"client"`, `"seq"`）：Android 本地持久化于 `identity` SharedPreferences，同一次竞速与重试复用同一 `(client, seq)`。
  - `req`（中继 URL 参数 / `SRW1` `ReqID`）：单次中继投递跳（hop）的唯一 ID，用于中继队列去重与 `ack` 匹配，重试时可重新生成。
  - `ts`（可选 HTTP `X-Snap-Ts` / `SR1` `"ts"`）：发送端墙钟毫秒；接收端对存在 `ts` 的包校验时钟偏差（默认窗口 ±10 分钟，超窗返回 `400`），同时向后兼容不含 `ts` 的旧包。
- **两阶段状态分离**：
  1. **预留（reserve）**：校验字段与时钟偏差；若 `id` 已提交返回幂等 `200 Skipped`；若相同 `id` 正在处理中，挂接合并回调（coalesced）；若 `seq <= committedHighWater[client]`（或 `<= evictedFloorSeq`）返回 `200 Skipped`。此阶段**绝不修改** `committedHighWater` 或 `recentIDs`。
  2. **解码与复核（decode & recheck）**：在有界并发解码队列（上限 4）完成后回到主队列复核；若解码失败（`415`）或剪贴板写入失败（`500`），仅释放预留，**不推进高水位**，保证后续重试和较早有效截图不被误丢弃。
  3. **串行提交与持久化（commit）**：写入剪贴板成功后才更新 `committedHighWater`、`recentIDs` 并原子写入 `~/.snaprelay/delivery_state.json`（`0600`）。
- **状态有界与淘汰保护**：最多跟踪 64 个客户端、512 个最近请求 ID。仅允许淘汰闲置超过 30 天的客户端，淘汰时将其 `highWater` 合入 `evictedFloorSeq`，避免淘汰后直接接受过期包；若无闲置项可淘汰，新客户端返回 `503`。
- **已知边界**：macOS 系统剪贴板写入与本地磁盘持久化无法跨子系统实现原子事务。若剪贴板写入成功但落盘失败，接收端记录告警并保持内存态防重放状态（进程重启前仍可阻止重放），不会虚假回滚剪贴板。

## 兼容迁移说明

- 自 `0.6.0` 起，Mac 端停止监听明文 `18765` 端口。旧版 `0.5.0` Android 若仍配置 `port=18765`，需升级并重新扫码配对（或改至 `18766` 且保有有效 `pin`）。
- `0.7.0` 升级支持滚动部署：可先升级中继或先升级 Mac 端，无需同步升级 Android 端。旧版 `0.6.0` 中继会自动触发 `0.7.0` Mac 回退至 HTTPS 长轮询；升级中继至 `0.7.0` 后，Mac 端在 5 分钟内（或重启后）自动切换至 WSS。
- 升级验证未完成前，不要先卸载旧版本或自动降级回不安全明文传输。
