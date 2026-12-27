# SnapRelay 0.5.0 多路径开发与验收

历史开发阶段记录（0.5.0 基线）。已移除个人网络名、真实局域网地址、中继地理标签和原始截图引用，保留实测数值与算法说明。测试环境为测试局域网无线网络（Mac `192.0.2.10` / Android 示例 `192.0.2.20` + 有线 ADB），未触碰代理配置或生产 VPS 防火墙/隧道配置。

## 核心变更

1. **开源自建中继套件（`relay/`）**
   - 零依赖单文件 Go 服务（`main.go`），支持 `GET /v1/pull` 长轮询、`POST /v1/push` 端到端确认、`POST /v1/ack` 回执、`GET /v1/status` 健康检查。
   - 仅在内存中转发 `SR1` AES-256-GCM 密文帧，不落地图片，不持有配对 Token。
   - 支持同房间图片 latest-wins（`409 Superseded`）、探测帧独立队列优先投递、`X-Relay-Auth` 访问密钥、自签名 TLS 指纹或反向代理 HTTPS。
   - 通用开源部署套件（不含任何个人节点、域名或密钥）：`deploy.sh`、`snaprelay-relay.service`、`Caddyfile.example`、`Dockerfile`、`README.md`。
   - 预编译检查通过：darwin/arm64（8.1 MB）、linux/amd64（5.8 MB）、linux/arm64（5.4 MB）。

2. **统一 `SR1` 端到端加密协议（Swift CryptoKit + Kotlin JCE）**
   - 基于配对 Token 通过 HMAC-SHA256 派生独立 128-bit `room` ID 与 256-bit AES-GCM 密钥，AAD 绑定 `room`。
   - 跨语言测试向量验证 Swift / Python / Kotlin 派生房间号与加解密完全一致，错密钥与篡改帧均被拒绝。

3. **Mac 端 0.5.0**
   - `mac/RelayClient.swift`：多中继配置（`~/.snaprelay/relays.json`，`0600`）、独立 `ephemeral` URLSession、自签名证书 SHA-256 固定、长轮询与加密回执，共享全局 `recent` / `highest[client]` 去重与剪贴板管道。
   - `mac/Bluetooth.swift`：Classic Bluetooth RFCOMM 接收端（UUID `5a11a0e0-5e1f-4b9e-9a5d-534e41505245`，默认关闭开关，需用户手动开启并授予蓝牙权限）。
   - `mac/SnapRelay.swift`：新增认证接口 `GET /relays`；`/pair` 返回中附带已启用中继列表（保持二维码紧凑且兼容 0.4.0）。
   - `mac/Panel.swift`：首页显示已启用中继及蓝牙状态，设置新增「VPS 中继服务器」管理页与「蓝牙接收」开关。

4. **Android 端 0.5.0**
   - `SecureEnvelope.kt`、`BluetoothTransport.kt`、`NetworkEnv.kt`、`PathRouter.kt`：统一调度 `LAN` / `TS` / 多个 `VPS 中继` / `蓝牙 RFCOMM`。
   - **环境隔离与时间衰减成本路由（v2）**：
     - `NetworkEnv` 无定位权限检测真实物理网络（跳过 `TRANSPORT_VPN`、`198.18.0.0/15` fake-ip 与 `100.64.0.0/10` 叠加网段），按 `wifi:<subnet>:u|m:vpn|direct`、`cell:m|u:vpn|direct`、`eth:...`、`offline` 隔离统计，区分不计费 Wi-Fi、热点/计费 Wi-Fi 与蜂窝流量；蓝牙使用全局 `"bt"` 桶。
     - `PathRouter` 将周期性后台探测、手动测速与真实上传纳入统一 `PathObservation` 管道，分离 RTT（半衰期 3 分钟）、`log(bps)`（半衰期 20 分钟）与 Beta 可靠度（半衰期 8 分钟，先验 `3/4`），使用墙钟 epoch 毫秒持久化至 `path_stats`（最多 12 个环境桶）；`0 B` 延迟探测绝不覆盖已测带宽，错峰竞速被取消的备用腿不计入失败。
     - 代价函数 `Cost(p, S) = predictedMs / max(0.20, reliability)^2 + tieBias` 随包体尺寸动态权衡延迟与带宽；`hedgeDelayMs` 改为基于 `predictedMs` 自适应计算。
   - **分层后台探测**：监听空闲期间每 30 秒对所有非蓝牙路径发 `0 B` 延迟保活探测；仅在不计费 Wi-Fi（`isWifi && !isMetered`）下每 2 分钟轮转最多 1 条缺失或超 15 分钟未测带宽的路径发送 `300 KB` 无污染探测。
   - `Devices.kt` / `DeviceScreen.kt` / `SettingsScreen.kt` / `MainActivity.kt`：新增多中继增删改查、「从 Mac 同步」、「测试全部路径」、蓝牙已配对设备选择（按需申请 `BLUETOOTH_CONNECT`）、测速大小选择器更新为 **`300 KB | 500 KB | 1000 KB | 3000 KB`**（默认 `300 KB`，恢复前台仍强制 `0 B` 延迟探测），设备详情展示当前环境与每条路径的可解释预估（如 `预计500KB 380ms · 稳定85% · 刚刚`）。
   - 保持现有包名、签名、Root 增强监听与 0.4.0 配对数据完全兼容。

## 体积

- Release APK（R8 + 资源压缩，沿用原调试签名覆盖升级）：`3,975,606` 字节（约 3.79 MiB）。
- Debug APK：`38,654,535` 字节。

## 实测结果

| 验证项 | 结果 | 详情 |
|---|---|---|
| Go 中继单测（`-race`） | ✅ | 推拉确认、latest-wins 409、超限 413、probe 优先全部通过 |
| Swift / Python `SR1` 与 TLS/Auth | ✅ | `SR1_CRYPTO PASS`、`RELAY_TLS_AND_AUTH PASS` |
| Mac `pairing.py` | ✅ | `LAN PASS`、`TS-TLS PASS` |
| Android 真机仪器测试 | ✅ | `PairingQrTest` + `MultiPathTest` 共 **10/10 通过**（1.265 s），覆盖环境分桶与蓝牙全局桶、fake-ip/TS 过滤、时间衰减与 JSON 序列化、尺寸敏感排序、可靠度惩罚及 `0 B` 不覆盖带宽 |
| Mac Bonjour 跨设备发现 | ✅ | Mac 授权后 `dns-sd` 可见；设备打开 SnapRelay 后自动将旧地址更新为新局域网地址，并升级 `local-` ID 与设备名 |
| 寝室 LAN 直连截屏 | ✅ | 3200×2136 原图 627 KB，Mac 写入剪贴板 217 ms，平板确认 241 ms（21.7 Mbps） |
| 双中继同步 + 全路径测速 | ✅ | 平板经 `GET /relays` 同步 2 个模拟中继；实测 `LAN 33 ms`、`TS 70 ms`、`MockVPS-A (自签 TLS 固定) 53 ms`、`MockVPS-B (HTTP) 13 ms` |
| 中继优先实图端到端加密传输 | ✅ | 599 KB 原图经 `MockVPS-B` + `SR1`，Mac 解密写入剪贴板 136 ms，平板确认 321 ms（15.5 Mbps） |
| 中继故障自动切换 | ✅ | 强停 `MockVPS-B` 后立即截屏，562 KB 原图自动切至 `MockVPS-A`（固定自签 TLS），Mac 写入剪贴板 132 ms，平板确认 228 ms（21.3 Mbps） |
| 中继日志脱敏检查 | ✅ | `MockVPS-A` / `MockVPS-B` 日志均无 Token、认证密钥或图片元数据 |
| 远端真实 VPS 部署与大包测速 | ✅ | 已用通用开源套件部署 3 台 Linux VPS（全部公网可达并完成 `RTT` / `1 MiB` / `5 MiB` 端到端实测）；弱网校园网待复测 |
| 错峰竞速（Staggered Hedging） | ✅ | 真机中继优先实图触发：主路与备用路错峰并行，先到者 `200 Copied` 并取消另一路，已抵 Mac 的在途尾包按同 ID 去重返回 `200 Skipped`（1 ms） |
| 无污染端到端测速（`POST /bench` / `SR1 kind=bench`） | ✅ | 不覆盖剪贴板、不弹窗、无需重部署中继；设备页已升级为 **`300 KB \| 500 KB \| 1000 KB \| 3000 KB`** 分段选择，横屏单行渲染无换行、无截断；恢复前台仍强制 `0 B` 延迟探测 |
| 环境隔离与时间衰减成本路由 | ✅ | 真机实测识别为 `wifi:<subnet>:u:vpn`（未受 Clash `198.18.x.x` 干扰）；`path_stats.xml` 持久化写入，空闲自动执行 `300 KB` 轮转测速（LAN `~23.6 Mbps`），后续 `0 B` 探测只刷新 `rtt` 未覆盖 `bps`；同轮实测节点波动时立即将节点 A（`6236 ms` / 预计 500 KB `11.1s`）排至节点 B（`2323 ms` / `4.7s`）与节点 C（`2213 ms` / `4.6s`）之后 |
| 真实蓝牙 RFCOMM 端到端 | ✅ | 已修复 Mac 默认关闭、未强持有通道、独立通道 **CH 22** 及 Android `createInsecureRfcommSocketToServiceRecord`（帧数据仍由 `SR1` AES-256-GCM 加密）。实测 `延迟` **1,962–2,984 ms**，`300 KB` **4,237 ms · 0.6 Mbps**（纯传输 3,033 ms / ~0.81 Mbps） |
| Mac 固定签名（可选） | ✅ | `mac/build.sh` 支持 `$SNAPRELAY_CODESIGN_ID` 或 `~/.snaprelay/codesign-id`（不入仓库，默认仍为 `-` ad-hoc），避免每次重编触发蓝牙/本地网络权限重置 |

## 实机部署发现并修复的问题

1. `relay/snaprelay-relay.service`：systemd 中 `${SNAPRELAY_EXTRA_ARGS}` 会将多参数合并为单个参数，已改为 `$SNAPRELAY_EXTRA_ARGS`；`relay/deploy.sh` 增加启动后状态检查。
2. `mac/Info.plist`：macOS `.app` 默认 ATS 拦截公网 IP 自签名证书（`-1200` / `-9802`），已添加 `NSAppTransportSecurity` 并继续由 `PinningDelegate` 严格校验 SHA-256 证书指纹。
3. `RelayService.kt`：监听期间每 30 秒执行一次轻量 RTT 保活探测（跳过蓝牙以避免干扰音频，有在途上传时自动跳过），既保持 TCP/TLS 连接热态又持续刷新 `PathRouter` 评分。
4. `RelayTransport.kt`：新增可开关的 **错峰竞速（Staggered Hedging）**，最多并发 2 路；延迟阈值随包体自适应（LAN `220 ms ~ 1.5 s`，公网/中继 `700 ms ~ 3.0 s`），先拿到 `200` / `409` 即刻取消其余在途请求且不误标冷却。

## 真实 1 MiB / 5 MiB 端到端吞吐基准（寝室网络）

以下为开源文档脱敏记录（不包含个人节点 IP、域名或密钥）：

| 路径 | 冷探测 RTT | 热探测 RTT | 1 MiB (`1,010,153 B`) | 5 MiB (`5,072,908 B`) |
|---|---:|---:|---:|---:|
| 局域网 HTTPS（平板 → Mac） | 45 ms | 23–37 ms | 157 ms（61.2 Mbps） | 373–1083 ms（41.1–149.8 Mbps） |
| Tailscale 局域网直连（平板 `curl` → Mac） | 46 ms | 8–27 ms | 172 ms（46.9 Mbps） | 845 ms（48.0 Mbps） |
| 直连中继节点 C（x86_64 VPS，Mac→VPS→Mac） | 540 ms | **178 ms** | **2,078 ms（3.89 Mbps）** | **4,687 ms（8.66 Mbps）** |
| 直连中继节点 A（ARM64 VPS，Mac→VPS→Mac） | 636 ms | 224 ms | 3,460 ms（2.34 Mbps） | 10,357 ms（3.92 Mbps） |
| 直连中继节点 B（ARM64 VPS，Mac→VPS→Mac） | 565 ms | 312 ms | 15,315 ms（0.53 Mbps） | 30,363 ms（1.34 Mbps） |

> 延迟（RTT）相近的三台公网节点在 1 MiB / 5 MiB 真实大包下吞吐最高相差 **6.5×–7.4×**，仅看 ping/RTT 容易误选。已上线 `延迟 / 300 KB / 1 MB / 5 MB` 无污染测速并自动写入 `PathRouter`。

### `300 KB`（`307,200 B`）平板端一键全路径无污染实测

- 局域网 HTTPS：Mac 侧接收 **64 ms**（38.4 Mbps）
- Tailscale 直连：Mac 侧接收 **129 ms**（19.1 Mbps）
- 直连中继节点 A（ARM64 VPS）：端到端 **2,168 ms · 1.1 Mbps**
- 直连中继节点 C（x86_64 VPS）：端到端 **2,372 ms · 1.0 Mbps**
- 直连中继节点 B（ARM64 VPS）：端到端 **2,812 ms · 0.9 Mbps**
- 蓝牙 RFCOMM（`CH 22`，纯离线）：端到端 **4,237 ms · 0.6 Mbps**（纯传输 **3,033 ms / ~0.81 Mbps**）

## 截图说明

历史真机截图已默认从公开导出树排除（避免泄露通知、二维码、设备名或网络信息）。待使用演示配置重拍并人工复查后再考虑公开收录。

## 已知边界与后续

- 若平板一直停留在后台且 Mac 在平板连入 Wi-Fi 之后才唤醒，`LAN` 探测失败或打开「设备」页后会触发 mDNS 重新发现（且监听期间每 30 秒会自动探测并保活）。
- 尚未在真实校园网弱网、蜂窝流量与个人热点切换场景下验证多环境桶自动切换及蓝牙离线兜底；暂保留在 `feature/0.5.0` 分支，待弱网复测后再合并 `main` 并打 `0.5.0` 标签。

## 回滚

- Android：`adb install -r SnapRelay-0.4.0.apk`（同签名覆盖，勿卸载）。注：若回滚，需先核对 0.4.0 会忽略新加的 `relays` / `btAddress` / `pathMode` 字段。
- Mac：从 `feature/0.4.0`（`bfa0e5f`）检出独立副本并执行 `mac/install.sh`。
