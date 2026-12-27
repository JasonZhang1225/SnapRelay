# SnapRelay 0.7.0 Release Notes

SnapRelay **0.7.0** 推出**中继 WebSocket 混合传输**与**Android 全路径共享 TLS 连接池**：Mac ↔ 中继升级为真正的 WSS 双向长连接，Android → Mac（局域网 / Tailscale）与 Android → 中继全部复用 HTTP/1.1 Keep-Alive TLS 持久连接，在保留 `SR1` 端到端加密、证书固定与 `0.6.0` 双向滚动兼容的前提下，显著降低传输延迟与空闲流量。

## 核心更新

### 1. Mac ↔ 中继：WSS 双向长连接混合传输（`relay/` + `mac/`）
- **持久双向 WSS（`GET /v1/ws`）**：每个已启用中继节点由独立 `RelayWorker` 建立并维持一条双向 WebSocket 长连接，使用紧凑的 `SRW1` 二进制帧在同一条连接上收发 `SR1` 密文与加密回执（禁用 `permessage-deflate` 以避免对 AES-GCM 密文浪费 CPU）。
- **固定证书与严格 ATS 保持不变**：配置 64 位 SHA-256 指纹的自签公网 IP 中继继续走 `Network.framework`（`NWProtocolTLS` + `NWProtocolWebSocket`）并校验叶证书有效期与常数时间指纹；标准 CA 证书中继走 `URLSessionWebSocketTask` 并拒绝重定向。
- **双向心跳与网络切换快恢复**：服务端 25s Ping / 10s Pong、Mac 端 30s Ping / 10s Pong；指数退避（0.5s → 15s）加 ±25% 抖动；`NWPathMonitor` 监听接口变化（250 ms 去抖）自动唤醒退避并触发 3 秒快速 Ping 探测；WSS 在写入剪贴板期间瞬断时自动通过同 HTTPS 配置补发 `POST /v1/ack`。
- **修复 `0.6.0` 长轮询 5 秒提前断连**：修复 `relay/main.go` `handlePull` 读超时未对齐 `wait` 参数导致长轮询约每 5 秒提前断开的问题。
- **跨版本双向滚动兼容**：
  - `0.7.0` Mac 连旧版 `0.6.0` 中继遇 `404`/`405`/`501`/`426` 时自动回退 HTTPS 长轮询，并每 5 分钟重新探测升级；
  - 凭据/鉴权错误（`401`/`403`）、证书/TLS 失败及重定向拒绝（`300..399`）**绝不**触发回退或降级至明文；
  - `0.7.0` 中继继续完整兼容 `0.6.0` Mac 长轮询客户端。

### 2. Android 全路径共享 TLS 连接池（`android/`）
- **共享 `PinnedLan` 会话配置（`PinnedLan.configureShared`）**：按 `(host, port, pin)` 复用固定证书的 `SSLSocketFactory` 与 `HostnameVerifier`，让 `RelayService` 每 30 秒一次的后台健康探测、`Devices` 测速与 `RelayTransport` 实际传图共享同一 Android `HttpsURLConnection` 连接池。
- **全路径 HTTP/1.1 Keep-Alive 复用**：覆盖局域网（`LAN`）、Tailscale（`TS-TLS`）与已启用公网中继（均低于 Mac `60s` 与中继 `75s` 的空闲超时），仅在异常或响应体未完整读取时主动断开；启动时默认将 `http.maxConnections` 提升至 `8` 以容纳多中继与错峰竞速并发连接。
- **零协议破坏性变更**：Android 端无需维护额外 WebSocket 客户端，省去 RFC 6455 客户端逐字节掩码开销（实测 300 KB / 1 MiB 载荷下复用 Keep-Alive HTTPS 比直连 WSS 更快），并完整保留现有环境隔离成本路由与错峰竞速。

## 实测性能摘要（脱敏）

### 本地模拟公网（60 ms RTT，Mac ↔ Relay，详见 [results/0.7.0/README.md](results/0.7.0/README.md)）
- 首张传图 P50：`192.2 ms` → **`79.8 ms`**（`-58.5%`）；连续 30 张 P50：`193.8 ms` → **`79.9 ms`**（`-58.8%`）。
- 连续 30 张新建 TLS 连接：`60` → **`0`**；Mac 进程 CPU 耗时 `-64.5%`。
- 65 秒空闲总流量：`53,724 B` → **`300 B`**（`-99.4%`）；空闲新建 TLS 连接：`12` → **`0`**。

### 实机端到端对照（300 KB 合成加密载荷，无剪贴板污染）
- **Tailscale 点对点直连**（冷连接 vs 共享连接池复用，10 组交替）：中位数 `160.3 ms` → **`29.6 ms`**（`-81.6%`），空闲 30 秒后零握手命中（`37.1 ms`）。
- **公网三节点 VPS 中继**（18 组交替）：
  - `0.6.0` 长轮询基线中位数 `3.23 s` → `0.7.0` Mac WSS（Android 冷连接）`2.39 s`（`-26%`）→ `0.7.0` 双端复用连接池 **`1.38 s`**（较冷连接再降 **`-44.5%`**，17/18 组更快；3 节点 30 秒空闲后均零握手命中）。

## 许可协议

SnapRelay 本体采用 **MIT + NO CLAUDE License (`MITNC-1.0`, `LicenseRef-MITNC-1.0`)**，详情见 [LICENSE](LICENSE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 发行产物

- `SnapRelay-0.7.0-android-release.apk` — Android 正式签名安装包（`versionCode 7`，同 `0.6.0` 发行证书 `a568109d5e29c2d87bda28e6c91f9a4467509710aff224de7288a1ff49ca7fcc`）
- `SnapRelay-0.7.0-macos-arm64.dmg` — macOS Apple Silicon 安装包（同 `0.6.0` 方案 D 十年自签证书 `D9E3191759B8280F7E36C7B18667638372745DA5`）
- `snaprelay-relay-0.7.0-linux-amd64` / `snaprelay-relay-0.7.0-linux-arm64` — Linux 静态编译中继服务
- `SnapRelay-0.7.0-source.tar.gz` — 经白名单审核与脱敏的源码归档
- `source-export-manifest.json` & `SHA256SUMS.txt` — 白名单清单与全产物 SHA-256 校验文件

## 从 0.6.0 升级说明

- **可直接原位覆盖升级**：Android 与 Mac 均沿用 `0.6.0` 正式发行签名证书，直接安装即可保留现有配对凭据、统计与 Mac 蓝牙隐私授权，无需卸载重配。
- **支持滚动升级**：可按任意顺序升级中继、Mac 与 Android；旧版 `0.6.0` 中继会自动兼容回退长轮询，升级至 `0.7.0` 中继后自动切回 WSS。
