# SnapRelay 0.7.1 Release Notes

SnapRelay **0.7.1** 是针对 `0.7.0`（及 `0.6.0` 遗留项）独立安全审查的安全加固补丁版本，全面修复 7 项中等风险（SR-01–SR-05、SR-17、SR-18）以及一批低风险/提示项（SR-07、SR-09–SR-13、SR-15、SR-16 部分、SR-19–SR-29），无破坏性协议变更，支持与 `0.6.0` / `0.7.0` 滚动兼容与原位覆盖升级。

## 安全修复摘要

### 中等风险（全部修复）
- **SR-01 / SR-19 — 反代真实客户端 IP 与限流桶隔离（`relay/`）**：新增显式 `-trusted-proxies`（CLI / `SNAPRELAY_TRUSTED_PROXIES` / `deploy.sh --trusted-proxies`），默认关闭以拒绝伪造转发头；启用后仅当 TCP 对端属于可信代理 CIDR 时，从右向左解析 `X-Forwarded-For` 的首个非可信真实 IP，修复 Caddy 反代下 `clients` 与 `maxWSPerIP` 退化为全局 `127.0.0.1` 的问题。同时将 `/v1/status`、认证失败尝试与已认证请求拆分为三个独立限流桶，并在 `/v1/pull`、`/v1/push`、`/v1/ack` 与 `/v1/ws` 中先鉴权再消耗已认证配额，杜绝匿名 `/v1/status` 洪泛饿死正常业务。
- **SR-02 / SR-18 — 96 MiB 全局缓冲预算引用计数与 WS 零整包复制（`relay/`）**：`pendingFrame` 拆分槽位所有权（`slotReleased`）与活跃写出引用计数（`writers`），在 HTTP `writePulledFrame` 与 WS 流式写出彻底返回前不归还预算，修复 `latest-wins` / `deliverAck` / 超时路径提前释放内存预算的问题。WS 发送路径改用 `conn.Writer` 流式分段写出（`writeWSFrameStream`），消除 32 MiB 载荷的整份复制开销。
- **SR-17 — WSS 升级后消息级限流（`relay/`）**：为每条已建立的 WebSocket 连接增加独立的入站 ACK 令牌桶（默认继承 `ratePerSec` / `rateBurst`），超限以 `1008 Policy Violation` 主动断连，防止单连接循环发送合法 ACK 帧争抢全局 `s.mu`。
- **SR-03 — 配对失败锁定防远程 DoS（`mac/`）**：无活动配对码或已过期时不再累计失败或触发锁定；按来源 IP（上限 256 条）独立计 5 次失败锁定 60 秒且不撤销正在使用的二维码，保留 20 次全局失败兜底；`issue()` 重新生成配对码时清除锁定状态。
- **SR-04 — `PinnedHTTPClient.parseChunked` 整数溢出修复（`mac/`）**：限制 chunk size 十六进制长度不超过 16 位，并将边界判断改为减法形式 `chunkSize <= maxBody - out.count`，彻底消除溢出 trap 崩溃风险。
- **SR-05（macOS 余项）— 未固定证书 `URLSession` 流式有界读取（`mac/`）**：移除 `fetchPull` 中的 `session.data(for:)`（并同步覆盖 `sendHttpAck` 响应读取），改由 `RelaySessionDelegate.boundedData` 流式累计字节并在超过 `Content-Length` 或 `maxBody` 时立即取消任务。

### 低风险与供应链加固
- **SR-07**：`handlePull` 的 `timer.C` 与 `r.Context().Done()` 分支同步检查/排空 `waiter.ch`，且 `handlePush` 在持锁状态下写入缓冲通道，消除竞态丢帧。
- **SR-09**：`CredentialVault` 与 `Devices` 检查 `removeCommit` / `clearLegacyPlaintext` 返回值；清理失败时保持可用并显式提示警告而非静默报成功。
- **SR-10**：`Devices.exchange` 配对时 Tailscale 腿改用 `d.port` 而非误用 `d.lanPort`。
- **SR-11**：CI `secret-and-export-scan` 增加冲突标记全仓扫描与针对提交 diff 的 `git diff --check`。
- **SR-12**：`scripts/verify-gradle-wrapper.sh` 改为严格逐行解析，禁止重复属性并同时精确校验 `distributionSha256Sum` 与 `distributionUrl`。
- **SR-13 / SR-16（部分）/ SR-28**：`scripts/build-release.sh` 默认要求干净工作树（可选 `--allow-dirty`），改用确定性 Python `tarfile` + `gzip(mtime=0)` 生成无 `xattr`/固定属主与时间戳的源码归档，`--verify` 增加文件集合完整性校验，并在构建 Linux 中继前执行 `go mod verify`；`THIRD_PARTY_NOTICES.md` 补全 `github.com/coder/websocket` 的 ISC 许可全文。
- **SR-15**：`docs/SUPPLY_CHAIN.md` 准确标明 `gradle/actions@48b5f213...` 为带 PGP 签名的 annotated tag `v4.4.3`（指向 commit `ed408507...`）。
- **SR-20**：`handlePull` 在 `rm.ws != nil` 时返回 `409 Conflict` 防止抢帧；WS 断开清理时同步关闭可能残留的 `rm.waiter`。
- **SR-21**：`popForWSLocked` 仅按当前活跃 `wsClient` 计数在途帧，使重连后的新 WS writer 不再被旧连接的 stale `inFlight` 卡住 50 秒，同时完整保留旧帧的 HTTP `POST /v1/ack` 补发能力。
- **SR-22**：`relayServer` 引入 `activeWS` 注册表与 `shuttingDown` 标志（锁内保护 `wsWG.Add(1)`），消除 `closeAllWS` 快照与新连接登记的竞态，并确保关闭流程等待全部连接退出。
- **SR-23**：Mac `runWSSession` 改在 `SecureEnvelope.open` AEAD 解密认证成功后再触发 `onHealthy()`，防止恶意中继发送伪造 `SRW1` 帧重置退避实现 `0.5s` 高频重连。
- **SR-24**：Mac WSS 超额（`inFlight >= maxInFlightFrames`）分支对同时发送的 503 busy ack 加并发上限（最多 4 个），超限直接丢弃而不无限创建 `Task`。
- **SR-25**：修复 `SystemWSHandle.ping` 与 `PinnedWSHandle.ping` 的 `onCancel` 未 resume `CheckedContinuation` 导致的任务挂起泄漏。
- **SR-26**：`LanDiscovery` 触发的未信任候选探测（`Devices.found`）改用独立 `PinnedLan` 实例（`sharedPool = false`），避免伪造 mDNS 记录污染/淘汰共享 TLS 连接池。
- **SR-27（Go 1.25 兼容缓解）**：核实 `GHSA-33vc-2298-wqj8`（`github.com/coder/websocket < v1.8.16`），因上游 `v1.8.16`/`v1.8.17` 要求 `go 1.26`，`0.7.1` 为保持 `go 1.25` 工具链兼容暂留 `v1.8.15`，并在 `relay/ws.go` 的 `websocket.Accept` 前增加鉴权、`MaxHeaderBytes: 16 KiB` 与 `validateWSHandshakeHeaders` 严格限制 `Connection`/`Upgrade`/`Sec-WebSocket-Protocol`/`Sec-WebSocket-Extensions` 长度与分隔符计数，阻断该分隔符内存放大向量。

### 明确暂缓 / 不修项及原因
- **SR-06（暂缓）**：`DeliveryCoordinator` 的 64 客户端表保留 30 天闲置淘汰策略；改用激进 LRU 合并高水位反而会让已持 token 的恶意客户端借超大 `seq` 推高 `evictedFloorSeq` 锁死正常设备。
- **SR-08（暂缓）**：`maxRooms = 64` 仅对已持共享密钥的客户端可达，在个人自建中继场景风险极低，暂不引入跨反代复杂配额。
- **SR-14（暂缓）**：Android/macOS 签名私钥按设计严格离线保存于仓库与 CI 之外，GitHub Actions 继续仅产源码与 Linux 中继候选包。
- **SR-16 余项（暂缓）**：`Dockerfile` 基础镜像摘要固定（依赖持续更新机制）与 macOS Apple Developer ID 公证（当前保持已披露的项目自签证书）均暂不变更；边界已记录于 `docs/SUPPLY_CHAIN.md`。
- **SR-29（说明）**：`0.7.0` 摘要中提及的 Tailscale/三节点 VPS 数字属于当时一次性实机测量记录，未作为原始 CSV 收录于公开脱敏仓库；可本地复现的基准数据仅位于 [results/0.7.0/README.md](results/0.7.0/README.md)。

## 许可协议

SnapRelay 本体采用 **MIT + NO CLAUDE License (`MITNC-1.0`, `LicenseRef-MITNC-1.0`)**，详情见 [LICENSE](LICENSE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 发行产物

- `SnapRelay-0.7.1-android-release.apk` — Android 正式签名安装包（`versionCode 8`，同 `0.6.0`/`0.7.0` 发行证书 `a568109d5e29c2d87bda28e6c91f9a4467509710aff224de7288a1ff49ca7fcc`）
- `SnapRelay-0.7.1-macos-arm64.dmg` — macOS Apple Silicon 安装包（同 `0.6.0`/`0.7.0` 方案 D 十年自签证书 `D9E3191759B8280F7E36C7B18667638372745DA5`）
- `snaprelay-relay-0.7.1-linux-amd64` / `snaprelay-relay-0.7.1-linux-arm64` — Linux 静态编译中继服务
- `SnapRelay-0.7.1-source.tar.gz` — 经白名单审核、脱敏且确定性构建的源码归档
- `source-export-manifest.json` & `SHA256SUMS.txt` — 白名单清单与全产物 SHA-256 校验文件

## 升级说明

- **可直接原位覆盖升级**：Android 与 Mac 均沿用 `0.6.0`/`0.7.0` 正式发行签名证书。
- **Caddy / Nginx 反代部署建议**：升级中继后，在反代部署下建议为 `snaprelay-relay` 增加 `-trusted-proxies 127.0.0.1,::1`（或 `deploy.sh --trusted-proxies 127.0.0.1,::1`），使限流与 `maxWSPerIP` 准确识别真实客户端 IP。
