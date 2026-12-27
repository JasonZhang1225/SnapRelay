# SnapRelay

将 Android 设备的最新截图安全、低延迟地同步到 Mac 剪贴板。支持局域网 HTTPS（`LAN`）、Tailscale HTTPS（`TS-TLS`）、自建端到端加密中继（`SR1` AES-256-GCM）以及可选的经典蓝牙 RFCOMM 离线兜底。

> **许可声明**：SnapRelay 采用 **MIT + NO CLAUDE License (`MITNC-1.0`, `LicenseRef-MITNC-1.0`)**（见 [LICENSE](LICENSE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。该许可为**源码可用（source-available）**许可，允许除 Anthropic 及其关联方 / Claude 相关系统以外的主体依法使用、修改、分发和商用（**非**“禁止商业用途 / No Commercial”），但**不是标准 MIT 许可，也不是 OSI 认证的开源许可**。第三方依赖保留各自原始许可。

## 界面预览（脱敏演示数据）

### Mac 菜单栏接收端（浅色 / 深色）

![Mac 菜单栏面板（脱敏演示）](docs/screenshots/mac-panel.png)

### Android 客户端（首页与多路径设备页）

![Android 首页（脱敏演示）](docs/screenshots/android-home.png)

![Android 多路径设备管理与测速页（脱敏演示）](docs/screenshots/android-devices.png)

## 核心特性与安全架构

- **全链路加密与证书固定**：Mac 与 Android 在 `LAN` 和 `TS-TLS` 统一使用固定叶证书 SHA-256 指纹的 HTTPS（端口 `18766`），已彻底停用旧明文端口 `18765`，缺指纹拒绝静默降级。公网中继仅允许 HTTPS（HTTP 仅限 `127.0.0.1` / `::1` 回环测试），两端所有客户端均禁止 HTTP 重定向。
- **中继 WebSocket 混合传输与连接池复用（0.7.0 / 0.7.1 加固）**：Mac → VPS 主动维持每节点双向 WSS 长连接（`/v1/ws`，`SRW1` 二进制帧，同连接收发 `SR1` 密文与加密 ACK，含双向 RFC 6455 心跳、指数退避抖动与 `NWPathMonitor` 网络切换快探测）；Android 端在 LAN / Tailscale 直连与公网中继上通过共享 `PinnedLan` 会话配置与 HTTP/1.1 Keep-Alive 在 30 秒后台探测与实际传图间复用同一条 TLS 持久连接。旧版 `0.6.0` 中继不支持 WSS 时自动回退 HTTPS 长轮询（`404`/`405`/`501`/`426`），凭据/证书/重定向错误绝不回退或降级至明文。
- **Mac 严格 ATS + 自签中继直连固定**：`mac/Info.plist` 不包含 `NSAllowsArbitraryLoads`；配置 64 位 SHA-256 指纹的自签公网 IP 中继通过 `Network.framework`（`NWProtocolTLS` + `NWProtocolWebSocket` / `PinnedHTTPClient`）执行 TLS 1.2/1.3 证书有效期与常数时间指纹校验；标准 CA 证书中继走 `URLSession` / `URLSessionWebSocketTask`（流式有界读取，禁止重定向）。
- **一次性配对与匿名发现**：Mac 仅生成有效期 2 分钟、使用一次即作废的 v2 配对码（已移除长期密钥二维码入口）；无有效配对码时不计入失败锁定，有活动配对码时单来源连续 5 次失败锁定该来源 60 秒（`429`），全局 20 次失败兜底撤销当前配对码，重新签发配对码重置锁定。Bonjour 默认广播匿名别名 `SnapRelay-<UUID前缀>`，不公开真实电脑名，支持在设置中自定义。
- **统一去重与状态机**：`LAN`、`TS-TLS`、中继与蓝牙共用 Mac 端 `DeliveryCoordinator`（分离预留与已提交高水位，写入剪贴板成功后才提交并原子持久化 `~/.snaprelay/delivery_state.json`，解码或写入失败不阻断重试与较早有效截图）。
- **本地加密存储**：Android 长期凭据采用 Android Keystore（AES-256-GCM，`CredentialVault`）本地加密存储，升级迁移先回读解密校验一致再清理旧明文；Mac TLS 私钥与 App 代码签名身份严格分离。
- **经典蓝牙 RFCOMM 离线兜底**：载荷同样使用 `SR1` AES-256-GCM 端到端加密与认证；Mac 应用在重启进程或重启监听时轮换 RFCOMM 通道（CH 23–29），并由 Android 通过 SDP `SERVICE_UUID` 动态发现，彻底规避 macOS `bluetoothd` 残留旧连接记录导致的 `RFCOMM_Accept status 916` 故障。
- **默认拒绝无认证中继**：`relay/` 启动时必须配置至少 16 位认证密钥（推荐 `-auth-file`，拒绝软链接与过宽权限），支持多 SAN 自签名证书、有界并发/全局缓冲预算（96 MiB）与不信任任意转发头的限流。
- **完整供应链校验**：Gradle Wrapper 官方 SHA-256 核验、仓库来源隔离（`RepositoriesMode.FAIL_ON_PROJECT_REPOS` + `google()` 组白名单）、严格依赖锁定（`android/app/gradle.lockfile`）及 525 个组件 / 872 个产物的全量 SHA-256 校验元数据（`android/gradle/verification-metadata.xml`）。

详情见 [发布说明 0.7.1](RELEASE_NOTES.md)、[协议说明](docs/PROTOCOL.md)、[隐私说明](PRIVACY.md)、[安全政策](SECURITY.md)、[Android 签名与迁移](docs/ANDROID_SIGNING_MIGRATION.md)、[Mac 密钥迁移设计](docs/MAC_KEY_MIGRATION.md) 与 [供应链说明](docs/SUPPLY_CHAIN.md)。

## 下载与安装（v0.7.1）

在 [GitHub Releases](https://github.com/JasonZhang1225/SnapRelay/releases) 下载对应产物后，建议先对照 `SHA256SUMS.txt` 校验文件完整性：

```sh
shasum -a 256 -c SHA256SUMS.txt
```

### Mac 菜单栏应用（macOS 26+ / Apple Silicon）

- **安装包**：下载 `SnapRelay-0.7.1-macos-arm64.dmg`，将 `SnapRelay.app` 拖入 `~/Applications` 或 `/Applications`。
  > **签名说明**：预编译 macOS 安装包使用项目专属 10 年自签证书签署（`SnapRelay-Project-Code-Signing`，非 Apple Developer ID 公证）。首次在新 Mac 打开时 macOS Gatekeeper 会提示确认，请核验 `SHA256SUMS.txt` 后在「系统设置 → 隐私与安全性」放行，或直接从源码本地构建。
- **源码构建与安装**：
  ```sh
  ./mac/install.sh
  ```
- 面板提供 `LAN · HTTPS`、`Tailscale · HTTPS`、已启用中继与可选蓝牙状态，展示最近 10 条接收元数据、暂停/恢复、重启监听、一次性配对与日志入口。
- 配对数据保存在 `~/.snaprelay`（权限 `0700`/`0600`），运行日志位于 `~/Library/Logs/SnapRelay/receiver.log`（不记录截图内容或明文密钥）。

### Android 客户端（Android 11+）

- **正式 APK**：下载 `SnapRelay-0.7.1-android-release.apk`（`versionCode 8`，`versionName 0.7.1`），正式发行证书 SHA-256 指纹：
  ```text
  a568109d5e29c2d87bda28e6c91f9a4467509710aff224de7288a1ff49ca7fcc
  ```
  > 从 `0.6.0` / `0.7.0` 正式版可直接覆盖升级并保留配对数据；从早期 `0.5.0` Debug 签名开发版升级属于换签安装，需先备份或准备重新扫码配对后再卸载旧版，详见 [Android 签名与迁移](docs/ANDROID_SIGNING_MIGRATION.md)。
- **界面与功能**：采用 Jetpack Compose、Material 3 Expressive 与 Adaptive 布局；支持多路径环境隔离成本路由（`NetworkEnv` + `PathRouter`）、自适应错峰竞速、`300 KB / 500 KB / 1000 KB / 3000 KB` 无污染测速与可选 Root 增强监听（默认关闭）。
- **无私钥本地调试与单测**：
  ```sh
  cd android
  ./gradlew testDebugUnitTest assembleDebug lintDebug
  ```

### 自建中继服务（`relay/`）

详见 [relay/README.md](relay/README.md)。Releases 提供静态编译的 `snaprelay-relay-0.7.1-linux-amd64` 与 `snaprelay-relay-0.7.1-linux-arm64`，仓库包含 Linux systemd 一键部署脚本（`deploy.sh`，多 SAN 支持、`auth.secret` 文件注入、`--trusted-proxies` 支持）、Caddy 自动 HTTPS 反代示例与 Docker 镜像。

```sh
cd relay
go test -race -count=1 ./...
go vet ./...
```

## 网络配置示例（Mihomo / Tailscale）

以下地址均为 RFC 6598 保留示例地址，请替换为实际节点地址：

```yaml
- IP-CIDR,100.64.0.10/32,你的Tailscale节点名,no-resolve
```

## 隔离测试与白名单构建

所有测试均在隔离临时目录运行，不读取真实 `~/.snaprelay`、不覆盖系统剪贴板、不连接真实设备或线上节点：

```sh
# 1. Go 中继模块校验、竞态与静态检查
(cd relay && go mod verify && go test -race -count=1 ./... && go vet ./...)

# 2. Mac 协议、去重、配对限流、固定证书中继、WSS 混合传输与安全拒绝测试
python3 mac/tests/security_suite.py
python3 mac/tests/pairing.py
python3 mac/tests/relay_e2e.py
python3 mac/tests/ws_e2e.py

# 3. 校验 Gradle Wrapper 官方 SHA-256
bash scripts/verify-gradle-wrapper.sh

# 4. 白名单导出、敏感信息扫描与 Markdown 链接检查
python3 scripts/export-public.py --out dist/public-tree --manifest dist/export-manifest.json

# 5. 可选：本地可复现 0.6.0 HTTPS vs 0.7.0 WSS 性能与空闲流量对照实验（约 6 分钟）
python3 tests/bench_ws_hybrid.py --first-trials 10 --cont-count 30 --idle-seconds 65 --recover-trials 5
```

> 说明：根目录 `tests/bench.py`、`tests/desktop.py` 与 `tests/probe/*` 属于开发联调工具，运行前请先阅读脚本注释。

## 历史测量摘要（已脱敏）

已移除原始设备名、网络拓扑、真实 IP、绝对 Unix 时间戳与请求 UUID，保留真实测量值与算法说明：

- [benchmark.csv](benchmark.csv)：热点基准（12 条样本，TLS/TCP/发送/等待/解码/写入耗时与吞吐）。
- [latency.csv](latency.csv)：连续 5 次系统截图端到端延迟相对偏移记录。
- [results/early-run.csv](results/early-run.csv)：早期连续 5 次试验相对偏移记录。
- [results/0.4.0/README.md](results/0.4.0/README.md)、[results/0.5.0/README.md](results/0.5.0/README.md)、[results/0.7.0/README.md](results/0.7.0/README.md)、[results/mac-app.md](results/mac-app.md)：历史阶段验收与 0.7.0 WebSocket 混合传输本地实测摘要。

## 图标资源

共用母版为 `assets/icon/SnapRelay.png`，Android 启动图标由系统蒙版裁切并支持单色主题图标，`mac/SnapRelay.icns` 用于 Mac 客户端。更换母版后在 Mac 执行 `./assets/icon/export.sh` 重新导出。
