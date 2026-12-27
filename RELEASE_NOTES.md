# SnapRelay 0.6.0 Release Notes

SnapRelay **0.6.0** 是首个面向公开仓库发布的正式版本，完成了全链路安全加固、协议与去重状态机统一、独立发布签名、Gradle 全量依赖校验与锁定，以及 macOS 经典蓝牙 RFCOMM 跨重启稳定性修复。

## 核心更新

### 1. 安全与传输协议加固
- **全链路固定证书 HTTPS**：`LAN` 与 `TS-TLS` 统一至端口 `18766` 并固定叶证书 SHA-256 指纹，彻底停用旧明文 `18765` 端口；缺指纹拒绝静默降级。
- **禁止 HTTP 重定向与公网明文**：Android Release 关闭 `usesCleartextTraffic` 且无明文例外；公网中继仅允许 HTTPS（HTTP 仅限 `127.0.0.1` / `::1` 回环测试）；两端所有 HTTP/HTTPS 客户端均拒绝 `300..399` 重定向。
- **Mac 严格 ATS + `PinnedHTTPClient`**：移除 `mac/Info.plist` 全局 `NSAllowsArbitraryLoads`，为配置 64 位 SHA-256 指纹的自签公网 IP 中继新增基于 `Network.framework`（`NWConnection` + `NWProtocolTLS`）的固定证书 HTTP/1.1 客户端，解决 macOS ATS 拦截长有效期自签 IP 证书（`-1200 / -9802`）的问题。
- **一次性配对与匿名 Bonjour**：Mac 仅生成 256-bit 随机一次性配对码（120 秒有效，用后即废），连续 5 次错误触发 60 秒锁定（`429`）并撤销当前配对码，移除长期密钥二维码入口；Bonjour 默认广播匿名别名 `SnapRelay-XXXX`，支持自定义。
- **Android Keystore 本地加密**：新增 `CredentialVault`（Android Keystore AES-256-GCM）加密保存长期设备与中继凭证，迁移时先写入并回读解密校验完全一致后再清理旧明文。
- **统一去重与已提交高水位（`DeliveryCoordinator`）**：`LAN`、`TS-TLS`、VPS 中继与蓝牙共享同一去重状态机，分离预留与提交阶段，解码/剪贴板失败不推进高水位，支持并发竞速请求合并、时钟偏差校验与原子持久化（`delivery_state.json`, `0600`）。

### 2. 中继服务端（`relay/`）默认安全与资源限制
- 未配置认证密钥时默认拒绝启动（推荐 `-auth-file`，严格校验权限并拒绝软链接）；保留显式 `-allow-unauthenticated-loopback` 仅限字面回环地址。
- 全链路超时协调、有界并发与 96 MiB 全局缓冲预算，不信任任意转发头的有界限流，修复多 SAN 证书生成与去重。

### 3. 修复 macOS 经典蓝牙 RFCOMM 偶发 `status 916` 故障
- 根因定位：
  1. macOS `bluetoothd` 在已断开的 RFCOMM 连接上按远端设备残留一条 `Incoming Connection`（`linkhandle=0`），若 Mac 应用重启后立即在同一通道号重新注册通知，会命中 `OI_RFCOMM_Accept(0) -> status 916` 并中止通道监听注册，导致后续连接全部触发 `STATUS 121`；
  2. 冷启动时 `IOBluetooth` CoreBluetooth Classic Shim 尚未进入 `poweredOn` 即调用注册偶发 `API MISUSE` 静默丢弃注册消息；
  3. 主线程同步触发蓝牙初始化会在首次 TCC 弹窗期间阻塞 LAN / TS-TLS 监听。
- 修复方案：
  - Mac 端后台探测控制器状态、监听蓝牙开关通知、在 Mac 应用重启或重开监听时按 `CH 23–29` 通道池自动轮换发布（Android 端始终按 `SERVICE_UUID` 通过 SDP 动态发现活动通道），规避旧通道残留；
  - Android 端 `BluetoothTransport` 在发送数据前遇瞬态 L2CAP 拆除竞态时执行一次有界短重试。
- 实机复测：连续 8 轮无间断重启 Mac 应用（`SnapRelay.app` 进程重启，非重启 macOS 系统）+ 物理 Android 平板 300 KB 端到端加密蓝牙实传（完整覆盖 CH 23–29 回绕）**8/8 全部通过**，零 `status 916`、零 `STATUS 121`、零 `API MISUSE`。

### 4. 发布签名与供应链校验
- **Android 专属正式签名**：独立 RSA-4096 PKCS12 正式签名密钥（仓库外注入，缺配置/误指 Debug 密钥/指纹不符直接失败），`versionCode = 6`，`versionName = 0.6.0`。
  - 正式签名证书 SHA-256：`a568109d5e29c2d87bda28e6c91f9a4467509710aff224de7288a1ff49ca7fcc`
- **Mac 专属长期自签安装包（方案 D）**：使用独立 10 年项目代码签名证书 `SnapRelay-Project-Code-Signing`（SHA-1 `D9E3191759B8280F7E36C7B18667638372745DA5`），实测同证书跨版本升级可保留本机蓝牙隐私授权。
  - 注：自签证书不等同于 Apple Developer ID 公证，在新 Mac 上首次打开需核验校验和后在系统设置确认放行，也可执行 `./mac/install.sh` 从源码构建。
- **Gradle 依赖锁与全量校验**：启用 `RepositoriesMode.FAIL_ON_PROJECT_REPOS` 与仓库内容白名单、`LockMode.STRICT`（`android/app/gradle.lockfile`）及 525 个组件 / 872 个产物的 SHA-256 校验元数据（`android/gradle/verification-metadata.xml`，含 Linux / macOS / Windows `aapt2`）。

## 许可协议

SnapRelay 本体采用 **MIT + NO CLAUDE License (`MITNC-1.0`, `LicenseRef-MITNC-1.0`)**，详情见 [LICENSE](LICENSE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 发行产物

- `SnapRelay-0.6.0-android-release.apk` — Android 正式签名安装包（`versionCode 6`）
- `SnapRelay-0.6.0-macos-arm64.dmg` — macOS Apple Silicon 安装包（方案 D 自签）
- `snaprelay-relay-0.6.0-linux-amd64` / `snaprelay-relay-0.6.0-linux-arm64` — Linux 静态编译中继服务
- `SnapRelay-0.6.0-source.tar.gz` — 经白名单审核与脱敏的源码归档
- `source-export-manifest.json` & `SHA256SUMS.txt` — 白名单清单与全产物 SHA-256 校验文件

## 升级与迁移提醒

- 从早期 `0.5.0` Debug 签名 Android 开发版升级至 `0.6.0` 正式签名版属于换签安装，无法直接覆盖，请先备份或准备重新扫码配对后再卸载旧版（见 [docs/ANDROID_SIGNING_MIGRATION.md](docs/ANDROID_SIGNING_MIGRATION.md)）。
- 升级后 Mac 端仅监听 `18766`（`LAN` 与 `TS-TLS`），若旧设备配置仍指向 `18765`，请重新扫码配对或将 Tailscale 端口修改为 `18766`。
