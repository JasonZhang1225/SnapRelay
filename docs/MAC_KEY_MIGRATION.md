# Mac TLS 私钥保护与兼容迁移设计

> 本文档为设计方案。**所有涉及 macOS 钥匙串（Keychain）、证书创建/导入、代码签名私钥与 `codesign` 的操作均归入 F 阶段现场执行，不在无人值守阶段操作。**

## 原则：TLS 私钥与 App 代码签名分离

SnapRelay Mac 端存在两类完全不同的密码学身份，必须严格分离管理：

| 身份类别 | 用途 | 生命周期与影响 |
|---|---|---|
| TLS 服务器叶证书及私钥（当前 `~/.snaprelay/lan.p12`） | `LAN` 与 `TS-TLS`（端口 `18766`）HTTPS 服务端身份固定（`pin`） | 变更会改变 SHA-256 指纹，需 Android 重新配对或更新 `pin` |
| macOS 代码签名身份（`codesign`） | App Bundle 完整性、TCC 隐私授权与防火墙规则延续性 | 不参与网络协议或 `SR1` 加密，单独保管并仅用于构建签名 |

严禁复用同一私钥或证书承担上述两种用途，也不得在未完成验证前直接删除或作废现有 `~/.snaprelay/lan.p12`。

## 当前改动（不破坏旧 `lan.p12`）

- `lan.sh`：仅在 `~/.snaprelay/lan.p12` 不存在（新安装）时，生成随机 32 字节十六进制口令写入 `~/.snaprelay/lan.pass`（`0600`），不再为新归档硬编码口令 `"SnapRelay"`。
- `mac/SnapRelay.swift`（`loadP12Passphrase()`）：优先读取 `~/.snaprelay/lan.pass`；若该文件不存在（已有旧安装），兼容回退至历史默认口令读取原 `lan.p12`。

## 后续兼容迁移方案（F 阶段维护者在场执行）

1. **阶段 1（无中断口令升级）**：在备份原 `lan.p12` 与 `lan.der`（保留指纹不变！）的前提下，由维护者决定是否用同一私钥/证书重新以随机口令导出至 `lan.p12` + `lan.pass`（`0600`），并校验导出的叶证书 SHA-256 指纹与旧 `lan.der` 完全一致。
2. **阶段 2（可选钥匙串托管评估）**：在测试 Bundle 上评估将 TLS 私钥导入独立钥匙串项，并重点验证：
   - 与代码签名方案 D 配合后跨版本升级是否弹出钥匙串 ACL 提示
   - 失败时能否无缝回退至受限 `lan.p12` + `lan.pass`（`0600`）
3. **阶段 3（回滚条件）**：始终保留一份加密备份的旧 `lan.p12`；任何验证失败立即恢复旧文件，不更改现有已配对 Android 设备的 `pin`。

## ATS 严格模式与自签中继兼容

`mac/Info.plist` 已移除全局 `NSAllowsArbitraryLoads: true` 明文例外，保持 macOS 严格 ATS 策略。针对公网 IP 自签名证书的 HTTPS 中继（配置 64 位 SHA-256 `pin`），`mac/RelayClient.swift` 通过 `Network.framework`（`PinnedHTTPClient` + `NWProtocolTLS.Options`）直接执行 TLS 1.2/1.3 握手、叶证书有效期检查与常数时间 SHA-256 指纹固定，避免 CFNetwork ATS 因自签长有效期拦截连接；无 `pin` 的标准 CA 证书 HTTPS 中继继续使用 `URLSession` + `RelaySessionDelegate`（强制拒绝重定向）。
