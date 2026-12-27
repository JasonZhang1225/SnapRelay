# 供应链与校验说明（Supply Chain Verification）

## Gradle 分发包与 Wrapper SHA-256

已通过 `https://services.gradle.org/distributions/` 官方校验接口核对 Gradle `9.5.0`：

| 文件 | 官方 SHA-256 | 校验位置 |
|---|---|---|
| `gradle-9.5.0-bin.zip` | `553c78f50dafcd54d65b9a444649057857469edf836431389695608536d6b746` | `android/gradle/wrapper/gradle-wrapper.properties`（`distributionSha256Sum`） |
| `gradle-9.5.0-wrapper.jar` | `497c8c2a7e5031f6aa847f88104aa80a93532ec32ee17bdb8d1d2f67a194a9c7` | `scripts/verify-gradle-wrapper.sh` |

运行 `bash scripts/verify-gradle-wrapper.sh` 可随时复核本地 `gradle-wrapper.jar` 与 `gradle-wrapper.properties`。

## GitHub Actions 提交 SHA 固定

`.github/workflows/ci.yml` 与 `.github/workflows/release.yml` 均遵循最小权限原则（默认 `contents: read`），外部 PR 不会接触任何发布密钥，且全部第三方 Action 固定至经 GitHub API 解析的提交 SHA：

| Action | 标签 | 固定对象 SHA | 类型 |
|---|---|---|---|
| `actions/checkout` | `v4` | `11d5960a326750d5838078e36cf38b85af677262` | commit |
| `actions/setup-go` | `v5` | `40f1582b2485089dde7abd97c1529aa768e1baff` | commit |
| `actions/setup-java` | `v4` | `cf277c60eb25467037889841efdb72551f06f6c3` | commit |
| `actions/upload-artifact` | `v4` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | commit |
| `gradle/actions` | `v4.4.3` | `48b5f213c81028ace310571dc5ec0fbbca0b2947` | signed annotated tag（指向 commit `ed408507eac070d1f99cc633dbcf757c94c7933a`） |

## 依赖锁定与校验元数据

- `relay/` 使用 Go 标准库（`go 1.25`）与 1 个零传递依赖模块 `github.com/coder/websocket v1.8.15`（ISC 许可），严格锁定于 `relay/go.mod` 与 `relay/go.sum`：
  - `github.com/coder/websocket v1.8.15`: `h1:6B2JPeOGlpff2Uz6vOEH1Vzpi0iUz20A+lPVhPHtNUA=`
  - `github.com/coder/websocket v1.8.15/go.mod`: `h1:NX3SzP+inril6yawo5CQXx8+fk145lPDC6pumgx0mVg=`
  - CI 与本地构建（`scripts/build-release.sh`）均执行 `go mod verify` 复核模块哈希。
  - **说明（Go 1.25 兼容与 `GHSA-33vc-2298-wqj8` 缓解）**：上游 `github.com/coder/websocket v1.8.16`/`v1.8.17` 将最低要求提升至 `go 1.26`。为保持 `go 1.25` 工具链兼容，`0.7.1` 暂留 `v1.8.15`，同时在 `relay/ws.go` 调用 `websocket.Accept` 前强制鉴权、限制 `MaxHeaderBytes` 为 16 KiB，并由 `validateWSHandshakeHeaders` 严格限制 `Connection`/`Upgrade`/`Sec-WebSocket-Protocol`/`Sec-WebSocket-Extensions` 长度与分隔符数量，阻断该公告描述的分隔符内存放大向量。后续迁移 Go 1.26 时再升级至 `v1.8.17+`。
- `relay/Dockerfile` 目前引用可变基础镜像标签（`golang:1.25-alpine`、`gcr.io/distroless/static-debian12:nonroot`），适合自建示例；高保障部署建议在本地构建后固定多架构 `@sha256:` 镜像摘要。
- `mac/` 仅使用 Swift 标准库与 Apple 系统框架（包含系统原生 `URLSessionWebSocketTask` 与 `Network.framework` `NWProtocolWebSocket`），无第三方 Swift Package。
- `android/` 依赖清单见 `THIRD_PARTY_NOTICES.md`，并已启用完整供应链防篡改保护：
  - **仓库来源隔离**：`android/settings.gradle` 启用 `RepositoriesMode.FAIL_ON_PROJECT_REPOS`，并通过 `content { includeGroupByRegex ... }` 将 `androidx.*`、`com.android.*`、`com.google.android.*` 与 `com.google.testing.platform` 严格限定至 Google Maven（`dl.google.com`），其余组件来自 Maven Central（`repo1.maven.org`）或 Gradle Plugin Portal。
  - **严格依赖锁定**：`android/app/build.gradle` 启用 `dependencyLocking { lockAllConfigurations(); lockMode = LockMode.STRICT }`，全部配置版本锁定于 `android/app/gradle.lockfile`。
  - **全量 SHA-256 校验元数据**：`android/gradle/verification-metadata.xml` 记录全部 525 个组件 / 872 个产物（含 macOS / Linux / Windows 平台 `aapt2`）的 SHA-256 校验和；全部直接依赖及 AGP / Kotlin Compose 插件均已独立对照 Google Maven / Maven Central 官方 `.sha256` 或原文核验一致。
  - 更新依赖后须重新生成并人工复核：
    - `cd android && ./gradlew --no-daemon --write-locks --write-verification-metadata sha256 dependencies testDebugUnitTest assembleDebug lintDebug assembleDebugAndroidTest assembleRelease`

## 产物校验和边界

`scripts/build-release.sh` 生成 `SHA256SUMS.txt`，仅用于校验文件在传输或存储过程中未被篡改；**校验和本身不能替代发行者身份认证**。正式公开发布需配合可信渠道（受保护仓库 Release、签名标签或独立签名/证明）一起发布。
