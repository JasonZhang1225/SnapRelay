# Android 发布签名与迁移说明

## 原则

1. SnapRelay 正式版使用**项目专属、独立创建**的 Release Keystore，严禁复用 Android Debug 密钥或其他项目的签名密钥。
2. 签名配置**仅从仓库外注入**：优先读取环境变量 `SNAPRELAY_SIGNING_PROPERTIES` 指向的文件，其次 `~/.snaprelay/android-signing.properties`。
3. 正式构建（`assembleRelease` 等）在以下任一情况会**直接失败**：
   - 缺少外部签名配置文件或必需字段（`storeFile`、`storePassword`、`keyAlias`、`keyPassword`、`expectedCertSha256`）
   - `storeFile` 不存在或名为 `debug.keystore`
   - `release` 构建类型为 `debuggable = true`
   - 实际证书 SHA-256 指纹与 `expectedCertSha256` 不一致
4. 普通调试构建（`assembleDebug`、`lintDebug`、`testDebugUnitTest`）与无私钥 CI 不受影响。
5. 正式发行必须递增 `versionCode`（可通过 `-PsnaprelayVersionCode=<N> -PsnaprelayVersionName=<X.Y.Z>` 传入），且后续所有正式版本沿用同一把正式私钥以支持覆盖升级。

使用发行脚本时，需设置环境变量 `SNAPRELAY_VERSION_CODE`，其值必须大于已发行版本。脚本将 `--version` 传入 APK 的 versionName，并从白名单源码构建。

外部签名配置文件格式（严禁提交到仓库，权限设为 `0600`）：

```properties
storeFile=/path/outside/repo/snaprelay-release.p12
storePassword=<strong-password>
keyAlias=snaprelay-release
keyPassword=<strong-password>
expectedCertSha256=<64-hex-sha256-of-release-certificate>
```

## 换签不可覆盖与数据迁移

Android 系统不允许不同签名的 APK 直接覆盖安装（`INSTALL_FAILED_UPDATE_INCOMPATIBLE`）。**在维护者在场并完成备份前，严禁卸载设备上现有 Debug 签名版。**

### 迁移步骤（归 F 阶段现场执行）

1. **创建与加密备份正式密钥**：维护者在场生成独立 `PKCS12` 密钥库，提取公钥证书 SHA-256 指纹，立即制作至少两份离线加密备份（不放入仓库或云端明文目录）。
2. **先在独立测试环境验证**：使用测试设备/独立测试数据验证：
   - 正式签名 APK 安装与启动
   - 递增 `versionCode` 后同签名覆盖升级（配对状态保留）
   - Android Keystore 迁移与密钥失效恢复提示
3. **主力设备决策**：
   - 记录当前配对设备与自建中继配置（重新扫码可快速恢复，不依赖导出明文 `Token`）
   - 确认保留旧安装包（可回滚产物）后再决定是否卸载 Debug 签名版并安装正式签名版
   - 卸载旧版会清空其本地偏好设置，需在新版中重新扫码配对并重新开启监听与权限
4. **回滚步骤**：
   - 若新版验收异常，保留错误现象后卸载异常测试包（或仅在确认需要时），使用本机保留的同签名旧 APK（如历史开发备份）重新安装并重新配对。
