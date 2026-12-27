# 第三方组件与许可说明（Third-Party Notices）

SnapRelay 本体采用 **MIT + NO CLAUDE License (`MITNC-1.0`, `LicenseRef-MITNC-1.0`)**，属于 **源码可用（source-available）** 许可，**不是标准 MIT 许可，也不是 OSI 认证的开源许可**。

> **许可说明**：`MITNC-1.0` 为上游 `the-shop/mitnc` 已冻结的 "MIT + NO CLAUDE" 版本，允许除 Anthropic 及其关联方 / Claude 相关系统以外的主体依法使用、修改、分发和商用（**并非**“禁止商业用途 / No Commercial”）。

所有第三方依赖及平台 SDK 继续适用其各自原始许可，不受 `MITNC-1.0` 附加条款变更影响。

## 许可模板来源

| 组件 | 来源 | 说明 |
|---|---|---|
| `MITNC-1.0` 许可文本模板 | `the-shop/mitnc`（commit `5230ebd`） | 冻结版 "MIT + NO CLAUDE License (MITNC-1.0)"，本文仓库 `LICENSE` 仅替换版权持有人为 `Jaloen Zhang` |

## Android 依赖（Maven / Gradle）

| 组件 | 坐标 | 许可 |
|---|---|---|
| AndroidX Activity Compose | `androidx.activity:activity-compose:1.13.0` | Apache-2.0 |
| AndroidX Lifecycle Runtime / ViewModel Compose | `androidx.lifecycle:lifecycle-runtime-compose:2.10.0`, `lifecycle-viewmodel-compose:2.10.0` | Apache-2.0 |
| AndroidX Compose Material 3 | `androidx.compose.material3:material3:1.5.0` | Apache-2.0 |
| AndroidX Compose Material 3 Adaptive | `androidx.compose.material3.adaptive:adaptive-layout:1.3.0` | Apache-2.0 |
| AndroidX CameraX | `androidx.camera:camera-{camera2,lifecycle,view}:1.5.3` | Apache-2.0 |
| AndroidX Test Runner / JUnit Ext | `androidx.test:runner:1.7.0`, `androidx.test.ext:junit:1.3.0` | Apache-2.0 |
| ZXing Core | `com.google.zxing:core:3.5.4` | Apache-2.0 |
| Material Symbols 矢量图标 | `android/app/src/main/assets/MaterialSymbols-LICENSE.txt` | Apache-2.0（原许可文件已保留） |

## Go 中继服务端

- `relay/` 使用 **Go 标准库**（`go 1.25`，**BSD-3-Clause**）及 1 个零传递依赖的 WebSocket 库，通过 `relay/go.mod` 与 `relay/go.sum` 严格锁定并可经 `go mod verify` 复核：

| 组件 | 模块与版本 | 许可 | 说明 |
|---|---|---|---|
| Coder WebSocket | `github.com/coder/websocket v1.8.15` | ISC | RFC 6455 服务端 WebSocket 实现，零第三方传递依赖，支持 `context` 取消、Ping/Pong 心跳与 Origin 校验 |

```text
Copyright (c) 2025 Coder

Permission to use, copy, modify, and distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

- 可选反代示例 `relay/Caddyfile.example` 面向 **Caddy**（Apache-2.0），仅作配置参考，不随仓库打包二进制。
- `relay/Dockerfile` 基础镜像引用 `golang:1.25-alpine`（构建阶段）与 `gcr.io/distroless/static-debian12:nonroot`（运行阶段），遵循各自镜像与上游发行版许可。

## macOS 接收端

- `mac/` 仅使用 **Swift 标准库** 及 Apple 系统框架（`AppKit`、`SwiftUI`、`Network`（含 `NWProtocolWebSocket` 与 `NWProtocolTLS`）、`Foundation`（含 `URLSessionWebSocketTask`）、`CryptoKit`、`Security`、`CoreImage`、`ImageIO`、`IOBluetooth`、`SystemConfiguration`、`dnssd`、`zlib`），无第三方 Swift Package 依赖。

## 供应链校验说明

- Gradle Wrapper JAR 与分发包 SHA-256 核验依据见 [供应链与校验说明](docs/SUPPLY_CHAIN.md)。
