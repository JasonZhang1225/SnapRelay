# SnapRelay 自建中继服务（`snaprelay-relay`）

轻量 Go 服务（仅依赖 Go 标准库与零传递依赖的 `github.com/coder/websocket v1.8.15`，ISC 许可），仅在内存中转发端到端加密（`SR1` / AES-256-GCM）的密文帧，不落地保存图片，不持有设备配对密钥（`Token`），不依赖 Tailscale 隧道。

自 `0.7.0` 起支持 **WebSocket 混合传输**：Mac 端通过 `GET /v1/ws` 维持每节点双向 WSS 长连接（同连接传输密文帧与加密 ACK，含 RFC 6455 Ping/Pong 心跳），Android 端继续按需 HTTPS `POST /v1/push`，同时完整保留 `GET /v1/pull` 与 `POST /v1/ack` 兼容 `0.6.0` Mac 客户端。

> 本目录是**通用部署套件**，不包含任何个人节点、域名、IP 或密钥。可在任意 Linux VPS（x86_64 / ARM64）或 Docker 环境中部署。

## 安全默认与响应语义

- **默认拒绝无认证启动**：必须通过 `-auth-file`（推荐，`0600` 或 `0640`，拒绝软链接）或环境变量 `SNAPRELAY_RELAY_AUTH` 提供至少 16 位密钥。仅显式指定 `-allow-unauthenticated-loopback` 且监听字面回环地址（`127.0.0.1` 或 `::1`）时允许开发回环无认证。
- **校验顺序**：来源限流 → 鉴权（常数时间比较，严格先于房间创建与 WebSocket 升级）→ 参数/长度/在线状态与并发槽位检查 → 受全局缓冲预算约束的流式读取 → 入队前再次确认接收端在线与去重。
- **WebSocket 资源与安全边界**：默认全局并发上限 `-max-ws-conns`（128）、单 IP 上限 8、读帧上限 16 KiB（仅接收加密 ACK）、写超时 30 s、单房间在途上限 16、禁用 `permessage-deflate`、拒绝跨源浏览器 `Origin`（防 CSWSH）、服务端每 25 s Ping / 10 s Pong 超时自动清理死连接；优雅关闭时主动关闭所有活跃 WebSocket。
- **多 SAN 证书**：`-san` 与 `deploy.sh --san` 均支持逗号分隔的多个 IPv4/IPv6/DNS SAN（自动去重并校验）。
- **限流与超时**：默认仅使用 TCP 对端地址做有界限流（不信任任意 `X-Forwarded-For` / `X-Real-IP`）；若部署在可信反代（如 Caddy / Nginx）后，请显式指定 `-trusted-proxies 127.0.0.1,::1`（仅当 TCP 对端属于该 CIDR 列表时，从右向左解析 `X-Forwarded-For` 的首个非可信真实客户端 IP，避免所有客户端共用 `127.0.0.1` 限流桶与 `maxWSPerIP`）。`/v1/status`、认证失败尝试与已认证请求使用相互独立的限流桶；已建立的 WebSocket 连接对入站 ACK 帧执行独立消息级令牌桶限流，超限断连（`1008 Policy Violation`）。请求头 5 s、上传读取 40 s、ack 读取 10 s、最长 pull 25 s、最长 push 50 s、空闲连接 75 s，与 `Caddyfile.example`（65 s）协调一致。
- **帧内存记账与防竞态**：96 MiB 全局缓冲预算采用「槽位所有权 + 活跃写出引用计数」，在 HTTP / WS 写出彻底完成前不释放预算；WS 帧通过流式 Writer 分段写出，避免整份复制 payload；`handlePull` 在 WS 活跃时返回 `409 Conflict` 防止抢帧。
- **接口与状态码语义**：
  - `GET /v1/status`：返回 `{"ok":true,"v":1,"ws":true}`
  - `GET /v1/ws?room=<32-hex>`：Mac 端双向 WSS 升级入口（`SRW1` 二进制帧，仅限 `X-Relay-Auth` / `Authorization: Bearer` 认证头）
  - `GET /v1/pull` / `POST /v1/ack`：兼容 0.6.0 Mac 客户端及回退模式
  - `POST /v1/push`：Android 端按需推送入口
  - `401 Unauthorized`：缺失或错误的认证密钥
  - `403 Forbidden`：跨源浏览器 WebSocket 请求被拒绝
  - `409 Conflict`：重复请求或旧图片被新截图替代（latest-wins）
  - `410 Gone`：HTTP 回执对应请求已过期或不存在
  - `413 Payload Too Large`：图片超过 `-max-bytes`（默认 32 MiB）或探测帧超过 64 KiB
  - `429 Too Many Requests`：来源限流、单 IP WebSocket 并发或活跃上传并发达到上限
  - `503 Service Unavailable`：接收端离线/断连、房间上限、WebSocket 总连接上限或全局缓冲预算（默认 96 MiB）已满
  - `504 Gateway Timeout`：等待接收端回执超时

## 测试与编译

```sh
cd relay
go mod verify
go test -race -count=1 ./...
go vet ./...

# Linux x86_64 静态二进制
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o snaprelay-relay-linux-amd64 .

# Linux ARM64 静态二进制
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o snaprelay-relay-linux-arm64 .
```

## 部署方式

### 方式一：放在 Caddy / Nginx HTTPS 反代后（推荐）

```sh
sudo ./deploy.sh --listen 127.0.0.1:18770 --trusted-proxies 127.0.0.1,::1
# 若已提前编译好二进制：
# sudo ./deploy.sh --binary ./snaprelay-relay-linux-arm64 --listen 127.0.0.1:18770 --trusted-proxies 127.0.0.1,::1
```

参考 `Caddyfile.example` 配置 HTTPS 反代到 `127.0.0.1:18770`（Caddy v2 默认透传 WebSocket 升级；若使用 Nginx，请为 `/v1/ws` 配置 `proxy_http_version 1.1`、`proxy_set_header Upgrade $http_upgrade`、`proxy_set_header Connection "upgrade"` 及 `proxy_read_timeout 65s`）。访问密钥保存在 `/etc/snaprelay-relay/auth.secret`（`0640 root:snaprelay`），通过 `-auth-file` 注入，不出现在命令行参数或安装日志中。

### 方式二：直连自签名 TLS（支持多 SAN）

```sh
sudo ./deploy.sh --listen 0.0.0.0:18770 --self-signed --san 203.0.113.10,relay.example.com
```

脚本会打印公钥证书的 `TLS SHA-256 Pin`（非私钥），客户端填满 64 位十六进制指纹后严格校验叶证书。

### 方式三：Docker

```sh
docker build -t snaprelay-relay .
docker run -d --name snaprelay-relay --restart unless-stopped \
  -p 127.0.0.1:18770:18770 \
  -e SNAPRELAY_RELAY_AUTH="$(openssl rand -hex 24)" \
  snaprelay-relay
```
