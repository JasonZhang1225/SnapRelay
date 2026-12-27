# SnapRelay 自建中继服务（`snaprelay-relay`）

零依赖单文件 Go 服务，仅在内存中转发端到端加密（`SR1` / AES-256-GCM）的密文帧，不落地保存图片，不持有设备配对密钥（`Token`），不依赖 Tailscale 隧道。

> 本目录是**通用部署套件**，不包含任何个人节点、域名、IP 或密钥。可在任意 Linux VPS（x86_64 / ARM64）或 Docker 环境中部署。

## 安全默认与响应语义

- **默认拒绝无认证启动**：必须通过 `-auth-file`（推荐，`0600` 或 `0640`，拒绝软链接）或环境变量 `SNAPRELAY_RELAY_AUTH` 提供至少 16 位密钥。仅显式指定 `-allow-unauthenticated-loopback` 且监听字面回环地址（`127.0.0.1` 或 `::1`）时允许开发回环无认证。
- **校验顺序**：鉴权 → 参数/长度/在线状态与并发槽位检查 → 受全局缓冲预算约束的流式读取 → 入队前再次确认接收端在线与去重。
- **多 SAN 证书**：`-san` 与 `deploy.sh --san` 均支持逗号分隔的多个 IPv4/IPv6/DNS SAN（自动去重并校验）。
- **限流与超时**：仅使用 TCP 对端地址做有界限流（不信任任意 `X-Forwarded-For` / `X-Real-IP`）；请求头 5 s、上传读取 40 s、ack 读取 10 s、最长 pull 25 s、最长 push 50 s、空闲连接 75 s，与 `Caddyfile.example`（65 s）协调一致。
- **状态码语义**：
  - `401 Unauthorized`：缺失或错误的认证密钥
  - `409 Conflict`：重复请求或旧图片被新截图替代（latest-wins）
  - `410 Gone`：回执对应请求已过期或不存在
  - `413 Payload Too Large`：图片超过 `-max-bytes`（默认 32 MiB）或探测帧超过 64 KiB
  - `429 Too Many Requests`：来源限流或活跃上传并发达到上限
  - `503 Service Unavailable`：接收端离线、房间上限或全局缓冲预算（默认 96 MiB）已满
  - `504 Gateway Timeout`：等待接收端回执超时

## 测试与编译

```sh
cd relay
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
sudo ./deploy.sh --listen 127.0.0.1:18770
# 若已提前编译好二进制：
# sudo ./deploy.sh --binary ./snaprelay-relay-linux-arm64 --listen 127.0.0.1:18770
```

参考 `Caddyfile.example` 配置 HTTPS 反代到 `127.0.0.1:18770`。访问密钥保存在 `/etc/snaprelay-relay/auth.secret`（`0640 root:snaprelay`），通过 `-auth-file` 注入，不出现在命令行参数或安装日志中。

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
