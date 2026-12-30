# `cm-server` 独立服务端部署指南（CM-Tunnel v1）

`cm-server` 是 Claude Monitor 0.7.0 自研纯 Rust 安全代理内核（`cm-core`）的配套轻量服务端：

- **传输层**：强制 TLS 1.3 + HTTP/2 多路复用，支持 **SPKI 指纹固定** 与 **mTLS 客户端证书** / **抗重放 PSK-HMAC** 双向认证。
- **抗主动探测**：`client_auth_mandatory = false` 且握手后在应用层校验客户端证书 SPKI 指纹，任何无证书、携带伪造客户端证书或签名错误的探测请求都会正常完成 TLS 握手（零 TLS Alert 特征）并收到真实静态 HTML 或自定义静态网站目录（`--decoy-dir`，防目录穿越/符号链接、单文件上限 2 MiB，HTTP/1.1 与 HTTP/2 均生效）。
- **远端 DNS + Post-DNS 防 SSRF**：客户端只发域名，DNS 解析全部在 VPS 端完成，同时提供已鉴权的 `POST /<secret_prefix>/dns` 远端 DNS 核验端点供 Mac 端五项必检调用；解析后强制阻断 `127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.169.254`（云元数据）、`fd00:ec2::254` 等内网/保留地址，且绝不在响应中泄露命中的内网 IP。
- **双端秒断**：当 Mac 端 Claude Monitor 触发手动断网或健康检查失败时，`/ctrl` 控制流立即发送 `0x05 RevokeSession`，VPS 端瞬间关闭所有活跃上游 TCP 连接。
- **生产运维 CLI & 一键部署**：内置 `init` / `serve` / `add-client` / `list-clients` / `revoke-client` / `doctor`，并提供 `deploy/cm-server/install-vps.sh` 与多阶段 `deploy/cm-server/Dockerfile`。
- **零 GPL 依赖**：100% MIT / Apache-2.0 / ISC 许可 Rust crate，单个静态二进制，无需 Go/Python 运行时。

---

## 一、一键部署或容器构建

### 方式 A：Linux VPS 一键安装脚本

脚本会自动定位 `cargo`（优先使用 `$SUDO_USER` 的 `~/.cargo/bin` 以非 root 编译），并在 `/etc/cm-server/server-config.json` 已存在时拒绝覆盖（如需重建凭据需显式传入 `--force-reinit`）：

```bash
sudo bash deploy/cm-server/install-vps.sh \
  --domain tunnel.yourdomain.com \
  --server-addr <YOUR_VPS_PUBLIC_IP_OR_HOST> \
  --node-id tokyo-01 \
  --egress-ip <YOUR_VPS_PUBLIC_IP> \
  --egress-country JP \
  --decoy-dir /var/www/decoy
```

### 方式 B：Docker 多阶段构建（非 root 容器 + 非特权端口 8443）

容器以非 root 用户 `cmserver` 运行，监听容器内非特权端口 `8443`，通过 `-p 443:8443` 对外暴露 443 端口；客户端配置中 `--port 443` 对应宿主机外部端口。

> [!CAUTION]
> 运行时容器**仅只读挂载 `server-config.json` 单文件**（`:ro`），**切勿**将包含 `client-profile.json` / `client-uri.txt` 的整个目录挂载进运行中的容器！

```bash
# 1. 构建镜像（仓库根目录 .dockerignore 会自动排除 target/、build/、.git/、*.app/）
docker build -f deploy/cm-server/Dockerfile -t cm-server:0.7.0 .

# 2. 初始化配置（容器内监听 0.0.0.0:8443，对外客户端连接端口为 443）
sudo mkdir -p -m 0700 /etc/cm-server
docker run --rm -v /etc/cm-server:/etc/cm-server cm-server:0.7.0 \
  init --domain tunnel.yourdomain.com --listen 0.0.0.0:8443 --port 443 --out-dir /etc/cm-server

# 3. 仅只读挂载 server-config.json 启动服务端，宿主机 443 映射到容器 8443
docker run -d --name cm-server --restart unless-stopped \
  -p 443:8443 \
  -v /etc/cm-server/server-config.json:/etc/cm-server/server-config.json:ro \
  cm-server:0.7.0 \
  serve --config /etc/cm-server/server-config.json
```

### 方式 C：在 Linux VPS 上手动编译

```bash
cd server-rs
cargo build --release --locked
sudo install -m 0755 target/release/cm-server /usr/local/bin/cm-server
/usr/local/bin/cm-server --version
```

（若在 macOS 本机测试本地闭环，`build.sh` 已自动产出 `build/cm-server`。）

---

## 二、初始化证书、静态伪装站与多设备管理

在 VPS 上以受限目录执行 `cm-server init`（默认生成 Ed25519 服务端证书 + mTLS 客户端证书 + **192-bit** 随机路径前缀 + `systemd` 单元文件；若目标目录已存在 `server-config.json` 默认拒绝覆盖，需显式追加 `--force`；可选 `--decoy-dir` 指定自定义静态站点目录）：

```bash
sudo mkdir -p -m 0700 /etc/cm-server
sudo /usr/local/bin/cm-server init \
  --domain tunnel.yourdomain.com \
  --listen 0.0.0.0:443 \
  --port 443 \
  --egress-ip <YOUR_VPS_PUBLIC_IP> \
  --egress-country JP \
  --decoy-dir /var/www/decoy \
  --out-dir /etc/cm-server
```

常用生产运维命令：

```bash
# 配置与证书健康自检（校验 TLS 证书/私钥密码学匹配、listen 地址、secret_prefix、客户端凭据、0600 权限、伪装站目录与反 SSRF 生产模式）
sudo /usr/local/bin/cm-server doctor --config /etc/cm-server/server-config.json

# 原子新增设备凭据（支持 --auth mtls 或 --auth psk；同名 profile 已存在时需追加 --force）
sudo /usr/local/bin/cm-server add-client \
  --config /etc/cm-server/server-config.json \
  --domain tunnel.yourdomain.com \
  --name macbook-work \
  --auth mtls \
  --out-dir /etc/cm-server/clients

# 查看已登记设备列表（不输出任何私钥或密钥明文）
sudo /usr/local/bin/cm-server list-clients --config /etc/cm-server/server-config.json

# 按 SPKI SHA-256 或 PSK key_id 吊销指定设备（默认禁止吊销最后一台设备，除非追加 --force）
sudo /usr/local/bin/cm-server revoke-client \
  --config /etc/cm-server/server-config.json \
  --id <spki_sha256_or_key_id>
```

> [!IMPORTANT]
> `add-client` 和 `revoke-client` 修改磁盘配置后会输出 `"restart_required": true`。请务必执行以下命令使新的客户端白名单生效：
> ```bash
> sudo systemctl restart cm-server
> ```

若希望生成可直接粘贴的短链接 `cm://...`（PSK 抗重放模式），追加 `--auth psk`：

```bash
sudo /usr/local/bin/cm-server init \
  --domain tunnel.yourdomain.com \
  --listen 0.0.0.0:443 \
  --auth psk \
  --out-dir /etc/cm-server
```

生成的产物说明：

| 文件 | 用途 | 权限 |
|---|---|---|
| `/etc/cm-server/server-config.json` | 服务端配置（含私钥与客户端 SPKI/PSK 列表） | `0600` |
| `/etc/cm-server/client-profile.json` | 导入到 Mac 端 Claude Monitor「代理 → 导入自研内核节点」 | `0600` |
| `/etc/cm-server/client-uri.txt` | （仅 `--auth psk` 模式）单行 `cm://...` 链接 | `0600` |
| `/etc/cm-server/cm-server.service` | 已加固的 `systemd` 服务单元（`DynamicUser=yes` + `LoadCredential=server-config.json:...` 挂载至 `${CREDENTIALS_DIRECTORY}/server-config.json`，含 `PrivateDevices`/`ProtectKernel*`/`RestrictAddressFamilies`/`LockPersonality`/`MemoryMax=256M`） | `0644` |

---

## 三、启动并验证 systemd 服务

生成的 `cm-server.service` 使用 `DynamicUser=yes` 与 systemd `LoadCredential` 机制：PID 1 以 root 身份读取 `0600` 权限的 `/etc/cm-server/server-config.json` 并只读注入到非特权服务进程的 `${CREDENTIALS_DIRECTORY}/server-config.json`，无需放宽宿主机配置文件权限。

```bash
sudo cp /etc/cm-server/cm-server.service /etc/systemd/system/cm-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now cm-server
sudo systemctl status cm-server --no-pager
```

验证伪装站点是否生效（普通 `curl` 探测应看到静态 HTML 而不是报错或暴露代理特征）：

```bash
curl -k https://127.0.0.1:443/
```

---

## 四、导入到 Mac 端 Claude Monitor

1. 通过安全通道（如 `scp`）将 `/etc/cm-server/client-profile.json`（或 `client-uri.txt`）取回 Mac。
2. 打开 **Claude Monitor → 代理 → 导入自研内核节点 (cm:// / JSON)…**，粘贴或选择文件导入。
3. 将代理模式切换为 **「内置自研 Rust 安全内核 · 应用专用（cm-core）」**，点击节点测速验证 `/ctrl` 心跳与出口 IP，并可在 **「流量监控」** 页开启黑名单 / 严格白名单与零 MITM SNI 防域前置保护。
