# 部署服务器

[English](DEPLOY.md)

需要一台有公网 IPv4 的 Linux 机器，以及一个能发验证码的邮箱账号（SMTP）。

## 1. 安装

下面两种方式选一种，设置项相同。

### 用 systemd

用 root 下载对应架构的安装包并校验：

```sh
version=0.7.31   # 最新版本见 Releases 页面
arch=amd64   # 或 arm64
curl -fLO https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/download/v$version/OpenFieldRemote-server-$version-linux-$arch.tar.gz
curl -fLO https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/download/v$version/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
tar xzf OpenFieldRemote-server-$version-linux-$arch.tar.gz
cd OpenFieldRemote-server-$version-linux-$arch
```

也可以自己编译：运行 `make dist`，安装包在 `dist/` 里。然后安装：

```sh
useradd --system --home-dir /var/lib/openfieldremote --shell /usr/sbin/nologin openfieldremote
install -d -o openfieldremote -g openfieldremote -m 0700 /var/lib/openfieldremote
install -d /opt/openfieldremote /etc/openfieldremote
install -m 0755 openfieldremote-server /opt/openfieldremote/
install -g openfieldremote -m 0640 env.example /etc/openfieldremote/env
install -m 0644 openfieldremote-server.service /etc/systemd/system/
```

编辑 `/etc/openfieldremote/env`，把示例域名和地址换成自己的，然后启动：

```sh
systemctl daemon-reload
systemctl enable --now openfieldremote-server
journalctl -u openfieldremote-server | grep setupCode
```

### 用 Docker

需要 Linux 上的 Docker Engine 和 Compose 插件。容器直接使用本机网络，所以 Windows 和 macOS 上的 Docker Desktop 不适合用来给别人提供服务。

```sh
mkdir openfieldremote && cd openfieldremote
curl -fLO https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/latest/download/compose.yaml
curl -fL -o server.env https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/latest/download/env.example
```

编辑 `server.env`，把示例域名和地址换成自己的，然后启动：

```sh
docker compose up -d
docker compose logs | grep setupCode
```

如果想自己构建镜像，先在本仓库里运行 `docker build -t ghcr.io/openfieldremote/server:latest .`。

数据保存在卷 `openfieldremote_data` 里，`docker compose down --volumes` 会把它删掉。使用公共机构签发的证书时，去掉 `compose.yaml` 里对应那行前面的 `#`。程序以用户 65532 运行，证书文件要允许它读取。

如果 `grep` 没有输出，说明服务器还在启动，再运行一次即可。

## 2. 放行端口

| 端口 | 协议 | 用途 |
| --- | --- | --- |
| 8787 | TCP | HTTPS、信令和加密中转 |
| 3478 | UDP | STUN，用于直连 |

## 3. 初始化

打开 `https://remote.example.org:8787/admin/setup`，填写日志里的 `setupCode`、服务器名称和地址、发信邮箱，以及自己的邮箱。用收到的验证码确认后，这个邮箱就是服务器所有者。

初始化完成前，每次启动都会换一个初始化码。新服务器默认只允许受邀邮箱登录，可以在管理后台邀请成员或开放注册。

## 4. 连接

从 [openfieldremote.com](https://openfieldremote.com) 安装客户端，在登录页选择自己的服务器，填写 `remote.example.org:8787`。使用自签名证书时，客户端会显示指纹，请和服务器日志里的 `fingerprint_sha256` 核对。

## 设置

| 变量 | 用途 | 默认值 |
| --- | --- | --- |
| `OPENFIELD_ADDR` | HTTPS 监听地址 | `127.0.0.1:8787` |
| `OPENFIELD_DATA_DIR` | 数据目录 | `data` |
| `OPENFIELD_INSTANCE_NAME` | 客户端里显示的名称 | `OpenFieldRemote` |
| `OPENFIELD_OWNER_EMAIL` | 这个邮箱首次登录即成为所有者，不需要初始化码。需要先配好邮件 | 无 |
| `OPENFIELD_SMTP_HOST`、`OPENFIELD_SMTP_PORT` | 邮件服务器。管理后台里的设置优先 | 无 |
| `OPENFIELD_SMTP_TLS` | `tls`、`starttls` 或 `none` | 465 端口为 `tls`，其他为 `starttls` |
| `OPENFIELD_SMTP_USERNAME`、`OPENFIELD_SMTP_PASSWORD_FILE` | 邮箱账号和存放密码的文件 | 无 |
| `OPENFIELD_SMTP_FROM` | 发件人，例如 `Remote <no-reply@example.org>` | 无 |
| `OPENFIELD_TLS_CERT_FILE`、`OPENFIELD_TLS_KEY_FILE` | 证书和私钥 | 无 |
| `OPENFIELD_TLS_SELF_SIGNED` | 设为 `1` 时在数据目录里生成一次证书 | 关闭 |
| `OPENFIELD_TLS_HOSTS` | 该证书包含的域名和地址，用逗号分隔 | 无 |
| `OPENFIELD_STUN_LISTEN`、`OPENFIELD_STUN_PUBLIC` | STUN 监听地址和对外地址 | 无 |

中转限速在管理后台设置。默认每个会话的画面在中转上最多用 4 Mbps。直连不限速。

## TURN（可选）

TURN 让处在严格网络里的设备多一条经过这台服务器的路。填上机器的公网 IPv4 就会启用：

```ini
OPENFIELD_TURN_PUBLIC_IP=203.0.113.7
```

| 端口 | 协议 | 用途 |
| --- | --- | --- |
| 23479 | UDP 和 TCP | 客户端连接 |
| 49160–49259 | UDP | 会话的中继端口 |
| 23480 | TCP | TURN over TLS，配置后才需要 |

| 变量 | 用途 | 默认值 |
| --- | --- | --- |
| `OPENFIELD_TURN_LISTEN` | 监听地址 | `:23479` |
| `OPENFIELD_TURN_RELAY_PORTS` | 中继端口范围，包含两端 | `49160-49259` |
| `OPENFIELD_TURN_TLS_LISTEN`、`OPENFIELD_TURN_TLS_HOST` | TURN over TLS 的监听地址和域名，使用 HTTPS 证书 | 无 |
| `OPENFIELD_TURN_CREDENTIAL_TTL` | 凭据有效期 | `10m` |
| `OPENFIELD_TURN_USER_ALLOCATIONS` | 每个账号同时可用的中继端口数 | `16` |
| `OPENFIELD_TURN_USER_BPS` | 每个账号的比特每秒上限，双向合计 | `16000000` |

公网端口和本机端口号必须一致，HTTP 反向代理不能转发这些端口。TURN 只支持 IPv4。服务器拒绝转发到内网和保留地址。

## 备份和恢复

在管理后台的“维护”里生成加密备份。恢复时，把备份和写有备份密码的文件放到当前目录。

用 systemd：

```sh
systemctl stop openfieldremote-server
install -o openfieldremote -m 0600 openfield.ofb /var/lib/openfieldremote/restore.ofb
runuser -u openfieldremote -- /opt/openfieldremote/openfieldremote-server --restore /var/lib/openfieldremote/restore.ofb /var/lib/openfieldremote/openfield.db < password-file
rm /var/lib/openfieldremote/restore.ofb
systemctl start openfieldremote-server
```

用 Docker：

```sh
docker compose stop
chmod 644 openfield.ofb
docker compose run --rm -T -v "$PWD/openfield.ofb:/restore.ofb:ro" server --restore /restore.ofb /var/lib/openfieldremote/openfield.db < password-file
docker compose start
```

证书文件也要保存。自签名证书变了以后，每个客户端都要重新确认。

## 更新

请先备份，旧版本可能打不开新版本的数据库。正在进行的会话会断开并重连。

用 systemd：按上面的方法下载并解压新版本，然后运行：

```sh
install -m 0755 openfieldremote-server /opt/openfieldremote/
systemctl restart openfieldremote-server
```

用 Docker：

```sh
docker compose pull
docker compose up -d
```

0.7.29 最早的安装包里，程序和服务叫 `openfield-server`。如果装的是那个名字，用下面的命令代替上面的 systemd 更新，只需做一次，设置和数据不受影响：

```sh
systemctl disable --now openfield-server
rm /etc/systemd/system/openfield-server.service /opt/openfieldremote/openfield-server
install -m 0755 openfieldremote-server /opt/openfieldremote/
install -m 0644 openfieldremote-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now openfieldremote-server
```

`openfieldremote-server --version` 会显示版本号。
