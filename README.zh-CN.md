<p align="center"><img src="docs/social.png" alt="OpenFieldRemote · 开野远程" width="100%"></p>

# 开野远程服务器

[官网](https://openfieldremote.com/zh-CN/) · [下载客户端](https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/latest) · [部署服务器](docs/DEPLOY.zh-CN.md) · [协议文档](docs/spec/README.zh-CN.md) · [开发客户端](#开发自己的客户端) · [English](README.md)

[开野远程](https://openfieldremote.com/zh-CN/)是一款远程桌面，这里是它的开源服务器端。把它部署到自己的 Linux 机器上，再在官方客户端的登录页填上服务器地址，就能使用。

- **一个程序，不需要其他服务**：账号、设备列表、信令、STUN、加密中转、TURN 和管理后台都在里面，数据保存在 SQLite 里。
- **优先直连**：两台设备能直连就直连，连不通或太慢时才走中转。
- **端到端加密**：画面、按键和鼠标操作经过中转时都是密文。
- **浏览器也能控制电脑**：自带网页版。
- **邮箱验证码登录**：不用保存密码。
- **协议公开**：可以照着文档编写自己的客户端。

## 工作方式

两台设备先尝试 P2P 直连。直连不通或太慢时，再走服务器上的中转。画面、按键和鼠标操作在两台设备之间加密，中转只转发密文。

服务器本身仍然需要可信：能控制这台机器的人可以修改程序或数据库，冒充上面的账号。详见 [SECURITY.md](SECURITY.md)。

## 编译

需要 Go 1.21 或更高版本。

```sh
make build        # 本机可用的 bin/openfieldremote-server
make server-linux # Linux amd64 和 arm64 静态程序
make dist         # 生成安装包
make test vet
```

## 在自己电脑上试用

```sh
OPENFIELD_MAIL_LOG=1 make run
```

打开 <http://127.0.0.1:8787/admin/>，用任意邮箱登录。验证码不会发邮件，而是显示在终端里。别人能访问的服务器不要使用 `OPENFIELD_MAIL_LOG`。

## 部署到服务器

从 [Releases](https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases) 下载 Linux 安装包（amd64 或 arm64），或者用 Docker。安装、证书、邮件、端口、TURN、备份和更新见 [docs/DEPLOY.zh-CN.md](docs/DEPLOY.zh-CN.md)。

## 协议

[docs/spec](docs/spec/README.zh-CN.md) 说明控制端、被控端和服务器如何配合：登录、信令、加密、画面和输入、直连与中转。

## 开发自己的客户端

官方客户端不开源，但开发另一个客户端需要的材料都已公开：

- **[界面线稿](https://openfieldremote.com/wireframes/)**：电脑、手机、浏览器和管理后台共 105 个页面，以及页面之间怎样跳转。源文件在 [OpenFieldRemote/wireframes](https://github.com/OpenFieldRemote/wireframes)。
- **[协议文档](docs/spec/README.zh-CN.md)**：附有加密部分的测试数据。
- **这个服务器**：可以在自己的电脑上运行，用来测试；里面还有一个能用的浏览器客户端。
- **[给 AI 编程助手的提示词](docs/client-prompt.zh-CN.md)**：把上面这些串起来，写明先读什么、按什么顺序开发、哪里容易出错、怎样才算完成。

把下面这段话交给 AI 编程助手，平台和语言可以换成自己需要的：

```text
请阅读并按照 https://raw.githubusercontent.com/OpenFieldRemote/OpenFieldRemoteServer/main/docs/client-prompt.zh-CN.md 里的说明，为 Windows 开发一个远程桌面控制端，界面用中文。
```

请给自己的客户端另取名称和标志。

## 仓库内容

| 路径 | 内容 |
| --- | --- |
| `cmd/server` | 服务器程序 |
| `internal/relay` | 信令和加密中转 |
| `internal/turnserver` | 内置 TURN |
| `internal/store` | 账号、设备和设置（SQLite） |
| `internal/protocol` | 与客户端之间的消息 |
| `internal/webui` | 网页版（浏览器远程桌面）、管理后台和协助邀请页 |
| `sdk/provider` | 可选外部服务的接口 |

macOS、Windows、Linux、Android 和 iOS 客户端不开源，代码不在本仓库里，安装包在 [Releases](https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/latest) 下载。网页版可以控制电脑，但被控的电脑仍要安装客户端。

## 许愿和反馈

想要什么功能，可以[许愿](https://github.com/OpenFieldRemote/OpenFieldRemoteServer/issues/new?template=wish.yml)；服务器或客户端哪里不好用，可以[反馈问题](https://github.com/OpenFieldRemote/OpenFieldRemoteServer/issues/new?template=bug.yml)。内容是公开的，请不要写隐私信息。

## 许可证

[MIT](LICENSE)。许可证只包括代码，不包括把“开野远程”、OpenFieldRemote 的名称和标志用于自己的产品或服务。
