<p align="center"><img src="docs/social.png" alt="OpenFieldRemote · 开野远程" width="100%"></p>

# OpenFieldRemote Server

[Website](https://openfieldremote.com) · [Get the apps](https://github.com/OpenFieldRemote/releases/releases/latest) · [Install the server](docs/DEPLOY.md) · [Protocol](docs/spec/README.md) · [简体中文](README.zh-CN.md)

The open-source server for [OpenFieldRemote](https://openfieldremote.com), a remote desktop. Run it on your own Linux machine and use it with the official apps: enter your server's address on the sign-in page.

- **One program, no other service.** Accounts, device list, signaling, STUN, encrypted relay, TURN and an admin website. Data is stored in SQLite.
- **Direct first.** Devices connect to each other whenever they can. The relay is only used when that fails or is too slow.
- **End-to-end encrypted.** Screen, keys and pointer movements pass through the relay as encrypted data.
- **Control from a browser.** The web version is included.
- **Sign in with a code by email.** No passwords to store.
- **A documented protocol.** You can write your own client.

## How it works

Two devices first try to connect directly (P2P). If that fails or is too slow, they use the relay on your server. The screen, keystrokes and pointer movements are encrypted between the two devices, so the relay only passes on encrypted data.

You still have to trust the server: whoever controls the machine can change the program or its database and pose as one of its accounts. See [SECURITY.md](SECURITY.md).

## Build

Go 1.21 or later.

```sh
make build        # bin/openfield-server for this computer
make server-linux # static Linux binaries for amd64 and arm64
make dist         # release archives
make test vet
```

## Try it on your computer

```sh
OPENFIELD_MAIL_LOG=1 make run
```

Open <http://127.0.0.1:8787/admin/> and sign in with any email address. Instead of being mailed, the code is written to the terminal. Never use `OPENFIELD_MAIL_LOG` on a server that others can reach.

## Install on a server

Download a [release](https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases) for Linux (amd64 or arm64) or use Docker. [docs/DEPLOY.md](docs/DEPLOY.md) covers installation, certificates, mail, ports, TURN, backup and updates.

## Protocol

[docs/spec](docs/spec/README.md) describes how controllers, hosts and the server work together: sign-in, signaling, encryption, picture and input, direct connections and relaying. You can write your own client with it.

## What is in this repository

| Path | Content |
| --- | --- |
| `cmd/server` | The server program |
| `internal/relay` | Signaling and the encrypted relay |
| `internal/turnserver` | The built-in TURN server |
| `internal/store` | Accounts, devices and settings in SQLite |
| `internal/protocol` | Messages exchanged with the apps |
| `internal/webui` | Web version (remote desktop in the browser), admin website and invitation page |
| `sdk/provider` | Interface for optional external providers |

The apps for macOS, Windows, Linux, Android and iOS are not open source and are not in this repository. The web version can control a computer, but the computer being controlled needs one of the apps.

## License

[MIT](LICENSE). The license covers the code. It does not give you the right to use the OpenFieldRemote name and logo for your own product or service.
