# Install the server

[简体中文](DEPLOY.zh-CN.md)

You need a Linux machine with a public IPv4 address and a mail account that can send sign-in codes (SMTP).

## 1. Install

Choose one of the two ways. Both use the same settings.

### With systemd

As root, download the release for your machine and check it:

```sh
version=0.7.29   # the newest one is on the releases page
arch=amd64   # or arm64
curl -fLO https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/download/v$version/OpenFieldRemote-server-$version-linux-$arch.tar.gz
curl -fLO https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/download/v$version/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
tar xzf OpenFieldRemote-server-$version-linux-$arch.tar.gz
cd OpenFieldRemote-server-$version-linux-$arch
```

To build it yourself instead, run `make dist` and take the archive from `dist/`. Then install it:

<!-- test: install -->
```sh
useradd --system --home-dir /var/lib/openfieldremote --shell /usr/sbin/nologin openfieldremote
install -d -o openfieldremote -g openfieldremote -m 0700 /var/lib/openfieldremote
install -d /opt/openfieldremote /etc/openfieldremote
install -m 0755 openfieldremote-server /opt/openfieldremote/
install -g openfieldremote -m 0640 env.example /etc/openfieldremote/env
install -m 0644 openfieldremote-server.service /etc/systemd/system/
```

Edit `/etc/openfieldremote/env`, replace the example name and address, and start the server:

<!-- test: systemd-start -->
```sh
systemctl daemon-reload
systemctl enable --now openfieldremote-server
journalctl -u openfieldremote-server | grep setupCode
```

### With Docker

You need Docker Engine with the Compose plugin on Linux. The container uses the machine's network directly, so Docker Desktop on Windows or macOS is not suitable for a server that others reach.

```sh
mkdir openfieldremote && cd openfieldremote
curl -fLO https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/latest/download/compose.yaml
curl -fL -o server.env https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/latest/download/env.example
```

Edit `server.env`, replace the example name and address, and start the server:

<!-- test: docker-start -->
```sh
docker compose up -d
docker compose logs | grep setupCode
```

To build the image yourself instead of downloading it, run `docker build -t ghcr.io/openfieldremote/server:latest .` in this repository first.

The data is in the volume `openfieldremote_data`. `docker compose down --volumes` deletes it. If you use a certificate from a public authority, remove the `#` in front of its line in `compose.yaml`. The program runs as user 65532, which must be able to read the certificate files.

If `grep` prints nothing, the server is still starting. Run the command again.

## 2. Open the ports

| Port | Protocol | Purpose |
| --- | --- | --- |
| 8787 | TCP | HTTPS, signaling and encrypted relay |
| 3478 | UDP | STUN, for direct connections |

## 3. Set it up

Open `https://remote.example.org:8787/admin/setup` and enter the `setupCode` from the log, the server's name and address, the mail account and your email address. You confirm it with a mailed code and become the owner.

The code changes at every start until setup is finished. New servers accept invited email addresses only. You can invite people, or open sign-up, in the admin website.

## 4. Connect

Install the app from [openfieldremote.com](https://openfieldremote.com), choose your own server on the sign-in page and enter `remote.example.org:8787`. With a self-signed certificate the app shows a fingerprint. Compare it with `fingerprint_sha256` in the server log.

## Settings

| Variable | Purpose | Default |
| --- | --- | --- |
| `OPENFIELD_ADDR` | HTTPS address to listen on | `127.0.0.1:8787` |
| `OPENFIELD_DATA_DIR` | Data directory | `data` |
| `OPENFIELD_INSTANCE_NAME` | Name shown in the apps | `OpenFieldRemote` |
| `OPENFIELD_OWNER_EMAIL` | This address becomes the owner when it first signs in, without a setup code. Needs working mail settings | none |
| `OPENFIELD_SMTP_HOST`, `OPENFIELD_SMTP_PORT` | Mail server. Settings in the admin website take precedence | none |
| `OPENFIELD_SMTP_TLS` | `tls`, `starttls` or `none` | `tls` on port 465, otherwise `starttls` |
| `OPENFIELD_SMTP_USERNAME`, `OPENFIELD_SMTP_PASSWORD_FILE` | Mail account and a file with its password | none |
| `OPENFIELD_SMTP_FROM` | Sender, such as `Remote <no-reply@example.org>` | none |
| `OPENFIELD_TLS_CERT_FILE`, `OPENFIELD_TLS_KEY_FILE` | Certificate and key | none |
| `OPENFIELD_TLS_SELF_SIGNED` | `1` creates a certificate once in the data directory | off |
| `OPENFIELD_TLS_HOSTS` | Names and addresses in that certificate, separated by commas | none |
| `OPENFIELD_STUN_LISTEN`, `OPENFIELD_STUN_PUBLIC` | STUN address to listen on and to announce | none |

Relay speed limits are set in the admin website. By default the picture of one session may use 4 Mbps on the relay. Direct connections are not limited.

## TURN (optional)

TURN gives devices behind strict networks another way through your server. Set the machine's public IPv4 address to turn it on:

```ini
OPENFIELD_TURN_PUBLIC_IP=203.0.113.7
```

| Port | Protocol | Purpose |
| --- | --- | --- |
| 23479 | UDP and TCP | Connections from the apps |
| 49160–49259 | UDP | Relay ports for sessions |
| 23480 | TCP | TURN over TLS, only if you set it up |

| Variable | Purpose | Default |
| --- | --- | --- |
| `OPENFIELD_TURN_LISTEN` | Address to listen on | `:23479` |
| `OPENFIELD_TURN_RELAY_PORTS` | Relay ports, first and last included | `49160-49259` |
| `OPENFIELD_TURN_TLS_LISTEN`, `OPENFIELD_TURN_TLS_HOST` | Address and name for TURN over TLS. Uses the HTTPS certificate | none |
| `OPENFIELD_TURN_CREDENTIAL_TTL` | How long a credential is valid | `10m` |
| `OPENFIELD_TURN_USER_ALLOCATIONS` | Relay ports one account may use at once | `16` |
| `OPENFIELD_TURN_USER_BPS` | Bits per second for one account, both directions together | `16000000` |

The port numbers outside and on the machine must be the same. An HTTP proxy cannot forward these ports. TURN supports IPv4 only. The server refuses to forward to private and reserved addresses.

## Back up and restore

Create an encrypted backup under Maintenance in the admin website. To restore it, put the backup into the current directory together with a file that holds its password.

With systemd:

<!-- test: systemd-restore -->
```sh
systemctl stop openfieldremote-server
install -o openfieldremote -m 0600 openfield.ofb /var/lib/openfieldremote/restore.ofb
runuser -u openfieldremote -- /opt/openfieldremote/openfieldremote-server --restore /var/lib/openfieldremote/restore.ofb /var/lib/openfieldremote/openfield.db < password-file
rm /var/lib/openfieldremote/restore.ofb
systemctl start openfieldremote-server
```

With Docker:

<!-- test: docker-restore -->
```sh
docker compose stop
chmod 644 openfield.ofb
docker compose run --rm -T -v "$PWD/openfield.ofb:/restore.ofb:ro" server --restore /restore.ofb /var/lib/openfieldremote/openfield.db < password-file
docker compose start
```

Keep the certificate files as well. If a self-signed certificate changes, every app has to confirm the new one.

## Update

Back up first: an older version may not open a newer database. Running sessions end and reconnect.

With systemd, download and unpack the new release as above, then:

<!-- test: systemd-update -->
```sh
install -m 0755 openfieldremote-server /opt/openfieldremote/
systemctl restart openfieldremote-server
```

With Docker:

<!-- test: docker-update -->
```sh
docker compose pull
docker compose up -d
```

The first packages of 0.7.29 called the program and its service `openfield-server`. If yours has that name, do this once instead of the systemd update above. Settings and data stay where they are:

```sh
systemctl disable --now openfield-server
rm /etc/systemd/system/openfield-server.service /opt/openfieldremote/openfield-server
install -m 0755 openfieldremote-server /opt/openfieldremote/
install -m 0644 openfieldremote-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now openfieldremote-server
```

`openfieldremote-server --version` prints the version.
