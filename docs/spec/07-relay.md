# 07 Relay

**Status:** implemented for one server process. The relay forwards signaling and encrypted records. It has no key to decrypt them.

## What the relay sees

The relay cannot read the screen, input, clipboard, file names and contents, terminal data, port data or audio. It can see:

* message types, session IDs, record lengths, timing and queue state,
* account, device and controller identities, capabilities, mode and route policy,
* SDP and ICE candidates, which contain network addresses,
* the ICE credentials it issues,
* `screen_keyframe` and `traffic_report`, which are plain messages.

Size and timing allow traffic analysis. Candidates and credentials must not be written to logs or audit records.

The encrypted types it routes are `secure_session`, `secure_control`, `secure_clipboard`, `secure_file`, `secure_terminal`, `secure_ports`, `secure_audio` and the binary screen frames.

## Forwarding limits

| Item | Limit |
| --- | --- |
| Text message | 64 KiB |
| Binary message on a session connection | 16 MiB |
| SDP | 64 KiB |
| ICE candidates | 64 per direction and negotiation |
| Controllers per host | 8 |
| Control queue to a controller | 73 messages and 512 KiB. When it is full the session ends. |
| Control queue to a host | 128 messages. When it is full the host is disconnected. |
| Screen and audio queues | 1 item each. A newer item replaces the older one. |
| File queue to a controller | 16 records. When it is full the session ends, because a missing record would break the sequence. |
| Encrypted metadata | 4 messages at once, then one per second |
| Key frame request, liveness, delivery feedback, `ping`, `traffic_report` | one per second each. Extra messages are ignored. |
| `traffic_report.p2pBytes` | 1 byte..1 GiB per report |

File records from a controller are slowed down by reading its connection more slowly.

## Rates

Each session has separate token buckets for files and for screen data. Control, input and signaling are not delayed. A record is never split: a bucket may go into debt, and the next record waits.

| Bucket | Default | Burst |
| --- | --- | --- |
| Files | 1,048,576 bytes/s | the larger of 1/8 s of data and 64 KiB |
| Screen | 4,000,000 bits/s | the larger of 1/4 s of data and 512 KiB |
| All sessions together | unlimited | as for the screen |

A value of 0 means unlimited. A change also applies to running sessions.

`viewer_ready.relayLimits` tells the controller the limits of the session: `fileBytesPerSecond`, `screenBitsPerSecond`, `quotaExceeded` and `slowDirectSwitch`. Fields that are zero or false are left out.

### Monthly quota

An administrator can set a quota per account. It counts the bytes relayed for the account in a UTC month, with 1 GB = 10^9 bytes. When it is used up, sessions continue at no more than 65,536 bytes/s for files and 500,000 bits/s for the screen. Sessions that belong to no account have no quota.

### Accounting

* Relayed bytes include control and signaling from both ends, screen, files, audio and embedded TURN traffic.
* Direct bytes come from the controller's `traffic_report`. They are the controller's own statement and are used for statistics only.
* `relaySessions` counts sessions that sent screen or file data through the WebSocket relay. Sessions with signaling only and TURN sessions are not counted.
* The server keeps three UTC months and writes them every 30 seconds to `relay-usage.json`, readable by its owner only.

## Turning the relay off

With `disableRelay` the server forwards no encrypted application data and issues no TURN credentials. Clients get STUN servers only. A session that has not reported a WebRTC route when the server checks, every 15 seconds, ends with `p2p_required`. Signaling still passes through the server.

`p2p_only` is different. It is a choice of the controller or the host. The server only leaves out TURN for it. The endpoints must refuse to use the relay themselves.

## Administration

All endpoints require the role owner or admin.

| Method and path | Contract |
| --- | --- |
| `GET /api/v1/admin/relay-limits` | Returns `fileBytesPerSecond`, `screenBitsPerSecond`, `monthlyQuotaGB`, `slowDirectSwitch`, and `totalBitsPerSecond` and `disableRelay` when they are set. |
| `PUT /api/v1/admin/relay-limits` | Same fields, same origin, body at most 4 KiB. It replaces all settings: a field that is left out becomes 0 or false. Errors are `invalid_request` and `invalid_limits`. |
| `GET /api/v1/admin/traffic` | Returns `p2pBytes`, `relayBytes`, `relaySessions`. |

| Field | Allowed values |
| --- | --- |
| `fileBytesPerSecond` | 0, or 1,024 bytes/s..1 GiB/s |
| `screenBitsPerSecond`, `totalBitsPerSecond` | 0, or 64,000..10,000,000,000 bits/s |
| `monthlyQuotaGB` | 0..1,048,576 |

The limits are stored in `relay-limits.json`. The endpoints for the provider pool are in [08](08-relay-network.md).

## Embedded TURN

The same process can offer TURN. It is enabled by `OPENFIELD_TURN_PUBLIC_IP`, a public IPv4 address.

| Item | Value |
| --- | --- |
| Transports from the client | UDP and TCP, port 23479 by default, and optional TLS over TCP |
| Relayed address | UDP over IPv4 only. TCP allocations to peers are not supported. |
| Relay ports | 49160..49259 by default |
| Realm | `openfield` |
| Allocations per account | 16 by default, 1..1,024 |
| Rate per account | 16,000,000 bits/s by default, 64,000..10,000,000,000. The burst is the larger of 1/4 s of data and 16 KiB. |
| Credential lifetime | 10 minutes by default, 2 minutes..24 hours |
| TCP and TLS connections | 512 in total, 10 s to authenticate |
| Requests | 512/s per listener, 64/s per source IP |
| Peer addresses per allocation | 64 |

Packets above the rate are dropped. The screen limit of the session also applies to its whole TURN stream. Sessions of guests share one budget per host.

Each endpoint gets its own username (16 random bytes) and credential (32 random bytes), both in unpadded Base64URL. They exist in memory only. Both endpoints have the same expiry. A renewal or restart extends the current credentials. A TURN Refresh cannot extend them past their expiry. They are revoked when the session ends.

The service does not relay to private, loopback, link-local, shared or reserved addresses, or to ports below 1024. Through its own address, it relays only to the other endpoint's allocation in the same session. Permission requests for forbidden peers succeed, but their traffic is dropped.

Embedded TURN cannot be combined with a TURN shared secret or a provider pool.

### TURN server with a shared secret

Instead, the server can issue credentials for a separate TURN server that shares a secret of 32..256 bytes with it. The username is `<expiry in Unix seconds>:of-<label>`, where the label is 12 bytes of an HMAC-SHA-256 in unpadded Base64URL. The credential is the standard Base64 encoding of HMAC-SHA-1 over the username. The lifetime limits are the same.

## Source

* `internal/relay/hub.go`, `internal/relay/limits.go`, `internal/relay/turn.go`
* `internal/relaylimit/relaylimit.go`, `internal/relaylimit/session.go`
* `internal/turnserver/server.go`, `internal/turnserver/session.go`, `internal/turnserver/transport.go`
* `internal/turnauth/provider.go`
* `cmd/server/relay_limits.go`, `cmd/server/turn.go`, `cmd/server/main.go`
