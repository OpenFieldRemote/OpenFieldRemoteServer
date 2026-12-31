# 开野远程互通规范

**版本：** 0.7.26，规范修订版 1。**状态：** 正文描述当前的服务器和客户端，计划中的部分标有 **planned**。

这套规范供编写控制端、被控端或服务器时参考，使其能与现有程序互通。服务器负责账号、授权、信令、STUN、TURN 和中转。画面、输入、剪贴板、文件、终端、端口和声音在控制端与被控端之间端到端加密。

各篇正文目前只有英文。

## 术语

| 术语 | 含义 |
| --- | --- |
| 服务器、中转（Server、Relay） | 一个 `openfieldremote-server` 进程，包含 HTTP、WebSocket、账号、设备、信令和中转，STUN 与 TURN 可选。 |
| 被控端（Host、Agent） | 被控制的电脑，有长期的 Ed25519 设备身份。 |
| 控制端（Controller、Viewer） | 发起会话的设备，有长期的 Ed25519 身份。 |
| 会话（Session） | 一个会话 ID，加上被控端签名的授权、一组能力和有效期。 |
| 访客（Guest） | 凭协助邀请而不是账号进入的控制端。 |
| 设备信任（Device trust） | 通过账号访问，被控端仍执行自己的策略。 |
| 中转连接（Relayed） | 密文经过服务器的 WebSocket 连接或 TURN。 |
| 直连（Direct） | 密文通过 WebRTC 在两台设备之间传输。 |
| 能力（Capability） | `screen`、`control`、`clipboard`、`files`、`terminal`、`ports`、`audio`、`wake`、`power`。 |

能力始终按上面的顺序排列。`control`、`clipboard` 和 `audio` 必须与 `screen` 一起使用，其余能力可以单独使用。访客不能获得 `ports`、`wake` 或 `power`。

## 兼容规则

* JSON 使用 UTF-8。规定严格解析的地方，未知字段和对象之后的多余数据都要拒绝。
* 除非字段另有说明，Base64 指无填充的 Base64URL，时间为 Unix 秒。ID 区分大小写。
* WebSocket 文本消息是 JSON 对象，二进制消息是 `OFC1` 记录，或装有该记录的 `OFS1` 信封。
* 遇到未知能力、错误签名或错误的 SDP 承诺时必须拒绝，不能忽略。
* 每次连接都使用新的挑战、随机数、协商 ID 和会话密钥。
* 签名授权是权限上限，被控端可以在会话中收回部分权限。

## 文档

1. [01 账号与设备](01-accounts-and-devices.md)
2. [02 信令](02-signaling.md)
3. [03 会话安全](03-session-security.md)
4. [04 媒体](04-media.md)
5. [05 输入与数据](05-input-and-data.md)
6. [06 NAT 穿透](06-nat-traversal.md)
7. [07 中转](07-relay.md)
8. [08 中转网络](08-relay-network.md)
9. [09 客户端功能](09-client-features.md)
10. [10 互通要求](10-conformance.md)

## 最小可用实现

**控制端**需要：

* 邮箱验证码登录，并登记 Ed25519 身份，
* `/ws/viewer`：处理挑战，发送 `viewer_hello`，验证 `viewer_ready` 中的授权，
* `secure_hello`、`secure_ready`、`secure_session` 和 `OFC1` 加密，
* 画面帧和 `screen_keyframe`，发送输入时还需要 `secure_control`，
* WebSocket 中转。

**被控端**需要：

* 登记 Ed25519 设备身份，
* `/ws/agent`：处理挑战，发送 `agent_hello`，答复每个 `session_request`，
* 密钥协商的另一侧和 `OFC1` 加密，
* 至少支持 JPEG 画面帧，按请求发送关键帧，并执行输入，
* 可见的会话列表，每个会话都能结束。

WebRTC 可选，但建议实现，需要 ICE 和 [06](06-nat-traversal.md) 中的 SDP 承诺。文件、终端、端口、声音、唤醒和电源都是可选能力。完整清单见 [10](10-conformance.md)。

## 会话过程

下面的例子使用账号访问，之后切换到直连。

```mermaid
sequenceDiagram
    participant V as 控制端
    participant S as 服务器
    participant H as 被控端
    V->>S: POST /api/v1/auth/email-code
    S-->>V: 已发送，600 秒内有效
    V->>S: POST /api/v1/auth/email-login
    S-->>V: 会话 Cookie，可选 resume token
    V->>S: POST /api/v1/viewer-identities（Ed25519 证明）
    S-->>V: 已登记的身份
    H->>S: GET /ws/agent
    S-->>H: agent_challenge
    H->>S: agent_hello（设备证明）
    S-->>H: agent_ready
    V->>S: GET /ws/viewer
    S-->>V: viewer_challenge
    V->>S: viewer_hello（证明、能力）
    S->>H: session_request
    H-->>S: session_grant（已签名）
    S->>H: ice_servers
    S-->>V: viewer_ready（签名授权、ICE 服务器、中转限额）
    V->>H: secure_hello
    H-->>V: secure_ready（签名的密钥证明）
    H-->>V: 经中转的加密画面
    V->>H: secure_session（offer 承诺）
    V->>H: webrtc_offer
    H-->>V: secure_session（answer 承诺）
    H-->>V: webrtc_answer
    V->>H: webrtc_ice_candidate
    H-->>V: webrtc_ice_candidate
    V->>H: secure_session（webrtc_sdp_verified）
    V->>S: transport（webrtc，direct）
    H-->>V: 经 WebRTC 的加密画面
    V->>H: 经 WebRTC 的加密输入
```

* 启用直连之前，控制端与被控端之间的消息都经过服务器。
* 使用协助码时，服务器在 `viewer_hello` 之后发送 `assistance_challenge`，控制端用 `assistance_response` 答复，然后才有 `session_request`。
* 被控端要在 30 秒内答复 `session_request`。如果答复 `session_denied`，控制端收到的是 `error`。
* 候选地址找到一个发送一个，与其他消息的先后不固定。只有会话有自己的 ICE 服务器时才发送 `ice_servers`。

## 源码

* `cmd/server/main.go`、`cmd/server/email_auth.go`、`cmd/server/trust_mutations.go`
* `internal/protocol/ws.go`、`internal/protocol/messagetype.go`
* `internal/relay/hub.go`
* 浏览器控制端：`internal/webui/static/app.js`

各平台 App 不开源。文档中描述 App 行为的地方标有“client code, not published”。
