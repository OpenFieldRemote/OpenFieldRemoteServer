# 02 Signaling

**Status:** implemented. Signaling uses JSON messages over RFC 6455 WebSockets, plus binary messages for relayed screen data. The server paths are `/ws/agent` for hosts and `/ws/viewer` for controllers. Features that the code still handles but that no current app needs are marked **Retained**.

`S` is the server (Relay), `A` is the Agent (host) and `V` is the Viewer (controller).

## WebSocket framing and envelope

* Client frames are masked. Every message is one frame: fragmented messages, reserved bits and compression are not supported. Control frames have at most 125 bytes.
* A JSON text message has at most 65536 bytes. A larger one is an invalid hello during the handshake. After the handshake the server closes the connection of an Agent, and ignores the message of a Viewer.
* The connection limit for one message is 16 MiB. It matters for binary messages from the Agent. Binary messages from a Viewer are ignored.
* `/ws/viewer` checks the `Origin` header if there is one, `/ws/agent` does not. A native Viewer sends its login as a `Cookie` header. A guest sends no cookie.

Every text message is one JSON object with `type`. The other fields are absent when they are empty, zero or false, so a missing `count` means 0 and a missing `guest` means false. Public keys, signatures, nonces and `ciphertext` are raw Base64URL without padding. Times in these messages are Unix seconds, except the client-chosen `sentAt`.

After the handshake, the server ignores most unknown types and invalid messages without an answer. A client must not wait for an error.

**Relayed screen data.** The Agent sends a binary message `OFS1` + one byte with the length of the session ID + session ID + encrypted record. The Relay removes this header and sends only the encrypted record (`OFC1`, see [03](03-session-security.md)) to the Viewer. It does this only on the relay route.

**Two layers of types.** The Relay sees only the outer types. Many further types exist only inside the encrypted payload of `secure_session`, `secure_file`, `secure_terminal` and similar messages. The tables below keep the two apart. Never send an inner type as an outer message.

## Handshake

### Agent

1. The Agent opens `/ws/agent`. The server sends `agent_challenge`.
2. The Agent sends `agent_hello` within 30 seconds.
3. The server answers `agent_ready`, or `error` and closes.

The Agent must not compare `expiresAt` with its own clock, which may be wrong. The server enforces this deadline. The Agent derives the server's present time from it (`expiresAt` minus 30 seconds) and uses that time for every later deadline that the server sets, such as those of session requests, grants and assistance codes.

```json
{"type":"agent_challenge","challenge":"<32 bytes>","expiresAt":1767225630}
```

```json
{
  "type": "agent_hello",
  "deviceId": "example-host",
  "name": "Example host",
  "token": "<enrollment token, first connection only>",
  "platform": "linux",
  "version": "1.0.0",
  "publicKey": "<Ed25519 public key, 32 bytes>",
  "signature": "<64 bytes>",
  "capabilities": ["screen", "control"],
  "assistanceEnabled": true,
  "trustedAccessEnabled": true,
  "expiresAt": 1767227400,
  "assistanceKey": "<P-256 public key, 65 bytes uncompressed>",
  "assistanceKeySignature": "<64 bytes>",
  "assistanceKeyExpiresAt": 1767227400,
  "controlRequest": true
}
```

```json
{
  "type": "agent_ready",
  "deviceId": "example-host",
  "publicKey": "<as sent>",
  "expiresAt": 1767227400,
  "capabilities": ["screen", "control"],
  "assistanceEnabled": true,
  "trustedAccessEnabled": true,
  "iceServers": [{"urls": ["stun:relay.example.com:3478"]}],
  "sessionListIncluded": true
}
```

Rules for `agent_hello`:

* `deviceId` matches `^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`. `name` has 1 to 80 bytes after trimming. `platform` and `version` have at most 32 bytes each.
* `signature` is Ed25519 over `openfield-agent-proof-v5\n` + challenge, deviceId, publicKey, assistanceKey, assistanceKeyExpiresAt, comma-joined capabilities, assistanceEnabled and trustedAccessEnabled, separated by `\n`. Numbers are decimal, booleans are `true` or `false`, and the capabilities are in canonical order.
* `assistanceKey`, `assistanceKeySignature` and `assistanceKeyExpiresAt` are required even when assistance is off. `assistanceKeySignature` is Ed25519 over `openfield-assistance-key-v1\n` + deviceId, publicKey, assistanceKey and assistanceKeyExpiresAt, separated by `\n`.
* `expiresAt` equals `assistanceKeyExpiresAt`. It lies in the future, at most 30 minutes and 30 seconds ahead.
* Optional: `token`, `previousPublicKey` with `keyRotationSignature` (both or none, see [01](01-accounts-and-devices.md)), `width`, `height`, `relayMonitoringPolicy` (`off`, `low` or `standard`, default `off`), and `controlRequest`, which tells the server that this host can handle a later request for control.

A newer connection with the same device ID replaces the older one. The Viewers of the older one are closed with `device_replaced`.

### Viewer

1. The Viewer opens `/ws/viewer`. The server sends `viewer_challenge`.
2. The Viewer sends `viewer_hello` within 30 seconds.
3. For `assistance` only: the server sends `assistance_challenge`, and the Viewer answers `assistance_response` within 30 seconds.
4. The server sends `session_request` to the Agent. The Agent answers `session_grant` or `session_denied` before `expiresAt`, at most 30 seconds later. A person at the host may have to confirm in this time.
5. The server checks the grant and sends `viewer_ready`, or `error` and closes. The grant itself is not forwarded. Its content is in `viewer_ready`.
6. The Viewer verifies the grant signature with the pinned host key, then starts the key exchange with `secure_hello`.

```json
{"type":"viewer_challenge","challenge":"<32 bytes>","expiresAt":1767225630}
```

```json
{
  "type": "viewer_hello",
  "deviceId": "example-host",
  "authorization": "device_trust",
  "mode": "control",
  "capabilities": ["screen", "control"],
  "viewerId": "example-viewer",
  "viewerName": "Example viewer",
  "publicKey": "<Ed25519 public key, 32 bytes>",
  "signature": "<64 bytes>"
}
```

What the Agent receives and answers:

```json
{
  "type": "session_request",
  "sessionId": "session-<16 characters>",
  "deviceId": "example-host",
  "viewerId": "example-viewer",
  "viewerName": "Example viewer",
  "publicKey": "<viewer key>",
  "authorization": "device_trust",
  "mode": "control",
  "capabilities": ["screen", "control"],
  "expiresAt": 1767225660,
  "grantNonce": "<32 bytes>",
  "accountAccess": "control",
  "viewerSince": 1767000000
}
```

```json
{
  "type": "session_grant",
  "sessionId": "session-<16 characters>",
  "deviceId": "example-host",
  "viewerId": "example-viewer",
  "publicKey": "<viewer key>",
  "authorization": "device_trust",
  "mode": "control",
  "capabilities": ["screen", "control"],
  "expiresAt": 1767225660,
  "grantNonce": "<as received>",
  "signature": "<64 bytes, host key>",
  "sessionDataBoundary": {
    "version": 1,
    "osUnlockCredentials": "not_collected",
    "microphoneCapture": "not_implemented",
    "systemAudioCapture": "explicit_host_opt_in",
    "sessionPreferences": "viewer_memory_only",
    "mutable": false,
    "signature": "<64 bytes, host key>"
  }
}
```

What the Viewer receives:

```json
{
  "type": "viewer_ready",
  "fastStart": true,
  "deviceId": "example-host",
  "name": "Example host",
  "platform": "linux",
  "mode": "control",
  "capabilities": ["screen", "control"],
  "transport": "relay",
  "sessionId": "session-<16 characters>",
  "negotiationId": "neg-<16 characters>",
  "iceServers": [{"urls": ["turn:relay.example.com:3478"], "username": "<user>", "credential": "<secret>"}],
  "iceExpiresAt": 1767229200,
  "iceRenewAt": 1767228300,
  "authorization": "device_trust",
  "expiresAt": 1767225660,
  "grantNonce": "<same>",
  "signature": "<from the grant>",
  "publicKey": "<host key>",
  "sessionDataBoundary": {
    "version": 1,
    "osUnlockCredentials": "not_collected",
    "microphoneCapture": "not_implemented",
    "systemAudioCapture": "explicit_host_opt_in",
    "sessionPreferences": "viewer_memory_only",
    "mutable": false,
    "signature": "<from the grant>"
  }
}
```

Note that `publicKey` is the **viewer's** key in `session_request` and `session_grant`, and the **host's** key in `viewer_ready`. To verify the signature, the Viewer builds the payload with its own `viewerId` and public key.

Rules for `viewer_hello`:

* `signature` is Ed25519 over `openfield-viewer-proof-v1\n` + challenge + `\n` + viewerId + `\n` + publicKey.
* `authorization` is `device_trust` or `assistance`. If absent it is `assistance`. `device_trust` needs the login cookie and a registered viewer key, see [01](01-accounts-and-devices.md).
* `mode` is `watch` or `control`. If absent it is `watch`. `control` is in `capabilities` exactly when `mode` is `control`.
* `capabilities` are in the order `screen`, `control`, `clipboard`, `files`, `terminal`, `ports`, `audio`, `wake`, `power`. A Viewer list in another order is refused. `control`, `clipboard` and `audio` need `screen`.
* `viewerName` has at most 80 Unicode code points. The registered name replaces it for an account viewer.
* `share` with the signed assistance share makes the Viewer a guest. It is allowed only with `assistance`. A guest cannot receive `ports`, `wake` or `power`.
* `transport` may be `p2p_only`. The server then relays no screen or tool data for this session and closes it with `p2p_required` if no direct route is in use. It checks every 15 seconds.
* `offlineAccessLease` is **Retained**.

The grant signature is Ed25519 over `openfield-session-grant-v3\n` + sessionId, deviceId, viewerId, viewer public key, authorization, guest, comma-joined capabilities, expiresAt and grantNonce, separated by `\n`. The host may grant fewer capabilities than requested. `expiresAt` and `grantNonce` must be the received values. The signature in `sessionDataBoundary` covers `openfield-session-data-boundary-v1\n` + sessionId, deviceId, version, the four text values in the order shown, and mutable, separated by `\n`. The server refuses a grant without it.

A device accepts at most 8 Viewers at a time.

### Presence socket

A signed-in client can wait for a device to come online on `/ws/viewer?watch=online`. Without a login the upgrade is refused with 401 `{"error":"authentication_required"}`. This socket has no challenge.

1. The client sends `watch_device` with `deviceId` as its first message, within 10 seconds.
2. If the device is offline, the server answers `device_waiting`. Every 25 seconds it sends `ping`, and the client answers `pong`, both without other fields. The server gives up after 60 seconds without an answer.
3. When the device is online, the server sends `device_online` once and closes.
4. A device the account may not use gives `error` with `viewer_unauthorized`.

## Outer message types

These rows are plain JSON on the WebSocket. "S→V relayed" means that the Relay checks the message and sends it on. The Relay adds `sessionId` to what it sends to the Agent. A Viewer does not need to send it.

### Handshake and presence

| Type | Direction | Fields and timing |
| --- | --- | --- |
| `agent_challenge` | S→A | `challenge`, `expiresAt`. First message, valid 30 s. |
| `agent_hello` | A→S | See above. |
| `agent_ready` | S→A | `deviceId`, `publicKey`, `expiresAt`, `capabilities`, `iceServers`, `assistanceEnabled`, `trustedAccessEnabled`, `teamTrustPolicy?`, `sessionListIncluded`, `sessions?`, `count?`. |
| `viewer_challenge` | S→V | `challenge`, `expiresAt`. First message, valid 30 s. |
| `viewer_hello` | V→S | See above. |
| `viewer_ready` | S→V | See above. Also `controlRequest?` (the Viewer may later ask for control), `width?`, `height?`, `guest?`, `nativeOperation?`, `nativeIntentDigest?`, `relayLimits?` as `{fileBytesPerSecond?,screenBitsPerSecond?,quotaExceeded?,slowDirectSwitch?}`. `negotiationId` only with `screen`. |
| `watch_device` | V→S | `deviceId`. Presence socket only. |
| `device_waiting` | S→V | `deviceId`. Presence socket only. |
| `device_online` | S→V | `deviceId`. Presence socket only. |
| `device_offline` | S→V | `errorCode`, `error`. The host disconnected. The server closes the connection after it. |
| `viewer_count` | S→A | `count`. Sent when the number of Viewers changes. |
| `ping` | V→S, S→V | On a session socket the Viewer sends `pingId` (16 bytes) and `sentAt` (1 to 2^53−1), at most once per second. On the presence socket the server sends it without fields. |
| `pong` | S→V, V→S | On a session socket the server returns `pingId` and `sentAt`. On the presence socket the client answers without fields. |
| `error` | S→A, S→V | `errorCode`, `error`. See [Error codes](#error-codes). |

### Session and authorization

| Type | Direction | Fields and timing |
| --- | --- | --- |
| `session_request` | S→A | See above. Also `guest?`, `controlRequest?`, `nativeOperation?`, `nativeIntentDigest?`, and for `assistance` `agentKey`, `assistanceKey`, `assistanceKeySignature`, `assistanceKeyExpiresAt`, `assistanceViewerKey`, `assistanceCiphertext`. |
| `session_grant` | A→S | See above. Also `guest?`, and `nativeOperation?` and `nativeIntentDigest?` as received. Not forwarded. |
| `session_denied` | A→S | `sessionId`, `grantNonce`, `errorCode`, `error`. The Viewer receives `error` with a mapped code. |
| `session_list` | S→A | `sessions`, `count`, `pingId?`. The complete list of active sessions: `{id,viewerId,viewerName,viewerFingerprint?,mode,capabilities?,authorization,guest?,nativeOperation?,nativeIntentDigest?,transport,secure,startedAt}`, with `transport` `relay` or `webrtc`. Sent on every change and as the answer to a probe. |
| `session_list_probe` | A→S | `pingId` (16 bytes). See [Liveness](#liveness-and-reconnecting). |
| `disconnect_session` | A→S | `sessionId`. The Viewer receives `error` `host_disconnected`. |
| `disconnect_all` | A→S | No fields. The Viewers receive `error` `host_disconnected_all`. |
| `session_capability_revoke` | A→S | `sessionId`, `capability` (not `screen`). The Viewer receives `mode`. |
| `access_policy` | A→S, S→A | A→S: `assistanceEnabled`, `trustedAccessEnabled`, `capabilities`, `relayMonitoringPolicy?`. S→A confirms with the first three. Affected Viewers receive `mode`, or `error` `host_policy_disabled`. |
| `mode` | V→S, S→V | V→S: `mode` (`watch` or `control`), to stop or continue using granted control. S→V: `mode`, `capabilities`, `controlRequest?`, as the answer and after every change of rights. |
| `control_request` | V→S→A | `ciphertext`, at most 512 characters. The encrypted content is `{type:"control_request",sessionId,requestId}` with a 16-byte `requestId`. Asks the host to add control to a watch session. |
| `control_grant` | A→S | `sessionId`, `grantNonce` (16 bytes). The host agreed, by its settings or by the person there. |
| `control_result` | S→A | `sessionId`, `grantNonce`, `outcome` (`approved` or `denied`). The host then tells the Viewer inside `secure_session`: `{type:"control_result",sessionId,requestId,outcome}` with `approved`, `denied`, `timeout`, `rate_limited` or `unavailable`. |
| `device_trust_update` | A→S | `viewerId`, `trusted`, and `capabilities` when trusted. Audit record only, it grants nothing. |
| `capability_event` | A→S | `sessionId`, `action`, `outcome` (`success` or `denied`). Audit record only. `action` is one of `clipboard.read`, `clipboard.write`, `files.list`, `files.upload`, `files.download`, `files.cancel`, `terminal.start`, `terminal.stop`, `terminal.detach`, `terminal.resume`, `ports.start`, `ports.stop`, `audio.start`, `audio.stop`, `wake.request`, `power.request`. |
| `team_trust_policy` | S→A | `teamTrustPolicy`: `{version,deviceId,revision,enforced,maxTrustLease?,maxSessionDuration?,allowedCapabilities?,issuedAt,expiresAt,keyId,signature}`. **Retained.** |
| `team_trust_policy_ack` | A→S | `teamTrustPolicyAck`: `{version,deviceId,revision,policyKeyId,policyExpiresAt,effectiveMaxTrustLease,effectiveMaxSessionDuration?,effectiveCapabilities?,state,acceptedAt,signature}`. **Retained.** |
| `team_trust_policy_unavailable` | S→A | `errorCode` `team_policy_unavailable`, `error`. **Retained.** |

### Assistance

| Type | Direction | Fields and timing |
| --- | --- | --- |
| `assistance_challenge` | S→V | The fields of `session_request` plus `agentKey`, `assistanceKey`, `assistanceKeySignature`, `assistanceKeyExpiresAt`. |
| `assistance_response` | V→S | `sessionId`, `grantNonce`, `assistanceViewerKey` (P-256, 65 bytes), `assistanceCiphertext` (32 to 60 bytes). The sealed code, see [03](03-session-security.md). |
| `assist_invite` | A→S | `assistInvite`: `{id,codeDigest,fixedAccess?,share}`, see [01](01-accounts-and-devices.md). Send it after `agent_ready` and after every rotation. Not forwarded. |
| `assistance_rotate` | A→S | `expiresAt`, `capabilities`, `assistanceKey`, `assistanceKeySignature`, `assistanceKeyExpiresAt`. Starts a new code period. Refused with `invalid_assistance_rotation` while a helper is connected. |
| `assistance_ready` | S→A | `expiresAt`, `capabilities`. The rotation was accepted. |
| `assistance_rotate_required` | S→A | No fields. The code was used or locked. The host creates a new code, then sends `assistance_rotate` and `assist_invite`. |
| `assistance_policy` | A→S | `capabilities`. Older form of `access_policy`. **Retained**, no current app sends it. |

### Encrypted envelopes

All of these except the first three carry `sessionId` and `ciphertext` (at most 65536 characters, and the whole message must stay within the text limit). They need an established key exchange and the matching capability.

| Type | Direction | Fields and timing |
| --- | --- | --- |
| `secure_hello` | V→S→A | V→S: `viewerKey`, `signature`, at most 256 characters each. The Relay adds `sessionId`, `viewerId` and `publicKey`. Signature payload in [03](03-session-security.md). |
| `secure_ready` | A→S→V | `sessionId`, `agentKey`, `publicKey`, `signature`. |
| `secure_failed` | A→S→V | `sessionId`, `error`, `errorCode?`. |
| `secure_session` | V→S→A, A→S→V | Session metadata, see the inner tables. From a Viewer: one per second on average, with a burst of 4. More are dropped. |
| `secure_liveness` | V→S→A, A→S→V | Liveness probe and receipt. From a Viewer at most once per second. |
| `secure_feedback` | V→S→A | `screen_delivery_feedback`. At most once per second. |
| `secure_control` | V→S→A | `input`. Only while the mode is `control`. |
| `secure_clipboard` | V→S→A, A→S→V | Clipboard payloads, see [05](05-input-and-data.md). |
| `secure_file` | V→S→A, A→S→V | File payloads. Paced and never dropped by the Relay. |
| `secure_terminal` | V→S→A, A→S→V | Terminal payloads. |
| `secure_ports` | V→S→A, A→S→V | Port-forwarding payloads. **Retained.** |
| `secure_audio` | A→S→V | Audio packets, see [04](04-media.md). |

### Routes, WebRTC and ICE

All messages here need an established key exchange. `sessionId` is present on messages to and from the Agent. ICE handling is described in [06](06-nat-traversal.md).

| Type | Direction | Fields and timing |
| --- | --- | --- |
| `transport` | V→S, S→V | V→S: `transport` (`webrtc` or `relay`), and `route` `turn` when WebRTC runs through TURN. S→V: the resulting `transport`. The server accepts `webrtc` only after an offer and an answer. |
| `ice_servers` | S→A | `sessionId`, `negotiationId`, `iceServers`, `iceExpiresAt`. Arrives before the matching offer. |
| `webrtc_offer` | V→S→A | `negotiationId`, `sdp` (at most 65536 bytes), and for a restart `previousNegotiationId`, `iceRestart`, `credentialRenewal?` as given in `webrtc_restart_ready`. One per negotiation. Send the encrypted `webrtc_sdp_commitment` first. |
| `webrtc_answer` | A→S→V | Same fields. One per negotiation. |
| `webrtc_ice_candidate` | V→S→A, A→S→V | `negotiationId`, `iceCandidate`: `{candidate,sdpMid?,sdpMLineIndex?,usernameFragment?}`. At most 64 per side and negotiation. A Viewer sends them after its offer, the Agent after its answer. |
| `webrtc_ice_complete` | V→S→A, A→S→V | `negotiationId`. No more candidates. |
| `webrtc_prepare` | V→S | `transport?` (`p2p_only` gives no TURN servers). Asks for a new negotiation. It must not carry a `negotiationId`. |
| `webrtc_prepared` | S→V | `sessionId`, `negotiationId`, `iceServers`, `iceExpiresAt`, `iceRenewAt`. |
| `webrtc_restart` | V→S, S→A | V→S: the current `negotiationId`. S→A: the new `negotiationId`, `previousNegotiationId`, `iceRestart`, `credentialRenewal?`, `iceServers`, `iceExpiresAt`. |
| `webrtc_restart_ready` | S→V | As sent to the Agent, plus `iceRenewAt`. Answers `webrtc_restart` and `webrtc_renew`. |
| `webrtc_renew` | V→S | The current `negotiationId`. New TURN credentials. Allowed from `iceRenewAt` on, at most once per minute. |
| `webrtc_failed` | A→S→V, S→V | `negotiationId?`, `errorCode` (at most 128 bytes), `error` (at most 1024 bytes). |

### Screen and accounting

| Type | Direction | Fields and timing |
| --- | --- | --- |
| `screen_keyframe` | V→S→A | No fields from the Viewer. Asks for a complete picture, at most once per second. |
| `screen_meta` | A→S | `width`, `height`. Updates the size shown in the device list. **Retained**, no current app sends it. |
| `traffic_report` | V→S | `p2pBytes`, 1 to 2^30: bytes moved over the direct route since the last report. At most once per second. Accounting only. |
| `relay_data_plane_probe` | S→A | `relayDataPlaneProbe`: `{version:2,requestId,purpose,offererServers,offererExpiresAt,answererServers,answererExpiresAt,deadline,timeoutSeconds}`. `purpose` is `manual` or `periodic`, `timeoutSeconds` 5 to 60. **Retained.** |
| `relay_data_plane_probe_result` | A→S | `relayDataPlaneProbe`: `{version:2,requestId,outcome,stage}`. `passed` with `complete`; `failed` with `credentials`, `allocation` or `echo`; `suppressed` with `busy`, `local_policy` or `local_budget`. **Retained.** |

## Inner message types

These types appear only as the decrypted JSON inside an envelope or on the matching encrypted data channel. The Relay cannot read them. Unless a row says otherwise they travel in `secure_session` and contain `sessionId`. The host parses most requests strictly: an unknown field makes the request invalid. A Viewer ignores an authentic message of a `type` it does not know, so that a newer host can add messages.

### Liveness, route and policy

| Type | Direction | Fields and timing |
| --- | --- | --- |
| `e2ee_liveness_probe` | V→A | `pingId` (16 bytes). In `secure_liveness`. |
| `e2ee_liveness_receipt` | A→V | The same `pingId`. In `secure_liveness`. |
| `transport_policy_request` | V→A | No other fields. |
| `transport_policy` | A→V | `policy`: `auto`, `relay_only` or `p2p_only`. |
| `web_transport_request` | V→A | `preference` `p2p`, `capabilities` from `screen`, `files`, `terminal` in this order. Asks the host to send these only over a direct route. Used by native apps and the browser client. |
| `web_transport_status` | A→V | `preference`, `effective` (`p2p` or empty), `status` (`accepted` or `rejected`). |
| `tool_transport_request` | V→A | `preference` `p2p`, `capabilities` with exactly one of `files` or `terminal`. |
| `tool_transport_status` | A→V | `preference`, `capabilities`, `effective` (`p2p` or empty), `status`. |
| `tool_transport_fallback_request` | V→A | `capabilities` with one entry. Returns the tool to the relay. |
| `tool_transport_fallback_status` | A→V | `capabilities`, `effective` (`relay` or empty), `status`. |
| `port_transport_request` | V→A | `preference` `p2p`. Answered by `port_transport_status`. **Retained**, no current app sends it. |
| `port_transport_fallback_request` | V→A | No other fields. Answered by `port_transport_fallback_status`. **Retained**, no current app sends it. |
| `native_transport_features_request` | V→A | No other fields. Answered by `native_transport_features` with `autoFallbackVersion`. **Retained**, no current app sends it. |
| `webrtc_sdp_commitment` | V→A, A→V | `negotiationId`, `description` (`offer` from V, `answer` from A), `sha256` (hex digest of the SDP). A Viewer confirms the answer with the same fields in `webrtc_sdp_verified`. See [06](06-nat-traversal.md). |
| `network_report` | A→V | `negotiationId`, `report`: `{udp,mapping,hairpin}`. `udp` is `reachable`, `no_response` or `unknown`; `mapping` is `varies`, `stable` or `unknown`; `hairpin` is `observed`, `not_observed` or `unknown`. |

### Screen, audio and input

| Type | Direction | Fields and timing |
| --- | --- | --- |
| `screen_profile` | A→V | The stream settings in effect, among them `streamPreference`, `streamResolution`, `effectiveMaxDimension`, `effectiveFps`, `effectiveQuality`, `bandwidthPreferenceKbps`, `targetMediaKbps`, `pressureLevel` and `pressureReason`. See [04](04-media.md). |
| `screen_codec` | V→A, A→V | V→A: `codec`, `codecs?`, at most every 500 ms. A→V: `requestedCodec`, `codec`, `codecReason` (`selected`, `unsupported`, `encoder_unavailable` or `host_policy`). |
| `screen_quality` | V→A | `streamPreference`, `resolutionPreference`, `frameRatePreference?`, `bandwidthPreferenceKbps?`, `codec?`, `codecs?`. Native apps add `nativeFps?`, `nativeMaxFps?`, `nativeKbps?`, `hideCursor?`, `cursorShape?`, `wallpaper?`. At most every 500 ms. |
| `screen_quality_failed` | A→V | `errorCode` (`quality_busy`), `error`. |
| `screen_demand` | V→A | `demand` (`active` or `suspended`), `revision` (1 to 2^53−1). |
| `screen_demand_status` | A→V | `demand`, `revision`, `resumeAfterCaptureId`. A refused request gives `screen_demand_failed` with `revision` and `errorCode`. |
| `screen_display` | V→A | `displayIndex`, from 0. |
| `screen_displays` | A→V | `displays`: `[{index,width,height,main?}]`, `displayIndex?`, `displayEpoch`, `phoneScreen?` (`available` or `active`). |
| `screen_phone` | V→A | `width`, `height` in points. Asks for a temporary display of this size. Without both fields it ends. Only after `phoneScreen` was offered. See [04](04-media.md). |
| `screen_display_failed` | A→V | `errorCode`, `error`. |
| `screen_permission_denied` | A→V | No other fields. The host system does not allow screen capture. |
| `screen_delivery_feedback` | V→A | In `secure_feedback`, at most once per second. `feedbackIntervalMs` (750 to 5000), `receivedBytes?`, `receivedFrames?`, `frameGaps?` (at most 128), `rttMs?`, `lastCaptureId?`, `displayEpoch`. |
| `screen_delivery_idle` | A→V | `captureId`, `displayEpoch`. The picture has not changed since this capture. Repeated about every 2 s. |
| `screen_media_transport` | V→A | `negotiationId`, `requested` (`rtp_h264` or `data_channel`). Answered by `screen_media_transport_status` with `selected` and `reason`. Browser client only. |
| `screen_pipeline_subscribe` | V→A | `telemetryVersion` 3. Capture statistics. Browser client only. |
| `video_transport_subscribe` | V→A | `negotiationId`, `telemetryVersion` 1. RTP statistics. Browser client only. |
| `audio_codec` | V→A, A→V | V→A: `codec`, at most every 500 ms. A→V: `requestedCodec`, `codec`, `codecReason` (`selected`, `encoder_unavailable`, `encoder_failed` or `encoder_overloaded`). |
| `audio_media_transport` | V→A | `negotiationId`, `requested` (`rtp_opus` or `data_channel`). Answered by `audio_media_transport_status`. Browser client only. |
| `audio_transport_subscribe` | V→A | `negotiationId`, `telemetryVersion` 1. Browser client only. |
| `input` | V→A | In `secure_control`, without `sessionId`. `input`: `{kind,x?,y?,button?,deltaX?,deltaY?,code?,key?,down?,text?,codes?,requestId?}`, see [05](05-input-and-data.md). |
| `input_focus_request` | V→A | `requestId` (16 bytes). Asks to be the only one with input. Answered by `input_focus_request_status` with `requestId` and `status`. Browser client only. |
| `input_focus_request_cancel` | V→A | `requestId`. Browser client only. |
| `control_unavailable` | A→V | `reason`: `permission` (the host system does not let the host app send input) or `setting` (the owner does not allow control). Sent to a session without `control`, before the answer to `transport_policy_request` or `web_transport_request`. For display only. Older hosts do not send it. |
| `power_request` | V→A | `requestId` (16 bytes), `action` (`restart` or `shutdown`). Needs `power`. |
| `power_result` | A→V | `requestId`, `status` (`pending_local`, `scheduled`, `requesting`, `requested`, `denied`, `canceled`, `busy` or `failed`), `expiresAt`. |
| `wake_request` | V→A | `targetId`, `requestId`. Needs `wake`. Answered by `wake_result` with `requestId` and `status`. **Retained**, browser client only. |

The host also sends `input_pause_status` with `paused`, and `screen_host_policy` with `paused`, `revision` and `resumeAfterCaptureId`. A Viewer must tolerate inner status types it does not know.

### Files

These travel in `secure_file` or on the file data channel, and have no `sessionId`. `transferId` is 16 bytes. `digest` is 64 hex characters of SHA-256. File content is sent in binary records, see [05](05-input-and-data.md). A file has at most 64 MiB.

| Type | Direction | Fields and answer |
| --- | --- | --- |
| `files_list` | V→A | No fields. Answered by `files_list_result` with `files?` and `roots?`, or `files_list_failed`. |
| `files_browse` | V→A | `transferId`, `folder`: `{root,path}`, `after?`. |
| `files_browse_result` | A→V | `transferId`, `files?`: `[{name,size,modifiedAt}]`, `folders?`, `next?` (use it as the next `after`). |
| `files_browse_failed` | A→V | `transferId`, `errorCode`, `error`. |
| `file_upload_start` | V→A | `transferId`, `name`, `size`, `digest`, `folder?`, `resumeToken?`. Answered by `file_upload_ready`, `file_upload_resume_ready` or `file_upload_failed`. |
| `file_download_start` | V→A | `transferId`, `name`, `folder?`. To resume also `resumeToken`, `size`, `digest` and `offset`. Answered by `file_download_ready`, `file_download_resume_ready` or `file_download_failed`. |
| `file_download_ack` | V→A | `transferId`, `offset` received so far. |
| `file_download_commit` | V→A | `transferId`. The file is stored and checked. |
| `file_cancel` | V→A | `transferId`. Answered by `file_cancelled`. |
| `file_clipboard_copy` | V→A | `transferIds`, 1 to 16 completed uploads. Puts these files on the host clipboard. |
| `file_clipboard_copy_result` | A→V | `transferIds`. |
| `file_clipboard_copy_failed` | A→V | `errorCode`, `error`. |
| `directories_list` | V→A | No fields. Answered by `directories_list_result` or `directories_list_failed`. **Retained**, browser client only. |
| `directory_upload_start` | V→A | As `file_upload_start`, without `folder`. **Retained**, browser client only. |
| `directory_download_start` | V→A | As `file_download_start`, without `folder`. **Retained**, browser client only. |
| `directory_download_ack` | V→A | As `file_download_ack`. **Retained**, browser client only. |
| `directory_download_commit` | V→A | As `file_download_commit`. **Retained**, browser client only. |
| `directory_cancel` | V→A | As `file_cancel`. **Retained**, browser client only. |

### Terminal

These travel in `secure_terminal` or on the terminal data channel, and have no `sessionId`. The requests of the Viewer are described in [05](05-input-and-data.md).

| Type | Direction | Fields |
| --- | --- | --- |
| `terminal_opened` | A→V | `columns`, `rows`. |
| `terminal_output` | A→V | `data`. |
| `terminal_closed` | A→V | `reason?`, `exitCode?`. |
| `terminal_error` | A→V | `errorCode`, `error`. |

### Local event name

| Type | Direction | Meaning |
| --- | --- | --- |
| `session_ended` | not sent | An event name inside the native client. No server or host sends it. A session ends with `error`, `device_offline` or a closed connection. |

## Error codes

`error` is display text, currently in Chinese. Use `errorCode`. The server sends an `error` that ends a connection and then closes it within 250 ms.

| When | `errorCode` |
| --- | --- |
| Agent handshake | `invalid_agent`, `invalid_agent_proof`, `invalid_agent_rotation`, `agent_enrollment_denied`, `agent_device_revoked`, `agent_key_mismatch`, `agent_rotation_denied`, `agent_authorization_unavailable` |
| Agent, connection stays open | `invalid_access_policy`, `invalid_assistance_rotation`, `invalid_session_capability_revoke`, `invalid_team_policy_ack` |
| Viewer handshake, request | `invalid_request`, `invalid_viewer_proof`, `viewer_unauthorized`, `invalid_share`, `invalid_native_intent`, `invalid_assistance_exchange`, `capability_unavailable`, `viewer_limit`, `rate_limited`, `grant_generation_failed` |
| Viewer handshake, host state | `device_offline`, `assistance_disabled`, `trusted_access_disabled`, `code_expired`, `code_used`, `host_grant_changed` |
| Viewer handshake, host decision | `invalid_code`, `rate_limited`, `host_confirmation_denied`, `host_confirmation_timeout`, `device_trust_denied`, `host_grant_denied` |
| End of a session | `host_disconnected`, `host_disconnected_all`, `host_policy_disabled`, `admin_disconnect`, `session_timeout`, `p2p_required`, `viewer_identity_revoked`, `device_revoked`, `device_replaced`, `device_offline` |
| `webrtc_failed` from the server | `webrtc_redial_denied`, `webrtc_restart_denied`, `webrtc_renewal_denied` |
| `webrtc_failed` from the host | `webrtc_unavailable`, `webrtc_sdp_authentication_failed`, `host_transport_policy`, `host_p2p_required` |

After five requests for one device from one address within a minute that were not accepted, the server answers `rate_limited` until the minute is over. An accepted request clears the count.

In `session_denied` a host uses `invalid_assistance_credential` for a wrong code and `host_assistance_rate_limited` while it blocks code checks. The Viewer sees them as `invalid_code` and `rate_limited`. The server passes on `host_confirmation_denied` and `host_confirmation_timeout`. Every other code of a host becomes `device_trust_denied` or `host_grant_denied`.

## Liveness and reconnecting

* **Host.** The current Agent sends `session_list_probe` every 10 seconds with a new random `pingId`. The server answers `session_list` with the same `pingId`. The Agent drops the connection if no `session_list` has arrived for 35 seconds.
* **Viewer to host.** The native client sends `e2ee_liveness_probe` once per second and repeats the same `pingId` until the receipt arrives. It gives up after 12 seconds without a receipt. The receipt proves that the host itself is alive, not only the server.
* **Viewer to server.** `ping` and `pong` are optional.
* **New connection.** A WebSocket cannot be resumed. A new connection starts with a new challenge, a new grant and new session keys. The server sets no number of attempts. The native client reconnects by itself only for an unfinished file transfer in a signed-in session, at most three times, after 1, 2 and 4 seconds.

## Queues and rate limits

| Queue in the Relay | Size | When it is full |
| --- | --- | --- |
| Control messages to a Viewer | 73 messages and 524288 bytes | The Viewer is disconnected. |
| Screen to a Viewer | 1 | The newer record replaces the older one. |
| Audio to a Viewer | 1 | The newer packet replaces the older one. |
| Files to a Viewer | 16 | The Viewer is disconnected, because file records must stay complete and in order. |
| Control messages to an Agent | 128 | The Agent is disconnected. |

Because screen and audio records can be dropped, a receiver must accept gaps in their sequence.

| Recovery limit | Value |
| --- | --- |
| New negotiations with `webrtc_prepare` | 3. One is available again after 25 seconds without a recovery. |
| ICE restarts with `webrtc_restart` | 2, with the same rule |
| Time between two recoveries | at least 2 seconds |
| Candidates | 64 per side and negotiation |
| TURN credentials that can be renewed | lifetime from 2 minutes to 25 hours. `iceRenewAt` is at three quarters of it. |

When a Viewer changes the route or loses the connection, it must release every held key and button. After a route change it asks for a complete picture with `screen_keyframe`. A client may merge pointer movement, but it must not drop key or button events.

## Source

* `internal/protocol/messagetype.go`
* `internal/protocol/ws.go`
* `internal/protocol/control_upgrade.go`
* `internal/relay/hub.go`
* `internal/relay/limits.go`
* `internal/relay/agent_authorization.go`
* `internal/relaylimit/session.go`
* `internal/rtcnet/check.go`
* Client and host code, not published
