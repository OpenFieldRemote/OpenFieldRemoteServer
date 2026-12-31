# OpenFieldRemote interoperability specification

**Version:** 0.7.26, specification revision 1. **Status:** the text describes the current server and clients. Planned parts are marked **planned**.

This is the protocol reference for writing a controller, host or server that works with the existing ones. The server handles accounts, authorization, signaling, STUN, TURN and relaying. Screen, input, clipboard, files, terminal, ports and audio are end-to-end encrypted between controller and host.

## Terms

| Term | Meaning |
| --- | --- |
| Server, relay | One `openfieldremote-server` process with HTTP, WebSocket, accounts, devices, signaling, relay and optional STUN and TURN. |
| Host, Agent | The computer being controlled. It has a permanent Ed25519 device identity. |
| Controller, Viewer | The device that starts a session. It has a permanent Ed25519 identity. |
| Session | One session ID with a grant signed by the host, a set of capabilities and an expiry. |
| Guest | A controller admitted with an assistance share instead of an account. |
| Device trust | Access through the account. The host still applies its own policy. |
| Relayed | Encrypted data passes through the WebSocket connection to the server, or through TURN. |
| Direct | Encrypted data passes over WebRTC between the two devices. |
| Capability | `screen`, `control`, `clipboard`, `files`, `terminal`, `ports`, `audio`, `wake`, `power`. |

Capabilities are always listed in the order shown. `control`, `clipboard` and `audio` require `screen`. The others can be used without it. Guests cannot receive `ports`, `wake` or `power`.

## Compatibility rules

* JSON is UTF-8. Where a strict parser is specified, unknown fields and data after the object are rejected.
* Base64 is unpadded Base64URL unless a field says otherwise. Times are Unix seconds unless a field says otherwise. IDs are case-sensitive.
* WebSocket text messages are JSON objects. Binary messages are `OFC1` records or `OFS1` envelopes around them.
* An unknown capability, a wrong signature or a wrong SDP commitment must be refused, not ignored.
* Every connection uses new challenges, nonces, negotiation IDs and session keys.
* The signed grant is the upper limit. The host may reduce it during the session.

## Documents

1. [01 Accounts and devices](01-accounts-and-devices.md)
2. [02 Signaling](02-signaling.md)
3. [03 Session security](03-session-security.md)
4. [04 Media](04-media.md)
5. [05 Input and data](05-input-and-data.md)
6. [06 NAT traversal](06-nat-traversal.md)
7. [07 Relay](07-relay.md)
8. [08 Relay network](08-relay-network.md)
9. [09 Client features](09-client-features.md)
10. [10 Conformance](10-conformance.md)

## Smallest useful implementation

A **controller** needs:

* sign-in with an email code, and a registered Ed25519 identity,
* `/ws/viewer`: challenge, `viewer_hello`, and verification of the grant in `viewer_ready`,
* `secure_hello`, `secure_ready`, `secure_session` and `OFC1` encryption,
* screen frames and `screen_keyframe`, and `secure_control` when it sends input,
* the WebSocket relay.

A **host** needs:

* a registered Ed25519 device identity,
* `/ws/agent`: challenge, `agent_hello`, and an answer to every `session_request`,
* the other side of the key exchange and `OFC1` encryption,
* screen frames in JPEG at least, a key frame on request, and input,
* a visible list of sessions with a way to end each one.

WebRTC is optional but recommended. It needs ICE and the SDP commitment of [06](06-nat-traversal.md). Files, terminal, ports, audio, wake and power are optional. [10](10-conformance.md) has the full checklist.

## A session step by step

This example uses an account and changes to a direct route.

```mermaid
sequenceDiagram
    participant V as Controller
    participant S as Server
    participant H as Host
    V->>S: POST /api/v1/auth/email-code
    S-->>V: sent, expiresIn 600
    V->>S: POST /api/v1/auth/email-login
    S-->>V: session cookie, optional resume token
    V->>S: POST /api/v1/viewer-identities (Ed25519 proof)
    S-->>V: registered identity
    H->>S: GET /ws/agent
    S-->>H: agent_challenge
    H->>S: agent_hello (device proof)
    S-->>H: agent_ready
    V->>S: GET /ws/viewer
    S-->>V: viewer_challenge
    V->>S: viewer_hello (proof, capabilities)
    S->>H: session_request
    H-->>S: session_grant (signed)
    S->>H: ice_servers
    S-->>V: viewer_ready (signed grant, ICE servers, relay limits)
    V->>H: secure_hello
    H-->>V: secure_ready (signed key proof)
    H-->>V: encrypted screen over the relay
    V->>H: secure_session (offer commitment)
    V->>H: webrtc_offer
    H-->>V: secure_session (answer commitment)
    H-->>V: webrtc_answer
    V->>H: webrtc_ice_candidate
    H-->>V: webrtc_ice_candidate
    V->>H: secure_session (webrtc_sdp_verified)
    V->>S: transport (webrtc, direct)
    H-->>V: encrypted screen over WebRTC
    V->>H: encrypted input over WebRTC
```

* Messages between controller and host pass through the server until the direct route is used.
* With assistance, the server sends `assistance_challenge` after `viewer_hello`, and the controller answers with `assistance_response`. Then `session_request` follows.
* The host has 30 seconds to answer `session_request`. If it answers `session_denied`, the controller receives `error`.
* Candidates are sent as they are found, so their order relative to the other messages varies. `ice_servers` is sent only when the session gets its own ICE servers.

## Source

* `cmd/server/main.go`, `cmd/server/email_auth.go`, `cmd/server/trust_mutations.go`
* `internal/protocol/ws.go`, `internal/protocol/messagetype.go`
* `internal/relay/hub.go`
* Browser client: `internal/webui/static/app.js`

The apps are closed source. Where a document describes their behavior, it says "client code, not published".
