# 10 Conformance

**Status:** a checklist, tests to compare with, and target values. The targets are goals. They are not a statement that every existing client reaches them.

## Must

### Every endpoint

1. Use HTTPS and WSS for every server that is not on the same computer, and verify the certificate.
2. Prove its Ed25519 identity in the handshake and check the identity and signatures of the other side as described in [03](03-session-security.md): registration, grant signature, expiry, order of capabilities and host policy.
3. Implement the record formats of [03](03-session-security.md) and [04](04-media.md) exactly, including additional authenticated data, sequence and replay rules and size limits.
4. Reject unknown capabilities, unknown fields and trailing data where strict parsing is specified, invalid candidates and old negotiation IDs.
5. Limit every queue. A newer screen frame may replace an older one. Key releases and file records must not be dropped.
6. Support the WebSocket relay unless a policy forbids it.
7. Keep assistance codes, credentials, candidates, addresses, clipboard and file contents out of logs.

### Controller

8. Release all pressed keys and buttons on focus loss, route change and disconnect.
9. Send application data only within the signed capabilities.

### Host

10. Decide on every session itself and sign the grant. The server's authorization alone is not enough.
11. Show active sessions to the person at the computer and let them end each one at once.
12. Release all pressed keys and buttons when a session ends, loses control or changes its route.

### Endpoints with WebRTC

13. Use the SDP commitment of [06](06-nat-traversal.md). Apply an SDP only when its digest matches, and send media tracks only after `webrtc_sdp_verified`.
14. Respect `relay_only` and `p2p_only`. Never fall back to a route the policy excludes.

### Server

15. Issue login codes that expire, work once and are rate limited, and rotate resume tokens. See [01](01-accounts-and-devices.md).
16. Check the proofs of both sides, and never forward a session without a grant signed by the host.
17. Forward encrypted records unchanged.

## Should

* Offer direct WebRTC. In `auto`, prefer direct, then TURN, then the WebSocket relay.
* Store identity keys in the secure storage of the platform.
* Request a key frame after a lost picture or a route change.
* Offer display selection, text clipboard and resumable file transfer.
* Move a session away from a direct route that has become slow.

## May

* Offer sound, terminal, port forwarding, wake or power, if the host's settings and user interface cover them.

The node list, leases and probes in section 4 of [08](08-relay-network.md) are planned. They are not part of conformance.

## Tests to compare with

[03](03-session-security.md) ends with a test vector for the handshake, the keys and two records. `node docs/spec/check-vector.mjs` recomputes it with nothing but the text of that document. Further test vector files do not exist yet. The server's source contains tests that fix values or behavior. Run them with `go test ./...`.

| Topic | Test |
| --- | --- |
| WebSocket accept value, frame and size limits | `internal/protocol/ws_test.go`: `TestWebSocketAcceptKnownVector`, `TestPayloadLimit` |
| Vocabulary of message types and error codes | `internal/protocol/messagetype_test.go` |
| Device numbers | `internal/protocol/devicenumber_test.go`: `TestDeviceNumberVectors` |
| Candidates and negotiation IDs | `internal/protocol/ws_test.go`: `TestValidICECandidate`, `TestValidNegotiationID` |
| Encryption of the assistance code | `internal/assistancecrypto/exchange_test.go` |
| Proofs, grants and forwarding | `internal/relay/hub_test.go` |
| Redial, restart and renewal limits | `internal/relay/hub_test.go`: `TestWebRTCRedialIsRateAndCountBounded`, `TestICERestartIsRateCountAndStateBounded`, `TestCredentialRenewalIsWindowEpochAndRateBoundedWithoutConsumingRecoveryBudget` |
| SDP commitment in the browser client | `internal/webui/rtc_sdp_auth_test.go` |
| Relay rates and quotas | `internal/relaylimit/relaylimit_test.go`, `internal/relay/limits_test.go` |
| TURN service | `internal/turnserver/server_test.go`, `cmd/server/turn_test.go` |
| STUN service | `cmd/server/stun_test.go` |

The tests of the native session encryption, screen frames, audio packets and route state machine are client code, not published. For these formats the text of this specification and the browser client in `internal/webui/static` are the reference.

An implementation should have its own tests for replay, reordering, changed ciphertext, an expired grant, a revoked capability and a wrong SDP commitment.

## Target values

| Scenario | Network | Picture | Input to picture, p95 |
| --- | --- | --- | ---: |
| Local network | at least 12 Mbit/s, at most 10 ms | 1080p, 60 fps | ≤80 ms |
| Mobile | 2 Mbit/s, 50 ms, 1% loss | 720p, 30 fps | ≤180 ms |
| Narrow | 512 kbit/s, 100 ms, 2% loss | 360p, 8 fps | ≤350 ms |

Text on a still screen should be at least 98% readable by text recognition.

### Measuring

* Measure input to picture with a high-speed camera over at least 100 actions.
* Use a separate test account. Note version, system, display size, route, codec, resolution, frame rate, round-trip time and loss. Do not note addresses, credentials or codes.
* Test NAT types with full-cone, restricted and symmetric NAT, with UDP blocked, and without TURN. Test IPv4 and IPv6.
* For each route policy, check the type of the selected candidate pair.
* For route changes, block UDP, stop the media and restore the network. Check that the session follows the states in [06](06-nat-traversal.md), requests a key frame and releases its keys.

## Source

* `internal/protocol`, `internal/relay`, `internal/relaylimit`, `internal/turnserver`
* `internal/webui/static/app.js`, `internal/webui/static/rtc_sdp_auth.js`
