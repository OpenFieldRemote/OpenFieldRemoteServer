# 03 Session security

**Status:** implemented. This section is normative for the current session handshake and application encryption.

## Conventions

* All signature inputs, AAD strings and HKDF inputs that are text are UTF-8 bytes. `\n` is one byte, 0x0A. Nothing is added after the last field.
* "Base64URL" means raw Base64URL without padding.
* An Ed25519 public key is 32 bytes and a signature is 64 bytes, both Base64URL in JSON and in signature inputs.
* A P-256 public key is the 65-byte uncompressed point (0x04, X, Y), Base64URL in JSON and in signature inputs.
* An ECDH shared secret is the raw 32-byte X coordinate.
* Integers in signature inputs are decimal ASCII. Booleans are `true` or `false`. Times are Unix seconds.
* A capability list is non-empty, has no duplicates and is always in this order: `screen`, `control`, `clipboard`, `files`, `terminal`, `ports`, `audio`, `wake`, `power`. A list without `screen` cannot contain `control`, `clipboard` or `audio`. In signature inputs it is joined with commas. A list in another order is rejected.
* `mode` is `control` if and only if the capabilities contain `control`. Otherwise it is `watch`.

## Trust model

The Server authenticates account sessions, registered viewer identities and enrolled device identities. It routes messages and does not hold the session keys. The Agent is the final authority for a session. It signs a grant only after it has checked an assistance credential, a viewer that the host itself trusts, or the Server's statement that the viewer belongs to an account with access.

The encryption protects against a Server that only observes or alters traffic. How well it protects against a Server that lies about identities depends on where each side gets the other's key:

* The Viewer must compare the Agent identity key with a value it already has. In the account flow that value comes from the Server's device list. In the assistance flow it comes from the Agent-signed share, which the Server returns together with the key. A client that wants protection from a dishonest Server must keep the key from an earlier connection or compare the fingerprint over another channel.
* The host accepts a same-account viewer because the Server sets `accountAccess` to `control` in `session_request`. The Viewer cannot supply this field. The host trusts the Server for it.

Same-account access is not implied by an email address. The viewer's Ed25519 key must be registered for that user, not revoked, and have access to the device.

By default the account check is sufficient. A desktop host can additionally require that the person there allows each new controlling device the first time it connects. This setting is off by default and the rest of this section describes it turned on. The host stores a digest of its own device ID, the viewer ID and the viewer's public key, and later requests with the same key pass without a question. Capabilities the person took away are removed from later requests too. If nothing remains of a request, the host asks again. A newly registered key meets this question whatever access the Server grants. The host relies on the Server for the registration time, so the question does not protect against a server operator who falsifies it. A refusal is `host_confirmation_denied`, no answer within the request lifetime is `host_confirmation_timeout`.

The host records the moment the setting is turned on. It accepts, and remembers, viewers whose `viewerSince` lies before that moment, unless the person removed them. This is the only use of `viewerSince`. A host without a user interface never asks.

## Handshake

Messages are JSON text messages on the WebSocket connections described in 02. The Agent is already connected and authenticated. The fields listed are the ones needed for security. 02 lists the rest.

1. The Viewer opens its WebSocket. The Server sends `viewer_challenge` with `challenge` (32 random bytes) and `expiresAt`. The challenge is valid for 30 seconds and for one connection.
2. The Viewer sends `viewer_hello` with `deviceId`, `mode`, `capabilities`, `authorization` (`assistance` or `device_trust`), `viewerId`, `viewerName`, its identity `publicKey` and `signature`, the viewer WebSocket proof. A guest also sends `guest: true` and `share`.
3. The Server creates the session ID and a random 32-byte `grantNonce`. For `assistance` it first runs the assistance-code exchange below.
4. The Server sends `session_request` to the Agent with `sessionId`, `deviceId`, `viewerId`, `viewerName`, the viewer's `publicKey`, `authorization`, `guest`, `mode`, `capabilities`, `expiresAt` and `grantNonce`. The Agent refuses a request that expires more than 45 seconds from now.
5. The Agent answers `session_grant` or `session_denied`. A grant repeats `sessionId`, `deviceId`, `viewerId`, the viewer's `publicKey`, `authorization`, `guest`, `expiresAt` and `grantNonce` unchanged. It may reduce `capabilities`, but never extend them, and sets `mode` to match. `signature` is the grant signature. The grant must also carry `sessionDataBoundary`. The Server verifies all of this and refuses the session if anything differs.
6. The Server sends `viewer_ready` with the grant. In this message `publicKey` is the **Agent's** identity key. To rebuild the signed payload the Viewer puts its own viewer ID and its own public key in the viewer fields. The Viewer must check that:
   * `publicKey` equals the Agent key it expects, and the grant signature verifies with it;
   * `deviceId`, `authorization` and `guest` are what it asked for;
   * `capabilities` are in canonical order and a subset of the request, and `mode` matches them;
   * `expiresAt` is in the future and at most 120 seconds from now;
   * in the assistance flow, `sessionId`, `grantNonce` and `expiresAt` equal the values in `assistance_challenge`;
   * there is no native operation that it did not ask for.
7. The Viewer generates a new P-256 key pair and sends `secure_hello` with `viewerKey`, the ephemeral public key, and `signature`, the viewer ephemeral-key proof. The Server adds `sessionId`, `viewerId` and the viewer's identity `publicKey` before it forwards the message. It accepts one `secure_hello` per session.
8. The Agent checks that the session was granted to this viewer ID and identity key and verifies the proof. It generates a new P-256 key pair, derives the session keys and answers `secure_ready` with `agentKey` (the **ephemeral** public key), `publicKey` (its identity key) and `signature`, the Agent key proof. On failure it sends `secure_failed`.
9. The Viewer checks that `publicKey` equals the key from step 6, verifies the signature and derives the same keys. Current clients wait 10 seconds for `secure_ready`.
10. Both sides use encrypted records from here on. The Server rejects encrypted messages from the Viewer before `secure_ready`. The Agent sends `input_pause_status`, and then the display and audio state, without being asked.

The Agent keeps the keys only while the session is in the Server's `session_list` and the host policy allows it. When the session disappears from the list, the keys are deleted at once.

### Assistance share

An Agent offers assistance with a signed share: `version` (2), `deviceId`, `agentKey`, `capabilities`, `expiresAt`, `nonce` (24 bytes) and `signature`. The Viewer must verify the signature, the expiry and that `agentKey` is the expected key.

The grant behind an assistance code lasts at most 30 minutes and allows one session. The digits shown to the person can stay the same longer: the owner chooses whether they change after each session, every 24 hours or only by hand.

A result other than the two below uses up the current grant and makes the Server ask the Agent for a new one. This includes a successful session, a refusal at the host and a timeout.

* `invalid_assistance_credential`: the code was wrong. It can be tried again.
* `host_assistance_rate_limited`: the host blocks attempts for five minutes after five wrong codes within five minutes.

How the code travels depends on how the Viewer got the share:

* **Short invite.** The Viewer sends the invite ID (or nine-digit device number) and the six-digit code to `POST /api/v1/assist/redeem` and receives the share. **The Server sees the code in this request.** Protection of the code from the Server does not apply to this path.
* **Fixed access.** The Viewer sends only the device ID to `POST /api/v1/assist/fixed`. The password is sent only inside the exchange below, with the prefix `F-`.

In both cases the code then goes through the sealed exchange, and only the host decides whether it is right. If the host requires confirmation, the person there must also approve.

### Assistance-code exchange

The Agent creates a P-256 exchange key for each grant. It publishes the public key, its expiry and an Ed25519 signature over the assistance-key payload (see the list of payloads below).

1. After `viewer_hello` the Server sends `assistance_challenge` with `sessionId`, `deviceId`, `viewerId`, the viewer's `publicKey`, `authorization`, `guest`, `mode`, `capabilities`, `expiresAt`, `grantNonce`, `agentKey` (the Agent **identity** key), `assistanceKey`, `assistanceKeySignature` and `assistanceKeyExpiresAt`.
2. The Viewer checks that the values it sent are unchanged and `agentKey` is the expected key, that `expiresAt` is at most 120 seconds and `assistanceKeyExpiresAt` at most 1,830 seconds from now, and verifies the key signature.
3. The Viewer generates a new P-256 key pair and builds the AAD:
   `openfield-assistance-code-v1\n` + session ID + `\n` + device ID + `\n` + viewer ID + `\n` + viewer identity key + `\n` + authorization + `\n` + guest + `\n` + mode + `\n` + capabilities + `\n` + grant nonce + `\n` + `assistanceKey` + `\n` + `assistanceKeyExpiresAt`.
   With a native operation the prefix is `openfield-assistance-code-v2\n` and `\n` + native operation is appended. With a native intent digest the prefix is `openfield-assistance-code-v3\n` and `\n` + native operation + `\n` + digest is appended.
4. Key = HKDF-SHA256 with the ECDH shared secret as input key, SHA-256(AAD) as salt, `openfield-assistance-code-key-v1` as info and 32 bytes of output.
5. Sealed code = random 12-byte nonce, then the AES-256-GCM ciphertext and 16-byte tag of the code. The same AAD bytes are the GCM additional data.
6. The Viewer sends `assistance_response` with `sessionId`, `grantNonce`, `assistanceViewerKey` (its new P-256 public key) and `assistanceCiphertext` (the sealed code, Base64URL). The Server waits at most 30 seconds and never beyond `expiresAt`. It adds the two assistance fields to `session_request`.

The code is 4 to 32 characters from `A-Z`, `a-z`, `0-9` and `-`, so the sealed value is 32 to 60 bytes. A temporary code is six decimal digits. A fixed-access password is six digits, or at least eight characters with a total length, including `F-`, of at most 32. The Agent rejects a different exchange key or expiry, a changed AAD field, a wrong code format or a wrong tag.

## Signature payloads

Each payload is the prefix, `\n`, and then the fields in this order, separated by `\n`.

| Purpose | Signed by | Prefix | Fields |
| --- | --- | --- | --- |
| Viewer enrollment | viewer | `openfield-viewer-enrollment-v1` | viewer ID, viewer name, viewer key |
| Viewer WebSocket proof | viewer | `openfield-viewer-proof-v1` | challenge, viewer ID, viewer key |
| Agent WebSocket proof | Agent | `openfield-agent-proof-v5` | challenge, device ID, Agent key, assistance key, assistance-key expiry, capabilities, assistance enabled, trusted access enabled |
| Viewer ephemeral-key proof | viewer | `openfield-viewer-session-key-v1` | session ID, device ID, viewer ID, viewer key, viewer ephemeral key |
| Agent key proof | Agent | `openfield-session-key-v2` | session ID, device ID, viewer ID, viewer key, viewer ephemeral key, Agent ephemeral key |
| Session grant | Agent | `openfield-session-grant-v3` | session ID, device ID, viewer ID, viewer key, authorization, guest, capabilities, expiry, grant nonce |
| Grant with native operation | Agent | `openfield-session-grant-v4` | as v3, then native operation |
| Grant with native intent | Agent | `openfield-session-grant-v5` | as v3, then native operation, native intent digest |
| Session data boundary | Agent | `openfield-session-data-boundary-v1` | session ID, device ID, version, `osUnlockCredentials`, `microphoneCapture`, `systemAudioCapture`, `sessionPreferences`, `mutable` |
| Assistance share | Agent | `openfield-assistance-share-v2` | version, device ID, Agent key, capabilities, expiry, nonce |
| Assistance exchange key | Agent | `openfield-assistance-key-v1` | device ID, Agent key, exchange key, expiry |

"Viewer key" and "Agent key" are the Ed25519 identity keys. `mode` is not part of the grant signature because it follows from the capabilities.

`sessionDataBoundary` is a fixed statement and part of every `session_grant`. The only accepted content is `version` 1, `osUnlockCredentials` `not_collected`, `microphoneCapture` `not_implemented`, `systemAudioCapture` `explicit_host_opt_in`, `sessionPreferences` `viewer_memory_only`, `mutable` `false`, and `signature`.

A fingerprint of a viewer or device is `SHA256:` followed by Base64URL(SHA-256 of the decoded 32-byte Ed25519 key).

## Key agreement

Both sides use new P-256 keys for every session. The Agent key-proof payload binds both ephemeral keys to the session, the device and the viewer.

* salt = SHA-256(Agent key-proof payload)
* output = HKDF-SHA256(input key = ECDH shared secret, salt, info = `openfield-session-keys-v7`), 416 bytes

The output is split into thirteen AES-256-GCM keys. The AAD string of a stream is the text in the last column followed by `\n` and the session ID.

| Bytes | Stream | AAD prefix |
| ---: | --- | --- |
| 0–31 | screen, Agent to Viewer | `openfield-screen-v2` |
| 32–63 | control, Viewer to Agent | `openfield-control-v1` |
| 64–95 | clipboard, Viewer to Agent | `openfield-clipboard-viewer-to-agent-v1` |
| 96–127 | clipboard, Agent to Viewer | `openfield-clipboard-agent-to-viewer-v1` |
| 128–159 | metadata, Viewer to Agent | `openfield-metadata-viewer-to-agent-v1` |
| 160–191 | metadata, Agent to Viewer | `openfield-metadata-agent-to-viewer-v1` |
| 192–223 | files, Viewer to Agent | `openfield-file-viewer-to-agent-v1` |
| 224–255 | files, Agent to Viewer | `openfield-file-agent-to-viewer-v1` |
| 256–287 | terminal, Viewer to Agent | `openfield-terminal-viewer-to-agent-v1` |
| 288–319 | terminal, Agent to Viewer | `openfield-terminal-agent-to-viewer-v1` |
| 320–351 | ports, Viewer to Agent | `openfield-ports-viewer-to-agent-v1` |
| 352–383 | ports, Agent to Viewer | `openfield-ports-agent-to-viewer-v1` |
| 384–415 | audio, Agent to Viewer | `openfield-audio-agent-to-viewer-v1` |

## Encrypted record

Every encrypted message is one OFC1 record. All integers are big-endian.

| Bytes | Size | Field |
| ---: | ---: | --- |
| 0–3 | 4 | magic `OFC1` |
| 4–11 | 8 | sequence, uint64 |
| 12–23 | 12 | random GCM nonce, new for every record |
| 24… | variable | ciphertext |
| last 16 | 16 | GCM tag |

The GCM additional data is the AAD string of the stream (prefix, `\n`, session ID) followed by the eight sequence bytes. The overhead is 40 bytes, and a shorter record is invalid.

### Sequence and replay

Each stream has its own counter. The first record has sequence 1 and every further record adds 1. Zero is invalid. When a counter reaches 2^64−1 the stream can send no more.

The receiver checks the tag first and the sequence second. On every stream except one, a sequence must be greater than the last accepted one. Gaps are allowed. The exception is files from Viewer to Agent, where the Agent accepts each sequence once within a window of the latest 64.

A counter belongs to the stream, not to the connection. It continues when the session moves between the WebSocket relay and WebRTC, so a record cannot be replayed on the other route. A sender must therefore assign the sequence and hand the record to the transport in one step. If two threads can swap records after sealing them, the receiver drops the later-arriving lower one.

### Size limits

| Stream | Maximum plaintext, bytes | Maximum record accepted, bytes |
| --- | ---: | ---: |
| screen | 16,776,704 (16 MiB − 512) | 16 MiB in current viewers |
| control | 65,496 | 65,536 |
| clipboard | 33,280 (32 KiB + 512) | 65,536 at the Agent, 33,408 at the Viewer |
| metadata | 65,496 | 65,536 |
| files | 57,344 (56 KiB) | 57,472 |
| terminal | 24,576 (24 KiB) | 24,704 |
| ports | 40,960 (40 KiB) | 41,088 |
| audio | 16,404 | 16,532 |

A plaintext is never empty.

On the WebSocket relay a stricter limit applies to everything except screen records. A JSON message may be at most 65,536 bytes and carries the record in Base64URL. With a session ID of up to 128 characters, a `secure_session` message has room for 48,974 bytes of metadata plaintext. Other message types differ by a few bytes. Control and files have the same effective limit, whatever the table allows. The Server ignores a longer message from a Viewer, but **closes the Agent's connection** when the Agent sends one. File chunks of 40 KiB and all messages defined in 04 and 05 fit.

A screen record on a direct connection is limited to 2 MiB including fragment headers. See 04.

## Carrying records

On the WebSocket relay, all streams except screen use a JSON text message with `type`, `sessionId` and `ciphertext`, the Base64URL record. The Viewer may omit `sessionId`, which the Server fills in.

| Stream | Message types |
| --- | --- |
| metadata | `secure_session`, `secure_liveness`, `secure_feedback` (Viewer to Agent), `control_request` (Viewer to Agent) |
| control | `secure_control` |
| clipboard | `secure_clipboard` |
| files | `secure_file` |
| terminal | `secure_terminal` |
| ports | `secure_ports` |
| audio | `secure_audio` |

The four metadata types share one key and one counter per direction. They are separate only so that the Server can apply separate rate limits. `secure_liveness` carries the liveness probe, `secure_feedback` the screen delivery feedback and `control_request` the request for control.

Screen records are binary. The Agent sends `OFS1`, one byte with the length of the session ID (1–255), the session ID and the record. The Server uses this header for routing and removes it: **the Viewer receives the bare OFC1 record** as a binary WebSocket message.

On WebRTC, each data-channel message is one bare OFC1 record in binary form. Only the screen channel splits records into fragments (see 04). Metadata always uses the WebSocket.

## Capability changes

The host can remove any capability except `screen` from a running session with `session_capability_revoke`. It cannot remove the last one. To stop the picture it uses the screen demand and host pause messages in 04. A removal takes effect in the host first and then in the Server's session list. Enabling a capability again in the host settings applies only to new sessions.

### Asking for control during a session

A watch-only session can gain `control` without a new handshake if `controlRequest` was negotiated in `viewer_ready`.

1. The Viewer sends `control_request` with the encrypted metadata plaintext `{"type":"control_request","sessionId":…,"requestId":…}`. `requestId` is 16 random bytes in Base64URL. The plaintext is at most 256 bytes and has no other fields.
2. A device of the account gets control without a question if the host would also let it open a new control session without one. If the host confirms new devices, that is a device it remembers and has not refused `control`. In every other case, and always for assistance sessions, the person at the host is asked, whatever the other approval settings are, and has 30 seconds. The host accepts at most one request every three seconds.
3. After approval the Agent sends the Server a plaintext `control_grant` with `sessionId` and a new 16-byte `grantNonce`. The Server answers with a plaintext `control_result`. The Agent accepts it once, within eight seconds and only with the same nonce, and then opens its own input gate.
4. The Agent sends the Viewer an encrypted `control_result` with `sessionId`, `requestId` and `outcome`: `approved`, `denied`, `timeout`, `rate_limited` or `unavailable`.

The Viewer must rely only on the encrypted result. The session keys and counters do not change.

## Test vector

These values were produced by running the reference implementation with fixed test keys and an all-zero GCM nonce. Never use a fixed nonce or these keys in a real session.

### Inputs

| Input | Value |
| --- | --- |
| session, device, viewer ID | `session-vector`, `device-vector`, `viewer-vector` |
| viewer Ed25519 seed | 32 bytes of 0x11 |
| Agent Ed25519 seed | 32 bytes of 0x22 |
| viewer P-256 private key | hex `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20` |
| Agent P-256 private key | hex `a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf` |
| grant nonce | 32 bytes of 0x33 |
| grant | `assistance`, guest `true`, `screen,control`, expiry 1800000000 |

### Identity and signatures

| Item | Value |
| --- | --- |
| viewer identity key | `0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc` |
| Agent identity key | `oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA` |
| viewer fingerprint | `SHA256:ELpoLIrRNROXHotWiBqri9cCu4B3luyoGTLHNalNbm0` |
| viewer ephemeral key | `BFFcPW6545a5BNP-yn9U_c0MwemXvzddylFa0KbDtANfRTa-OlDzGPv5pUdZAqIhUCvvDVfgjFOyzApW8X2fk1Q` |
| Agent ephemeral key | `BA0JGKBBmEdGBWFbbfkP3LNHkfs-y4IvSybrbk_EURudGbkMG4PAw1z7uzHq0yu1KuM2IvV-PMFjgJfOl_Qwuro` |
| grant signature | `kZWw6Pk0_U3YPdW0AVJHe7gFArZys9lRkIdVqgWg4F1l5b4C9Dbm1eSWZ81pLr6__BRthIDcSnacUDUsjJ5-Ag` |
| viewer ephemeral-key proof | `o0Ea0zz6Za0htXDHqTwaLD_RVumSS0ZqPTOJpnyXkSw8QI78uTkZN57Mf_56Iw27WPazNrPl26CvJ_rYCVUhBQ` |
| Agent key proof | `wyBVF_XQE-Ni_lR-CvafCB-XCwZdNoYPVge5ve8vx6REQ-b5m3pKDZX5bPSB4JpxWn4thqcdvhcL8H2soPe_Bw` |

### Session keys (hex)

| Item | Value |
| --- | --- |
| ECDH shared secret | `7113af48aab03bbe7c68387564e8ca74b5abfe97374454639ce02f118f16177c` |
| salt | `04210515931dfa3e230c88e0cb5473671809544f50d8dfc01f2bcba93eb5e1b6` |
| screen | `5dc7519497e8b726ef72411ed4d127a49c17032bc20bcb586b0f0115984e0649` |
| control | `b7b636e17f15b3cc6221f82ce687f02a4d1b0d6405c40acfdd509ea6e52cb69d` |
| clipboard, Viewer to Agent | `c5b4b9c5b2e3892a9e90fa85608ecc4b621a1b4c94f527eb7fc90e5bedcdcd04` |
| clipboard, Agent to Viewer | `b5d646205f0d9c6ac3c08fd2002a3be038d7c5f85aedee34275cd7ccd45f64df` |
| metadata, Viewer to Agent | `f3c41acf94f9e768800e79f47b51f6a5fe988ed82f92ccf71b1d0f47b813928d` |
| metadata, Agent to Viewer | `35d81d191db758ae8022201f20a644a47a247b6fd6f3530ab43b95310a3fa670` |
| files, Viewer to Agent | `ecb8e07d03ebec782233a36417cd862d62676da174d9c38ea137f7681e59639f` |
| files, Agent to Viewer | `06ae3ddbb723b7567af35d4c3647ea6a14536e2c9bf2da68a2c2b525679617a6` |
| terminal, Viewer to Agent | `8c23a521ffaf0cefd23c58b2355458bdb284ab8721bc71e66ba138a04d76d9bc` |
| terminal, Agent to Viewer | `1186b988161df7f23702f65abd0686e4847573fc9a45f142f01ae55b97ca2afb` |
| ports, Viewer to Agent | `0266e3023b2853dc3cfbbd23a6d9528ca276509ad5ad7131e27de11e26892993` |
| ports, Agent to Viewer | `6041d73d1b5f0fa9fac268277435fdcdb9cdc12d895130731efef21ac14318b3` |
| audio, Agent to Viewer | `3361cd3f8fabf56e579fdf4e9ddeedd6b610d853415e41e35fb9a64946c7e96e` |

### Records (hex, sequence 1)

Screen stream, plaintext `vector-screen`:

```text
4f464331000000000000000100000000000000000000000092a55297da5117f09869dbb3b424876e3763abf1523388736fe1a8052d
```

Metadata stream from Viewer to Agent, plaintext `{"type":"screen_demand","sessionId":"session-vector","demand":"active","revision":1}`:

```text
4f4643310000000000000001000000000000000000000000e3ab0fa1817c441436f303a79a190402369ea171bad96f74cd68eadcc5548e1aea430504b9a61c2cb9445f12dcc3768a5fbed0162e14183a6eb816dce5ecfd5de2ca4f2dcbe35daaef4bb95c11c98ce3aebf7e772674924d874de3a66681b71d38a4bb67
```

### Assistance code

The same IDs, viewer identity key and grant values, mode `control`, code `123456`. The Agent P-256 key is the exchange key with expiry 1800000000, and the viewer P-256 key is the key of the response.

| Item | Value |
| --- | --- |
| derived key (hex) | `8db258c94748fefd2ef9477b74c2ccdfa78b9736790216e5f3acdb1d369e6f38` |
| `assistanceCiphertext` | `AAAAAAAAAAAAAAAATluM-hLL6POcClWA2xZ2JokUZ5zDnA` |

## Source

* `internal/assistancecrypto/exchange.go`
* `internal/protocol/ws.go`
* `internal/protocol/assistinvite.go`
* `internal/relay/hub.go`
* Client and host code, not published
