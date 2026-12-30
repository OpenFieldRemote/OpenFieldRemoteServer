# 01 Accounts and devices

**Status:** implemented. This section describes the email-code, device, viewer-key and assistance HTTP APIs of the server. Password, passkey, TOTP, OIDC, native-handoff and team-policy routes also exist in the server. They are retained features that a phase 1 client does not need, and they are not specified here.

In this section times in HTTP responses are RFC 3339 strings unless a field is marked "Unix seconds". "Base64URL" means the raw URL alphabet without padding.

## HTTP conventions

* **Transport.** Login, enrollment, trust changes and assistance need HTTPS. A direct loopback connection may use plain HTTP. The loopback exception does not apply when the request carries forwarding headers or comes from a configured trusted proxy. Otherwise the answer is 426 with `{"error":"TLS is required for remote login"}` or a similar text naming the operation.
* **Origin.** A request without an `Origin` header is accepted. If `Origin` is present, its scheme and host must equal those of the request. Otherwise the answer is 403 `{"error":"origin not allowed"}`.
* **Bodies.** JSON request bodies have a size limit per route. Unknown fields and more than one JSON value are rejected.
* **Method.** A wrong method gives 405 with an `Allow` header and a plain-text body.
* **Login.** Signed-in routes read the `openfield_session` cookie. A native client sends it in a `Cookie` header. Without a valid session most routes answer 401 `{"error":"authentication required"}`. A few newer routes use the code `authentication_required` instead: `/api/v1/account/logins`, `/api/v1/enrollment-tokens` when the session ended during the call, and the presence socket. A role that is not allowed gives 403 `{"error":"insufficient role"}`.
* **Caching.** Signed-in `/api/v1/` responses carry `Cache-Control: no-store`.
* **Account context.** Signed-in responses carry `X-OpenField-Account-Context`. A client may send the value back. If it no longer matches the account of the cookie, the answer is 409 `{"error":"account context changed","code":"account_context_changed"}`.
* **Errors.** `error` is a stable code on the email, resume and assistance routes, and an English sentence on the older device and viewer routes. Use the HTTP status first.

Roles are `owner`, `admin`, `member` and `auditor`.

`GET /api/v1/server-info` needs no login and returns `{entryAddresses,name,version,availableVersion,releaseNotes,fingerprint,registration,mail}`. `GET /api/v1/config` includes `emailLogin:{available,mail,registration,codeLength,codeTtlSeconds,resendAfterSeconds}`.

## Email-code login

### Request a code

`POST /api/v1/auth/email-code` with `{email,locale}`, at most 2048 bytes.

The address is trimmed and lower-cased. It must be ASCII and at most 64 bytes. The local part uses `[a-z0-9._+-]` without a leading, trailing or double dot. The domain needs a dot, and its labels use `[a-z0-9-]` without a leading or trailing hyphen. A `locale` that starts with `zh` selects Chinese mail, any other non-empty value English.

Success is 200:

```json
{"sent":true,"queued":true,"expiresIn":600,"resendAfter":60}
```

The mail has been queued at this point, not necessarily delivered.

| Rule | Value |
| --- | --- |
| Code | six decimal digits from a cryptographic random source |
| Storage | HMAC-SHA256, keyed with a random 32-byte secret of this server, over `openfield-email-code-v1\n` + email + `\n` + code |
| Lifetime | 600 seconds, one use. A new code replaces the previous one. |
| Resend | after 60 seconds |
| Requests | 5 per address and hour, 20 per source IP and hour |
| Wrong codes | 5 lock the address for 900 seconds and discard the code. Requesting a new code does not reset the count. |

| Status | `error` | Meaning |
| ---: | --- | --- |
| 400 | `invalid_email` | malformed address or body |
| 403 | `account_disabled`, `registration_closed` | |
| 429 | `rate_limited` | with `retryAfter` in seconds and a `Retry-After` header. Also used while the address is locked. |
| 500 | `internal_error` | |
| 503 | `mail_unavailable` | mail is not configured or the queue is full |

An operator can configure one review account with a fixed code. No mail is sent for it. The same limits apply.

### Log in

`POST /api/v1/auth/email-login` with `{email,code,clientName,remember,browser}`, at most 2048 bytes. `clientName` is trimmed and has at most 80 Unicode code points. A new address creates an account if the server's registration policy (`open`, `invite` or `domain`) allows it.

Success is 200 with the session cookie and:

```json
{"authenticated":true,"newAccount":false,"email":"user@example.com","resumeToken":"<token>"}
```

`resumeToken` is present only with `remember:true` and `browser:false`. It can be missing even then, because the login still succeeds if the server cannot issue one.

| Status | `error` | Extra fields |
| ---: | --- | --- |
| 400 | `invalid_request`, `invalid_email`, `invalid_client_name` | |
| 401 | `invalid_code` | `attemptsLeft` |
| 403 | `account_disabled`, `registration_closed` | |
| 410 | `code_expired` | |
| 423 | `locked` | `retryAfter`, `Retry-After` header |
| 429 | `rate_limited` | `retryAfter` |
| 503 | `session_unavailable` | |

### Cookies

| Cookie | Attributes | Lifetime |
| --- | --- | --- |
| `openfield_session` | `HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure` on HTTPS | 12 hours. With `browser:true` and `remember:false` the cookie has no expiry of its own. |
| `openfield_resume` | `HttpOnly`, `SameSite=Strict`, `Path=/api/v1/auth/` | 90 days. Set only with `browser:true` and `remember:true`. |

Login sessions are held in server memory. A server restart ends them, and a remembered client then uses its resume token. An account has at most 64 sessions. The oldest is removed first.

## Resume and sign out

`POST /api/v1/auth/resume` with `{token,browser,clientName}`. A native client sends its token. A browser sends `browser:true` and uses the `openfield_resume` cookie. Success sets a new session cookie and returns `{authenticated:true,email}`, plus the new `resumeToken` for a native client. There is no `newAccount` field.

* A token is 32 random bytes in Base64URL. The server stores its SHA-256 digest.
* Every use replaces the token and starts a new 90-day lifetime. Store the new token before discarding the old one.
* The previous token is accepted once more within 60 seconds, in case the response was lost.
* An account has at most 20 tokens. The least recently used is removed first.
* An unknown, expired or used token, or a disabled account, gives 401 `resume_invalid`.
* 30 attempts per source IP and hour. Beyond that 429 `rate_limited` with `retryAfter` in the body. This response may lack a `Retry-After` header.

| Route | Result |
| --- | --- |
| `POST /api/v1/auth/forget` with `{token,browser}` | Revokes one resume token: the one in the body for a native client, the one in the cookie for a browser. Always 204 after the origin and TLS checks. |
| `POST /api/v1/auth/logout` | Ends the current session and revokes the browser's resume token. 204. A native client also calls `forget`. |
| `GET /api/v1/auth/session` | `{required,authenticated,user,principal}`. `principal` is `{userId,username,displayName,role,sessionId}`. No token is returned. |
| `GET /api/v1/auth/sessions` | `{sessions:[{id,userId,username,displayName,role,name,remoteIp,createdAt,lastSeenAt,expiresAt,current,remoteConnections,nativeScope?}]}` for the account. |
| `POST /api/v1/auth/sessions/revoke-others` | `{revoked:<count>}`. Ends all other sessions and deletes **all** resume tokens of the account, including the caller's. |
| `POST /api/v1/auth/sessions/{id}/revoke` | `{revoked:true,reauthenticate:<bool>}`. `reauthenticate` is true if it was the current session. 404 if unknown. |
| `POST /api/v1/auth/sessions/{id}/rename` with `{name}` | `{renamed:true}` |
| `GET /api/v1/account/logins` | `{devices:[{id,name,lastSeenAt,current}],selfErasure}` |
| `POST /api/v1/account/logins` with `{id}` or `{others:true}` | Signs out one or all other login devices. 400 `invalid_device`, 404 `unknown_device`. |

## Recent authentication

Some routes need an authentication within the last 5 minutes, from the same session and the same source IP. An email login counts. A resume counts only for registering a viewer key. If it is missing, the answer is 428:

```json
{"error":"recent authentication required","code":"recent_authentication_required"}
```

* `GET /api/v1/auth/reauth` returns `{reauthentication:{recent,method?,verifiedAt?,expiresAt?},windowSeconds:300,methods:{email,password,passkey,totp,oidc}}`.
* `POST /api/v1/auth/reauth/email-code` with `{locale}` sends a code to the account's address. An account without an address gets 409 `account_has_no_email`.
* `POST /api/v1/auth/reauth/email` with `{code}` returns `{reauthentication}`.

## Host enrollment and identity

A host creates an Ed25519 key pair and a device ID that matches `^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`.

1. `POST /api/v1/enrollment-tokens`, signed in as `owner`, `admin` or `member`. No body and no recent authentication are needed. The answer is 201 `{token,enrollment:{id,createdAt,expiresAt,maxUses,uses,createdBy}}`. The token is valid for 10 minutes and one use. The server stores its SHA-256 digest.
2. The host connects to `/ws/agent` and sends the token as `token` in `agent_hello`, see [02](02-signaling.md). The server consumes it when it registers the unknown device ID with this public key. The account that created the token owns the device and has `control` access.
3. Later connections prove the same key and need no token.

By default the enrolled host is linked to the login that created the token. When the device is removed or revoked, the server also ends that login and its resume token. Use `POST /api/v1/enrollment-tokens?purpose=external` to create a token for another computer. It has no such link. A token requested by a browser never has one. `GET /api/v1/enrollment-tokens` returns `{tokens}` to `owner` and `admin`.

**Key rotation.** A known device can change its key. `agent_hello` then carries `previousPublicKey` and `keyRotationSignature`, the old key's Ed25519 signature over `openfield-agent-key-rotation-v1\n` + device ID + `\n` + old public key + `\n` + new public key, with both keys in Base64URL. Repeating a rotation that was already stored is accepted.

**Key fingerprint.** `SHA256:` + Base64URL of the SHA-256 digest of the 32 key bytes.

**Device number.** People can use nine digits instead of a device ID. If the ID itself has nine digits and no leading zero, the number is the ID. Otherwise it is `100000000 + (n mod 900000000)`, where `n` is the first 8 bytes, big-endian, of SHA-256(`openfield-device-number-v1\n` + device ID).

## Devices

`GET /api/v1/devices` returns `{devices,controllers}`. It lists active devices that the account added or that were shared with it. Server roles do not add devices to this list.

| Fields of a device | Meaning |
| --- | --- |
| `id`, `name`, `platform`, `version`, `status`, `createdAt`, `lastSeenAt`, `lastConnectedAt?`, `revokedAt?` | Stored device record. |
| `identityKey`, `keyFingerprint` | The host's Ed25519 public key in Base64URL. A viewer pins this key. There is no `publicKey` field. |
| `identityKeyRotations?` | `[{previousKey,publicKey,signature,rotatedAt}]`, oldest first, at most 32. |
| `alias`, `group`, `notes`, `favorite`, `settingsAt?`, `sortOrder`, `revision` | The caller's display preferences. |
| `online`, `viewers`, `connectedAt?`, `width?`, `height?` | Current connection. |
| `controllerName?`, `controlStartedAt?` | Who controls it now. |
| `accountAccess` | `control` or `view`. |
| `canRemove`, `remotePower` | Whether the caller may remove it, and whether it accepts restart and shutdown. |
| `teamTrustPolicy`, `teamTrustPolicyAck?` | Retained team-policy feature. |

`controllers` lists signed-in phones and tablets as `{id,name,platform,online,current,lastSeenAt}`. The server recognises them by a `clientName` of the form `<model> · Android`, `· iOS` or `· iPadOS`. `online` is true for the caller, for a connected one, and for one seen in the last 45 seconds.

| Route | Who | Body and result |
| --- | --- | --- |
| `GET /api/v1/admin/devices` | owner, admin | `{devices}` with all devices. |
| `POST /api/v1/account/devices/{id}/settings` | owner, admin or member with access | `{alias,group,notes,favorite,sortOrder}`, at most 8192 bytes. Replaces the whole record. `alias` ≤80, `group` ≤40, `notes` ≤500 code points, no NUL, no line breaks in `alias` and `group`. Returns `{revision}`. 400 `invalid_settings`, 401 `session_expired`, 404 `device_unavailable`. |
| `POST /api/v1/account/devices/{id}/remove` | the account that enrolled it | `{"confirm":true}`. 204. 400 `confirmation_required`, 404 `device_unavailable`. |
| `POST /api/v1/devices/{id}/settings` | owner, admin | Server-wide defaults `{alias,group,notes,favorite}`, at most 4096 bytes. Returns `{device}`. |
| `POST /api/v1/devices/{id}/revoke` | owner, admin, with recent authentication | 204. 404 if there is no active device. |

Remove and revoke both disconnect the host and close its sessions with `device_revoked`. Both are permanent: the device ID cannot enroll again, so a host needs a new ID. Both also end the login linked to the host. Remove needs no recent authentication.

`GET` and `POST /api/v1/account/tools` read and store the order of the tools `files`, `watch` and `terminal` as `{tools}`. `GET /api/v1/account/history` returns the connection history.

To learn when an offline device comes online, use the presence socket in [02](02-signaling.md#presence-socket) instead of polling.

## Viewer identity enrollment

A controller creates one Ed25519 key per server and registers it with the account.

`POST /api/v1/viewer-identities` as `owner`, `admin` or `member`, at most 4096 bytes:

```json
{"id":"example-viewer","name":"Example","publicKey":"<Base64URL, 32 bytes>","signature":"<Base64URL, 64 bytes>"}
```

* `id` follows the same pattern as a device ID.
* `name` has 1 to 80 Unicode code points. The server trims it before checking the signature, so sign the trimmed name.
* `signature` is Ed25519 over `openfield-viewer-enrollment-v1\n` + id + `\n` + name + `\n` + publicKey.

The answer is `{viewer:{id,name,publicKey,keyFingerprint,status,createdAt,lastSeenAt,revokedAt?},created}`, with 201 for a new identity and 200 for a known one. A new identity needs recent authentication by email or resume. Registering the same key again needs none and updates the name, so a client can do this at every start.

Errors: 400 for a malformed request or a wrong proof, 409 `viewer identity cannot be registered` if the ID is revoked, has another key or belongs to another account, and 428 for missing recent authentication.

`GET /api/v1/viewer-identities` returns `{viewers}` with the caller's own identities, including revoked ones. `POST /api/v1/viewer-identities/{id}/revoke` works on own identities, needs recent authentication (a resume is not enough) and returns 204. It closes the live sessions of that key with `viewer_identity_revoked`. A revoked ID cannot be registered again.

## Assistance

Assistance needs no account on the helper's side. The host publishes an invitation over its WebSocket: an 8-character ID in Crockford Base32, a digest of a six-digit code, and a signed share.

* Digest: Base64URL of SHA-256(`openfield-assist-invite-v1\n` + ID + `\n` + code). Six digits can be tried offline, so the digest does not hide the code from the server operator.
* Input rules for an ID: case does not matter, `I` and `L` mean `1`, `O` means `0`, spaces and hyphens are ignored. Spaces in the code are ignored.
* An invitation lasts at most 30 minutes (the server allows 30 more seconds for clock differences). An administrator can set a shorter time.
* The share is `{version:2,deviceId,agentKey,capabilities,expiresAt,nonce,signature}` with `expiresAt` in Unix seconds and a 24-byte `nonce`. Its signature is specified in [03](03-session-security.md).

### Redeem an invitation

`POST /api/v1/assist/redeem` with `{id,code}`, at most 1024 bytes. `id` is the invitation ID or the nine-digit device number. Success is `{deviceId,name,agentKey,share}`.

| Status | `error` | Meaning |
| ---: | --- | --- |
| 400 | `invalid_request` | |
| 401 | `invalid_code` | with `attemptsLeft` |
| 409 | `device_offline` | |
| 410 | `invite_expired` | unknown, malformed, expired, used or switched off |
| 429 | `invite_locked` | the fifth wrong code. The invitation is deleted and the host is asked to create a new code. |
| 429 | `rate_limited` | 20 failures per source IP in 10 minutes. Unknown IDs count as failures. |

Redeeming does not use the invitation up. The helper continues as a guest with the share, see [02](02-signaling.md). The code is checked twice: here against the digest, and by the host during the sealed exchange. The invitation is used up when the host has decided on that request, except after a wrong code or while the host blocks code checks.

`/a/<ID>` on the server is a web page for the same invitation.

### Fixed access

A host user can set a reusable password for access without an invitation. `POST /api/v1/assist/fixed` with `{deviceId}` (device ID or device number) returns `{deviceId,agentKey,share}` if the host has this switched on. The answer grants no access, and the password is never sent to this route. The guest sends `F-` + password only to the host, in the sealed exchange. The password is six digits, or at least 8 characters from letters, digits and `-`. With the prefix it has at most 32 characters.

Errors are 409 `device_offline`, 410 `invite_expired` (also when it is switched off) and 429 `rate_limited`. Every request counts toward 20 per source IP in 10 minutes. The current native apps use this route.

## Account authorization

For a signed-in viewer (`authorization` `device_trust`) the server requires all of the following:

* The account is enabled, has no security reset pending and is not an `auditor`.
* The account has access to the device, directly or through a device group. The result is `control` or `view`.
* The viewer key is registered to this account and is not revoked.
* With `view` access only `screen` and `audio` may be requested. `control` permits all capabilities.

The roles `owner` and `admin` open no devices of other accounts. Only the account that enrolled a device can share it. Another account gets 403 with `code` `not_device_owner`.

The server writes `accountAccess` and `viewerSince`, the registration time of the viewer key in Unix seconds, into `session_request`. A viewer cannot supply either field. The host then applies its own policy. If its user turned this on, it also asks before a viewer connects for the first time. This is off by default, see [03](03-session-security.md).

If the login ends or is revoked, the viewer connections opened with it are closed.

## Source

* `cmd/server/main.go`
* `cmd/server/email_auth.go`
* `cmd/server/resume_auth.go`
* `cmd/server/browser_session.go`
* `cmd/server/web_account.go`
* `cmd/server/trust_mutations.go`
* `cmd/server/devices_handler.go`
* `cmd/server/personal_devices.go`
* `cmd/server/team.go`
* `cmd/server/assist_invite.go`
* `cmd/server/assist_page.go`
* `internal/identity/directory.go`
* `internal/identity/email.go`
* `internal/store/email_auth.go`
* `internal/store/resume_tokens.go`
* `internal/store/device_directory.go`
* `internal/store/team.go`
* `internal/protocol/ws.go`
* `internal/protocol/assistinvite.go`
* `internal/protocol/devicenumber.go`
* `internal/relay/assistinvite.go`
* Client and host code, not published
