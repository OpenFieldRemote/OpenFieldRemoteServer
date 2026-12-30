# 05 Input and data

**Status:** input, clipboard and file protocols are implemented in the retained code. Terminal, port forwarding, wake and power are retained capabilities outside the Phase 1 product scope. A client must not advertise a capability it cannot execute.

Every message in this section is the plaintext of an encrypted record (03). A transfer ID, request ID or connection ID is 16 random bytes in Base64URL without padding (22 characters). The `error` fields contain text for people, currently in Chinese. A client should use `errorCode`.

## Keyboard, pointer and touch

The Viewer sends input in the **control** stream, one event per record:

`{"type":"input","input":{"kind":"key","code":"KeyA","key":"a","down":true}}`

The event fields are `kind`, `x`, `y`, `button`, `deltaX`, `deltaY`, `code`, `key`, `down`, `text`, `codes` and `requestId`. A missing field means zero, false or empty. The host silently drops an invalid event.

| Kind | Rules |
| --- | --- |
| `pointer_move`, `pointer_down`, `pointer_up` | `x`, `y` 0..1, `button` 0..4, no `requestId` or `codes`. |
| `wheel` | `deltaX`, `deltaY` −2000..2000, no `requestId` or `codes`. |
| `pointer_click` | `x`, `y` 0..1, `button` 0..4, `requestId` required, nothing else. |
| `wheel_step` | `deltaY` exactly −120 or 120, `requestId` required, nothing else. |
| `key` | `code` from the list below, `down`, `key` at most 16 bytes, no `text`, `requestId` or `codes`. |
| `key_chord` | `codes` with 2..5 entries: one to four different modifiers, then one key that is not a modifier. `requestId` optional, nothing else. |
| `text` | `text` with 1..1,024 bytes of UTF-8 and at most 256 code points, without control characters or line and paragraph separators. `requestId` optional, nothing else. |

In a chord, the left and right key of a modifier count as the same modifier.

`code` is a physical key name as in the DOM `KeyboardEvent.code`:

* `KeyA`..`KeyZ`, `Digit0`..`Digit9`, `Numpad0`..`Numpad9`, `F1`..`F12`
* `Backquote`, `Minus`, `Equal`, `BracketLeft`, `BracketRight`, `Backslash`, `Semicolon`, `Quote`, `Comma`, `Period`, `Slash`
* `Enter`, `NumpadEnter`, `Tab`, `Space`, `Backspace`, `Delete`, `Escape`, `Insert`, `Home`, `End`, `PageUp`, `PageDown`
* `ArrowLeft`, `ArrowRight`, `ArrowUp`, `ArrowDown`
* `ShiftLeft`, `ShiftRight`, `ControlLeft`, `ControlRight`, `AltLeft`, `AltRight`, `MetaLeft`, `MetaRight`, `CapsLock`
* `NumpadAdd`, `NumpadSubtract`, `NumpadMultiply`, `NumpadDivide`, `NumpadDecimal`

Coordinates are relative to the selected display: 0,0 is the top left and 1,1 the bottom right. The host maps them to its desktop.

An event with a `requestId` is answered in the metadata stream with `input_receipt`: `sessionId`, `requestId`, `status` (`applied` or `rejected`) and `reason` (`applied`, `queue_full`, `paused`, `authorization_changed`, `screen_unavailable`, `input_unavailable`, `input_invalid` or `backend_failed`).

The host may merge consecutive `pointer_move` events into the last one, and add consecutive `wheel` events, limited to ±2000. It does not merge other events. A client sends a release for every pressed key and button when it loses focus, changes the route or cancels a touch. The host also releases everything when a session loses control, ends or changes its route.

`input_pause_status` with `paused` (Agent to Viewer, metadata) says whether the host currently ignores input from this session.

## Clipboard

The **clipboard** stream carries text requests, image requests and image chunks. Nothing is synchronized automatically by the protocol. The Viewer always starts the exchange.

### Text

The Viewer sends `{"action":"read"}` or `{"action":"write","text":…}`. The host answers `read_result` with `text`, or `write_result`. A failed answer has `errorCode` `clipboard_host_unavailable` or `clipboard_invalid_text`. Text is valid UTF-8 without NUL and at most 32,768 bytes. The complete JSON, including escapes, is at most 33,280 bytes. Unknown fields are rejected.

### Images

Only one static PNG is allowed: at most 8 MiB, at most 8,192 pixels on each side and at most 16,777,216 pixels in total. Animated PNG and data after the last chunk are rejected.

Image bytes are sent in OFI1 chunks:

| Bytes | Size | Field |
| ---: | ---: | --- |
| 0–3 | 4 | magic `OFI1` |
| 4–19 | 16 | transfer ID, raw bytes |
| 20–27 | 8 | offset, uint64 big-endian |
| 28… | 1..24,576 | PNG bytes |

Control messages are JSON with `action` and `transferId`, without unknown fields:

* **Read from the host.** Viewer: `image_read_start`. Host: `image_read_ready` with `size`, `digest`, `width` and `height`, then the chunks in order, then `image_read_complete`. There are no acknowledgements. If sending takes longer than 15 seconds, the host stops without a message, so the Viewer needs its own timeout.
* **Write to the host.** Viewer: `image_write_start` with `size`, `digest`, `width` and `height`. Host: `image_write_ready`. Viewer: the chunks in order, then `image_write_commit`. Host: `image_write_complete`. The host drops an upload after 15 seconds without a chunk or after two minutes.
* **Cancel.** Viewer: `image_cancel`. Host: `image_cancelled`.

`digest` is the SHA-256 of the PNG in 64 lowercase hexadecimal digits. A session can have one image transfer at a time. Failures are `image_read_failed` and `image_write_failed` with `errorCode` `clipboard_image_invalid`, `clipboard_image_busy`, `clipboard_image_timeout` or `clipboard_host_unavailable`.

## File transfer

JSON control messages and data chunks both travel in the **files** stream. A plaintext that starts with `OFF1` is a chunk, anything else is JSON. Control messages have a `type` and no unknown fields. The host ignores an invalid message.

| Bytes | Size | Field |
| ---: | ---: | --- |
| 0–3 | 4 | magic `OFF1` |
| 4 | 1 | version 1 |
| 5–7 | 3 | reserved, zero |
| 8–23 | 16 | transfer ID, raw bytes |
| 24–31 | 8 | offset, uint64 big-endian |
| 32… | 0..40,960 | file bytes |

A chunk is empty only for an empty file, which is sent as exactly one empty chunk at offset 0.

### Names and folders

A file is at most 64 MiB (67,108,864 bytes). A name is a UTF-8 basename of 1..180 bytes without control characters, `/` or `\`. It is not `.` or `..` and does not start with `.openfield-upload-`.

Without `folder`, uploads go to the host's Inbox and downloads come from its Outbox. A host can also share up to eight folders. The Viewer addresses them with `folder: {"root":…, "path":…}`. `root` is an ID from `files_list_result`. `path` is empty or a relative path with `/`. In shared folders, names that start with `.` or contain `:` are not accessible. The host never sends absolute paths. It rejects symbolic links and special files and never replaces an existing file.

### Listing

| Request | Answer |
| --- | --- |
| `files_list` | `files_list_result` with `files` (`name`, `size`, `modifiedAt`, at most 64) and `roots` (`id`, `name`) |
| `files_browse` with `transferId`, `folder` and optional `after` | `files_browse_result` with the same `transferId`, `files`, `folders` (names) and `next`. At most 32 entries. Pass `next` as `after` for the next page |
| `directories_list` | `directories_list_result` with `directories` (`name`, `entries`, `size`, `modifiedAt`, at most 64) from the Outbox |

Empty lists and zero values are omitted.

### Upload

1. Viewer: `file_upload_start` with `transferId`, `name`, `size`, `digest` (SHA-256 in 64 hexadecimal digits), optional `folder` and, to resume, `resumeToken`.
2. Host: `file_upload_resume_ready` with `resumeToken`, `offset`, `expiresAt` and `resumed`. For a guest, who cannot resume, it is `file_upload_ready` with only the transfer ID.
3. Viewer: chunks in order from `offset`. They are not acknowledged. Each chunk must start where the previous one ended.
4. Host: after the last byte it checks the digest, stores the file and sends `file_upload_complete`. The Viewer sends no final message.

### Download

1. Viewer: `file_download_start` with `transferId`, `name` and optional `folder`. To resume, it adds `resumeToken`, `size`, `digest` and `offset`.
2. Host: `file_download_resume_ready` with `name`, `size`, `digest`, `resumeToken`, `offset`, `expiresAt` and `resumed`. For a guest it is `file_download_ready` with `name`, `size` and `digest`.
3. Host: one chunk. Viewer: `file_download_ack` with `transferId` and `offset`, the position after that chunk. The host waits up to 30 seconds for each acknowledgement before it sends the next chunk. The acknowledgement of an empty file has `offset` 0. The field must be present.
4. Host: `file_download_complete`.
5. Viewer, only if the transfer is resumable: after checking the digest and storing the file, `file_download_commit`. Host: `file_download_committed`, and it deletes the resume state.

A session can have one upload and one download at a time.

### Directories

`directory_upload_start` and `directory_download_start`, and the `directory_…` forms of all the messages above, transfer one directory as a single OFD1 file. They have no `folder`. The ready message of a download also has `entries`. A guest can upload a directory but not download one.

OFD1 is `OFD1`, a uint32 big-endian manifest length (1..262,144), the manifest and then the contents of all files in manifest order, uncompressed and without separators. The manifest is

`{"version":1,"entries":[{"path":"a","kind":"directory","size":0},{"path":"a/b.txt","kind":"file","size":3}]}`

* The complete OFD1 file is at most 64 MiB. `size` and `digest` in the messages describe this file.
* Entries are sorted by the bytes of `path`, without duplicates. At most 1,024 entries, 1,024 bytes and 16 levels per path. Every parent directory has its own entry before its contents.
* `path` uses `/`, is relative, and each part is a valid name that does not start with `.openfield-directory-`.
* `kind` is `directory` or `file`. A directory has size 0.
* The JSON must be byte for byte what the Go `encoding/json` package writes: this field order, no white space, and `<`, `>`, `&`, U+2028 and U+2029 escaped as `\u003c`, `\u003e`, `\u0026`, `\u2028` and `\u2029`. The host compares the bytes and rejects any other form.

### Resuming

A resume token is 32 random bytes in Base64URL and expires after 24 hours. The host keeps at most eight resumable transfers in total. A token works only for the same viewer, name, size, digest and folder. Download offsets are a multiple of 40,960 or the end of the file. For uploads the host chooses the offset.

The host binds the token to an owner value that it calculates itself and does not send: Base64URL(SHA-256(`openfield-file-resume-owner-v1` + NUL + length + viewer ID + length + viewer fingerprint)). Each length is a uint32 big-endian byte count. Terminals use the same form with `openfield-terminal-resume-owner-v1`. A guest has no owner and cannot resume.

### Other messages

* `file_cancel` with `transferId` aborts a transfer and deletes its resume state. The answer is `file_cancelled`.
* `file_clipboard_copy` with `transferIds` (1..16 uploads completed in this session, of which the host remembers the last 16) puts the files on the host clipboard. It also requires the `clipboard` capability. The answer is `file_clipboard_copy_result`.
* Failures are the name of the operation with `_failed`, for example `file_upload_failed`, `file_download_failed` or `files_browse_failed`. The `errorCode` is `invalid_transfer`, `file_too_large`, `file_exists`, `file_unavailable`, `digest_mismatch`, `transfer_busy`, `resume_unavailable`, `resume_limit`, `transport_unavailable`, `host_storage_unavailable` or `clipboard_host_unavailable`.

## Terminal

The **terminal** stream carries strict JSON without duplicate or unknown fields, at most 24 KiB per message. `data` is Base64URL without padding.

| Viewer request | Fields | Answer |
| --- | --- | --- |
| `terminal_open` | `columns` 20..400, `rows` 5..200 | `terminal_opened` with the size |
| `terminal_input` | `data`, 1..16,384 bytes decoded | none |
| `terminal_resize` | `columns`, `rows` | `terminal_resized`, only after `terminal_receipts` |
| `terminal_receipts` | none | `terminal_receipts_enabled` |
| `terminal_close` | none | `terminal_closed` |
| `terminal_detach` | none | `terminal_detached` with `taskId`, `resumeToken`, `createdAt` and `expiresAt` |
| `terminal_resume` | `taskId`, `resumeToken` | `terminal_resumed` with `taskId`, `createdAt`, `expiresAt`, `bufferedBytes` and `truncated`, then the buffered output |

The host sends `terminal_output` with `data` of at most 16,384 decoded bytes, and `terminal_closed` with `reason` and, when known, `exitCode`. Errors are `terminal_error` with `errorCode`: `invalid_terminal_request`, `invalid_terminal_input`, `terminal_not_allowed`, `terminal_not_open`, `terminal_already_open`, `terminal_capacity_reached`, `terminal_unavailable`, `terminal_unsafe_host`, `terminal_start_failed`, `terminal_retention_unavailable`, `terminal_retention_capacity`, `terminal_resume_invalid` or `terminal_resume_expired`.

A session has one terminal, and a host at most eight, detached ones included. If eight inputs are waiting, the next one closes the terminal with `input_backpressure`. At most four terminals can be detached. A detached terminal lives 15 minutes and keeps the last 256 KiB of output. Each token works once and only for the same viewer. Guests cannot detach. A terminal that is not detached ends with the session.

## Port forwarding

The **ports** stream carries strict JSON, at most 40 KiB per message. The Viewer chooses the `connectionId`.

* Viewer: `port_open` with `connectionId` and `port`. Host: `port_opened`, or `port_error` with `errorCode`.
* Both: `port_data` with `connectionId` and `data`, 1..24,576 bytes decoded, Base64URL. The Viewer must wait for `port_opened`, otherwise the host closes the connection with `data_before_open`.
* Viewer: `port_close`. The host does not answer. When the host closes a connection it sends `port_closed` with `reason`.

The error codes are `invalid_port_request`, `invalid_port_data`, `ports_not_allowed`, `port_not_allowlisted`, `port_connection_exists`, `port_connection_missing`, `port_capacity_reached`, `port_connect_failed` and `native_intent_denied`.

The host connects only to 127.0.0.1 and only to TCP ports that its owner allowed, at most 16. The Viewer cannot send a host name or address. A host has at most 32 connections and a session at most eight. The connection attempt ends after five seconds. If more than eight data messages wait for the target, the host closes the connection with `input_backpressure`. Removing a port from the list closes its connections at once.

## Wake and power

Both use the **metadata** stream and strict JSON.

**Wake.** After `secure_ready` the host sends `wake_targets` with `targets` (`id`, `label`), if it has any. The Viewer sends `wake_request` with `sessionId`, `targetId` and `requestId`. The host answers `wake_result` with `requestId` and `status`: `accepted`, `denied`, `busy` or `failed`. One request every 30 seconds is allowed per session. The Viewer never sees or sends a hardware address, destination or port. A host has at most 16 targets with labels of at most 48 characters. It sends the magic packet three times to UDP port 9 on at most 32 local IPv4 broadcast addresses. `accepted` means only that the operating system took the packet, not that the computer woke up.

**Power.** The Viewer sends `power_request` with `sessionId`, `requestId` and `action` (`shutdown` or `restart`). The host answers with one or more `power_result` messages containing `requestId`, `status` and `expiresAt`:

* `pending_local`: the person at the host has 20 seconds to approve. This step depends on the host settings.
* `scheduled`: the action starts in ten seconds and can still be cancelled at the host.
* `requesting`, then `requested` or `failed`: the operating system was asked.
* `denied`, `canceled` or `busy`: nothing happens. One request every 60 seconds is allowed per session, and one at a time per host.

Guests never receive the power capability.

## Source

* `internal/protocol/ws.go`
* Client and host code, not published
