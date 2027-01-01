# 04 Media

**Status:** implemented protocol formats. Platform encoder availability is described in 09 and must be negotiated.

Unless another carrier is named, JSON messages in this section are plaintexts of the encrypted metadata stream (03). All multi-byte integers in binary formats are big-endian.

## Screen frames

The plaintext of a screen record is one OFS2 frame: a 64-byte header and a payload. The maximum size, header included, is 16 MiB minus 512 bytes.

| Bytes | Size | Field |
| ---: | ---: | --- |
| 0–3 | 4 | magic `OFS2` |
| 4 | 1 | version `6` |
| 5 | 1 | flags, bit 0 `keyFrame`, other bits zero |
| 6 | 1 | codec ID: 1 JPEG, 2 H.264 Annex B, 3 JPEG patches, 4 HEVC Annex B |
| 7 | 1 | flags, bit 0 `mediaClock`, other bits zero |
| 8–15 | 8 | capture ID, 1..2^53−1 |
| 16–23 | 8 | display epoch, 1..2^53−1 |
| 24–27 | 4 | display index, 0..15 |
| 28–30 | 3 | codec profile, zero for JPEG |
| 31 | 1 | reserved, zero |
| 32–35 | 4 | canvas width |
| 36–39 | 4 | canvas height |
| 40–43 | 4 | payload X |
| 44–47 | 4 | payload Y |
| 48–51 | 4 | payload width |
| 52–55 | 4 | payload height |
| 56–63 | 8 | capture frame, below 2^53, zero unless `mediaClock` is set |
| 64… | variable | payload |

The payload rectangle must lie inside the canvas. A key frame covers the complete canvas from 0,0.

### Codecs

* **JPEG (1).** One complete JPEG, from `FF D8` to `FF D9`, of the payload rectangle. A frame that is not a key frame may cover only a part of the canvas.
* **JPEG patches (3).** Never a key frame. The payload is a uint32 patch count (2..8) followed by the patches. Each patch is X, Y, width, height and JPEG length, all uint32, followed by one complete JPEG. Patches are ordered by Y, then X. The payload rectangle in the header is the smallest rectangle around all patches. No bytes may follow the last patch.
* **H.264 (2).** One Annex B access unit that starts with a start code and describes the complete canvas. The profile bytes are `profile_idc`, the constraint flags and `level_idc`. The first and third are not zero. `keyFrame` is set if and only if the unit contains an IDR picture, and then it also contains SPS and PPS that match the profile.
* **HEVC (4).** As H.264. The profile bytes are `general_profile_idc` (1..31), `general_tier_flag` (0 or 1) and `general_level_idc` (not zero). `keyFrame` is set if and only if the unit contains a NAL unit of type 16..21, and then it also contains VPS, SPS and PPS.

### Picture size

The format allows canvas sides up to 16,384 and up to 64 Mi (67,108,864) pixels. **Current native viewers accept at most 16 Mi (16,777,216) pixels** and end the session when a frame exceeds that. A Windows host scales larger displays down to a longest side of 4,096. macOS and Linux hosts send the native size unless the viewer or the available bandwidth asks for less. A viewer with the 16 Mi limit should therefore ask for a `resolutionPreference` other than `host` or `native` when the display list shows a larger display.

### Applying frames

A Viewer keeps the latest complete canvas. It applies a frame that is not a key frame only if the capture ID is exactly one higher than the last applied one and the display epoch, display index and canvas size are unchanged. For video the codec must be unchanged too. Otherwise it drops the frame, sends `screen_keyframe` and waits for a key frame.

`screen_keyframe` is a plaintext WebSocket message with only the type. The Server and the host each accept one per second and session.

Capture IDs also advance for pictures that the host captured but could not send, so a gap is normal under load.

## Screen data channel

On a direct connection, screen records go over a WebRTC data channel with label `screen`. The Viewer creates it unordered with `maxPacketLifeTime` 500 and no `maxRetransmits`. The host closes a channel with other settings.

Each OFC1 record is split into OFR1 fragments. One data-channel message is one fragment:

| Bytes | Size | Field |
| ---: | ---: | --- |
| 0–3 | 4 | magic `OFR1` |
| 4–7 | 4 | frame ID, uint32 |
| 8–9 | 2 | fragment index, from 0 |
| 10–11 | 2 | fragment count |
| 12–15 | 4 | length of the complete record |
| 16… | ≤16,384 | part of the record |

Every fragment except the last carries exactly 16,384 bytes. The count is the record length divided by 16,384, rounded up. Fragments and frames can arrive in any order.

The receiver assembles at most 16 frames at once and drops one that has received nothing for 1.5 seconds. It rejects records above 2 MiB. Because frames can overtake each other, a viewer should order complete records by their OFC1 sequence before decryption. Native viewers wait 400 ms for a missing record, up to three seconds while its fragments still arrive, and hold at most 256 records or 8 MiB.

**A record on this channel can be at most 2 MiB (2,097,152 bytes) including 16 bytes per fragment.** That is 2,095,104 bytes of record in an empty send buffer. The host does not send a frame when it and the bytes still buffered exceed this value. It does not use the WebSocket for that frame and does not tell the viewer. It forces the next picture to be a key frame and lowers quality and size when frames keep failing. The viewer sees only a pause and a gap in the capture IDs.

## H.264 over RTP

A Viewer can receive H.264 as a WebRTC video track instead of the data channel. HEVC and JPEG never use RTP. Current native viewers use the data channel, and browsers use the track.

1. The offer contains a video section that can receive `H264/90000` with `packetization-mode=1` and a `profile-level-id` starting with `42`. Without it the host adds no track.
2. After the answer is verified with `webrtc_sdp_verified` (06), the Viewer sends `{"type":"screen_media_transport","sessionId":…,"negotiationId":…,"requested":…}`. `requested` is `rtp_h264` or `data_channel`. The message has no other fields and at most 512 bytes.
3. The host answers `screen_media_transport_status` with the same fields plus `selected` and `reason`: `selected`, `unsupported`, `unauthenticated`, `transport_unavailable`, `encoder_unavailable`, `host_policy`, `rtp_write_failed` or `data_channel_fallback`. It sends the message again when it leaves RTP later.
4. Before each access unit the host sends a `screen_rtp_frame` descriptor: `type`, `sessionId`, `negotiationId`, `rtpTimestamp`, `captureId`, `displayEpoch`, `displayIndex`, `canvasWidth`, `canvasHeight`, `keyFrame`, `clocked`, `captureFrame`, `payloadBytes` and `profileLevelId` (six hexadecimal digits). The Viewer must not show an access unit without a matching descriptor.

The RTP clock is 90 kHz. If `clocked` is true, the timestamp advances by 15/8 per unit of the 48 kHz `captureFrame`. Otherwise it advances by 3,000 per picture. RTP packets are at most 1,200 bytes including the 12-byte header. The sender starts at 8,000,000 bit/s and stays between 100,000 and 50,000,000 bit/s. RTCP PLI and FIR cause a key frame.

RTP media is protected by DTLS-SRTP and **not** by an OFC1 record. Its authenticity depends on the verified SDP digests in 06.

## Other data channels

| Label | Settings | Use |
| --- | --- | --- |
| `control`, `clipboard`, `files`, `terminal` | ordered, reliable | as created by native viewers |
| `ports` | ordered, reliable | the host closes any other setting |
| `audio` | unordered, `maxRetransmits` 0 | Agent to Viewer, viewer messages are ignored |

All messages are binary OFC1 records. The host closes channels with other labels. It buffers at most 2 MiB per channel and 256 KiB for audio.

## Codec and quality negotiation

A session starts with JPEG. The Viewer asks for video with

`{"type":"screen_codec","sessionId":…,"codec":…,"codecs":[…]}`

The codec names are `jpeg`, `h264-annexb` and `hevc-annexb`. `codec` is required. `codecs` is optional and lists the decoders of the viewer. The host reads the first eight entries and ignores unknown names. It selects HEVC if `codec` is `h264-annexb`, the list contains `hevc-annexb` and the host can encode it. **The order of the list has no effect.** Otherwise it uses `codec`. Current viewers send `h264-annexb` in `codec` even when they prefer HEVC, so that older hosts still give them video.

The host answers with `screen_codec` containing `requestedCodec`, `codec` and `codecReason`. The reason is `selected`, `unsupported`, `encoder_unavailable` or, for a fallback to JPEG, `host_policy`. The host can send it again later when an encoder fails: from HEVC to H.264 or JPEG, or from H.264 to JPEG.

`screen_quality` sets the preferences of the Viewer. The host applies them within its own limits.

| Field | Values |
| --- | --- |
| `sessionId` | required |
| `streamPreference` | `host`, `clarity`, `smooth` |
| `resolutionPreference` | `host`, `native`, `1440p`, `1080p`, `720p` |
| `frameRatePreference` | 0 (host), 4, 8, 15, 30, 60 |
| `bandwidthPreferenceKbps` | 0 (host), 512, 1024, 2048, 4096 |
| `codec`, `codecs` | optional. With `codec` `h264-annexb` they act like `screen_codec` |
| `nativeFps` | optional, 30 or 60. The host ignores the fields below when it is missing |
| `nativeMaxFps` | 0, 90 or 120, raises the limit above 60 |
| `nativeKbps` | 0, 512, or a multiple of 1024 up to 20,480. Replaces `bandwidthPreferenceKbps` |
| `hideCursor` | the host leaves the pointer out of the picture |
| `cursorShape` | asks for `cursor_shape` messages |
| `wallpaper` | asks for one `desktop_wallpaper` message |

The host accepts one `screen_quality` and one `screen_codec` every 500 ms per session. It silently ignores faster or invalid requests. If it cannot queue a request, or a native field is invalid, it answers `screen_quality_failed` with `errorCode` `quality_busy`. The result of the adaptation is reported in `screen_profile`, with fields such as `effectiveFps`, `effectiveQuality`, `effectiveMaxDimension`, `targetMediaKbps`, `pressureLevel` and `pressureReason`. It does not contain the codec.

## Displays

After `secure_ready`, and whenever something changes, the host sends `screen_displays` with `displays` (1..16 entries with `index`, `width`, `height` and, for the main display, `main`), the selected `displayIndex` and `displayEpoch`. JSON fields with the value zero are omitted, so a missing `displayIndex` means 0. The index is valid only for the current list. It is not a permanent hardware ID.

The Viewer selects a display with `screen_display` and `displayIndex` 0..15. The host answers with a new `screen_displays` and a higher display epoch, or with `screen_display_failed` and `errorCode` `display_busy`, `display_invalid` or `display_switch_failed`.

### A temporary display for a phone

A host that can add a display to the computer sends `phoneScreen` `available` in `screen_displays`, only to sessions with control. The Viewer may then send `screen_phone` with `width` and `height` in points. Both are even, the short side is at least 525, the long side is 800 to 2560 and at most three times the short side. The display has twice as many pixels in each direction. The host adds it, selects it, moves the frontmost window onto it and answers with a new `screen_displays` with `phoneScreen` `active`. Windows the user switches to later follow.

A new `screen_phone` with another size changes the shape of the display in place, for example after the phone was turned. The display epoch increases.

While the computer shows its lock screen, the host selects the main display, where the password field is, and sends `screen_displays` without `phoneScreen`. The temporary display stays. After unlocking the host selects it again and sends `active`, or `available` when none was open. A size received in between is applied then.

The display ends, and the windows go back, when the Viewer sends `screen_phone` without a size, selects another display, loses control or disconnects. A host has one such display at a time. A refusal is a `screen_display_failed` with `errorCode` `phone_screen_invalid`, `phone_screen_unavailable`, `phone_screen_busy` or `phone_screen_failed`. Hosts that do not send `phoneScreen` do not know the message. Currently only the macOS host offers it.

`screen_permission_denied` means that the operating system does not allow the host to capture the screen.

## Pausing and progress

* **`screen_demand`** (Viewer to Agent) has exactly the fields `type`, `sessionId`, `demand` (`active` or `suspended`) and `revision` (1..2^53−1, increased by the Viewer with each request). It is at most 256 bytes. The host answers `screen_demand_status` with the same fields and `resumeAfterCaptureId`, or `screen_demand_failed` with `revision` and `errorCode` `screen_demand_busy`.
* **`screen_host_policy`** (Agent to Viewer) has `paused`, `revision` and `resumeAfterCaptureId`. It says that the person at the host stopped or resumed the picture.
* After a pause the picture is current again with the first key frame whose capture ID is higher than `resumeAfterCaptureId`. Until then the browser viewer blocks input.
* **`screen_delivery_idle`** (Agent to Viewer) has `captureId` and `displayEpoch` of the last delivered frame. It shows that the screen is unchanged and the connection works. The host sends it first 400 ms after the last delivered frame, never twice within one second, and repeats it for the same capture at most every two seconds. A Viewer that has not received that capture requests a key frame.
* **`screen_delivery_feedback`** (Viewer to Agent, in `secure_feedback`) reports `sessionId`, `feedbackIntervalMs` 750..5000, `receivedBytes` 0..2^30, `receivedFrames` 0..floor(interval × 120 / 1000) + 60, `frameGaps` 0..128, `rttMs` 0..60,000, `displayEpoch` 1..2^53−1 and `lastCaptureId` 0..2^53−1. The host uses it to adapt quality and accepts one per second.
* **`e2ee_liveness_probe`** (Viewer to Agent, in `secure_liveness`) has `sessionId` and `pingId` (16 random bytes in Base64URL) and is at most 256 bytes. The host answers with `e2ee_liveness_receipt` and the same `pingId`.

## Pointer and wallpaper pictures

These optional messages are sent only after the Viewer asked for them in `screen_quality`. Each plaintext is at most 44 KiB. The images are **standard Base64 with padding**, not Base64URL.

* `cursor_shape`: `sessionId`, `png`, `hotspotX`, `hotspotY`, `width`, `height`. The PNG is at most 32,000 bytes and 128 pixels on each side. The hotspot is in image pixels and inside the image. Width and height are in host points, above 0 and at most 256. The ratio of pixels to points is 0.25..8, and the two axes differ by at most 25%.
* `desktop_wallpaper`: `sessionId`, `jpeg`, `width`, `height`. The JPEG is at most 32,000 bytes and 640 pixels on each side.

## Audio

System audio is optional and goes only from Agent to Viewer. There is no message or key for a microphone in this version. The plaintext of an audio record is one packet.

| Bytes | Size | OAP2 | OAP3 |
| ---: | ---: | --- | --- |
| 0–3 | 4 | magic `OAP2` | magic `OAP3` |
| 4–7 | 4 | sample rate, 48,000 | same |
| 8 | 1 | channels, 2 | same |
| 9 | 1 | bytes per sample, 2 | codec ID, 1 PCM16 or 2 Opus |
| 10–11 | 2 | frame count, 1..4,096 | same for PCM16, exactly 960 for Opus |
| 12–19 | 8 | capture frame, 48 kHz clock | same |
| 20… | variable | PCM16 samples | PCM16 samples or one Opus packet of 1..1,275 bytes |

PCM is interleaved signed 16-bit stereo in **little-endian** order, and exactly frame count × 4 bytes. Current hosts use OAP2 for PCM and OAP3 only for Opus.

OAS1 is a status packet of five bytes: `OAS1` and one byte, 1 `audio_capture_permission`, 2 `audio_capture_unavailable` or 3 `audio_capture_failed`.

The Viewer sends `audio_codec` with `codec` `pcm16` or `opus`, at most every 500 ms. The host answers `audio_codec` with `requestedCodec`, `codec` and `codecReason`: `selected`, or for a fallback from Opus to PCM `encoder_unavailable`, `encoder_failed` or `encoder_overloaded`.

`audio_media_transport` works like `screen_media_transport`, with `requested` `rtp_opus` or `data_channel` and the reply `audio_media_transport_status`. RTP requires Opus to be selected first. The reasons are the ones for the screen without `host_policy`, and in addition `rtp_sender_stalled` and `rtp_writer_budget_exhausted`. `audio_transport_subscribe` with a negotiation ID asks for transport reports and does not change the transport.

## Source

* `internal/protocol/ws.go`
* `internal/relay/hub.go`
* Client and host code, not published
