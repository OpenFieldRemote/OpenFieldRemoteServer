# 06 NAT traversal

**Status:** implemented. This includes ICE, STUN, TURN credentials, SDP commitments, the route state machine, redial after a hard failure and the return to a direct route. The embedded TURN service is IPv4-only. Selection between several relay nodes is planned in [08](08-relay-network.md).

Rules marked "server" are enforced by the server and every implementation meets them. Values marked "native clients" or "browser client" describe what the existing clients do. Another implementation may choose different values as long as it stays inside the server's limits.

## ICE configuration

### Server list

`iceServers` contains at most 8 entries, 1..8 URLs per entry and 16 URLs in total. A URL is at most 2,048 bytes and uses the scheme `stun`, `stuns`, `turn` or `turns`. A username is at most 256 bytes and a credential at most 1,024 bytes. STUN entries have neither.

Embedded TURN adds one entry with `turn:<address>:<port>?transport=udp`, `turn:<address>:<port>?transport=tcp` and, when TLS is configured, `turns:<host>:<port>?transport=tcp`.

`agent_ready` carries STUN servers only, because the host's connection is long-lived. TURN credentials are issued per session, separately for each endpoint. The host receives its set in `ice_servers`, the controller in `viewer_ready`. A session with a direct-only restriction receives STUN URLs only, on both sides.

### Client behavior

The native clients enable UDP and TCP over IPv4 and IPv6 where the operating system offers them. They use these values.

| Setting | Value |
| --- | --- |
| ICE disconnected timeout | 4 s without traffic |
| ICE failed timeout | 8 s more |
| Keepalive interval | 1.5 s |
| Connectivity check interval | 200 ms |
| Binding requests per pair | at most 25 |
| STUN gathering timeout | 2.5 s |
| Minimum wait before accepting a pair | host 0, server-reflexive 50 ms, peer-reflexive 80 ms, relay 2 s |
| TCP dial timeout | 3 s |
| TURN over TCP and TLS | starts 950 ms after TURN over UDP |

They leave out interfaces of virtual networks and containers, and addresses in the ranges `198.18.0.0/15` and `2001:2::/48`.

### Server STUN service

The STUN service is optional. It is enabled by `OPENFIELD_STUN_LISTEN` together with `OPENFIELD_STUN_PUBLIC`. It answers UDP Binding requests only.

* A packet is 20..1,024 bytes and its length must match the STUN header exactly.
* The source must be a global-unicast or loopback address.
* The only accepted attributes are `SOFTWARE` and `FINGERPRINT`. A present `FINGERPRINT` is checked. A request with any other attribute gets no answer.
* The limits are 512 requests/s in total and 24/s per source IP. Requests above them get no answer.
* The reply contains `XOR-MAPPED-ADDRESS` and `FINGERPRINT`.

The service has no authentication. Its answer must not be used as proof of identity.

## Candidates

Candidates are exchanged after the encrypted session is established. They are not encrypted themselves, so the server sees them. Each `webrtc_ice_candidate` carries the current `negotiationId`.

| Field | Limit |
| --- | --- |
| candidate | at most 4,096 bytes of UTF-8, starts with `candidate:`, no control characters |
| `sdpMid` | 1..64 bytes when present |
| `sdpMLineIndex` | at most 16 |
| `usernameFragment` | 1..256 bytes when present |

The end of the list is `webrtc_ice_complete`, not an empty candidate. The server accepts at most 64 candidates per direction and negotiation. It forwards the controller's candidates only after that negotiation's offer, and the host's candidates only after its answer. Messages with another negotiation ID are refused.

### Port mapping

This is optional client behavior. Alongside normal gathering, the native clients ask the gateway for a port mapping with PCP, NAT-PMP or UPnP IGD, for at most four private IPv4 UDP sockets. They compare the external address reported by the gateway with the address observed through STUN or TURN, waiting at most three seconds for that observation.

* If the addresses differ, the gateway is itself behind another NAT. Only the mapped candidate is dropped. Other candidates and the direct route stay available.
* If there is no observation, the address reported by the gateway is used.

### Port prediction

This is optional client behavior for NATs that use a new port for every destination. When checks to a public IPv4 candidate stay unanswered, the native clients repeat them to the ports that follow the announced one. The first round starts after 400 ms and further rounds follow every 600 ms. There are 4 rounds of 64 ports, for at most 6 targets per socket.

### Network report

The native clients tell each other the result of a NAT check in the encrypted metadata message `network_report`. Its `report` object has these fields and contains no address.

| Field | Values |
| --- | --- |
| `udp` | `reachable`, `no_response`, `unknown` |
| `mapping` | `varies`, `stable`, `unknown` |
| `hairpin` | `observed`, `not_observed`, `unknown` |

The report is for display and diagnosis. It does not change any permission.

## SDP commitment

The server forwards SDP in clear text. The commitment lets each endpoint detect an SDP that was changed on the way. It is a strict JSON object, encrypted between the endpoints and sent in `secure_session`. The server cannot read it.

| Field | Value |
| --- | --- |
| `type` | `webrtc_sdp_commitment` or `webrtc_sdp_verified` |
| `sessionId` | 1..256 bytes, the current session |
| `negotiationId` | 16..64 characters from `[A-Za-z0-9_-]` |
| `description` | `offer` or `answer`. `webrtc_sdp_verified` allows `answer` only. |
| `sha256` | SHA-256 of the exact UTF-8 bytes of the SDP, 64 lowercase hexadecimal digits |

Unknown fields and trailing data are errors. The server accepts an SDP of at most 64 KiB.

The order is as follows.

1. The controller sends the offer commitment, then `webrtc_offer`.
2. The host looks up the commitment for that negotiation ID, uses it once and compares the digest. The commitment is used up even when the digest does not match. A host keeps at most four unused offer commitments per session.
3. The host sends the answer commitment, then `webrtc_answer`.
4. The controller applies the answer and any candidates it has queued only when the digest matches. It accepts the commitment and the answer in either order.
5. The controller sends `webrtc_sdp_verified` with the same negotiation ID and digest.
6. The host accepts this message once, and only for its newest answer.

The host sends screen video and system audio on RTP media tracks only after step 6. DataChannels do not wait for it, because every record on them is already encrypted with the session keys.

A missing or different digest ends the WebRTC attempt with `webrtc_failed` and the code `webrtc_sdp_authentication_failed`. A host whose policy does not allow the attempt answers `host_transport_policy` or `host_p2p_required`.

## DataChannels

| Label | Delivery |
| --- | --- |
| `screen` | unordered, packet lifetime 500 ms |
| `audio` | unordered, no retransmission |
| `control`, `clipboard`, `files`, `terminal`, `ports` | reliable and ordered |

The SCTP retransmission timeout is too long for input: a lost packet with nothing behind it would hold back a click until the timeout. A sender should ask for an immediate acknowledgement of the last chunk of a burst (RFC 7053) and resend a short unacknowledged tail after about one round trip. The receiver needs nothing special.

A channel is used only when the session has the matching capability. Records are the same `OFC1` records as on the relay.

## Route states

| State | Allowed next states | Meaning |
| --- | --- | --- |
| `probing_direct` | `direct`, `relay`, `failed` | First ICE attempt. |
| `direct` | `recovering`, `failed` | Connected through a pair without a relay candidate. |
| `relay` | `recovering`, `failed` | Connected through TURN or the WebSocket relay. |
| `recovering` | `direct`, `relay`, `failed` | The route was lost or is being changed. |
| `failed` | none | The session has ended. |

A connection whose selected pair contains a `relay` candidate counts as `relay`, not as `direct`. A client may show the pair type `host`, `srflx`, `prflx` or `relay`. It must not show or log addresses.

The controller reports the active route with `{"type":"transport","transport":"webrtc"|"relay","route":"direct"|"turn"}`. The server accepts `webrtc` only after an offer and an answer. While `webrtc` is active it does not forward screen frames from the host.

A report of `relay` may carry a `reason` for the server's statistics. The server ignores unknown values, and the reason never changes how a session is handled. It contains no addresses.

| `reason` | Meaning |
| --- | --- |
| `connect_failed` | No peer route could be established. |
| `path_lost` | The peer route in use was lost. |
| `stalled` | The peer route stayed connected but stopped delivering the picture. |
| `slow_direct` | The direct route worked but was clearly worse than the relay. |
| `network_changed` | The network of the controller changed. |
| `relay_only` | The user or a policy selected the relay. |

A controller leaves out the reason when it only renews credentials. It should send `route` as soon as it knows the selected pair: a session counts as direct only after an explicit `"route":"direct"`.

### Policies

The policies are `auto`, `relay_only` and `p2p_only`. A host policy other than `auto` applies to the session. When the host uses `auto`, the controller may choose a narrower policy. If both sides choose different narrow policies, the native controller refuses the session.

* `p2p_only`: a controller asks for it with `transport: "p2p_only"` in `viewer_hello`. The server then issues STUN URLs only. The endpoints themselves must not send application data through the relay.
* `relay_only`: the host ignores WebRTC signaling.

A route change never adds a capability. A direct route needs the same signed grant, a verified SDP and a pair without a relay candidate.

### Limits and timers

| Limit | Default | Native clients | Browser client |
| --- | ---: | ---: | ---: |
| Negotiation timeout | 10 s | 8 s | 10 s |
| Direct probe timeout | 12 s | 8 s | 10 s |
| Grace after ICE disconnect | 3 s | 3 s | 3 s |
| Media stall | 5 s | 5 s | |
| Total recovery | 30 s | 30 s | |
| Gap between recovery attempts | 2 s | 2 s | 2 s |
| ICE restarts | 2 | 2 | 2 |
| Redials | 3 | 12 direct searches | 3 |
| Relay reconnects | 3 | 3 | |

The server has its own limits, per session.

| Message | Server limit |
| --- | --- |
| `webrtc_prepare` (new PeerConnection) | 3, then one more each time 25 s have passed since the last recovery |
| `webrtc_restart` (ICE restart) | 2, then one more under the same rule |
| any of the two | at least 2 s apart |
| `webrtc_renew` (new credential lifetime) | from `iceRenewAt` on, at least 1 minute apart, not in a direct-only session |

The first negotiation uses the negotiation ID in `viewer_ready` and does not count as a redial. `iceRenewAt` lies at three quarters of the credential lifetime. A renewal does not count as a restart. Refusals are `webrtc_redial_denied`, `webrtc_restart_denied` and `webrtc_renewal_denied`.

The server answers with `webrtc_prepared` or `webrtc_restart_ready`, which contain a new negotiation ID and ICE servers. It sends the host its own `ice_servers` or `webrtc_restart` first. An offer for a restart must repeat `iceRestart`, `credentialRenewal` and `previousNegotiationId` from that reply. A restart keeps the PeerConnection and its DataChannels.

## Changing the route

In `auto` the WebSocket relay carries the session while ICE is still searching, so a picture can appear before the direct route is found. The native clients then behave as follows.

* When the first direct search fails they stay on the relay. They try TURN for at most 16 s.
* While relayed through the WebSocket they search for a direct route again after 5 s, 30 s and 2 minutes, then every 5 minutes, within the limits above. On a TURN route they search again once, after 20 s.
* When a direct route is lost they continue on the relay and start a new search after 2.5 s.

On every change the controller releases pressed keys and buttons and requests a key frame.

### Slow direct routes

The native clients can also leave a direct route that works but is slow. The server offers this with `relayLimits.slowDirectSwitch` in `viewer_ready`. Without it the check is off.

| Condition | Value |
| --- | --- |
| Statistics window | 3 s, at least 2 samples |
| Direct counts as bad | p95 round-trip time more than 50 ms above the relay, or loss above 5%, or too little throughput |
| Must last | 8 s |
| Relay must be better | relay cost at most 80% of the direct cost |
| Minimum time on the relay | 20 s |
| Return to direct | healthy for 15 s, which means p95 round-trip time at most 25 ms above the relay and loss at most 2.5% |
| Repeated changes | leaving direct again within 1 minute doubles the 15 s, up to 2 minutes |

The cost of a path is `(RTT in ms + 1) × (1 + 10 × loss) × deficit`. `deficit` is the needed rate divided by the available rate when the path is too slow, at most 10, otherwise 1.

## Expected results by NAT type

| Combination | Expected result |
| --- | --- |
| Public address, full-cone, address-restricted or port-restricted NAT on both sides | Direct over UDP. |
| Symmetric NAT and port-restricted NAT | Direct only if port prediction or a port mapping succeeds. Otherwise a relay. |
| Symmetric NAT on both sides | Usually a relay. |
| UDP blocked, TURN over TCP or TLS available | TURN over TCP or TLS, or the WebSocket relay. |
| UDP blocked, no TURN | WebSocket relay with `auto`. `p2p_only` fails unless a direct TCP pair works. |
| IPv6 on both sides | Direct over IPv6 is possible. The embedded TURN service does not relay IPv6. |
| Double NAT | The port mapping is not used. Other candidates may still connect directly. |

These are expectations, not guarantees. They have not been measured on every kind of network.

## Source

* `internal/rtcnet/settings.go`, `trickle.go`, `predict.go`, `check.go`
* `internal/portmap`
* `internal/protocol/ws.go`
* `internal/relay/hub.go`, `internal/relay/turn.go`
* `cmd/server/stun.go`, `cmd/server/turn.go`
* `internal/turnserver/server.go`, `internal/turnauth/provider.go`
* Browser client: `internal/webui/static/app.js`, `internal/webui/static/rtc_sdp_auth.js`

The route state machine, the quality check and the native SDP commitment code are client code, not published.
