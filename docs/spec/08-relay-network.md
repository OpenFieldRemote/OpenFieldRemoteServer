# 08 Relay network

**Status:** sections 1 to 3 describe what the server does today. Section 4 is **planned**: it is a design draft, no server or client implements it, and it may change.

## 1. Relay forms that exist

| Form | Behavior |
| --- | --- |
| WebSocket relay | The server forwards encrypted records between the two connections of a session. See [07](07-relay.md). |
| Embedded TURN | The same server process relays UDP packets for sessions it has authorized. See [07](07-relay.md). |
| Separate TURN server | The server issues credentials for a TURN server that shares a secret with it, or takes them from a provider. |

All sessions of a server use the same active provider. There is no list of relay nodes, no choice of a node by the client, no forwarding between nodes and no server program that only relays.

## 2. Provider pool

The provider pool lets an operator configure up to four sources of ICE credentials and switch between them. It is invisible to clients: they receive `iceServers` as described in [06](06-nat-traversal.md).

`OPENFIELD_RELAY_PROVIDER_POOL_FILE` names the configuration file. Example:

```json
{"format":"openfield-relay-provider-pool","version":1,"defaultProviderId":"primary","providers":[{"providerId":"primary","kind":"built_in"}]}
```

* The file is a regular file of at most 32 KiB, not a symbolic link, and on systems with POSIX permissions only its owner may have access.
* It is compact JSON with the fields in the order shown, followed by one newline. Any other form is rejected.
* It contains 1..4 providers, sorted by `providerId`, without duplicates. An ID has 1..32 characters and matches `[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?`.
* `built_in` may appear once. It uses the TURN shared secret of the server and requires it.
* `signed_sidecar` has the additional fields `manifestPath` and `trustKeyPath`, two different clean absolute paths.
* Without a `built_in` entry, the server refuses to start if static ICE servers or a TURN secret are configured, because nothing would use them.

The active provider is stored with a revision number that increases with each change. The server never switches by itself, also not after a failure. Both endpoints of a session always get credentials from the same provider. If only one side can be issued, neither gets any. If the stored selection and the running one differ after a change, the pool is disabled until the server restarts.

A change applies to credentials issued afterwards. Running sessions keep theirs until the next negotiation.

| Method and path | Contract |
| --- | --- |
| `GET /api/v1/auth/providers/relay-pool` | Role owner or admin. Returns `schemaVersion` 1, `activeProviderId`, `revision` and `providers`, a list of `{providerId, active}`. |
| `POST /api/v1/auth/providers/relay-pool/selection` | Role owner or admin, same origin, recent authentication, and TLS unless the request is local. The body is `{providerId, expectedRevision}`, at most 256 bytes. The reply adds `changed`. If the revision is no longer current, the answer is 409 with `relay_provider_selection_conflict`. |

## 3. Provider interface

A provider is Go code that implements the interface in `sdk/provider`, or a separate program (sidecar).

### Data

A provider receives only:

* `role`, which is `agent` or `viewer`,
* `endpointRef`, an opaque reference to the endpoint,
* the time of the request in UTC. A sidecar gets whole seconds.

`endpointRef` is `hmac-sha256-` followed by 32 bytes in unpadded Base64URL. It is an HMAC-SHA-256 over `openfield-provider-relay-endpoint-v1\x00` and the internal endpoint name, with a random key that changes at every server start. A provider gets no account, device, session or address.

The result follows the limits of `iceServers` in [06](06-nat-traversal.md). Every TURN entry has a username and a credential, and STUN entries have none. A result with credentials expires 2 minutes to 24 hours after the request. The defaults for hosts contain STUN only and have no expiry.

A call may take 2 seconds. After three failures in a row the server stops calling that operation for 30 seconds and then tries once. Without a valid result a session has no TURN and can still use the WebSocket relay.

### Sidecar

The server starts the program once per call and exchanges one JSON document each way over standard input and output. The protocol name is `openfield-relay-sidecar-stdio-v1`.

* Request for defaults: `{"schemaVersion":1,"operation":"relay.agent-defaults"}`
* Request for credentials: `operation` is `relay.issue`, with `role`, `endpointRef` and `requestedAtUnix`.
* Response: `schemaVersion`, `status` and, when `status` is `accepted`, `servers` and `expiresAtUnix`. The other values of `status` are `rejected` and `unavailable`. They carry no servers and no expiry.
* A response is at most 64 KiB.

A manifest of at most 32 KiB names the program. Its signature is Ed25519 over `openfield-provider-sidecar-manifest-signature-v2\x00` followed by the exact bytes of the compact payload JSON. The payload contains the absolute path and the SHA-256 of the program, a timeout of 1..30 seconds and at most four further files with their SHA-256 and size. These files must not contain secrets. For relay calls the 2-second limit above also applies.

## 4. Several relay nodes

**Status: planned.** Nothing in this section is implemented. A client must not send these messages to a current server, and names and values may change.

### 4.1 Roles

* The **control server** holds accounts and grants and decides which nodes exist.
* A **relay node** forwards encrypted records and may offer TURN. It has its own Ed25519 key.
* A **client** uses only nodes from a list signed by the control server.

A node would register with its ID, region, transports, public key, public endpoints, capacity and an increasing revision number. The control server would check the node's key and give it a registration of at most 10 minutes. Endpoints with private, loopback, link-local or reserved addresses would be refused.

### 4.2 Signed node list

Both endpoints would receive this object.

```json
{"format":"openfield-relay-node-list","version":1,"issuedAt":0,"expiresAt":0,"listId":"...","nodes":[{"nodeId":"...","region":"...","transports":["udp","tcp","tls"],"endpoints":["..."],"capacity":{"maxSessions":0,"loadPermille":0},"revision":0}],"signature":{"algorithm":"Ed25519","keyId":"...","value":"..."}}
```

The signature would cover `openfield-relay-node-list-signature-v1\x00` followed by the compact JSON without `signature`. A client would reject an expired list, duplicate or unsorted nodes, unknown fields, impossible load values and a signature by an unknown key. The list would hold at most five nodes and no client address or account.

### 4.3 Relay lease

For each session and node the control server would sign a lease with `sessionId`, `nodeId`, `endpointRole`, `capabilitiesHash`, `issuedAt`, `expiresAt`, `maxScreenBitsPerSecond`, `maxFileBytesPerSecond` and a random `nonce`. It would last at most 10 minutes. The signature would cover `openfield-relay-lease-v1\x00` followed by the compact JSON without the signature.

A node would check the signature, its own ID, the role, the time and the nonce before it forwards anything, and bind the lease to the connection that presented it. A lease would contain no mail address, IP address, device name or media key.

### 4.4 Choosing a node

Two modes are planned.

1. **One node.** Both endpoints measure every node in the list and use the one with the best common result.
2. **Two nodes.** Each endpoint uses the node that is best for itself, and the two nodes forward to each other.

A probe would be a small fixed-size packet with the magic `OFRP`, version 1, a hash of the node ID, a probe ID, a sequence number and the send time, authenticated with a key derived from the lease. The answer would add the receive time and the load. An endpoint would send each node at most 4 probes per second.

For one common node `n` and the endpoints A and B, the score would be:

```text
score(n) = rttA + rttB + 4 × (jitterA + jitterB) + 2000 × (lossA + lossB) + loadPermille / 10
```

Round-trip time and jitter are in milliseconds and loss is a fraction. The lowest score wins, with at least three valid probes. The second best node stays as a standby. A change would need a 20% better score in three measurements in a row.

### 4.5 Links between nodes

Nodes would connect with TLS 1.3 and authenticate each other with the keys from the signed list. Records on the link would additionally be encrypted with a key derived by HKDF-SHA-256 with the label `openfield-relay-backbone-v1`, bound to both node IDs and the list. Each record would carry its direction and a 64-bit sequence number. A node would reject replays, records outside a small reorder window and records after the end of the lease.

### 4.6 Changing the node

The new path would be ready before the old one is released. The controller would then release pressed keys and request a key frame. Changes would happen at most once per minute unless the node in use fails. In that case the client would use the standby node or search for a direct route again.

Traffic would be counted once, at the node where it enters, so a second node does not count it again.

### 4.7 Security requirements

* **Stolen lease:** short lifetime, one node, one connection and a replay check on the nonce.
* **Compromised node:** it sees timing, sizes and the addresses of its endpoints, but no content. It cannot sign leases or lists. The control server can remove it from the list.
* **Amplification:** a node answers only probes with a valid lease, never with more data than it received, and limits their rate.
* **Privacy:** the list contains no client address. Nodes log no content, candidates, accounts, device names or client addresses.

## Source

These files belong to sections 1 to 3. Section 4 has no code.

* `internal/relay/turn.go`, `internal/turnserver`, `internal/turnauth/provider.go`
* `internal/relaypoolconfig/config.go`
* `internal/providerbridge/relay.go`, `relay_pool.go`, `relay_circuit.go`
* `internal/providersidecar/manifest.go`, `internal/providersidecar/relay.go`
* `sdk/provider/runtime.go`, `sdk/provider/sidecar.go`
* `cmd/server/relay_provider_pool.go`, `cmd/server/main.go`
