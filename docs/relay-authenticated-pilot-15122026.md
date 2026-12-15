# Authenticated relay pilot — 15122026 IST

This branch extends the private binary qualification from 773a2893. It is not a public release. The legacy loopback protocol remains available for existing private test setups; the authenticated pilot is a separate, explicit opt-in.

## Pilot wire contract

Start only with a loopback bind and an owner-controlled policy file containing enrolled device IDs, canonical padded standard Base64 Ed25519 public keys (32 bytes) and mutually permitted peer pairs. No signing private keys belong in the file. Set OMNIDESK_RELAY_PILOT_POLICY to that file path and OMNIDESK_RELAY_BIND to a loopback socket. Do not use a public proxy for this pilot.

One connection receives a JSON line with protocol kmj.omnidesk.relay.pilot.v1 and nonce_b64 (32 fresh OS-random bytes). Reply with a single bounded JSON line containing device_id, request_json (the exact UTF-8 inner JSON string), and signature_b64 (64-byte Ed25519 signature, standard padded Base64). Sign the concatenation of ASCII KMJ-OMNIDESK-RELAY-PILOT-v1, NUL, raw 32-byte nonce, UTF-8 device_id, NUL, and exact request_json bytes. The server verifies against the independently enrolled key, not a key supplied by the request.

Allowed inner operations:
- register: listen_port and optional lan_ip. The registered public key comes from the policy.
- lookup: peer_id. Only a mutually permitted pair may look up a peer.
- bind: peer_id and session_token (canonical Base64 of 32 random bytes, negotiated through an independently authenticated channel). Both reciprocal peers must sign their own request with their own fresh challenge. The token is scoped to that pair; same-device pairing and short-window reuse are denied.

The relay remains blind to the subsequent opaque byte stream. Admission is not remote-control consent, licensing, end-to-end identity verification, or authorization to inspect or control a desktop.

## Remaining release gates
- Exact-head Rustfmt, strict Clippy, locked build, negative and actual binary tests; test expired/wrong-key/replay, duplicate IDs, resource limits and reciprocal pairing. Independent review.
- Production-grade trusted enrollment, server-authenticated TLS for TCP 21116 or WSS /relay, origin/address semantics, token issuance and lifetime, anti-abuse, revocation and recovery. No public listener or proxy before these gates.
- Desktop V7 integration belongs in its own coordinated lane. Main Platform v1 relay_url is WSS only, not a TCP SocketAddr. Disabled/unavailable discovery must not trigger an automatic plaintext public fallback. Transport negotiation must explicitly version TCP/WSS and never downgrade. Pilot protocol is not backwards compatible with legacy SignalClient.
- Two physical peers on different networks must verify mutual Noise, explicit host consent, denial and revocation, and signed scoped lease enforcement. Do not treat the prior private opaque handshake as that evidence.
- Main Platform canonical Super Admin /operator/omnidesk/relay; PR #1389 superseded in source by #1407; no duplicate migrations.
- Elite-only protected signing and release, with current exact baseline and independent restore/rollback receipts. No merchant charge or extra infrastructure cost.

## Windows native private discovery candidate

The desktop candidate uses `OMNIDESK_AUTHENTICATED_PILOT_ADDR` only for an
explicit literal loopback socket with a nonzero port. An explicit
`OMNIDESK_PEER_ADDR` continues to select a direct endpoint subject to
existing enrolled-peer password/identity and consent checks. The native
discovery worker no longer falls back to the unsigned legacy signaling
server when the authenticated pilot is unavailable.

Registration starts only after the real desktop listener successfully
starts on a loopback socket. For private qualification, set
`OMNIDESK_AUTH_PROBE_ONLY=1` and an explicit loopback
`OMNIDESK_AUTH_PROBE_BIND`; the registered port is the configured bound
port. Lookup checks the returned device ID and exact enrolled public key
against the independently trusted device store, rejects non-loopback and
zero-port endpoints, and does not use the untrusted LAN hint. Lookup
occurs off the GUI thread, and cancellation is checked again before
connecting to the returned endpoint.

This is private discovery integration, not a public WAN relay session.
The native reciprocal bind path, verified TLS/WSS, enrollment revocation,
physical consent, signed license and Elite production admission are still
separate required work. No public port, firewall, TLS proxy or production
configuration is enabled by this change.
