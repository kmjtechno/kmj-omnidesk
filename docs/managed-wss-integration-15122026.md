# Managed WSS integration boundary — 15122026

The existing owner-workspace WSS Worker is preserved in this candidate. It
accepts an allowlisted two-device pilot, not commercial production enrollment.

The signed binary rendezvous uses a 36-byte challenge (ODRC and 32 fresh
random bytes), then a 129-byte join (role, local key, selected peer key,
64-byte Ed25519 signature). The signature covers the domain
KMJ_OMNIDESK_INTERNET_RELAY_JOIN_V1, challenge and 65-byte join body.
The host waits for ODRW before ODRY; the guest receives ODRY or rejection.
The JSON loopback pilot is a distinct protocol and must not be used on WSS.

The dependency-free native codec is checked against an independently
generated Node Ed25519 fixture. Worker tests can run with
`node --test packaging/relay/cloudflare-worker.test.mjs`.
The Rust codec test must also pass on the exact candidate.

This does not enable desktop WSS transport or public TCP. The owner
workspace already contains a separate native WSS implementation; its
dependencies need an exact reviewed resolution preserving V7 cryptographic
patches. No old Cargo.lock wholesale replacement is permitted. TLS
certificate validation, bounded framing, native consent and licensing,
two independently enrolled Windows peers, signed release and rollback
are required before a production change. No new service or paid plan
is required or authorized by this candidate.
