# KMJ OmniDesk server-side qualification

The intended architecture is direct peer-to-peer first; the signaling registry
only exchanges endpoint metadata, and the fallback relay forwards opaque
bytes. Main Platform remains the sole licensing authority. The relay itself
does not authenticate Noise peers or verify the ciphertext; those properties
must be proven by the endpoint protocol. Relayed sessions consume server
bandwidth and resources; direct sessions do not traverse the relay.

## Private qualification only

The current TCP prototype accepts unauthenticated Register, Lookup and
RelayBind messages. It has no production-grade admission policy, per-peer
quota, authenticated registration, or protected signaling transport. Do not
expose it on the internet or open port 21116 in the firewall.

Build an exact independently reviewed commit on an isolated unprivileged
build account, never the production web account or root:

```bash
cargo test --locked -p omnidesk-relay
cargo build --locked --release -p omnidesk-relay
```

After exact-source CI and artifact verification, the owner may install the
binary and reviewed unit through the protected Elite release boundary. The
unit is loopback-only (127.0.0.1:21116), uses a dynamic non-root service user,
and bounds process, descriptor and memory consumption. Confirm its sandbox
is actually enforced, run a Register/Lookup and opaque-byte RelayBind smoke
on loopback, and verify that no public listener or firewall change occurred.
A private smoke does not authorize public service.

## Public deployment gates

Before enabling public access, require authenticated device registration,
peer identity binding and consent, protected signaling transport, bounded
registration/pending relay lifecycle, per-peer and global connection/data
budgets, real cross-network client QA, and an independently reviewed
rollback-ready deployment. Do not remove the loopback boundary just because
a TCP socket responds.

## Main Platform contract

The existing canonical relay settings service on current Main Platform
publishes version 1 WSS metadata at /api/v1/omnidesk/settings and is managed
at /operator/omnidesk/relay. PR #1389 is historical and must be reconciled
against that canonical service, not merged as a second settings table.
The raw TCP prototype on port 21116 is not a WSS endpoint. Keep metadata
disabled until a compatible protected transport and exact client contract
are independently qualified. Paid OmniDesk Ed25519 leases require a
separate product-scoped protected signing service and actual activation
and renewal verification. No signing key is shared with the relay.
