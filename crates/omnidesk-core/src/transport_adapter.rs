//! Cryptographically authenticated transport session adapter.
//!
//! Enforces:
//! - Strict Ed25519 challenge-response peer authentication
//! - Trusted device store verification (revocation check and expiration check)
//! - Cross-tenant isolation (strict fail-closed boundary enforcement)
//! - Fail-closed payload gating: all frames, control, and keystrokes/clicks
//!   are rejected unless the session is fully authenticated and authorized.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{
    PROTOCOL_VERSION,
    authentication::{AuthenticationError, peer_auth_message, verify_peer_authentication},
    device_enrollment::generate_csprng_nonce,
    session::{PeerIdentity, Session, SessionError, SessionState},
    transport::{PathKind, Transport, TransportError},
    trusted_device_store::{TrustedDeviceRecord, TrustedDeviceStore},
};

// Auth frames are small JSON control messages, not media payloads. The
// allocation cap must be applied to the TCP length prefix before body reads.
const MAX_AUTH_WIRE_BYTES: usize = 4 * 1024;

/// Errors encountered during authenticated transport session lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportSessionError {
    Transport(TransportError),
    Session(SessionError),
    Auth(AuthenticationError),
    UntrustedPeer,
    PeerIdentityMismatch,
    PeerRevoked,
    TrustExpired,
    TenantMismatch { expected: String, received: String },
    UnverifiedControlBlocked,
    EncryptedTransportRequired,
    Protocol(String),
}

impl fmt::Display for TransportSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(err) => write!(f, "transport error: {err:?}"),
            Self::Session(SessionError::CrossTenantMismatch { .. }) => {
                write!(f, "session error: cross-tenant boundary violation")
            }
            Self::Session(err) => write!(f, "session error: {err:?}"),
            Self::Auth(err) => write!(f, "authentication error: {err:?}"),
            Self::UntrustedPeer => write!(f, "peer public key is not enrolled in trusted store"),
            Self::PeerIdentityMismatch => {
                write!(
                    f,
                    "claimed peer device ID does not match the verified trusted public key"
                )
            }
            Self::PeerRevoked => write!(f, "peer trust record has been revoked"),
            Self::TrustExpired => write!(f, "peer trust has expired"),
            // This error is sent over the pre-authentication wire as Reject.
            // Never reflect the owner's tenant ID (or attacker-supplied tenant)
            // to an unauthenticated peer.
            Self::TenantMismatch { .. } => write!(f, "cross-tenant boundary violation"),
            Self::UnverifiedControlBlocked => {
                write!(
                    f,
                    "action blocked: peer transport is not authenticated or authorized"
                )
            }
            Self::EncryptedTransportRequired => {
                write!(
                    f,
                    "remote control requires authenticated encrypted transport"
                )
            }
            Self::Protocol(err) => write!(f, "session auth protocol error: {err}"),
        }
    }
}

impl std::error::Error for TransportSessionError {}

impl From<TransportError> for TransportSessionError {
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}

impl From<SessionError> for TransportSessionError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

impl From<AuthenticationError> for TransportSessionError {
    fn from(e: AuthenticationError) -> Self {
        Self::Auth(e)
    }
}

/// Adapts an underlying [`Transport`] into a cryptographically authenticated session.
#[derive(Debug)]
pub struct TransportSessionAdapter<T: Transport> {
    transport: T,
    session: Session,
    local_tenant: String,
    authenticated_device_id: Option<String>,
}

impl<T: Transport> TransportSessionAdapter<T> {
    /// Creates a new adapter wrapping the given transport and enforcing the local tenant.
    #[must_use]
    pub fn new(transport: T, local_tenant: impl Into<String>) -> Self {
        Self {
            transport,
            session: Session::default(),
            local_tenant: local_tenant.into(),
            authenticated_device_id: None,
        }
    }

    /// Accesses the underlying transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    // Auth protocol frame I/O belongs to this module only. Exposing a public
    // mutable raw transport lets any caller bypass send()/receive() control
    // authorization and inject unaudited TCP payloads after authentication.
    // Keep this accessor private even while handshake negotiation needs it.
    const fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Accesses the session state machine.
    #[must_use]
    pub const fn session(&self) -> &Session {
        &self.session
    }

    /// Local tenant identifier enforced on incoming peer connections.
    #[must_use]
    pub fn local_tenant(&self) -> &str {
        &self.local_tenant
    }

    /// Enrolled device identifier proven during authentication.
    #[must_use]
    pub fn authenticated_device_id(&self) -> Option<&str> {
        self.authenticated_device_id.as_deref()
    }

    /// Whether the session has completed negotiation and authorization.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self.session.state(), SessionState::Active)
    }

    /// Whether control operations are cryptographically authorized.
    #[must_use]
    pub const fn is_control_authorized(&self) -> bool {
        self.session.control_authorized() && matches!(self.session.state(), SessionState::Active)
    }

    /// Initiates session negotiation with a verified peer identity.
    ///
    /// # Errors
    ///
    /// Returns [`TransportSessionError`] if negotiation cannot begin.
    pub fn begin_negotiation(
        &mut self,
        peer_identity: PeerIdentity,
    ) -> Result<(), TransportSessionError> {
        self.session
            .begin(peer_identity, PROTOCOL_VERSION)
            .map_err(TransportSessionError::Session)
    }

    /// Authenticates the remote peer cryptographically against the trusted device store.
    ///
    /// Strictly verifies:
    /// 1. Tenant boundary matches `local_tenant`.
    /// 2. Ed25519 signature verifies over the domain-separated authentication challenge.
    /// 3. Public key exists in `store`.
    /// 4. Claimed peer device ID exactly matches the ID bound to that key.
    /// 5. Trust record is not revoked.
    /// 6. Trust record has not expired at `now_epoch_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportSessionError`] on any boundary or cryptographic failure.
    pub fn authenticate_peer(
        &mut self,
        public_key: [u8; 32],
        nonce: [u8; 32],
        signature: [u8; 64],
        peer_tenant: &str,
        store: &TrustedDeviceStore,
        now_epoch_secs: u64,
    ) -> Result<TrustedDeviceRecord, TransportSessionError> {
        if self.local_tenant.trim().is_empty()
            || peer_tenant.trim().is_empty()
            || self.local_tenant != peer_tenant
        {
            return Err(TransportSessionError::TenantMismatch {
                expected: self.local_tenant.clone(),
                received: peer_tenant.to_owned(),
            });
        }

        let proof = verify_peer_authentication(public_key, nonce, signature)?;

        let record = store
            .find_by_public_key(&public_key)
            .ok_or(TransportSessionError::UntrustedPeer)?;

        // The signed key is authoritative; Hello.device_id is untrusted text.
        // Refuse a valid enrolled key asserting a different enrolled device's
        // ID, instead of allowing UI/session confusion or log impersonation.
        if self.session.peer().map(PeerIdentity::as_str) != Some(record.device_id.as_str()) {
            return Err(TransportSessionError::PeerIdentityMismatch);
        }

        if record.revoked {
            return Err(TransportSessionError::PeerRevoked);
        }

        if now_epoch_secs >= record.trust_expires_at_epoch_secs {
            return Err(TransportSessionError::TrustExpired);
        }

        self.session
            .authenticate_with_trusted_store(&proof, store, now_epoch_secs)?;

        self.authenticated_device_id = Some(record.device_id.clone());
        Ok(record.clone())
    }

    /// Authorizes local in-memory simulation only after peer authentication.
    ///
    /// Raw TCP/relay/direct paths have no authenticated encryption yet and
    /// MUST NOT authorize control even after an Ed25519 identity handshake.
    /// Future encrypted sessions need a separate reviewed proof-bound gate.
    ///
    /// # Errors
    ///
    /// Returns [`TransportSessionError`] if the session is not awaiting authorization.
    pub fn authorize_session(&mut self) -> Result<(), TransportSessionError> {
        // Loopback cannot transport data to a remote computer. Refuse every
        // real network path until both AEAD encryption and host password proof
        // are independently verified at the transport/session boundary.
        if self.transport.path_kind() != PathKind::Loopback {
            return Err(TransportSessionError::EncryptedTransportRequired);
        }
        self.session
            .authorize_control()
            .map_err(TransportSessionError::Session)
    }

    /// Sends a payload through the transport ONLY if the session is active and control authorized.
    ///
    /// # Errors
    ///
    /// Returns [`TransportSessionError::UnverifiedControlBlocked`] if not authorized,
    /// or transport error.
    pub fn send(&mut self, payload: &[u8]) -> Result<(), TransportSessionError> {
        if !self.is_control_authorized() {
            return Err(TransportSessionError::UnverifiedControlBlocked);
        }
        self.transport
            .send(payload)
            .map_err(TransportSessionError::Transport)
    }

    /// Receives a payload through the transport ONLY if the session is active and control authorized.
    ///
    /// # Errors
    ///
    /// Returns [`TransportSessionError::UnverifiedControlBlocked`] if not authorized,
    /// or transport error.
    pub fn receive(&mut self) -> Result<Option<Vec<u8>>, TransportSessionError> {
        if !self.is_control_authorized() {
            return Err(TransportSessionError::UnverifiedControlBlocked);
        }
        self.transport
            .receive()
            .map_err(TransportSessionError::Transport)
    }

    /// Closes the session and transport, resetting all authorization.
    pub fn close(&mut self) {
        self.authenticated_device_id = None;
        self.session.disconnect();
        self.transport.close();
    }
}

/// Wire protocol messages for in-band peer session authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionAuthWireMessage {
    /// Peer begins authentication negotiation
    Hello {
        device_id: String,
        peer_tenant: String,
    },
    /// Host responds with a fresh CSPRNG nonce challenge for session auth
    Challenge { nonce: [u8; 32] },
    /// Peer returns cryptographic proof
    Proof {
        public_key: [u8; 32],
        #[serde(with = "crate::device_enrollment::serde_bytes_64")]
        signature: [u8; 64],
    },
    /// Host confirms session is authenticated
    Success { device_id: String },
    /// Host or peer rejects
    Reject { reason: String },
}

impl SessionAuthWireMessage {
    /// Serializes auth wire message to JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TransportSessionError::Protocol`] on serialization failure.
    pub fn to_bytes(&self) -> Result<Vec<u8>, TransportSessionError> {
        let bytes =
            serde_json::to_vec(self).map_err(|e| TransportSessionError::Protocol(e.to_string()))?;
        if bytes.len() > MAX_AUTH_WIRE_BYTES {
            return Err(TransportSessionError::Protocol(
                "authentication frame exceeds 4096 bytes".to_owned(),
            ));
        }
        Ok(bytes)
    }

    /// Deserializes auth wire message from JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TransportSessionError::Protocol`] on deserialization failure.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TransportSessionError> {
        if bytes.len() > MAX_AUTH_WIRE_BYTES {
            return Err(TransportSessionError::Protocol(
                "authentication frame exceeds 4096 bytes".to_owned(),
            ));
        }
        serde_json::from_slice(bytes).map_err(|e| TransportSessionError::Protocol(e.to_string()))
    }
}

/// Executes the host-side authentication handshake over the adapter's transport.
///
/// 1. Receives `Hello { device_id, peer_tenant }`.
/// 2. Begins session negotiation with `PeerIdentity::new(&device_id)`.
/// 3. Generates a fresh CSPRNG nonce and sends `Challenge { nonce }`.
/// 4. Receives `Proof { public_key, signature }`.
/// 5. Strictly authenticates via `adapter.authenticate_peer(public_key, nonce, signature, &peer_tenant, store, now_epoch_secs)`.
/// 6. Sends `Success { device_id }` and returns the verified [`TrustedDeviceRecord`].
///
/// Any failed handshake closes the session. Verified proof refusals also send a bounded Reject.
///
/// # Errors
///
/// Returns [`TransportSessionError`] if negotiation, authentication, or transport fails.
pub fn host_negotiate_and_authenticate_session<T: Transport>(
    adapter: &mut TransportSessionAdapter<T>,
    store: &TrustedDeviceStore,
    now_epoch_secs: u64,
) -> Result<TrustedDeviceRecord, TransportSessionError> {
    let result = host_negotiate_and_authenticate_session_inner(adapter, store, now_epoch_secs);
    if result.is_err() {
        adapter.close();
    }
    result
}

fn host_negotiate_and_authenticate_session_inner<T: Transport>(
    adapter: &mut TransportSessionAdapter<T>,
    store: &TrustedDeviceStore,
    now_epoch_secs: u64,
) -> Result<TrustedDeviceRecord, TransportSessionError> {
    let raw = adapter
        .transport_mut()
        .receive_bounded(MAX_AUTH_WIRE_BYTES)?
        .ok_or_else(|| {
            TransportSessionError::Protocol("connection closed before hello".to_owned())
        })?;

    let hello = SessionAuthWireMessage::from_bytes(&raw)?;
    let (device_id, peer_tenant) = match hello {
        SessionAuthWireMessage::Hello {
            device_id,
            peer_tenant,
        } => (device_id, peer_tenant),
        SessionAuthWireMessage::Reject { reason } => {
            return Err(TransportSessionError::Protocol(format!(
                "peer rejected: {reason}"
            )));
        }
        _ => {
            return Err(TransportSessionError::Protocol(
                "expected Hello message".to_owned(),
            ));
        }
    };

    // The untrusted Hello must satisfy tenant isolation BEFORE disclosing a
    // challenge or consuming further CPU. Signature verification independently
    // repeats the same check at the trusted-store boundary.
    if adapter.local_tenant.trim().is_empty()
        || peer_tenant.trim().is_empty()
        || peer_tenant != adapter.local_tenant
    {
        return Err(TransportSessionError::TenantMismatch {
            expected: adapter.local_tenant.clone(),
            received: peer_tenant,
        });
    }
    let peer_id = PeerIdentity::new(&device_id).map_err(TransportSessionError::Session)?;
    adapter.begin_negotiation(peer_id)?;

    let nonce = generate_csprng_nonce(now_epoch_secs);
    let challenge_msg = SessionAuthWireMessage::Challenge { nonce };
    adapter.transport_mut().send(&challenge_msg.to_bytes()?)?;

    let raw_proof = adapter
        .transport_mut()
        .receive_bounded(MAX_AUTH_WIRE_BYTES)?
        .ok_or_else(|| {
            TransportSessionError::Protocol("connection closed before proof".to_owned())
        })?;

    let proof_msg = SessionAuthWireMessage::from_bytes(&raw_proof)?;
    let (public_key, signature) = match proof_msg {
        SessionAuthWireMessage::Proof {
            public_key,
            signature,
        } => (public_key, signature),
        SessionAuthWireMessage::Reject { reason } => {
            return Err(TransportSessionError::Protocol(format!(
                "peer rejected: {reason}"
            )));
        }
        _ => {
            return Err(TransportSessionError::Protocol(
                "expected Proof message".to_owned(),
            ));
        }
    };

    match adapter.authenticate_peer(
        public_key,
        nonce,
        signature,
        &peer_tenant,
        store,
        now_epoch_secs,
    ) {
        Ok(record) => {
            let success_msg = SessionAuthWireMessage::Success {
                device_id: record.device_id.clone(),
            };
            adapter.transport_mut().send(&success_msg.to_bytes()?)?;
            Ok(record)
        }
        Err(err) => {
            let reject_msg = SessionAuthWireMessage::Reject {
                reason: err.to_string(),
            };
            if let Ok(bytes) = reject_msg.to_bytes() {
                let _ = adapter.transport_mut().send(&bytes);
            }
            adapter.close();
            Err(err)
        }
    }
}

/// Executes the client/peer side authentication handshake over any transport.
///
/// 1. Sends `Hello { device_id, peer_tenant }`.
/// 2. Receives `Challenge { nonce }`.
/// 3. Signs the challenge using `signing_key`.
/// 4. Sends `Proof { public_key, signature }`.
/// 5. Receives `Success { device_id }` from host.
///
/// # Errors
///
/// Returns [`TransportSessionError`] if rejected or transport error occurs.
pub fn peer_negotiate_and_authenticate_session<T: Transport>(
    transport: &mut T,
    signing_key: &ed25519_dalek::SigningKey,
    device_id: &str,
    tenant: &str,
) -> Result<String, TransportSessionError> {
    let result =
        peer_negotiate_and_authenticate_session_inner(transport, signing_key, device_id, tenant);
    if result.is_err() {
        transport.close();
    }
    result
}

fn peer_negotiate_and_authenticate_session_inner<T: Transport>(
    transport: &mut T,
    signing_key: &ed25519_dalek::SigningKey,
    device_id: &str,
    tenant: &str,
) -> Result<String, TransportSessionError> {
    use ed25519_dalek::Signer;
    // Never sign or transmit a claimed device identity with an unset tenant.
    PeerIdentity::new(device_id).map_err(TransportSessionError::Session)?;
    if tenant.trim().is_empty() {
        return Err(TransportSessionError::Protocol(
            "tenant identifier is required".to_owned(),
        ));
    }
    let hello = SessionAuthWireMessage::Hello {
        device_id: device_id.to_owned(),
        peer_tenant: tenant.to_owned(),
    };
    transport.send(&hello.to_bytes()?)?;

    let raw_challenge = transport
        .receive_bounded(MAX_AUTH_WIRE_BYTES)?
        .ok_or_else(|| TransportSessionError::Protocol("no challenge received".to_owned()))?;

    let nonce = match SessionAuthWireMessage::from_bytes(&raw_challenge)? {
        SessionAuthWireMessage::Challenge { nonce } => nonce,
        SessionAuthWireMessage::Reject { reason } => {
            return Err(TransportSessionError::Protocol(format!(
                "host rejected: {reason}"
            )));
        }
        _ => {
            return Err(TransportSessionError::Protocol(
                "expected Challenge".to_owned(),
            ));
        }
    };

    if nonce == [0_u8; 32] {
        return Err(TransportSessionError::Auth(AuthenticationError::ZeroNonce));
    }
    let public_key = signing_key.verifying_key().to_bytes();
    let auth_msg = peer_auth_message(&public_key, &nonce);
    let signature = signing_key.sign(&auth_msg).to_bytes();

    let proof = SessionAuthWireMessage::Proof {
        public_key,
        signature,
    };
    transport.send(&proof.to_bytes()?)?;

    let raw_response = transport
        .receive_bounded(MAX_AUTH_WIRE_BYTES)?
        .ok_or_else(|| TransportSessionError::Protocol("no auth response received".to_owned()))?;

    match SessionAuthWireMessage::from_bytes(&raw_response)? {
        SessionAuthWireMessage::Success {
            device_id: confirmed_id,
        } if confirmed_id == device_id => Ok(confirmed_id),
        SessionAuthWireMessage::Success { .. } => Err(TransportSessionError::PeerIdentityMismatch),
        SessionAuthWireMessage::Reject { reason } => Err(TransportSessionError::Protocol(format!(
            "auth rejected by host: {reason}"
        ))),
        _ => Err(TransportSessionError::Protocol(
            "unexpected response".to_owned(),
        )),
    }
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    #[test]
    fn malformed_hello_closes_adapter_and_prevents_transport_reuse() {
        let mut adapter = TransportSessionAdapter::new(
            crate::transport::LoopbackTransport::default(),
            "tenant-one",
        );
        adapter
            .transport_mut()
            .send(b"{")
            .expect("inject malformed hello");
        let store = TrustedDeviceStore::new();
        assert!(matches!(
            host_negotiate_and_authenticate_session(&mut adapter, &store, 1_000_000),
            Err(TransportSessionError::Protocol(_))
        ));
        assert_eq!(adapter.session().state(), SessionState::Closed);
        assert_eq!(
            adapter.transport_mut().send(b"late"),
            Err(TransportError::Closed)
        );
    }

    #[test]
    fn missing_peer_proof_closes_negotiating_adapter() {
        let mut adapter = TransportSessionAdapter::new(
            crate::transport::LoopbackTransport::default(),
            "tenant-one",
        );
        let hello = SessionAuthWireMessage::Hello {
            device_id: "device-a".to_owned(),
            peer_tenant: "tenant-one".to_owned(),
        };
        adapter
            .transport_mut()
            .send(&hello.to_bytes().expect("valid hello"))
            .expect("inject hello");
        let store = TrustedDeviceStore::new();
        assert!(matches!(
            host_negotiate_and_authenticate_session(&mut adapter, &store, 1_000_000),
            Err(TransportSessionError::Protocol(_))
        ));
        assert_eq!(adapter.session().state(), SessionState::Closed);
        assert_eq!(
            adapter.transport_mut().send(b"late"),
            Err(TransportError::Closed)
        );
    }

    #[derive(Debug)]
    struct ScriptedAuthTransport {
        incoming: std::collections::VecDeque<Vec<u8>>,
        outgoing: Vec<Vec<u8>>,
        closed: bool,
    }

    impl ScriptedAuthTransport {
        fn new(messages: Vec<SessionAuthWireMessage>) -> Self {
            Self {
                incoming: messages
                    .into_iter()
                    .map(|message| message.to_bytes().expect("bounded fixture"))
                    .collect(),
                outgoing: Vec::new(),
                closed: false,
            }
        }
    }

    impl Transport for ScriptedAuthTransport {
        fn path_kind(&self) -> PathKind {
            PathKind::Loopback
        }

        fn send(&mut self, payload: &[u8]) -> Result<(), TransportError> {
            if self.closed {
                return Err(TransportError::Closed);
            }
            self.outgoing.push(payload.to_vec());
            Ok(())
        }

        fn receive(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
            if self.closed {
                return Err(TransportError::Closed);
            }
            Ok(self.incoming.pop_front())
        }

        fn close(&mut self) {
            self.closed = true;
            self.incoming.clear();
        }
    }

    #[test]
    fn host_rejects_cross_tenant_hello_before_generating_challenge() {
        let transport = ScriptedAuthTransport::new(vec![SessionAuthWireMessage::Hello {
            device_id: "device-a".to_owned(),
            peer_tenant: "tenant-wrong".to_owned(),
        }]);
        let mut adapter = TransportSessionAdapter::new(transport, "tenant-approved");
        let store = TrustedDeviceStore::new();
        assert!(matches!(
            host_negotiate_and_authenticate_session(&mut adapter, &store, 1_000_000),
            Err(TransportSessionError::TenantMismatch { .. })
        ));
        assert!(adapter.transport().closed);
        assert_eq!(adapter.transport().outgoing, Vec::<Vec<u8>>::new());
    }

    #[test]
    fn peer_accepts_matching_success_identity_without_authorizing_control() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[41_u8; 32]);
        let mut transport = ScriptedAuthTransport::new(vec![
            SessionAuthWireMessage::Challenge { nonce: [17_u8; 32] },
            SessionAuthWireMessage::Success {
                device_id: "my-device".to_owned(),
            },
        ]);
        assert_eq!(
            peer_negotiate_and_authenticate_session(&mut transport, &key, "my-device", "tenant-a"),
            Ok("my-device".to_owned())
        );
        assert!(!transport.closed);
        assert_eq!(transport.outgoing.len(), 2);
        assert!(matches!(
            SessionAuthWireMessage::from_bytes(&transport.outgoing[1]),
            Ok(SessionAuthWireMessage::Proof { .. })
        ));
    }

    #[test]
    fn peer_rejects_wrong_success_identity_and_closes_transport() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[37_u8; 32]);
        let mut transport = ScriptedAuthTransport::new(vec![
            SessionAuthWireMessage::Challenge { nonce: [17_u8; 32] },
            SessionAuthWireMessage::Success {
                device_id: "another-device".to_owned(),
            },
        ]);
        assert_eq!(
            peer_negotiate_and_authenticate_session(&mut transport, &key, "my-device", "tenant-a",),
            Err(TransportSessionError::PeerIdentityMismatch)
        );
        assert!(transport.closed);
        assert_eq!(transport.outgoing.len(), 2);
    }

    #[test]
    fn peer_refuses_zero_nonce_before_producing_signature() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[38_u8; 32]);
        let mut transport = ScriptedAuthTransport::new(vec![SessionAuthWireMessage::Challenge {
            nonce: [0_u8; 32],
        }]);
        assert_eq!(
            peer_negotiate_and_authenticate_session(&mut transport, &key, "my-device", "tenant-a",),
            Err(TransportSessionError::Auth(AuthenticationError::ZeroNonce))
        );
        assert_eq!(transport.outgoing.len(), 1);
        assert!(transport.closed);
    }

    #[test]
    fn peer_rejects_unset_tenant_without_sending_hello() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[39_u8; 32]);
        let mut transport = ScriptedAuthTransport::new(vec![]);
        assert!(matches!(
            peer_negotiate_and_authenticate_session(&mut transport, &key, "my-device", "   ",),
            Err(TransportSessionError::Protocol(_))
        ));
        assert_eq!(transport.outgoing, Vec::<Vec<u8>>::new());
        assert!(transport.closed);
    }

    #[test]
    fn outgoing_auth_messages_have_the_same_size_cap_as_incoming() {
        let oversized = SessionAuthWireMessage::Hello {
            device_id: "device".to_owned(),
            peer_tenant: "x".repeat(MAX_AUTH_WIRE_BYTES),
        };
        assert_eq!(
            oversized.to_bytes(),
            Err(TransportSessionError::Protocol(
                "authentication frame exceeds 4096 bytes".to_owned(),
            ))
        );
    }

    #[test]
    fn authentication_wire_parser_rejects_large_payloads_before_json() {
        let untrusted = vec![b' '; MAX_AUTH_WIRE_BYTES + 1];
        assert_eq!(
            SessionAuthWireMessage::from_bytes(&untrusted),
            Err(TransportSessionError::Protocol(
                "authentication frame exceeds 4096 bytes".to_owned(),
            ))
        );
    }

    #[test]
    fn tenant_rejection_text_never_discloses_private_tenant_values() {
        let mismatch = TransportSessionError::TenantMismatch {
            expected: "owner-private-tenant".to_owned(),
            received: "untrusted-peer-tenant".to_owned(),
        };
        assert_eq!(mismatch.to_string(), "cross-tenant boundary violation");
        let session_mismatch = TransportSessionError::Session(SessionError::CrossTenantMismatch {
            expected: "owner-private-tenant".to_owned(),
            received: "untrusted-peer-tenant".to_owned(),
        });
        assert_eq!(
            session_mismatch.to_string(),
            "session error: cross-tenant boundary violation"
        );
    }
}
