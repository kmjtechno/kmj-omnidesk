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
    transport::{Transport, TransportError},
    trusted_device_store::{TrustedDeviceRecord, TrustedDeviceStore},
};

// Pre-authentication control frames must not allocate unrestricted payloads.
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
            Self::PeerIdentityMismatch => write!(
                f,
                "claimed peer device ID does not match the verified trusted public key"
            ),
            Self::PeerRevoked => write!(f, "peer trust record has been revoked"),
            Self::TrustExpired => write!(f, "peer trust has expired"),
            Self::TenantMismatch { .. } => write!(f, "cross-tenant boundary violation"),
            Self::UnverifiedControlBlocked => {
                write!(
                    f,
                    "action blocked: peer transport is not authenticated or authorized"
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

    // Never expose raw mutable transport to external callers: that bypasses
    // the verified-control send/receive boundary.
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

    /// Whether control is authorized on a verified confidential channel.
    /// An Ed25519 proof alone does not encrypt transport frames.
    #[must_use]
    pub fn is_control_authorized(&self) -> bool {
        self.transport.is_peer_authenticated_and_encrypted()
            && self.authenticated_device_id.is_some()
            && self.session.control_authorized()
            && matches!(self.session.state(), SessionState::Active)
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
    /// 4. Trust record is not revoked.
    /// 5. Trust record has not expired at `now_epoch_secs`.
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

        // Direct adapter callers must bind the verified public key to the
        // negotiated peer. The host wire helper enforces the same invariant.
        if self
            .session
            .peer()
            .is_some_and(|peer| peer.as_str() != record.device_id)
        {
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

    /// Authorizes remote session control only after BOTH verified device
    /// authentication and an independently authenticated encrypted channel.
    ///
    /// # Errors
    ///
    /// Returns [`TransportSessionError::UnverifiedControlBlocked`] if the
    /// underlying channel is unverified; otherwise returns session errors.
    pub fn authorize_session(&mut self) -> Result<(), TransportSessionError> {
        if self.authenticated_device_id.is_none()
            || !self.transport.is_peer_authenticated_and_encrypted()
        {
            return Err(TransportSessionError::UnverifiedControlBlocked);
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
    /// Peer returns password proof
    PasswordProof {
        host_id: String,
        client_id: String,
        proof: [u8; 32],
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

/// Executes the host-side authentication handshake over the adapter's transport,
/// supporting both trusted public-key proof and in-band session password proof.
///
/// On any failure, transmits `Reject { reason }`, closes the session, and fails closed.
///
/// # Errors
///
/// Returns [`TransportSessionError`] if negotiation, authentication, or transport fails.
pub fn host_negotiate_and_authenticate_session_with_password<T: Transport>(
    adapter: &mut TransportSessionAdapter<T>,
    store: &TrustedDeviceStore,
    local_device_id: &str,
    password_mgr: Option<&mut crate::password_auth::SessionPasswordManager>,
    now_epoch_secs: u64,
) -> Result<TrustedDeviceRecord, TransportSessionError> {
    let result = host_authenticate_with_password_inner(
        adapter,
        store,
        local_device_id,
        password_mgr,
        now_epoch_secs,
    );
    if result.is_err() {
        adapter.close();
    }
    result
}

#[allow(clippy::too_many_lines)]
fn host_authenticate_with_password_inner<T: Transport>(
    adapter: &mut TransportSessionAdapter<T>,
    store: &TrustedDeviceStore,
    local_device_id: &str,
    mut password_mgr: Option<&mut crate::password_auth::SessionPasswordManager>,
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
    match proof_msg {
        SessionAuthWireMessage::Proof {
            public_key,
            signature,
        } => {
            // A valid signature proves key possession, NOT the arbitrary
            // identity supplied in Hello. Bind the key to the claimed ID
            // before the session can enter its authenticated state.
            if store
                .find_by_public_key(&public_key)
                .is_some_and(|record| record.device_id != device_id)
            {
                return Err(TransportSessionError::PeerIdentityMismatch);
            }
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
        SessionAuthWireMessage::PasswordProof {
            host_id,
            client_id,
            proof,
        } => {
            // Password knowledge cannot establish the remote host's
            // identity, confidentiality or integrity of a raw TCP channel.
            // Never accept an unbound proof as remote-control authorization.
            // The password proof binds host and client IDs, but those IDs
            // originate on the wire. Match both to the independently known
            // local host and original Hello identity BEFORE password HMAC.
            if local_device_id.trim().is_empty()
                || host_id != local_device_id
                || client_id != device_id
            {
                return Err(TransportSessionError::PeerIdentityMismatch);
            }
            if !adapter
                .transport_mut()
                .is_peer_authenticated_and_encrypted()
            {
                let reject = SessionAuthWireMessage::Reject {
                    reason: "authenticated encrypted channel required".to_owned(),
                };
                if let Ok(bytes) = reject.to_bytes() {
                    let _ = adapter.transport_mut().send(&bytes);
                }
                adapter.close();
                return Err(TransportSessionError::UnverifiedControlBlocked);
            }
            let res = password_mgr.as_mut().map_or_else(
                || {
                    Err(TransportSessionError::Protocol(
                        "no session password active".to_owned(),
                    ))
                },
                |mgr| {
                    mgr.verify_proof(&host_id, &client_id, &nonce, &proof, now_epoch_secs)
                        .map_err(|e| TransportSessionError::Protocol(e.to_string()))
                },
            );

            match res {
                Ok(()) => {
                    let host_display_id = if local_device_id.is_empty() {
                        "KMJ-HOST".to_owned()
                    } else {
                        local_device_id.to_owned()
                    };
                    let success_msg = SessionAuthWireMessage::Success {
                        device_id: host_display_id,
                    };
                    adapter.transport_mut().send(&success_msg.to_bytes()?)?;
                    Ok(TrustedDeviceRecord {
                        device_id: client_id.clone(),
                        display_name: format!("Password-Auth Peer ({client_id})"),
                        public_key: [0_u8; 32],
                        enrolled_at_epoch_secs: now_epoch_secs,
                        trust_expires_at_epoch_secs: now_epoch_secs.saturating_add(86_400),
                        managed: false,
                        revoked: false,
                        status: crate::trusted_device_store::PersistedDeviceStatus::Online,
                    })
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
        SessionAuthWireMessage::Reject { reason } => Err(TransportSessionError::Protocol(format!(
            "peer rejected: {reason}"
        ))),
        _ => Err(TransportSessionError::Protocol(
            "expected Proof or PasswordProof message".to_owned(),
        )),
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
/// On any failure, transmits `Reject { reason }`, closes the session, and fails closed.
///
/// # Errors
///
/// Returns [`TransportSessionError`] if negotiation, authentication, or transport fails.
pub fn host_negotiate_and_authenticate_session<T: Transport>(
    adapter: &mut TransportSessionAdapter<T>,
    store: &TrustedDeviceStore,
    now_epoch_secs: u64,
) -> Result<TrustedDeviceRecord, TransportSessionError> {
    host_negotiate_and_authenticate_session_with_password(adapter, store, "", None, now_epoch_secs)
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

/// Executes client/peer password authentication handshake over any transport.
///
/// 1. Sends `Hello { device_id, peer_tenant }`.
/// 2. Receives `Challenge { nonce }`.
/// 3. Computes HMAC-SHA256 password proof with `(password, host_id, client_id, nonce)`.
/// 4. Sends `PasswordProof { host_id, client_id, proof }`.
/// 5. Receives `Success { device_id }` from host.
///
/// # Errors
///
/// Returns [`TransportSessionError`] on rejection or transport error.
pub fn peer_negotiate_and_authenticate_with_password<T: Transport>(
    transport: &mut T,
    client_id: &str,
    host_id: &str,
    password: &str,
    tenant: &str,
) -> Result<String, TransportSessionError> {
    let result = peer_password_auth_inner(transport, client_id, host_id, password, tenant);
    if result.is_err() {
        transport.close();
    }
    result
}

fn peer_password_auth_inner<T: Transport>(
    transport: &mut T,
    client_id: &str,
    host_id: &str,
    password: &str,
    tenant: &str,
) -> Result<String, TransportSessionError> {
    if client_id.trim().is_empty() || host_id.trim().is_empty() || tenant.trim().is_empty() {
        return Err(TransportSessionError::Protocol(
            "host, client and tenant identities are required".to_owned(),
        ));
    }
    // Do not even transmit Hello or a password proof over a channel that has
    // not independently authenticated the peer and established encryption.
    if !transport.is_peer_authenticated_and_encrypted() {
        return Err(TransportSessionError::UnverifiedControlBlocked);
    }
    let hello = SessionAuthWireMessage::Hello {
        device_id: client_id.to_owned(),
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
    let proof = crate::password_auth::compute_password_proof(password, host_id, client_id, &nonce);
    let proof_msg = SessionAuthWireMessage::PasswordProof {
        host_id: host_id.to_owned(),
        client_id: client_id.to_owned(),
        proof,
    };
    transport.send(&proof_msg.to_bytes()?)?;

    let raw_response = transport
        .receive_bounded(MAX_AUTH_WIRE_BYTES)?
        .ok_or_else(|| {
            TransportSessionError::Protocol("no response received after proof".to_owned())
        })?;

    match SessionAuthWireMessage::from_bytes(&raw_response)? {
        SessionAuthWireMessage::Success { device_id } if device_id == host_id => Ok(device_id),
        SessionAuthWireMessage::Success { .. } => Err(TransportSessionError::PeerIdentityMismatch),
        SessionAuthWireMessage::Reject { reason } => Err(TransportSessionError::Protocol(format!(
            "password authentication rejected: {reason}"
        ))),
        _ => Err(TransportSessionError::Protocol(
            "unexpected auth wire response".to_owned(),
        )),
    }
}

#[cfg(test)]
mod transport_security_tests {
    use super::*;
    use crate::transport::LoopbackTransport;

    #[test]
    fn oversized_auth_json_fails_closed_in_both_directions() {
        let oversized = vec![b'x'; MAX_AUTH_WIRE_BYTES + 1];
        assert_eq!(
            SessionAuthWireMessage::from_bytes(&oversized),
            Err(TransportSessionError::Protocol(
                "authentication frame exceeds 4096 bytes".to_owned(),
            ))
        );
        assert!(matches!(
            SessionAuthWireMessage::Reject {
                reason: "x".repeat(MAX_AUTH_WIRE_BYTES),
            }
            .to_bytes(),
            Err(TransportSessionError::Protocol(_))
        ));
    }

    #[test]
    fn malformed_hello_closes_private_transport_and_session() {
        let mut adapter = TransportSessionAdapter::new(LoopbackTransport::default(), "tenant-a");
        adapter
            .transport_mut()
            .send(b"{")
            .expect("inject malformed hello");
        let store = TrustedDeviceStore::new();
        assert!(host_negotiate_and_authenticate_session(&mut adapter, &store, 100).is_err());
        assert_eq!(adapter.session().state(), SessionState::Closed);
        assert_eq!(
            adapter.transport_mut().send(b"later"),
            Err(TransportError::Closed)
        );
    }

    #[test]
    fn peer_rejects_zero_nonce_and_closes_before_signing() {
        let mut transport = LoopbackTransport::default();
        let challenge = SessionAuthWireMessage::Challenge { nonce: [0_u8; 32] };
        transport
            .send(&challenge.to_bytes().expect("challenge bytes"))
            .expect("inject challenge");
        let signer = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
        assert_eq!(
            peer_negotiate_and_authenticate_session(
                &mut transport,
                &signer,
                "device-a",
                "tenant-a",
            ),
            Err(TransportSessionError::Auth(AuthenticationError::ZeroNonce))
        );
        assert_eq!(transport.send(b"retry"), Err(TransportError::Closed));
    }

    #[test]
    fn peer_rejects_mismatched_host_confirmation_identity() {
        let mut transport = LoopbackTransport::default();
        transport
            .send(
                &SessionAuthWireMessage::Challenge { nonce: [7_u8; 32] }
                    .to_bytes()
                    .unwrap(),
            )
            .unwrap();
        transport
            .send(
                &SessionAuthWireMessage::Success {
                    device_id: "different".to_owned(),
                }
                .to_bytes()
                .unwrap(),
            )
            .unwrap();
        let signer = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
        assert_eq!(
            peer_negotiate_and_authenticate_session(
                &mut transport,
                &signer,
                "device-a",
                "tenant-a",
            ),
            Err(TransportSessionError::PeerIdentityMismatch)
        );
        assert_eq!(transport.send(b"retry"), Err(TransportError::Closed));
    }

    #[test]
    fn peer_refuses_missing_tenant_before_transmitting_hello() {
        let mut transport = LoopbackTransport::default();
        let signer = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
        assert!(
            peer_negotiate_and_authenticate_session(&mut transport, &signer, "device-a", " ",)
                .is_err()
        );
        assert_eq!(transport.receive(), Err(TransportError::Closed));
    }

    #[test]
    fn password_peer_never_sends_proof_over_raw_tcp_or_loopback() {
        let mut transport = LoopbackTransport::default();
        assert_eq!(
            peer_negotiate_and_authenticate_with_password(
                &mut transport,
                "client-a",
                "host-a",
                "correct-horse-battery",
                "tenant-a",
            ),
            Err(TransportSessionError::UnverifiedControlBlocked)
        );
        assert_eq!(transport.receive(), Err(TransportError::Closed));
    }

    // Synthetic encrypted marker is only for negative identity-binding tests;
    // it is NOT a production cryptographic transport implementation.
    #[derive(Debug, Default)]
    struct TestSecureLoopback(LoopbackTransport);

    impl Transport for TestSecureLoopback {
        fn path_kind(&self) -> crate::transport::PathKind {
            self.0.path_kind()
        }

        fn is_peer_authenticated_and_encrypted(&self) -> bool {
            true
        }

        fn send(&mut self, payload: &[u8]) -> Result<(), TransportError> {
            self.0.send(payload)
        }

        fn receive(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
            self.0.receive()
        }

        fn close(&mut self) {
            self.0.close();
        }
    }

    #[test]
    fn host_refuses_signed_key_claiming_another_enrolled_device_id() {
        use crate::trusted_device_store::{PersistedDeviceStatus, TrustedDeviceRecord};
        use ed25519_dalek::Signer;

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[17_u8; 32]);
        let mut store = TrustedDeviceStore::new();
        store
            .add(TrustedDeviceRecord {
                device_id: "trusted-device".to_owned(),
                display_name: "Trusted Device".to_owned(),
                public_key: signing_key.verifying_key().to_bytes(),
                enrolled_at_epoch_secs: 1,
                trust_expires_at_epoch_secs: 2_000,
                managed: true,
                revoked: false,
                status: PersistedDeviceStatus::Online,
            })
            .expect("enrolled key");
        let mut transport = LoopbackTransport::default();
        transport
            .send(
                &SessionAuthWireMessage::Hello {
                    device_id: "spoofed-device".to_owned(),
                    peer_tenant: "tenant-a".to_owned(),
                }
                .to_bytes()
                .unwrap(),
            )
            .unwrap();
        transport
            .send(
                &SessionAuthWireMessage::Proof {
                    public_key: signing_key.verifying_key().to_bytes(),
                    signature: [0_u8; 64],
                }
                .to_bytes()
                .unwrap(),
            )
            .unwrap();
        let mut adapter = TransportSessionAdapter::new(transport, "tenant-a");
        assert_eq!(
            host_negotiate_and_authenticate_session(&mut adapter, &store, 1_000),
            Err(TransportSessionError::PeerIdentityMismatch)
        );
        assert_eq!(adapter.session().state(), SessionState::Closed);
        assert_eq!(
            adapter.transport_mut().send(b"retry"),
            Err(TransportError::Closed)
        );

        // The direct adapter API has the same ID/key binding, not only the
        // host-side wire wrapper. Use a valid signed proof to isolate the ID check.
        let mut direct = TransportSessionAdapter::new(LoopbackTransport::default(), "tenant-a");
        direct
            .begin_negotiation(PeerIdentity::new("spoofed-device").unwrap())
            .unwrap();
        let nonce = [17_u8; 32];
        let public_key = signing_key.verifying_key().to_bytes();
        let signature = signing_key
            .sign(&peer_auth_message(&public_key, &nonce))
            .to_bytes();
        assert_eq!(
            direct.authenticate_peer(public_key, nonce, signature, "tenant-a", &store, 1_000),
            Err(TransportSessionError::PeerIdentityMismatch)
        );
    }

    #[test]
    fn host_password_proof_cannot_swap_hello_client_or_local_host_identity() {
        for (claimed_host, claimed_client) in
            [("wrong-host", "device-a"), ("host-a", "other-client")]
        {
            let mut transport = TestSecureLoopback::default();
            transport
                .send(
                    &SessionAuthWireMessage::Hello {
                        device_id: "device-a".to_owned(),
                        peer_tenant: "tenant-a".to_owned(),
                    }
                    .to_bytes()
                    .unwrap(),
                )
                .unwrap();
            transport
                .send(
                    &SessionAuthWireMessage::PasswordProof {
                        host_id: claimed_host.to_owned(),
                        client_id: claimed_client.to_owned(),
                        proof: [0_u8; 32],
                    }
                    .to_bytes()
                    .unwrap(),
                )
                .unwrap();
            let mut adapter = TransportSessionAdapter::new(transport, "tenant-a");
            assert_eq!(
                host_negotiate_and_authenticate_session_with_password(
                    &mut adapter,
                    &TrustedDeviceStore::new(),
                    "host-a",
                    None,
                    1_000,
                ),
                Err(TransportSessionError::PeerIdentityMismatch)
            );
            assert_eq!(adapter.session().state(), SessionState::Closed);
            assert_eq!(
                adapter.transport_mut().send(b"retry"),
                Err(TransportError::Closed)
            );
        }
    }

    #[test]
    fn tenant_mismatch_wire_errors_cannot_disclose_tenant_names() {
        let mismatch = TransportSessionError::TenantMismatch {
            expected: "owner-private".to_owned(),
            received: "external-tenant".to_owned(),
        };
        assert_eq!(mismatch.to_string(), "cross-tenant boundary violation");
    }
}
