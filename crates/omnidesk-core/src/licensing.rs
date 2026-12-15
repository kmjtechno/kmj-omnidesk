//! Fail-closed local enforcement for the KMJ Main Platform licensing contract.
//!
//! Cryptographic signature verification is injected through `SignatureVerifier`.
//! Production Ed25519 key resolution/signature verification belongs to the reviewed
//! crypto adapter; policy evaluation remains deterministic and independently testable.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{PRODUCT_ID, PRODUCT_SLUG};

pub const LICENSE_CONTRACT_VERSION: &str = "kmj.omnidesk.license.v1";
pub const LICENSE_PROTOCOL_VERSION: &str = "KSLP-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseState {
    Active,
    RenewalDue,
    Grace,
    Restricted,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationState {
    Clear,
    LicenseRevoked,
    EntitlementRevoked,
    ActivationRevoked,
    SigningKeyRevoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseError {
    InvalidSignature,
    UnknownOrRevokedKey,
    ProtocolMismatch,
    ContractMismatch,
    ProductMismatch,
    DeviceBindingMismatch,
    InvalidTemporalBounds,
    NotYetValid,
    Expired,
    LeaseExpired,
    ReplayOrStaleSequence,
    Revoked,
    ClockRollback,
    MalformedPayload,
}

pub const MAX_SIGNED_ENTITLEMENT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicensePlan {
    #[serde(rename = "Personal_Free")]
    PersonalFree,
    Trial,
    Professional,
    Business,
    Enterprise,
    #[serde(rename = "OEM_Custom")]
    OemCustom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NullableLimit(pub Option<u64>);

impl NullableLimit {
    #[must_use]
    pub const fn allows(&self, usage: u64) -> bool {
        match self.0 {
            Some(limit) => usage <= limit,
            None => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub licensed_users: NullableLimit,
    pub managed_devices: NullableLimit,
    pub concurrent_sessions: NullableLimit,
    pub unattended_devices: NullableLimit,
    pub relay_bytes_monthly: NullableLimit,
    pub relay_policy: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceLimitKind {
    LicensedUsers,
    ManagedDevices,
    ConcurrentSessions,
    UnattendedDevices,
    RelayBytesMonthly,
}

impl ResourceLimits {
    #[must_use]
    pub const fn permits(&self, kind: ResourceLimitKind, usage: u64) -> bool {
        match kind {
            ResourceLimitKind::LicensedUsers => self.licensed_users.allows(usage),
            ResourceLimitKind::ManagedDevices => self.managed_devices.allows(usage),
            ResourceLimitKind::ConcurrentSessions => self.concurrent_sessions.allows(usage),
            ResourceLimitKind::UnattendedDevices => self.unattended_devices.allows(usage),
            ResourceLimitKind::RelayBytesMonthly => self.relay_bytes_monthly.allows(usage),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEntitlementPayload {
    pub protocol_version: String,
    pub contract_version: String,
    pub jti: String,
    pub kid: String,
    pub license_id: String,
    pub entitlement_id: String,
    pub customer_id: String,
    pub organization_id: Option<String>,
    pub product_id: String,
    pub product_slug: String,
    pub plan: LicensePlan,
    pub activation_id: String,
    pub device_public_key_fingerprint: String,
    pub installation_id: String,
    pub capabilities: Vec<String>,
    pub limits: ResourceLimits,
    #[serde(rename = "iat")]
    pub issued_at: u64,
    #[serde(rename = "nbf")]
    pub not_before: u64,
    #[serde(rename = "exp")]
    pub expires_at: u64,
    pub lease_expires_at: u64,
    pub sequence: u64,
    pub nonce: String,
}

impl SignedEntitlementPayload {
    fn semantic_shape_is_valid(&self) -> bool {
        let identity_fields = [
            self.jti.as_str(),
            self.kid.as_str(),
            self.license_id.as_str(),
            self.entitlement_id.as_str(),
            self.customer_id.as_str(),
            self.activation_id.as_str(),
            self.device_public_key_fingerprint.as_str(),
            self.installation_id.as_str(),
            self.nonce.as_str(),
        ];
        if identity_fields.iter().any(|value| value.trim().is_empty()) {
            return false;
        }
        if self
            .organization_id
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return false;
        }
        if self.limits.relay_policy.trim().is_empty() {
            return false;
        }
        if self
            .capabilities
            .iter()
            .any(|value| value.trim().is_empty())
        {
            return false;
        }

        let mut capabilities = BTreeSet::new();
        self.capabilities
            .iter()
            .all(|capability| capabilities.insert(capability.as_str()))
    }
}

pub trait SignatureVerifier {
    /// Verifies the canonical entitlement payload against the selected signing key.
    ///
    /// # Errors
    ///
    /// Returns a fail-closed licensing error when the key is unknown/revoked or the
    /// signature cannot be verified.
    fn verify(
        &self,
        kid: &str,
        canonical_payload: &[u8],
        signature: &[u8],
    ) -> Result<(), LicenseError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseKeyStatus {
    Active,
    Rollover,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicensePublicKey {
    pub kid: String,
    pub public_key: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
    pub status: LicenseKeyStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseKeySetError {
    EmptyKeyId,
    DuplicateKeyId,
    InvalidPublicKey,
    InvalidValidityWindow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519SignatureVerifier {
    keys: Vec<LicensePublicKey>,
    trusted_time: u64,
}

impl Ed25519SignatureVerifier {
    /// Builds a fail-closed verifier from the currently trusted public keys.
    ///
    /// # Errors
    ///
    /// Rejects empty/duplicate key identifiers and invalid Ed25519 public keys.
    pub fn new(keys: Vec<LicensePublicKey>, trusted_time: u64) -> Result<Self, LicenseKeySetError> {
        let mut key_ids = BTreeSet::new();
        for key in &keys {
            if key.kid.trim().is_empty() {
                return Err(LicenseKeySetError::EmptyKeyId);
            }
            if !key_ids.insert(key.kid.as_str()) {
                return Err(LicenseKeySetError::DuplicateKeyId);
            }
            if key.not_before >= key.not_after {
                return Err(LicenseKeySetError::InvalidValidityWindow);
            }
            VerifyingKey::from_bytes(&key.public_key)
                .map_err(|_| LicenseKeySetError::InvalidPublicKey)?;
        }
        Ok(Self { keys, trusted_time })
    }

    #[must_use]
    pub const fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Advances the verifier's trusted clock before checking a new signature.
    /// Never rewinds an already trusted key-validity decision.
    pub fn advance_trusted_time(&mut self, now: u64) {
        self.trusted_time = self.trusted_time.max(now);
    }

    #[must_use]
    pub const fn trusted_time(&self) -> u64 {
        self.trusted_time
    }

    /// Indicates whether the refreshed key set still trusts the exact public
    /// key which signed a previously verified entitlement.
    #[must_use]
    pub fn retains_original_key(&self, previous: &Self, kid: &str) -> bool {
        let Some(previous_key) = previous.keys.iter().find(|key| key.kid == kid) else {
            return false;
        };
        self.keys.iter().any(|key| {
            key.kid == kid
                && key.public_key == previous_key.public_key
                && key.status != LicenseKeyStatus::Revoked
                && self.trusted_time >= key.not_before
                && self.trusted_time < key.not_after
        })
    }
}

impl SignatureVerifier for Ed25519SignatureVerifier {
    fn verify(
        &self,
        kid: &str,
        canonical_payload: &[u8],
        signature: &[u8],
    ) -> Result<(), LicenseError> {
        let key = self
            .keys
            .iter()
            .find(|key| key.kid == kid)
            .filter(|key| key.status != LicenseKeyStatus::Revoked)
            .filter(|key| self.trusted_time >= key.not_before && self.trusted_time < key.not_after)
            .ok_or(LicenseError::UnknownOrRevokedKey)?;

        let public_key = VerifyingKey::from_bytes(&key.public_key)
            .map_err(|_| LicenseError::UnknownOrRevokedKey)?;
        let signature_bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| LicenseError::InvalidSignature)?;
        let signature = Signature::from_bytes(&signature_bytes);

        public_key
            .verify_strict(canonical_payload, &signature)
            .map_err(|_| LicenseError::InvalidSignature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LicenseClaims<'a> {
    protocol_version: &'a str,
    contract_version: &'a str,
    kid: &'a str,
    product_id: &'a str,
    product_slug: &'a str,
    activation_id: &'a str,
    device_public_key_fingerprint: &'a str,
    installation_id: &'a str,
    issued_at: u64,
    not_before: u64,
    expires_at: u64,
    lease_expires_at: u64,
    sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceBinding<'a> {
    pub activation_id: &'a str,
    pub device_public_key_fingerprint: &'a str,
    pub installation_id: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalLicenseClock {
    pub now: u64,
    pub last_trusted_server_time: u64,
    pub grace_expires_at: u64,
    pub renewal_due_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationContext<'a> {
    pub binding: DeviceBinding<'a>,
    pub last_accepted_sequence: u64,
    pub revocation: RevocationState,
    pub clock: LocalLicenseClock,
}

const fn temporal_bounds_are_valid(claims: &LicenseClaims<'_>, clock: LocalLicenseClock) -> bool {
    let issued_at = claims.issued_at;
    let not_before = claims.not_before;
    let lease_expires_at = claims.lease_expires_at;
    let expires_at = claims.expires_at;
    let renewal_due_at = clock.renewal_due_at;
    let grace_expires_at = clock.grace_expires_at;

    let entitlement_order =
        issued_at <= not_before && not_before < lease_expires_at && lease_expires_at <= expires_at;
    let renewal_window = renewal_due_at >= not_before && renewal_due_at <= lease_expires_at;
    let grace_window = grace_expires_at >= lease_expires_at && grace_expires_at <= expires_at;

    entitlement_order && renewal_window && grace_window
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEntitlement {
    pub state: LicenseState,
    pub payload: SignedEntitlementPayload,
}

impl VerifiedEntitlement {
    #[must_use]
    pub fn has_capability(&self, capability: &str) -> bool {
        self.payload
            .capabilities
            .iter()
            .any(|value| value == capability)
    }

    #[must_use]
    pub const fn permits_resource(&self, kind: ResourceLimitKind, usage: u64) -> bool {
        self.payload.limits.permits(kind, usage)
    }
}

/// Parses, verifies, and evaluates one signed entitlement from the same canonical payload bytes.
///
/// This is the preferred client boundary because the claims enforced by policy are derived from
/// the exact bytes whose signature is verified.
///
/// # Errors
///
/// Fails closed for oversized/malformed payloads, semantic-shape violations, signature failures,
/// binding/replay/revocation/time failures, or product/contract mismatches.
pub fn verify_signed_entitlement(
    verifier: &dyn SignatureVerifier,
    canonical_payload: &[u8],
    signature: &[u8],
    context: &VerificationContext<'_>,
) -> Result<VerifiedEntitlement, LicenseError> {
    if canonical_payload.is_empty() || canonical_payload.len() > MAX_SIGNED_ENTITLEMENT_BYTES {
        return Err(LicenseError::MalformedPayload);
    }

    let payload: SignedEntitlementPayload =
        serde_json::from_slice(canonical_payload).map_err(|_| LicenseError::MalformedPayload)?;
    if !payload.semantic_shape_is_valid() {
        return Err(LicenseError::MalformedPayload);
    }

    let claims = LicenseClaims {
        protocol_version: &payload.protocol_version,
        contract_version: &payload.contract_version,
        kid: &payload.kid,
        product_id: &payload.product_id,
        product_slug: &payload.product_slug,
        activation_id: &payload.activation_id,
        device_public_key_fingerprint: &payload.device_public_key_fingerprint,
        installation_id: &payload.installation_id,
        issued_at: payload.issued_at,
        not_before: payload.not_before,
        expires_at: payload.expires_at,
        lease_expires_at: payload.lease_expires_at,
        sequence: payload.sequence,
    };

    let state = verify_and_evaluate(verifier, canonical_payload, signature, &claims, context)?;
    Ok(VerifiedEntitlement { state, payload })
}

/// Internal policy evaluation. Only the verified payload parser may supply claims.
/// Keeping this private prevents callers from substituting unrelated claims for signed bytes.
///
/// # Errors
///
/// Returns a fail-closed licensing error for invalid signatures, contract/product
/// mismatch, invalid device binding, replay, revocation, invalid time bounds, or
/// clock rollback.
fn verify_and_evaluate(
    verifier: &dyn SignatureVerifier,
    canonical_payload: &[u8],
    signature: &[u8],
    claims: &LicenseClaims<'_>,
    context: &VerificationContext<'_>,
) -> Result<LicenseState, LicenseError> {
    verifier.verify(claims.kid, canonical_payload, signature)?;

    if claims.protocol_version != LICENSE_PROTOCOL_VERSION {
        return Err(LicenseError::ProtocolMismatch);
    }
    if claims.contract_version != LICENSE_CONTRACT_VERSION {
        return Err(LicenseError::ContractMismatch);
    }
    if claims.product_id != PRODUCT_ID || claims.product_slug != PRODUCT_SLUG {
        return Err(LicenseError::ProductMismatch);
    }
    if claims.activation_id != context.binding.activation_id
        || claims.device_public_key_fingerprint != context.binding.device_public_key_fingerprint
        || claims.installation_id != context.binding.installation_id
    {
        return Err(LicenseError::DeviceBindingMismatch);
    }
    if context.revocation != RevocationState::Clear {
        return Err(LicenseError::Revoked);
    }
    if claims.sequence <= context.last_accepted_sequence {
        return Err(LicenseError::ReplayOrStaleSequence);
    }
    if !temporal_bounds_are_valid(claims, context.clock) {
        return Err(LicenseError::InvalidTemporalBounds);
    }
    if context.clock.now < context.clock.last_trusted_server_time {
        return Err(LicenseError::ClockRollback);
    }
    if context.clock.now < claims.issued_at || context.clock.now < claims.not_before {
        return Err(LicenseError::NotYetValid);
    }
    if context.clock.now >= claims.expires_at {
        return Err(LicenseError::Expired);
    }

    if context.clock.now < context.clock.renewal_due_at {
        return Ok(LicenseState::Active);
    }
    if context.clock.now < claims.lease_expires_at {
        return Ok(LicenseState::RenewalDue);
    }
    if context.clock.now < context.clock.grace_expires_at {
        return Ok(LicenseState::Grace);
    }

    Ok(LicenseState::Restricted)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct AcceptSignature;

    impl SignatureVerifier for AcceptSignature {
        fn verify(&self, kid: &str, payload: &[u8], signature: &[u8]) -> Result<(), LicenseError> {
            if kid == "kid-2026-01" && !payload.is_empty() && !signature.is_empty() {
                Ok(())
            } else {
                Err(LicenseError::InvalidSignature)
            }
        }
    }

    fn claims() -> LicenseClaims<'static> {
        LicenseClaims {
            protocol_version: LICENSE_PROTOCOL_VERSION,
            contract_version: LICENSE_CONTRACT_VERSION,
            kid: "kid-2026-01",
            product_id: PRODUCT_ID,
            product_slug: PRODUCT_SLUG,
            activation_id: "activation-1",
            device_public_key_fingerprint: "device-fingerprint",
            installation_id: "install-1",
            issued_at: 900,
            not_before: 900,
            expires_at: 10_000,
            lease_expires_at: 2_000,
            sequence: 2,
        }
    }

    fn context(now: u64) -> VerificationContext<'static> {
        VerificationContext {
            binding: DeviceBinding {
                activation_id: "activation-1",
                device_public_key_fingerprint: "device-fingerprint",
                installation_id: "install-1",
            },
            last_accepted_sequence: 1,
            revocation: RevocationState::Clear,
            clock: LocalLicenseClock {
                now,
                last_trusted_server_time: 900,
                renewal_due_at: 1_500,
                grace_expires_at: 3_000,
            },
        }
    }

    fn evaluate(
        claims: &LicenseClaims<'_>,
        context: &VerificationContext<'_>,
    ) -> Result<LicenseState, LicenseError> {
        verify_and_evaluate(
            &AcceptSignature,
            b"canonical",
            b"signature",
            claims,
            context,
        )
    }

    #[test]
    fn ed25519_verifier_accepts_known_key_and_rejects_tampering() {
        use ed25519_dalek::{Signer, SigningKey};

        let signing_key = SigningKey::from_bytes(&[41_u8; 32]);
        let verifier = Ed25519SignatureVerifier::new(
            vec![LicensePublicKey {
                kid: "kid-2026-01".to_owned(),
                public_key: signing_key.verifying_key().to_bytes(),
                not_before: 0,
                not_after: u64::MAX,
                status: LicenseKeyStatus::Active,
            }],
            1_000,
        )
        .unwrap();
        let payload = b"canonical-license-payload";
        let signature = signing_key.sign(payload).to_bytes();

        assert_eq!(verifier.verify("kid-2026-01", payload, &signature), Ok(()));
        assert_eq!(
            verifier.verify("kid-2026-01", b"tampered", &signature),
            Err(LicenseError::InvalidSignature)
        );
        assert_eq!(
            verifier.verify("unknown", payload, &signature),
            Err(LicenseError::UnknownOrRevokedKey)
        );
    }

    #[test]
    fn revoked_signing_key_fails_closed() {
        use ed25519_dalek::{Signer, SigningKey};

        let signing_key = SigningKey::from_bytes(&[42_u8; 32]);
        let verifier = Ed25519SignatureVerifier::new(
            vec![LicensePublicKey {
                kid: "kid-revoked".to_owned(),
                public_key: signing_key.verifying_key().to_bytes(),
                not_before: 0,
                not_after: u64::MAX,
                status: LicenseKeyStatus::Revoked,
            }],
            1_000,
        )
        .unwrap();
        let payload = b"canonical";
        let signature = signing_key.sign(payload).to_bytes();

        assert_eq!(
            verifier.verify("kid-revoked", payload, &signature),
            Err(LicenseError::UnknownOrRevokedKey)
        );
    }

    #[test]
    fn duplicate_or_empty_key_ids_are_rejected() {
        use ed25519_dalek::SigningKey;

        let public_key = SigningKey::from_bytes(&[43_u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            Ed25519SignatureVerifier::new(
                vec![LicensePublicKey {
                    kid: String::new(),
                    public_key,
                    not_before: 0,
                    not_after: u64::MAX,
                    status: LicenseKeyStatus::Active,
                }],
                1_000
            ),
            Err(LicenseKeySetError::EmptyKeyId)
        );
        assert_eq!(
            Ed25519SignatureVerifier::new(
                vec![
                    LicensePublicKey {
                        kid: "same".to_owned(),
                        public_key,
                        not_before: 0,
                        not_after: u64::MAX,
                        status: LicenseKeyStatus::Active,
                    },
                    LicensePublicKey {
                        kid: "same".to_owned(),
                        public_key,
                        not_before: 0,
                        not_after: u64::MAX,
                        status: LicenseKeyStatus::Active,
                    },
                ],
                1_000
            ),
            Err(LicenseKeySetError::DuplicateKeyId)
        );
    }

    #[test]
    fn signed_payload_boundary_binds_verified_bytes_to_enforced_claims_and_limits() {
        use ed25519_dalek::{Signer, SigningKey};

        let signing_key = SigningKey::from_bytes(&[44_u8; 32]);
        let verifier = Ed25519SignatureVerifier::new(
            vec![LicensePublicKey {
                kid: "kid-boundary".to_owned(),
                public_key: signing_key.verifying_key().to_bytes(),
                not_before: 0,
                not_after: u64::MAX,
                status: LicenseKeyStatus::Active,
            }],
            1_000,
        )
        .unwrap();

        let payload = br#"{"protocol_version":"KSLP-v1","contract_version":"kmj.omnidesk.license.v1","jti":"jti-000000000001","kid":"kid-boundary","license_id":"license-1","entitlement_id":"entitlement-1","customer_id":"customer-1","organization_id":null,"product_id":"KMJ_OMNIDESK","product_slug":"kmj-omnidesk","plan":"Professional","activation_id":"activation-1","device_public_key_fingerprint":"device-fingerprint","installation_id":"install-1","capabilities":["remote.interactive","file.transfer"],"limits":{"licensed_users":1,"managed_devices":5,"concurrent_sessions":2,"unattended_devices":3,"relay_bytes_monthly":1000,"relay_policy":"direct_preferred"},"iat":900,"nbf":900,"exp":10000,"lease_expires_at":2000,"sequence":2,"nonce":"nonce-00000000001"}"#;
        let signature = signing_key.sign(payload).to_bytes();

        let entitlement =
            verify_signed_entitlement(&verifier, payload, &signature, &context(1_000)).unwrap();

        assert_eq!(entitlement.state, LicenseState::Active);
        assert_eq!(entitlement.payload.plan, LicensePlan::Professional);
        assert!(entitlement.has_capability("file.transfer"));
        assert!(!entitlement.has_capability("enterprise.sso"));
        assert!(entitlement.permits_resource(ResourceLimitKind::ConcurrentSessions, 2));
        assert!(!entitlement.permits_resource(ResourceLimitKind::ConcurrentSessions, 3));
        assert!(entitlement.permits_resource(ResourceLimitKind::RelayBytesMonthly, 1_000));
        assert!(!entitlement.permits_resource(ResourceLimitKind::RelayBytesMonthly, 1_001));
    }

    #[test]
    fn signed_payload_boundary_rejects_unknown_fields_and_duplicate_capabilities() {
        let unknown_field = br#"{"protocol_version":"KSLP-v1","contract_version":"kmj.omnidesk.license.v1","jti":"jti-000000000001","kid":"kid-2026-01","license_id":"license-1","entitlement_id":"entitlement-1","customer_id":"customer-1","organization_id":null,"product_id":"KMJ_OMNIDESK","product_slug":"kmj-omnidesk","plan":"Professional","activation_id":"activation-1","device_public_key_fingerprint":"device-fingerprint","installation_id":"install-1","capabilities":["remote.interactive"],"limits":{"licensed_users":1,"managed_devices":5,"concurrent_sessions":2,"unattended_devices":3,"relay_bytes_monthly":1000,"relay_policy":"direct_preferred"},"iat":900,"nbf":900,"exp":10000,"lease_expires_at":2000,"sequence":2,"nonce":"nonce-00000000001","unexpected":true}"#;
        assert_eq!(
            verify_signed_entitlement(
                &AcceptSignature,
                unknown_field,
                b"signature",
                &context(1_000),
            ),
            Err(LicenseError::MalformedPayload)
        );

        let duplicate_capability = br#"{"protocol_version":"KSLP-v1","contract_version":"kmj.omnidesk.license.v1","jti":"jti-000000000001","kid":"kid-2026-01","license_id":"license-1","entitlement_id":"entitlement-1","customer_id":"customer-1","organization_id":null,"product_id":"KMJ_OMNIDESK","product_slug":"kmj-omnidesk","plan":"Professional","activation_id":"activation-1","device_public_key_fingerprint":"device-fingerprint","installation_id":"install-1","capabilities":["remote.interactive","remote.interactive"],"limits":{"licensed_users":1,"managed_devices":5,"concurrent_sessions":2,"unattended_devices":3,"relay_bytes_monthly":1000,"relay_policy":"direct_preferred"},"iat":900,"nbf":900,"exp":10000,"lease_expires_at":2000,"sequence":2,"nonce":"nonce-00000000001"}"#;
        assert_eq!(
            verify_signed_entitlement(
                &AcceptSignature,
                duplicate_capability,
                b"signature",
                &context(1_000),
            ),
            Err(LicenseError::MalformedPayload)
        );
    }

    #[test]
    fn signing_key_validity_window_and_rollover_are_enforced() {
        use ed25519_dalek::{Signer, SigningKey};

        let signing_key = SigningKey::from_bytes(&[45_u8; 32]);
        let payload = b"key-window";
        let signature = signing_key.sign(payload).to_bytes();

        let active = LicensePublicKey {
            kid: "windowed".to_owned(),
            public_key: signing_key.verifying_key().to_bytes(),
            not_before: 900,
            not_after: 1_100,
            status: LicenseKeyStatus::Active,
        };
        let verifier = Ed25519SignatureVerifier::new(vec![active.clone()], 1_000).unwrap();
        assert_eq!(verifier.verify("windowed", payload, &signature), Ok(()));

        let before_window = Ed25519SignatureVerifier::new(vec![active.clone()], 899).unwrap();
        assert_eq!(
            before_window.verify("windowed", payload, &signature),
            Err(LicenseError::UnknownOrRevokedKey)
        );

        let after_window = Ed25519SignatureVerifier::new(vec![active.clone()], 1_100).unwrap();
        assert_eq!(
            after_window.verify("windowed", payload, &signature),
            Err(LicenseError::UnknownOrRevokedKey)
        );

        let rollover = Ed25519SignatureVerifier::new(
            vec![LicensePublicKey {
                status: LicenseKeyStatus::Rollover,
                ..active
            }],
            1_000,
        )
        .unwrap();
        assert_eq!(rollover.verify("windowed", payload, &signature), Ok(()));
    }

    #[test]
    fn invalid_key_validity_window_is_rejected() {
        use ed25519_dalek::SigningKey;

        let signing_key = SigningKey::from_bytes(&[46_u8; 32]);
        assert_eq!(
            Ed25519SignatureVerifier::new(
                vec![LicensePublicKey {
                    kid: "bad-window".to_owned(),
                    public_key: signing_key.verifying_key().to_bytes(),
                    not_before: 1_000,
                    not_after: 1_000,
                    status: LicenseKeyStatus::Active,
                }],
                1_000,
            ),
            Err(LicenseKeySetError::InvalidValidityWindow)
        );
    }

    #[test]
    fn active_renewal_grace_and_restricted_states_are_deterministic() {
        assert_eq!(
            evaluate(&claims(), &context(1_000)),
            Ok(LicenseState::Active)
        );
        assert_eq!(
            evaluate(&claims(), &context(1_600)),
            Ok(LicenseState::RenewalDue)
        );
        assert_eq!(
            evaluate(&claims(), &context(2_100)),
            Ok(LicenseState::Grace)
        );
        assert_eq!(
            evaluate(&claims(), &context(3_100)),
            Ok(LicenseState::Restricted)
        );
    }

    #[test]
    fn forged_signature_fails_closed() {
        let result = verify_and_evaluate(&AcceptSignature, b"", b"", &claims(), &context(1_000));
        assert_eq!(result, Err(LicenseError::InvalidSignature));
    }

    #[test]
    fn wrong_product_fails_closed() {
        let mut value = claims();
        value.product_id = "OTHER_PRODUCT";
        assert_eq!(
            evaluate(&value, &context(1_000)),
            Err(LicenseError::ProductMismatch)
        );
    }

    #[test]
    fn wrong_device_binding_fails_closed() {
        let mut value = claims();
        value.installation_id = "other-install";
        assert_eq!(
            evaluate(&value, &context(1_000)),
            Err(LicenseError::DeviceBindingMismatch)
        );
    }

    #[test]
    fn replayed_sequence_fails_closed() {
        let mut value = claims();
        value.sequence = 1;
        assert_eq!(
            evaluate(&value, &context(1_000)),
            Err(LicenseError::ReplayOrStaleSequence)
        );
    }

    #[test]
    fn known_revocation_overrides_offline_grace() {
        let mut ctx = context(2_100);
        ctx.revocation = RevocationState::ActivationRevoked;
        assert_eq!(evaluate(&claims(), &ctx), Err(LicenseError::Revoked));
    }

    #[test]
    fn clock_rollback_does_not_extend_grace() {
        let mut ctx = context(800);
        ctx.clock.last_trusted_server_time = 900;
        assert_eq!(evaluate(&claims(), &ctx), Err(LicenseError::ClockRollback));
    }

    #[test]
    fn malformed_temporal_bounds_fail_closed() {
        let mut value = claims();
        value.lease_expires_at = value.expires_at + 1;
        assert_eq!(
            evaluate(&value, &context(1_000)),
            Err(LicenseError::InvalidTemporalBounds)
        );

        let value = claims();
        let mut ctx = context(1_000);
        ctx.clock.renewal_due_at = value.lease_expires_at + 1;
        assert_eq!(
            evaluate(&value, &ctx),
            Err(LicenseError::InvalidTemporalBounds)
        );

        let mut ctx = context(1_000);
        ctx.clock.grace_expires_at = value.expires_at + 1;
        assert_eq!(
            evaluate(&value, &ctx),
            Err(LicenseError::InvalidTemporalBounds)
        );

        let mut value = claims();
        value.issued_at = value.not_before + 1;
        assert_eq!(
            evaluate(&value, &context(1_000)),
            Err(LicenseError::InvalidTemporalBounds)
        );
    }

    #[test]
    fn entitlement_cannot_become_active_before_issue_time() {
        let mut value = claims();
        value.issued_at = 950;
        value.not_before = 950;
        let mut ctx = context(940);
        ctx.clock.last_trusted_server_time = 900;
        assert_eq!(evaluate(&value, &ctx), Err(LicenseError::NotYetValid));
    }

    #[test]
    fn expired_entitlement_fails_closed() {
        let mut value = claims();
        value.lease_expires_at = 950;
        value.expires_at = 1_000;
        let mut ctx = context(1_000);
        ctx.clock.renewal_due_at = 925;
        ctx.clock.grace_expires_at = 975;

        assert_eq!(evaluate(&value, &ctx), Err(LicenseError::Expired));
    }

    #[test]
    fn capability_lookup_is_explicit() {
        use ed25519_dalek::{Signer, SigningKey};

        let key = SigningKey::from_bytes(&[44_u8; 32]);
        let verifier = Ed25519SignatureVerifier::new(
            vec![LicensePublicKey {
                kid: "kid-boundary".to_owned(),
                public_key: key.verifying_key().to_bytes(),
                not_before: 0,
                not_after: u64::MAX,
                status: LicenseKeyStatus::Active,
            }],
            1_000,
        )
        .unwrap();
        let payload = br#"{"protocol_version":"KSLP-v1","contract_version":"kmj.omnidesk.license.v1","jti":"jti-000000000001","kid":"kid-boundary","license_id":"license-1","entitlement_id":"entitlement-1","customer_id":"customer-1","organization_id":null,"product_id":"KMJ_OMNIDESK","product_slug":"kmj-omnidesk","plan":"Professional","activation_id":"activation-1","device_public_key_fingerprint":"device-fingerprint","installation_id":"install-1","capabilities":["remote.interactive","file.transfer"],"limits":{"licensed_users":1,"managed_devices":5,"concurrent_sessions":2,"unattended_devices":3,"relay_bytes_monthly":1000,"relay_policy":"direct_preferred"},"iat":900,"nbf":900,"exp":10000,"lease_expires_at":2000,"sequence":2,"nonce":"nonce-00000000001"}"#;
        let signature = key.sign(payload).to_bytes();
        let entitlement =
            verify_signed_entitlement(&verifier, payload, &signature, &context(1_000)).unwrap();
        assert!(entitlement.has_capability("remote.interactive"));
        assert!(!entitlement.has_capability("enterprise.sso"));

        let mut altered: serde_json::Value = serde_json::from_slice(payload).unwrap();
        altered["capabilities"] = serde_json::json!(["enterprise.sso"]);
        let altered = serde_json::to_vec(&altered).unwrap();
        assert_eq!(
            verify_signed_entitlement(&verifier, &altered, &signature, &context(1_000)),
            Err(LicenseError::InvalidSignature)
        );
    }
}
