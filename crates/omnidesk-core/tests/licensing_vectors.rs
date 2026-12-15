use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use omnidesk_core::licensing::{
    DeviceBinding, Ed25519SignatureVerifier, LICENSE_CONTRACT_VERSION, LICENSE_PROTOCOL_VERSION,
    LicenseError, LicenseKeyStatus, LicensePlan, LicensePublicKey, LicenseState, LocalLicenseClock,
    ResourceLimitKind, RevocationState, SignatureVerifier, VerificationContext,
    verify_signed_entitlement,
};
use omnidesk_core::{PRODUCT_ID, PRODUCT_SLUG};
use serde_json::Value;

const ED25519_VECTOR: &str =
    include_str!("../../../protocol/licensing/test-vectors/ed25519-v1.json");
const POLICY_VECTORS: &str =
    include_str!("../../../protocol/licensing/test-vectors/policy-v1.json");

fn value_str<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

fn value_u64(value: &Value, key: &str) -> u64 {
    value[key]
        .as_u64()
        .unwrap_or_else(|| panic!("missing u64 field {key}"))
}

fn value_bool(value: &Value, key: &str) -> bool {
    value[key]
        .as_bool()
        .unwrap_or_else(|| panic!("missing bool field {key}"))
}

fn normalized_outcome(result: Result<LicenseState, LicenseError>) -> &'static str {
    match result {
        Ok(LicenseState::Active) => "ACTIVE",
        Ok(LicenseState::RenewalDue) => "RENEWAL_DUE",
        Ok(LicenseState::Grace) => "GRACE",
        Ok(LicenseState::Restricted) => "RESTRICTED",
        Ok(LicenseState::Revoked) | Err(LicenseError::Revoked) => "REVOKED",
        Err(LicenseError::ReplayOrStaleSequence) => "REPLAY_DETECTED",
        Err(LicenseError::ClockRollback) => "CLOCK_ROLLBACK",
        Err(other) => panic!("unexpected licensing outcome: {other:?}"),
    }
}

#[test]
fn committed_ed25519_vector_matches_client_verifier() {
    let vector: Value = serde_json::from_str(ED25519_VECTOR).expect("valid Ed25519 vector JSON");
    assert_eq!(value_str(&vector, "algorithm"), "Ed25519");
    assert_eq!(value_str(&vector, "kid"), "test-kid-ed25519-v1");
    assert_eq!(vector["expected_signature_valid"].as_bool(), Some(true));

    let public_key = STANDARD
        .decode(value_str(&vector, "public_key_base64"))
        .expect("valid public key base64");
    let public_key: [u8; 32] = public_key
        .try_into()
        .expect("Ed25519 public key must be 32 bytes");

    let signature = STANDARD
        .decode(value_str(&vector, "signature_base64"))
        .expect("valid signature base64");

    let verifier = Ed25519SignatureVerifier::new(
        vec![LicensePublicKey {
            kid: value_str(&vector, "kid").to_owned(),
            public_key,
            not_before: 0,
            not_after: u64::MAX,
            status: LicenseKeyStatus::Active,
        }],
        1_800_000_000,
    )
    .expect("test vector public key must be accepted");

    let payload = value_str(&vector, "canonical_payload_utf8").as_bytes();
    assert_eq!(
        verifier.verify(value_str(&vector, "kid"), payload, &signature),
        Ok(())
    );

    let mut tampered = payload.to_vec();
    tampered.push(b' ');
    assert_eq!(
        verifier.verify(value_str(&vector, "kid"), &tampered, &signature),
        Err(LicenseError::InvalidSignature)
    );
}

#[test]
fn committed_ed25519_vector_passes_full_signed_entitlement_boundary() {
    let vector: Value = serde_json::from_str(ED25519_VECTOR).expect("valid Ed25519 vector JSON");
    let payload_text = value_str(&vector, "canonical_payload_utf8");
    let payload_json: Value =
        serde_json::from_str(payload_text).expect("canonical payload must be valid JSON");

    let public_key = STANDARD
        .decode(value_str(&vector, "public_key_base64"))
        .expect("valid public key base64");
    let public_key: [u8; 32] = public_key
        .try_into()
        .expect("Ed25519 public key must be 32 bytes");
    let signature = STANDARD
        .decode(value_str(&vector, "signature_base64"))
        .expect("valid signature base64");

    let verifier = Ed25519SignatureVerifier::new(
        vec![LicensePublicKey {
            kid: value_str(&vector, "kid").to_owned(),
            public_key,
            not_before: 0,
            not_after: u64::MAX,
            status: LicenseKeyStatus::Active,
        }],
        1_800_000_000,
    )
    .expect("test vector public key must be accepted");

    let issued_at = value_u64(&payload_json, "iat");
    let lease_expires_at = value_u64(&payload_json, "lease_expires_at");
    let expires_at = value_u64(&payload_json, "exp");
    let context = VerificationContext {
        binding: DeviceBinding {
            activation_id: value_str(&payload_json, "activation_id"),
            device_public_key_fingerprint: value_str(
                &payload_json,
                "device_public_key_fingerprint",
            ),
            installation_id: value_str(&payload_json, "installation_id"),
        },
        last_accepted_sequence: 0,
        revocation: RevocationState::Clear,
        clock: LocalLicenseClock {
            now: issued_at.saturating_add(60),
            last_trusted_server_time: issued_at,
            renewal_due_at: issued_at.saturating_add(1_800).min(lease_expires_at),
            grace_expires_at: lease_expires_at.saturating_add(3_600).min(expires_at),
        },
    };

    let entitlement =
        verify_signed_entitlement(&verifier, payload_text.as_bytes(), &signature, &context)
            .expect("committed vector must pass the full client boundary");

    assert_eq!(entitlement.state, LicenseState::Active);
    assert_eq!(entitlement.payload.plan, LicensePlan::Professional);
    assert!(entitlement.has_capability("remote.interactive"));
    assert!(entitlement.has_capability("file.transfer"));
    assert!(entitlement.permits_resource(ResourceLimitKind::ConcurrentSessions, 2));
    assert!(!entitlement.permits_resource(ResourceLimitKind::ConcurrentSessions, 3));
}

#[test]
fn committed_policy_vectors_match_client_state_machine() {
    let document: Value = serde_json::from_str(POLICY_VECTORS).expect("valid policy vector JSON");
    assert_eq!(
        value_str(&document, "contract_version"),
        LICENSE_CONTRACT_VERSION
    );

    let vectors = document["vectors"]
        .as_array()
        .expect("policy vector list must be an array");

    for vector in vectors {
        let lease_expires_at = value_u64(vector, "lease_expires_at");
        let grace_expires_at = value_u64(vector, "grace_expires_at");
        let expires_at = grace_expires_at.saturating_add(10_000);

        // A deterministic CI-only key; never used for a customer entitlement.
        let key = SigningKey::from_bytes(&[71_u8; 32]);
        let verifier = Ed25519SignatureVerifier::new(
            vec![LicensePublicKey {
                kid: "test-policy-kid".to_owned(),
                public_key: key.verifying_key().to_bytes(),
                not_before: 0,
                not_after: u64::MAX,
                status: LicenseKeyStatus::Active,
            }],
            value_u64(vector, "now"),
        )
        .expect("policy test key must be accepted");
        let payload = serde_json::to_vec(&serde_json::json!({
            "protocol_version": LICENSE_PROTOCOL_VERSION,
            "contract_version": LICENSE_CONTRACT_VERSION,
            "kid": "test-policy-kid",
            "jti": "policy-vector-jti",
            "license_id": "policy-vector-license",
            "entitlement_id": "policy-vector-entitlement",
            "customer_id": "policy-vector-customer",
            "organization_id": null,
            "product_id": PRODUCT_ID,
            "product_slug": PRODUCT_SLUG,
            "plan": "Professional",
            "activation_id": "activation-vector",
            "device_public_key_fingerprint": "vector-device-fingerprint",
            "installation_id": "vector-install",
            "capabilities": ["remote.interactive"],
            "limits": {
                "licensed_users": 1,
                "managed_devices": 1,
                "concurrent_sessions": 1,
                "unattended_devices": 0,
                "relay_bytes_monthly": 0,
                "relay_policy": "disabled"
            },
            "iat": 900,
            "nbf": 900,
            "exp": expires_at,
            "lease_expires_at": lease_expires_at,
            "sequence": value_u64(vector, "sequence"),
            "nonce": "policy-vector-nonce"
        }))
        .expect("policy vector must serialize");
        let signature = key.sign(&payload).to_bytes();

        let context = VerificationContext {
            binding: DeviceBinding {
                activation_id: "activation-vector",
                device_public_key_fingerprint: "vector-device-fingerprint",
                installation_id: "vector-install",
            },
            last_accepted_sequence: value_u64(vector, "last_sequence"),
            revocation: if value_bool(vector, "revoked") {
                RevocationState::EntitlementRevoked
            } else {
                RevocationState::Clear
            },
            clock: LocalLicenseClock {
                now: value_u64(vector, "now"),
                last_trusted_server_time: value_u64(vector, "last_trusted_server_time"),
                grace_expires_at,
                renewal_due_at: value_u64(vector, "renewal_due_at"),
            },
        };

        let result = verify_signed_entitlement(&verifier, &payload, &signature, &context)
            .map(|entitlement| entitlement.state);
        assert_eq!(
            normalized_outcome(result),
            value_str(vector, "expected"),
            "policy vector {} drifted from client behavior",
            value_str(vector, "name")
        );
    }
}
