//! Binary signed rendezvous used by the existing managed WSS pilot.
//!
//! This codec does not connect to a network or authorize remote control.

use ed25519_dalek::VerifyingKey;

use crate::device_identity::DeviceIdentity;

const DOMAIN: &[u8] = b"KMJ_OMNIDESK_INTERNET_RELAY_JOIN_V1";
const BODY_LEN: usize = 65;
const FRAME_LEN: usize = BODY_LEN + 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinRole {
    Host,
    Guest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinError {
    InvalidChallenge,
    InvalidPeer,
    InvalidStatus,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinStatus {
    Waiting,
    Ready,
}

/// Signs the current broker challenge and exact reciprocal peer selection.
///
/// The caller must independently pin the peer key and authenticate the
/// encrypted attended session after rendezvous. A join is not consent.
///
/// # Errors
/// Rejects a malformed challenge, a weak or invalid peer key, or a self-join.
pub fn encode_join(
    challenge: &[u8],
    identity: &DeviceIdentity,
    peer: &[u8; 32],
    role: JoinRole,
) -> Result<[u8; FRAME_LEN], JoinError> {
    if challenge.len() != 36 || !challenge.starts_with(b"ODRC") {
        return Err(JoinError::InvalidChallenge);
    }
    let local = identity.public_key_bytes();
    if local == *peer || VerifyingKey::from_bytes(peer).map_or(true, |key| key.is_weak()) {
        return Err(JoinError::InvalidPeer);
    }
    let mut frame = [0; FRAME_LEN];
    frame[0] = match role {
        JoinRole::Host => 1,
        JoinRole::Guest => 2,
    };
    frame[1..33].copy_from_slice(&local);
    frame[33..BODY_LEN].copy_from_slice(peer);
    let signed = [DOMAIN, challenge, &frame[..BODY_LEN]].concat();
    frame[BODY_LEN..].copy_from_slice(&identity.sign(&signed));
    Ok(frame)
}

/// Decodes one complete broker status without granting session permission.
///
/// # Errors
/// Rejects unknown statuses, guest waiting, repeated waiting or denial.
pub fn decode_status(
    status: &[u8],
    role: JoinRole,
    already_waited: bool,
) -> Result<JoinStatus, JoinError> {
    match status {
        b"ODRY" if role == JoinRole::Guest || already_waited => Ok(JoinStatus::Ready),
        b"ODRW" if role == JoinRole::Host && !already_waited => Ok(JoinStatus::Waiting),
        b"ODRN" => Err(JoinError::Unavailable),
        _ => Err(JoinError::InvalidStatus),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    fn challenge() -> [u8; 36] {
        let mut value = [43; 36];
        value[..4].copy_from_slice(b"ODRC");
        value
    }

    #[test]
    fn join_matches_independent_node_ed25519_vector() {
        let host = DeviceIdentity::from_seed(&[41; 32]);
        let guest = DeviceIdentity::from_seed(&[42; 32]);
        let frame = encode_join(
            &challenge(),
            &host,
            &guest.public_key_bytes(),
            JoinRole::Host,
        )
        .expect("signed join");
        let expected = concat!(
            "AfpINBR/bmkMNpPv9hM2BGQDzYrioU8xs8QHNYVpI5VlGX9rI+FshTLGq8g4+s1ep",
            "4m+DHaykgM0A5v6iz02jWEQuECOJn/HAYRaEz5Zj8fQILYwnV7vfIVhyH5uOVBFC",
            "jui/tV7ODnyqzGwXZaIZmtwpnb4xkKXJvTKkmNIXl4G"
        );
        assert_eq!(STANDARD.encode(frame), expected);
    }

    #[test]
    fn join_rejects_malformed_challenge_and_self_or_weak_peer() {
        let host = DeviceIdentity::from_seed(&[41; 32]);
        let guest = DeviceIdentity::from_seed(&[42; 32]);
        let peer = guest.public_key_bytes();
        assert_eq!(
            encode_join(b"ODRC", &host, &peer, JoinRole::Host),
            Err(JoinError::InvalidChallenge)
        );
        assert_eq!(
            encode_join(&[43; 36], &host, &peer, JoinRole::Host),
            Err(JoinError::InvalidChallenge)
        );
        assert_eq!(
            encode_join(
                &challenge(),
                &host,
                &host.public_key_bytes(),
                JoinRole::Host
            ),
            Err(JoinError::InvalidPeer)
        );
        assert_eq!(
            encode_join(&challenge(), &host, &[0; 32], JoinRole::Guest),
            Err(JoinError::InvalidPeer)
        );
    }

    #[test]
    fn status_requires_host_wait_and_rejects_wrong_role_or_denial() {
        assert_eq!(
            decode_status(b"ODRW", JoinRole::Host, false),
            Ok(JoinStatus::Waiting)
        );
        assert_eq!(
            decode_status(b"ODRY", JoinRole::Host, true),
            Ok(JoinStatus::Ready)
        );
        assert_eq!(
            decode_status(b"ODRY", JoinRole::Guest, false),
            Ok(JoinStatus::Ready)
        );
        for (status, role, waited) in [
            (b"ODRW", JoinRole::Guest, false),
            (b"ODRW", JoinRole::Host, true),
            (b"ODRY", JoinRole::Host, false),
            (b"NOPE", JoinRole::Guest, false),
        ] {
            assert_eq!(
                decode_status(status, role, waited),
                Err(JoinError::InvalidStatus)
            );
        }
        assert_eq!(
            decode_status(b"ODRN", JoinRole::Guest, false),
            Err(JoinError::Unavailable)
        );
    }
}
