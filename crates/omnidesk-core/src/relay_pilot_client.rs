//! Authenticated client boundary for the private relay pilot.
//!
//! Public TLS/WSS and endpoint consent are separate release gates. This
//! module accepts only an explicit loopback address and never downgrades.

use std::{
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use crate::device_identity::DeviceIdentity;

const PROTOCOL: &str = "kmj.omnidesk.relay.pilot.v1";
const DOMAIN: &[u8] = b"KMJ-OMNIDESK-RELAY-PILOT-v1\0";
const FRAME_LIMIT: usize = 2048;
const SIGNAL_TIMEOUT: Duration = Duration::from_secs(10);
const PAIR_TIMEOUT: Duration = Duration::from_secs(35);

/// One signed pilot operation. The relay cannot grant remote-control consent.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PilotRequest<'a> {
    Register {
        listen_port: u16,
        lan_ip: Option<IpAddr>,
    },
    Lookup {
        peer_id: &'a str,
    },
    Bind {
        peer_id: &'a str,
        session_token: &'a str,
    },
}

/// Typed signaling reply, not an authorization to control a peer.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum PilotResponse {
    Registered {
        observed_ip: String,
    },
    PeerInfo {
        device_id: String,
        public_key_b64: String,
        observed_addr: String,
        lan_addr: Option<String>,
    },
    NotFound,
    RelayPaired,
    Error {
        message: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    protocol: String,
    nonce_b64: String,
}

#[derive(Serialize)]
struct Envelope<'a> {
    device_id: &'a str,
    request_json: &'a str,
    signature_b64: String,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid pilot frame")
}

fn read_frame(mut stream: &TcpStream, timeout: Duration) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut frame = Vec::with_capacity(FRAME_LIMIT);
    let mut byte = [0_u8; 1];
    for _ in 0..FRAME_LIMIT {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        stream.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            return Ok(frame);
        }
        frame.push(byte[0]);
    }
    Err(invalid())
}

fn signed_frame(
    identity: &DeviceIdentity,
    challenge: &Challenge,
    request: &PilotRequest<'_>,
) -> io::Result<Vec<u8>> {
    let nonce: [u8; 32] = STANDARD
        .decode(&challenge.nonce_b64)
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())?;
    if challenge.protocol != PROTOCOL || STANDARD.encode(nonce) != challenge.nonce_b64 {
        return Err(invalid());
    }
    let request_json = serde_json::to_string(request).map_err(|_| invalid())?;
    let id = identity.public_id();
    let mut proof = DOMAIN.to_vec();
    proof.extend_from_slice(&nonce);
    proof.extend_from_slice(id.as_bytes());
    proof.push(0);
    proof.extend_from_slice(request_json.as_bytes());
    let mut frame = serde_json::to_vec(&Envelope {
        device_id: id,
        request_json: &request_json,
        signature_b64: STANDARD.encode(identity.sign(&proof)),
    })
    .map_err(|_| invalid())?;
    if frame.len() >= FRAME_LIMIT {
        return Err(invalid());
    }
    frame.push(b'\n');
    Ok(frame)
}

/// Exchange one signed request against the explicitly selected private pilot.
///
/// The optional stream is present only for a successful bind. It carries
/// opaque bytes; the caller must separately establish mutual Noise identity,
/// license eligibility and explicit host consent before starting a session.
///
/// # Errors
/// Denies non-loopback endpoints, malformed challenges, invalid replies and
/// I/O failures. No fallback endpoint is attempted.
pub fn exchange(
    address: SocketAddr,
    identity: &DeviceIdentity,
    request: &PilotRequest<'_>,
) -> io::Result<(PilotResponse, Option<TcpStream>)> {
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut stream = TcpStream::connect_timeout(&address, SIGNAL_TIMEOUT)?;
    stream.set_write_timeout(Some(SIGNAL_TIMEOUT))?;
    let challenge: Challenge =
        serde_json::from_slice(&read_frame(&stream, SIGNAL_TIMEOUT)?).map_err(|_| invalid())?;
    stream.write_all(&signed_frame(identity, &challenge, request)?)?;
    let bind = matches!(request, PilotRequest::Bind { .. });
    let timeout = if bind { PAIR_TIMEOUT } else { SIGNAL_TIMEOUT };
    let reply: PilotResponse =
        serde_json::from_slice(&read_frame(&stream, timeout)?).map_err(|_| invalid())?;
    let valid = matches!(
        (request, &reply),
        (_, PilotResponse::Error { .. })
            | (
                PilotRequest::Register { .. },
                PilotResponse::Registered { .. }
            )
            | (
                PilotRequest::Lookup { .. },
                PilotResponse::PeerInfo { .. } | PilotResponse::NotFound
            )
            | (PilotRequest::Bind { .. }, PilotResponse::RelayPaired)
    );
    if !valid {
        return Err(invalid());
    }
    let paired = reply == PilotResponse::RelayPaired;
    Ok((reply, paired.then_some(stream)))
}

/// Resolve an enrolled peer only when the reply matches its independently
/// pinned identity and key. The private pilot may return loopback endpoints
/// only; LAN/WAN discovery requires a separately qualified transport policy.
#[must_use]
pub fn trusted_loopback_endpoint(
    reply: &PilotResponse,
    expected_id: &str,
    expected_key: &[u8; 32],
) -> Option<SocketAddr> {
    let PilotResponse::PeerInfo {
        device_id,
        public_key_b64,
        observed_addr,
        ..
    } = reply
    else {
        return None;
    };
    if device_id != expected_id || *public_key_b64 != STANDARD.encode(expected_key) {
        return None;
    }
    observed_addr
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, VerifyingKey};

    #[test]
    fn signed_frame_binds_exact_request_to_fresh_nonce() {
        let identity = DeviceIdentity::from_seed(&[19; 32]);
        let nonce = [31; 32];
        let challenge = Challenge {
            protocol: PROTOCOL.to_owned(),
            nonce_b64: STANDARD.encode(nonce),
        };
        let request = PilotRequest::Lookup { peer_id: "peer" };
        let frame = signed_frame(&identity, &challenge, &request).expect("frame");
        let value: serde_json::Value = serde_json::from_slice(&frame).expect("JSON");
        let mut proof = DOMAIN.to_vec();
        proof.extend_from_slice(&nonce);
        proof.extend_from_slice(identity.public_id().as_bytes());
        proof.push(0);
        proof.extend_from_slice(value["request_json"].as_str().expect("request").as_bytes());
        let bytes: [u8; 64] = STANDARD
            .decode(value["signature_b64"].as_str().expect("signature"))
            .expect("base64")
            .try_into()
            .expect("length");
        let signature = Signature::from_bytes(&bytes);
        let key = VerifyingKey::from_bytes(&identity.public_key_bytes()).expect("key");
        assert!(key.verify_strict(&proof, &signature).is_ok());
        proof[DOMAIN.len()] ^= 1;
        assert!(key.verify_strict(&proof, &signature).is_err());
    }

    #[test]
    fn discovery_requires_exact_pinned_identity_and_loopback() {
        let identity = DeviceIdentity::from_seed(&[52; 32]);
        let key = identity.public_key_bytes();
        let reply = |id: &str, bytes: &[u8; 32], address: &str| PilotResponse::PeerInfo {
            device_id: id.to_owned(),
            public_key_b64: STANDARD.encode(bytes),
            observed_addr: address.to_owned(),
            lan_addr: Some("192.0.2.1:21118".to_owned()),
        };
        let id = identity.public_id();
        let valid = reply(id, &key, "127.0.0.1:21118");
        assert_eq!(
            trusted_loopback_endpoint(&valid, id, &key),
            Some("127.0.0.1:21118".parse().expect("address"))
        );
        for invalid in [
            reply("wrong", &key, "127.0.0.1:21118"),
            reply(id, &[0; 32], "127.0.0.1:21118"),
            reply(id, &key, "192.0.2.1:21118"),
            reply(id, &key, "127.0.0.1:0"),
        ] {
            assert!(trusted_loopback_endpoint(&invalid, id, &key).is_none());
        }
        assert!(trusted_loopback_endpoint(&PilotResponse::NotFound, id, &key).is_none());
    }

    #[test]
    fn public_endpoint_is_denied_before_connecting() {
        let identity = DeviceIdentity::from_seed(&[19; 32]);
        let request = PilotRequest::Lookup { peer_id: "peer" };
        let result = exchange(
            "192.0.2.1:21116".parse().expect("address"),
            &identity,
            &request,
        );
        assert_eq!(
            result.expect_err("deny").kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
