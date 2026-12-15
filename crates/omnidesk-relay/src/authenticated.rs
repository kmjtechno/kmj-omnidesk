//! Enrolled-device authentication for an isolated relay pilot.
//!
//! A public listener additionally requires server-authenticated TLS, reviewed
//! client integration, enrollment lifecycle and independent WAN qualification.
use super::{
    MAX_WAITING_RELAYS, RELAY_WAIT_TTL, RelayState, SIGNAL_DEADLINE, SWEEP_INTERVAL,
    SignalResponse, acquire_worker, bridge_streams, read_signal_frame, write_response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, atomic::AtomicUsize},
    thread,
    time::{Duration, Instant},
};

const MAX_DEVICES: usize = 128;
const MAX_PAIRS: usize = 128;
const MAX_POLICY_BYTES: usize = 64 * 1024;
const TOKEN_TTL: Duration = Duration::from_secs(120);
const MAX_TOKEN_HISTORY: usize = 256;
const DOMAIN: &[u8] = b"KMJ-OMNIDESK-RELAY-PILOT-v1\0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(deserialize_with = "unique_devices")]
    devices: HashMap<String, String>,
    pairs: Vec<[String; 2]>,
}

fn unique_devices<'de, D>(deserializer: D) -> Result<HashMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct UniqueDevices;

    impl<'de> serde::de::Visitor<'de> for UniqueDevices {
        type Value = HashMap<String, String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded map of unique enrolled device IDs")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut devices = HashMap::new();
            while let Some((id, key)) = access.next_entry::<String, String>()? {
                if devices.len() >= MAX_DEVICES || devices.insert(id, key).is_some() {
                    return Err(serde::de::Error::custom("invalid device enrollment map"));
                }
            }
            Ok(devices)
        }
    }

    deserializer.deserialize_map(UniqueDevices)
}

struct Policy {
    devices: HashMap<String, VerifyingKey>,
    pairs: HashSet<(String, String)>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn ordered_pair(a: &str, b: &str) -> (String, String) {
    if a < b {
        (a.to_owned(), b.to_owned())
    } else {
        (b.to_owned(), a.to_owned())
    }
}

fn decode_fixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    let bytes: [u8; N] = STANDARD.decode(value).ok()?.try_into().ok()?;
    (STANDARD.encode(bytes) == value).then_some(bytes)
}

impl Policy {
    fn parse(data: &[u8]) -> std::io::Result<Self> {
        let invalid =
            || std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid pilot policy");
        if data.len() > MAX_POLICY_BYTES {
            return Err(invalid());
        }
        let file: PolicyFile = serde_json::from_slice(data).map_err(|_| invalid())?;
        if file.devices.is_empty()
            || file.devices.len() > MAX_DEVICES
            || file.pairs.len() > MAX_PAIRS
        {
            return Err(invalid());
        }
        let mut devices = HashMap::new();
        let mut unique_keys = HashSet::new();
        for (id, encoded) in file.devices {
            let bytes = decode_fixed::<32>(&encoded).ok_or_else(invalid)?;
            let key = VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
            if !valid_id(&id) || key.is_weak() || !unique_keys.insert(bytes) {
                return Err(invalid());
            }
            devices.insert(id, key);
        }
        let mut pairs = HashSet::new();
        for [a, b] in file.pairs {
            if a == b
                || !devices.contains_key(&a)
                || !devices.contains_key(&b)
                || !pairs.insert(ordered_pair(&a, &b))
            {
                return Err(invalid());
            }
        }
        Ok(Self { devices, pairs })
    }

    fn permits(&self, a: &str, b: &str) -> bool {
        self.pairs.contains(&ordered_pair(a, b))
    }
}

#[derive(Serialize)]
struct Challenge {
    protocol: &'static str,
    nonce_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    device_id: String,
    request_json: String,
    signature_b64: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Register {
        listen_port: u16,
        lan_ip: Option<String>,
    },
    Lookup {
        peer_id: String,
    },
    Bind {
        peer_id: String,
        session_token: String,
    },
}

// NUL separators are unambiguous: device IDs exclude NUL and the JSON
// request is the final, exact UTF-8 byte sequence. Nonce is fixed 32 bytes.
fn proof_message(nonce: &[u8; 32], id: &str, request_json: &str) -> Vec<u8> {
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(nonce);
    message.extend_from_slice(id.as_bytes());
    message.push(0);
    message.extend_from_slice(request_json.as_bytes());
    message
}

fn authenticate(policy: &Policy, nonce: &[u8; 32], envelope: &Envelope) -> Option<Request> {
    let key = policy.devices.get(&envelope.device_id)?;
    let signature = Signature::from_bytes(&decode_fixed::<64>(&envelope.signature_b64)?);
    key.verify_strict(
        &proof_message(nonce, &envelope.device_id, &envelope.request_json),
        &signature,
    )
    .ok()?;
    serde_json::from_str(&envelope.request_json).ok()
}

type PairToken = (String, String, String);

enum TokenEntry {
    Waiting {
        device: String,
        stream: TcpStream,
        since: Instant,
    },
    Used {
        since: Instant,
    },
}

#[derive(Default)]
struct PilotState {
    relay: RelayState,
    tokens: Mutex<HashMap<PairToken, TokenEntry>>,
}

impl PilotState {
    fn sweep_tokens(tokens: &mut HashMap<PairToken, TokenEntry>) {
        tokens.retain(|_, entry| match entry {
            TokenEntry::Waiting { since, .. } => since.elapsed() <= RELAY_WAIT_TTL,
            TokenEntry::Used { since } => since.elapsed() <= TOKEN_TTL,
        });
    }

    fn bind(
        &self,
        device: &str,
        peer: &str,
        token: String,
        stream: TcpStream,
    ) -> Result<Option<TcpStream>, TcpStream> {
        let Ok(mut entries) = self.tokens.lock() else {
            return Err(stream);
        };
        Self::sweep_tokens(&mut entries);
        let (a, b) = ordered_pair(device, peer);
        let key = (a, b, token);
        if let Some(entry) = entries.get(&key) {
            if !matches!(entry, TokenEntry::Waiting { device: parked, .. } if parked == peer) {
                return Err(stream);
            }
            if let Some(TokenEntry::Waiting { stream: other, .. }) = entries.insert(
                key,
                TokenEntry::Used {
                    since: Instant::now(),
                },
            ) {
                return Ok(Some(other));
            }
            return Err(stream);
        }
        if entries.len() >= MAX_TOKEN_HISTORY
            || entries
                .values()
                .filter(|entry| matches!(entry, TokenEntry::Waiting { .. }))
                .count()
                >= MAX_WAITING_RELAYS
        {
            return Err(stream);
        }
        entries.insert(
            key,
            TokenEntry::Waiting {
                device: device.to_owned(),
                stream,
                since: Instant::now(),
            },
        );
        Ok(None)
    }
}

fn deny(stream: &TcpStream) {
    let _ = write_response(
        stream,
        &SignalResponse::Error {
            message: "pilot admission rejected".to_owned(),
        },
    );
}

fn handle(mut stream: &TcpStream, policy: &Policy, state: &PilotState) {
    let Ok(peer_addr) = stream.peer_addr() else {
        return;
    };
    if stream.set_write_timeout(Some(SIGNAL_DEADLINE)).is_err() {
        return;
    }
    let mut nonce = [0_u8; 32];
    if getrandom::fill(&mut nonce).is_err() {
        return;
    }
    let Ok(challenge) = serde_json::to_vec(&Challenge {
        protocol: "kmj.omnidesk.relay.pilot.v1",
        nonce_b64: STANDARD.encode(nonce),
    }) else {
        return;
    };
    if stream
        .write_all(&challenge)
        .and_then(|()| stream.write_all(b"\n"))
        .is_err()
    {
        return;
    }
    let Ok(frame) = read_signal_frame(stream) else {
        return;
    };
    let Ok(envelope) = serde_json::from_slice::<Envelope>(&frame) else {
        deny(stream);
        return;
    };
    let Some(request) = authenticate(policy, &nonce, &envelope) else {
        deny(stream);
        return;
    };
    let id = envelope.device_id;
    match request {
        Request::Register {
            listen_port,
            lan_ip,
        } => {
            let Some(key) = policy.devices.get(&id) else {
                deny(stream);
                return;
            };
            let observed_ip = peer_addr.ip().to_string();
            if state.relay.register(
                id,
                STANDARD.encode(key.to_bytes()),
                &observed_ip,
                listen_port,
                lan_ip,
            ) {
                let _ = write_response(stream, &SignalResponse::Registered { observed_ip });
            } else {
                deny(stream);
            }
        }
        Request::Lookup { peer_id } => {
            if !policy.permits(&id, &peer_id) {
                deny(stream);
                return;
            }
            let _ = write_response(stream, &state.relay.lookup(&peer_id));
        }
        Request::Bind {
            peer_id,
            session_token,
        } => {
            // A canonical random 32-byte token is required from the peer
            // negotiation layer. A token alone never authorizes a connection.
            if !policy.permits(&id, &peer_id) || decode_fixed::<32>(&session_token).is_none() {
                deny(stream);
                return;
            }
            let Ok(park) = stream.try_clone() else {
                return;
            };
            match state.bind(&id, &peer_id, session_token, park) {
                Ok(Some(other)) => {
                    if write_response(&other, &SignalResponse::RelayPaired).is_ok()
                        && write_response(stream, &SignalResponse::RelayPaired).is_ok()
                    {
                        bridge_streams(&other, stream);
                    }
                }
                Ok(None) => {}
                Err(rejected) => deny(&rejected),
            }
        }
    }
}

/// Run an explicitly enrolled, loopback-only authentication pilot.
///
/// # Errors
/// Invalid address, non-loopback bind, invalid enrollment policy or I/O failure.
pub fn run_authenticated_pilot(
    bind_addr: &str,
    policy_path: &std::path::Path,
) -> std::io::Result<()> {
    let address = bind_addr
        .parse::<SocketAddr>()
        .map_err(std::io::Error::other)?;
    if !address.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "public pilot listener denied",
        ));
    }
    let file = std::fs::File::open(policy_path)?;
    let mut data = Vec::new();
    file.take(u64::try_from(MAX_POLICY_BYTES).unwrap_or(0) + 1)
        .read_to_end(&mut data)?;
    let policy = Arc::new(Policy::parse(&data)?);
    let listener = TcpListener::bind(address)?;
    let state = Arc::new(PilotState::default());
    let active = Arc::new(AtomicUsize::new(0));
    let weak = Arc::downgrade(&state);
    thread::Builder::new().spawn(move || {
        loop {
            thread::sleep(SWEEP_INTERVAL);
            let Some(state) = weak.upgrade() else {
                break;
            };
            state.relay.sweep_expired();
            if let Ok(mut tokens) = state.tokens.lock() {
                PilotState::sweep_tokens(&mut tokens);
            }
        }
    })?;
    for stream in listener.incoming().flatten() {
        let Some(permit) = acquire_worker(&active) else {
            continue;
        };
        let policy = Arc::clone(&policy);
        let state = Arc::clone(&state);
        let _ = thread::Builder::new().spawn(move || {
            let _permit = permit;
            handle(&stream, &policy, &state);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn fixture() -> (Policy, SigningKey, SigningKey) {
        let a = SigningKey::from_bytes(&[11; 32]);
        let b = SigningKey::from_bytes(&[12; 32]);
        let data = serde_json::json!({
            "devices": {
                "A": STANDARD.encode(a.verifying_key().to_bytes()),
                "B": STANDARD.encode(b.verifying_key().to_bytes()),
            },
            "pairs": [["A", "B"]],
        });
        (
            Policy::parse(data.to_string().as_bytes()).expect("policy"),
            a,
            b,
        )
    }

    #[test]
    fn duplicate_device_enrollment_is_rejected() {
        let (_, a, b) = fixture();
        let key_a = STANDARD.encode(a.verifying_key().to_bytes());
        let key_b = STANDARD.encode(b.verifying_key().to_bytes());
        let duplicate = format!(r#"{{"devices":{{"A":"{key_a}","A":"{key_b}"}},"pairs":[]}}"#);
        assert!(Policy::parse(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn proof_is_bound_to_nonce_device_and_exact_operation() {
        let (policy, a, b) = fixture();
        let nonce = [3; 32];
        let mut env = Envelope {
            device_id: "A".to_owned(),
            request_json: r#"{"type":"lookup","peer_id":"B"}"#.to_owned(),
            signature_b64: String::new(),
        };
        env.signature_b64 = STANDARD.encode(
            a.sign(&proof_message(&nonce, "A", &env.request_json))
                .to_bytes(),
        );
        assert!(matches!(
            authenticate(&policy, &nonce, &env),
            Some(Request::Lookup { .. })
        ));
        assert!(authenticate(&policy, &[4; 32], &env).is_none());
        env.request_json = r#"{"type":"register","listen_port":21118,"lan_ip":null}"#.to_owned();
        assert!(authenticate(&policy, &nonce, &env).is_none());
        env.signature_b64 = STANDARD.encode(
            b.sign(&proof_message(&nonce, "A", &env.request_json))
                .to_bytes(),
        );
        assert!(authenticate(&policy, &nonce, &env).is_none());
        assert!(policy.permits("A", "B"));
        assert!(!policy.permits("A", "A"));
        assert!(!policy.permits("A", "C"));
    }

    #[test]
    fn same_peer_and_used_token_cannot_pair() {
        let state = PilotState::default();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let _client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let token = STANDARD.encode([7; 32]);
        assert!(matches!(
            state.bind("A", "B", token.clone(), server.try_clone().expect("clone")),
            Ok(None)
        ));
        assert!(
            state
                .bind("A", "B", token.clone(), server.try_clone().expect("clone"))
                .is_err()
        );
        assert!(matches!(
            state.bind("B", "A", token.clone(), server.try_clone().expect("clone")),
            Ok(Some(_))
        ));
        assert!(state.bind("A", "B", token, server).is_err());
    }

    fn send_signed_request(
        mut stream: &TcpStream,
        signer: &SigningKey,
        id: &str,
        request: &str,
    ) -> Vec<u8> {
        let challenge = read_signal_frame(stream).expect("challenge");
        let challenge: serde_json::Value =
            serde_json::from_slice(&challenge).expect("challenge JSON");
        assert_eq!(challenge["protocol"], "kmj.omnidesk.relay.pilot.v1");
        let nonce = decode_fixed::<32>(challenge["nonce_b64"].as_str().expect("nonce"))
            .expect("canonical nonce");
        let envelope = serde_json::json!({
            "device_id": id,
            "request_json": request,
            "signature_b64": STANDARD.encode(signer.sign(&proof_message(&nonce, id, request)).to_bytes()),
        });
        let mut bytes = serde_json::to_vec(&envelope).expect("envelope");
        bytes.push(b'\n');
        stream.write_all(&bytes).expect("request");
        bytes
    }

    #[test]
    fn wire_register_lookup_and_replayed_proof() {
        let (policy, a, b) = fixture();
        let state = PilotState::default();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let register = TcpStream::connect(address).expect("register");
        let (server, _) = listener.accept().expect("accept");
        let proof = thread::scope(|scope| {
            let worker = scope.spawn(|| handle(&server, &policy, &state));
            let proof = send_signed_request(
                &register,
                &a,
                "A",
                r#"{"type":"register","listen_port":21118,"lan_ip":null}"#,
            );
            let response = read_signal_frame(&register).expect("register response");
            assert!(matches!(
                serde_json::from_slice::<SignalResponse>(&response).expect("response JSON"),
                SignalResponse::Registered { .. }
            ));
            worker.join().expect("server");
            proof
        });

        let lookup = TcpStream::connect(address).expect("lookup");
        let (server, _) = listener.accept().expect("accept");
        thread::scope(|scope| {
            let worker = scope.spawn(|| handle(&server, &policy, &state));
            send_signed_request(&lookup, &b, "B", r#"{"type":"lookup","peer_id":"A"}"#);
            let response = read_signal_frame(&lookup).expect("lookup response");
            let response =
                serde_json::from_slice::<serde_json::Value>(&response).expect("response JSON");
            assert_eq!(response["device_id"], "A");
            worker.join().expect("server");
        });

        let mut replay = TcpStream::connect(address).expect("replay");
        let (server, _) = listener.accept().expect("accept");
        thread::scope(|scope| {
            let worker = scope.spawn(|| handle(&server, &policy, &state));
            read_signal_frame(&replay).expect("fresh challenge");
            replay.write_all(&proof).expect("replayed proof");
            let response = read_signal_frame(&replay).expect("replay response");
            assert!(matches!(
                serde_json::from_slice::<SignalResponse>(&response).expect("response JSON"),
                SignalResponse::Error { .. }
            ));
            worker.join().expect("server");
        });
    }

    #[test]
    fn wire_reciprocal_bind_preserves_opaque_bytes() {
        let (policy, a, b) = fixture();
        let state = PilotState::default();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let mut first = TcpStream::connect(address).expect("first");
        let (server_a, _) = listener.accept().expect("accept");
        let mut second = TcpStream::connect(address).expect("second");
        let (server_b, _) = listener.accept().expect("accept");
        let token = STANDARD.encode([7; 32]);
        let request_a = serde_json::json!({
            "type": "bind",
            "peer_id": "B",
            "session_token": token,
        });
        let request_b = serde_json::json!({
            "type": "bind",
            "peer_id": "A",
            "session_token": token,
        });

        thread::scope(|scope| {
            let worker = scope.spawn(|| handle(&server_a, &policy, &state));
            send_signed_request(&first, &a, "A", &request_a.to_string());
            worker.join().expect("first server");
            let worker = scope.spawn(|| handle(&server_b, &policy, &state));
            send_signed_request(&second, &b, "B", &request_b.to_string());
            for client in [&first, &second] {
                let frame = read_signal_frame(client).expect("paired");
                assert_eq!(
                    serde_json::from_slice::<SignalResponse>(&frame).expect("JSON"),
                    SignalResponse::RelayPaired
                );
            }
            first.write_all(b"opaque-test").expect("send");
            let mut received = [0_u8; 11];
            second.read_exact(&mut received).expect("receive");
            assert_eq!(&received, b"opaque-test");
            first.shutdown(std::net::Shutdown::Both).expect("close");
            second.shutdown(std::net::Shutdown::Both).expect("close");
            worker.join().expect("second server");
        });
    }

    #[test]
    fn native_client_interoperates_with_enrolled_relay() {
        use omnidesk_core::{
            device_identity::DeviceIdentity,
            relay_pilot_client::{PilotRequest, PilotResponse, exchange},
        };

        let a = DeviceIdentity::from_seed(&[41; 32]);
        let b = DeviceIdentity::from_seed(&[42; 32]);
        let outsider = DeviceIdentity::from_seed(&[43; 32]);
        let data = serde_json::json!({
            "devices": {
                (a.public_id()): STANDARD.encode(a.public_key_bytes()),
                (b.public_id()): STANDARD.encode(b.public_key_bytes()),
            },
            "pairs": [[a.public_id(), b.public_id()]],
        });
        let policy = Policy::parse(data.to_string().as_bytes()).expect("policy");
        let state = PilotState::default();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("address");
        let token = STANDARD.encode([44; 32]);
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                thread::scope(|workers| {
                    for _ in 0..5 {
                        let deadline = Instant::now() + SIGNAL_DEADLINE;
                        let stream = loop {
                            match listener.accept() {
                                Ok((stream, _)) => break stream,
                                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                    assert!(Instant::now() < deadline, "accept deadline");
                                    thread::sleep(Duration::from_millis(5));
                                }
                                Err(error) => panic!("accept: {error}"),
                            }
                        };
                        stream.set_nonblocking(false).expect("blocking stream");
                        let policy = &policy;
                        let state = &state;
                        workers.spawn(move || handle(&stream, policy, state));
                    }
                });
            });

            let register = PilotRequest::Register {
                listen_port: 21118,
                lan_ip: None,
            };
            let (reply, stream) = exchange(addr, &a, &register).expect("register");
            assert!(matches!(reply, PilotResponse::Registered { .. }));
            assert!(stream.is_none());
            let lookup = PilotRequest::Lookup {
                peer_id: a.public_id(),
            };
            let (reply, stream) = exchange(addr, &b, &lookup).expect("lookup");
            assert_eq!(
                reply,
                PilotResponse::PeerInfo {
                    device_id: a.public_id().to_owned(),
                    public_key_b64: STANDARD.encode(a.public_key_bytes()),
                    observed_addr: "127.0.0.1:21118".to_owned(),
                    lan_addr: None,
                }
            );
            assert!(stream.is_none());
            let (reply, stream) = exchange(addr, &outsider, &lookup).expect("deny");
            assert!(matches!(reply, PilotResponse::Error { .. }));
            assert!(stream.is_none());

            let first = scope.spawn(|| {
                exchange(
                    addr,
                    &a,
                    &PilotRequest::Bind {
                        peer_id: b.public_id(),
                        session_token: &token,
                    },
                )
                .expect("first bind")
            });
            let (reply, second) = exchange(
                addr,
                &b,
                &PilotRequest::Bind {
                    peer_id: a.public_id(),
                    session_token: &token,
                },
            )
            .expect("second bind");
            assert_eq!(reply, PilotResponse::RelayPaired);
            let (reply, first) = first.join().expect("first client");
            assert_eq!(reply, PilotResponse::RelayPaired);
            let mut first = first.expect("first stream");
            let mut second = second.expect("second stream");
            first.write_all(b"pilot").expect("send");
            let mut received = [0; 5];
            second.read_exact(&mut received).expect("receive");
            assert_eq!(&received, b"pilot");
            second.write_all(b"reply").expect("send back");
            first.read_exact(&mut received).expect("receive back");
            assert_eq!(&received, b"reply");
            drop(first);
            drop(second);
            server.join().expect("relay server");
        });
    }

    #[test]
    fn non_loopback_is_rejected_before_policy_read() {
        assert_eq!(
            run_authenticated_pilot("0.0.0.0:21116", std::path::Path::new("not-present"))
                .expect_err("must deny")
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
}
