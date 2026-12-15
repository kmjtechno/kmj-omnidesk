//! Lightweight signaling registry and blind encrypted relay for KMJ `OmniDesk`.
//!
//! Designed for near-zero server load:
//! - Devices register only lightweight endpoint metadata (Device ID, public key, LAN addr).
//! - Clients always receive direct P2P candidates first.
//! - Relay forwarding is strictly blind: it bridges raw TCP streams after a matching
//!   `RELAY_BIND` token and never inspects or decrypts Noise AEAD payloads.

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

pub mod authenticated;

const MAX_LINE_BYTES: usize = 2048;
const MAX_REGISTRATIONS: usize = 1024;
const MAX_WAITING_RELAYS: usize = 64;
const MAX_WORKERS: usize = 24;
const SIGNAL_DEADLINE: Duration = Duration::from_secs(10);
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const REGISTRATION_TTL: Duration = Duration::from_secs(120);
const RELAY_WAIT_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalRequest {
    Register {
        device_id: String,
        public_key_b64: String,
        listen_port: u16,
        lan_ip: Option<String>,
    },
    Lookup {
        device_id: String,
    },
    RelayBind {
        session_token: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalResponse {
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

#[derive(Debug, Clone)]
struct PeerRegistration {
    public_key_b64: String,
    observed_addr: String,
    lan_addr: Option<String>,
    updated_at: Instant,
}

#[derive(Default)]
pub struct RelayState {
    peers: Mutex<HashMap<String, PeerRegistration>>,
    waiting_relay: Mutex<HashMap<String, (TcpStream, Instant)>>,
}

impl RelayState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or refreshes a peer's signaling metadata.
    /// Returns false for invalid input, conflicting identity or full capacity.
    #[must_use]
    pub fn register(
        &self,
        device_id: String,
        public_key_b64: String,
        observed_ip: &str,
        listen_port: u16,
        lan_ip: Option<String>,
    ) -> bool {
        let Ok(ip) = observed_ip.parse::<IpAddr>() else {
            return false;
        };
        if device_id.is_empty()
            || device_id.len() > 96
            || !device_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || public_key_b64.is_empty()
            || public_key_b64.len() > 256
            || listen_port == 0
        {
            return false;
        }
        let lan_addr = if let Some(value) = lan_ip {
            let Ok(lan_address) = value.parse::<IpAddr>() else {
                return false;
            };
            Some(SocketAddr::new(lan_address, listen_port).to_string())
        } else {
            None
        };
        let observed_addr = SocketAddr::new(ip, listen_port).to_string();
        let Ok(mut guard) = self.peers.lock() else {
            return false;
        };
        let now = Instant::now();
        guard.retain(|_, entry| now.duration_since(entry.updated_at) <= REGISTRATION_TTL);
        if let Some(existing) = guard.get(&device_id) {
            // This is collision protection, not proof of device-key possession.
            if existing.public_key_b64 != public_key_b64 {
                return false;
            }
        } else if guard.len() >= MAX_REGISTRATIONS {
            return false;
        }
        guard.insert(
            device_id,
            PeerRegistration {
                public_key_b64,
                observed_addr,
                lan_addr,
                updated_at: now,
            },
        );
        true
    }

    /// Looks up a registered peer by its Device ID.
    #[must_use]
    pub fn lookup(&self, device_id: &str) -> SignalResponse {
        let Ok(mut guard) = self.peers.lock() else {
            return SignalResponse::Error {
                message: "registry lock poisoned".to_owned(),
            };
        };
        let now = Instant::now();
        guard.retain(|_, entry| now.duration_since(entry.updated_at) <= REGISTRATION_TTL);
        guard
            .get(device_id)
            .map_or(SignalResponse::NotFound, |entry| SignalResponse::PeerInfo {
                device_id: device_id.to_owned(),
                public_key_b64: entry.public_key_b64.clone(),
                observed_addr: entry.observed_addr.clone(),
                lan_addr: entry.lan_addr.clone(),
            })
    }

    fn sweep_expired(&self) {
        let now = Instant::now();
        if let Ok(mut peers) = self.peers.lock() {
            peers.retain(|_, entry| now.duration_since(entry.updated_at) <= REGISTRATION_TTL);
        }
        if let Ok(mut waiting) = self.waiting_relay.lock() {
            waiting.retain(|_, (_, ts)| now.duration_since(*ts) <= RELAY_WAIT_TTL);
        }
    }

    fn take_or_park_relay(
        &self,
        token: String,
        stream: TcpStream,
    ) -> Result<Option<TcpStream>, TcpStream> {
        let Ok(mut guard) = self.waiting_relay.lock() else {
            return Err(stream);
        };
        let now = Instant::now();
        guard.retain(|_, (_, ts)| now.duration_since(*ts) <= RELAY_WAIT_TTL);
        if let Some((peer_stream, _)) = guard.remove(&token) {
            Ok(Some(peer_stream))
        } else if guard.len() >= MAX_WAITING_RELAYS {
            Err(stream)
        } else {
            guard.insert(token, (stream, now));
            Ok(None)
        }
    }
}

struct WorkerPermit(Arc<AtomicUsize>);

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn acquire_worker(active: &Arc<AtomicUsize>) -> Option<WorkerPermit> {
    let mut count = active.load(Ordering::Acquire);
    while count < MAX_WORKERS {
        match active.compare_exchange_weak(count, count + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(WorkerPermit(Arc::clone(active))),
            Err(observed) => count = observed,
        }
    }
    None
}

/// Runs the signaling + blind relay TCP server until the listener is closed.
///
/// # Errors
/// Rejects non-loopback or invalid addresses; returns an I/O error on bind
/// or worker initialization failure. Public transport is not yet admitted.
pub fn run_server(bind_addr: &str) -> std::io::Result<()> {
    let address = bind_addr
        .parse::<SocketAddr>()
        .map_err(std::io::Error::other)?;
    if !address.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "public relay transport is not qualified",
        ));
    }
    let listener = TcpListener::bind(address)?;
    let state = Arc::new(RelayState::new());
    let active = Arc::new(AtomicUsize::new(0));
    let weak_state = Arc::downgrade(&state);
    thread::Builder::new().spawn(move || {
        loop {
            thread::sleep(SWEEP_INTERVAL);
            let Some(state) = weak_state.upgrade() else {
                break;
            };
            state.sweep_expired();
        }
    })?;
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        let Some(permit) = acquire_worker(&active) else {
            // No new worker or retained connection when admission is full.
            continue;
        };
        let state = Arc::clone(&state);
        let _ = thread::Builder::new().spawn(move || {
            let _permit = permit;
            handle_client(&stream, &state);
        });
    }
    Ok(())
}

/// Handles one incoming signaling or blind-relay client connection.
pub fn handle_client(stream: &TcpStream, state: &RelayState) {
    let Ok(peer_addr) = stream.peer_addr() else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Ok(line) = read_signal_frame(stream) else {
        return;
    };
    let Ok(request) = serde_json::from_slice::<SignalRequest>(&line) else {
        let _ = write_response(
            stream,
            &SignalResponse::Error {
                message: "invalid signal request".to_owned(),
            },
        );
        return;
    };

    match request {
        SignalRequest::Register {
            device_id,
            public_key_b64,
            listen_port,
            lan_ip,
        } => {
            if device_id.trim().is_empty() || public_key_b64.trim().is_empty() || listen_port == 0 {
                let _ = write_response(
                    stream,
                    &SignalResponse::Error {
                        message: "missing device_id, public_key_b64, or listen_port".to_owned(),
                    },
                );
                return;
            }
            let observed_ip = peer_addr.ip().to_string();
            let response =
                if state.register(device_id, public_key_b64, &observed_ip, listen_port, lan_ip) {
                    SignalResponse::Registered { observed_ip }
                } else {
                    SignalResponse::Error {
                        message: "registration rejected".to_owned(),
                    }
                };
            let _ = write_response(stream, &response);
        }
        SignalRequest::Lookup { device_id } => {
            let response = state.lookup(&device_id);
            let _ = write_response(stream, &response);
        }
        SignalRequest::RelayBind { session_token } => {
            if !(16..=128).contains(&session_token.len())
                || !session_token
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                let _ = write_response(
                    stream,
                    &SignalResponse::Error {
                        message: "invalid session_token".to_owned(),
                    },
                );
                return;
            }
            let Ok(park_stream) = stream.try_clone() else {
                return;
            };
            match state.take_or_park_relay(session_token, park_stream) {
                Ok(Some(peer_stream)) => {
                    if write_response(&peer_stream, &SignalResponse::RelayPaired).is_ok()
                        && write_response(stream, &SignalResponse::RelayPaired).is_ok()
                    {
                        bridge_streams(&peer_stream, stream);
                    }
                }
                Ok(None) => {}
                Err(rejected) => {
                    let _ = write_response(
                        &rejected,
                        &SignalResponse::Error {
                            message: "relay capacity unavailable".to_owned(),
                        },
                    );
                }
            }
        }
    }
}

// Read exactly one newline-delimited frame. Avoid buffering bytes that
// belong to the subsequent opaque relay stream. The deadline is absolute,
// not a per-byte idle timeout that can be prolonged by a slow sender.
fn read_signal_frame(mut stream: &TcpStream) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now() + SIGNAL_DEADLINE;
    let mut frame = Vec::with_capacity(MAX_LINE_BYTES);
    let mut byte = [0_u8; 1];
    for _ in 0..MAX_LINE_BYTES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        stream.set_read_timeout(Some(remaining))?;
        stream.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            return Ok(frame);
        }
        frame.push(byte[0]);
    }
    Err(std::io::Error::from(std::io::ErrorKind::InvalidData))
}

fn write_response(mut stream: &TcpStream, response: &SignalResponse) -> std::io::Result<()> {
    let json = serde_json::to_string(response).map_err(std::io::Error::other)?;
    stream.write_all(json.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()
}

fn bridge_streams(a: &TcpStream, b: &TcpStream) {
    let _ = a.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = b.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = a.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = b.set_write_timeout(Some(Duration::from_secs(10)));

    let (Ok(mut a_read), Ok(mut a_write)) = (a.try_clone(), a.try_clone()) else {
        return;
    };
    let (Ok(mut b_read), Ok(mut b_write)) = (b.try_clone(), b.try_clone()) else {
        return;
    };

    let t1 = thread::spawn(move || {
        let _ = std::io::copy(&mut a_read, &mut b_write);
        let _ = b_write.shutdown(std::net::Shutdown::Write);
    });
    let t2 = thread::spawn(move || {
        let _ = std::io::copy(&mut b_read, &mut a_write);
        let _ = a_write.shutdown(std::net::Shutdown::Write);
    });
    let _ = t1.join();
    let _ = t2.join();
}

/// Formats a deterministic socket address string for local tests or logging.
#[must_use]
pub fn format_addr(addr: SocketAddr) -> String {
    addr.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    #[test]
    fn register_and_lookup_returns_observed_and_lan_endpoints() {
        let state = RelayState::new();
        assert!(state.register(
            "KMJ-111-222-333".to_owned(),
            "pub_key_b64".to_owned(),
            "203.0.113.10",
            21118,
            Some("192.168.1.50".to_owned()),
        ));
        assert_eq!(
            state.lookup("KMJ-111-222-333"),
            SignalResponse::PeerInfo {
                device_id: "KMJ-111-222-333".to_owned(),
                public_key_b64: "pub_key_b64".to_owned(),
                observed_addr: "203.0.113.10:21118".to_owned(),
                lan_addr: Some("192.168.1.50:21118".to_owned()),
            }
        );
        assert_eq!(state.lookup("KMJ-999-999-999"), SignalResponse::NotFound);
    }

    #[test]
    fn worker_capacity_is_bounded_and_reclaimed() {
        let active = Arc::new(AtomicUsize::new(0));
        let mut permits = (0..MAX_WORKERS)
            .map(|_| acquire_worker(&active).expect("permit"))
            .collect::<Vec<_>>();
        assert!(acquire_worker(&active).is_none());
        drop(permits.pop());
        assert!(acquire_worker(&active).is_some());
    }

    #[test]
    fn registration_capacity_and_conflicting_key_are_rejected() {
        let state = RelayState::new();
        for index in 0..MAX_REGISTRATIONS {
            assert!(state.register(
                format!("KMJ-{index}"),
                "same-key".to_owned(),
                "127.0.0.1",
                21118,
                None,
            ));
        }
        assert!(!state.register(
            "KMJ-overflow".to_owned(),
            "same-key".to_owned(),
            "127.0.0.1",
            21118,
            None,
        ));
        assert!(!state.register(
            "KMJ-0".to_owned(),
            "other-key".to_owned(),
            "127.0.0.1",
            21118,
            None,
        ));
        assert!(state.register(
            "KMJ-0".to_owned(),
            "same-key".to_owned(),
            "127.0.0.1",
            21119,
            None,
        ));
    }

    #[test]
    fn public_bind_is_denied_before_listening() {
        for address in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
            assert_eq!(
                run_server(address)
                    .expect_err("public listener denied")
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn pending_relay_capacity_is_bounded_and_expired_entries_reclaimed() {
        let state = RelayState::new();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let _client = TcpStream::connect(listener.local_addr().expect("addr")).expect("client");
        let (server, _) = listener.accept().expect("accept");
        for index in 0..MAX_WAITING_RELAYS {
            assert!(matches!(
                state.take_or_park_relay(
                    format!("token-{index}"),
                    server.try_clone().expect("clone"),
                ),
                Ok(None)
            ));
        }
        assert!(
            state
                .take_or_park_relay("overflow".to_owned(), server.try_clone().expect("clone"))
                .is_err()
        );
        {
            let mut waiting = state.waiting_relay.lock().expect("waiting");
            let expired = Instant::now()
                .checked_sub(RELAY_WAIT_TTL + Duration::from_secs(1))
                .expect("test clock supports expired timestamp");
            for (_, timestamp) in waiting.values_mut() {
                *timestamp = expired;
            }
        }
        state.sweep_expired();
        assert!(state.waiting_relay.lock().expect("waiting").is_empty());
        assert!(matches!(
            state.take_or_park_relay("new".to_owned(), server),
            Ok(None)
        ));
    }

    #[test]
    fn frame_reader_does_not_consume_following_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let mut client = TcpStream::connect(listener.local_addr().expect("addr")).expect("client");
        let (mut server, _) = listener.accept().expect("accept");
        client.write_all(b"{}\nopaque").expect("write");
        assert_eq!(read_signal_frame(&server).expect("frame"), b"{}");
        let mut payload = [0_u8; 6];
        server.read_exact(&mut payload).expect("payload");
        assert_eq!(&payload, b"opaque");
    }

    #[test]
    fn blind_relay_pairs_two_tcp_clients_and_forwards_encrypted_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let state = Arc::new(RelayState::new());
        let server_state = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().take(2).flatten() {
                let s = Arc::clone(&server_state);
                thread::spawn(move || handle_client(&stream, &s));
            }
        });

        let mut c1 = TcpStream::connect(addr).expect("c1");
        let mut c2 = TcpStream::connect(addr).expect("c2");
        let bind_msg = serde_json::to_string(&SignalRequest::RelayBind {
            session_token: "token_0123456789abcdef".to_owned(),
        })
        .expect("json")
            + "\n";
        c1.write_all(bind_msg.as_bytes()).expect("w1");
        c2.write_all(bind_msg.as_bytes()).expect("w2");

        let mut r1 = BufReader::new(c1.try_clone().expect("c1 clone"));
        let mut r2 = BufReader::new(c2.try_clone().expect("c2 clone"));
        let mut l1 = String::new();
        let mut l2 = String::new();
        r1.read_line(&mut l1).expect("read1");
        r2.read_line(&mut l2).expect("read2");
        assert!(l1.contains("relay_paired"));
        assert!(l2.contains("relay_paired"));

        c1.write_all(b"cipher_bytes_123").expect("send");
        c1.shutdown(std::net::Shutdown::Write).expect("shutdown");
        let mut received = String::new();
        r2.read_to_string(&mut received).expect("recv");
        assert_eq!(received, "cipher_bytes_123");
    }
}
