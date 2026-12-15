//! Lightweight signaling registry and blind encrypted relay for KMJ `OmniDesk`.
//!
//! Designed for near-zero server load:
//! - Devices register only lightweight endpoint metadata (Device ID, public key, LAN addr).
//! - Clients always receive direct P2P candidates first.
//! - Relay forwarding is strictly blind: it bridges raw TCP streams after a matching
//!   `RELAY_BIND` token and never inspects or decrypts Noise AEAD payloads.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

const MAX_LINE_BYTES: usize = 2048;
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
    pub fn register(
        &self,
        device_id: String,
        public_key_b64: String,
        observed_ip: &str,
        listen_port: u16,
        lan_ip: Option<String>,
    ) {
        let observed_addr = format!("{observed_ip}:{listen_port}");
        let lan_addr = lan_ip.map(|ip| format!("{ip}:{listen_port}"));
        if let Ok(mut guard) = self.peers.lock() {
            let now = Instant::now();
            guard.retain(|_, entry| now.duration_since(entry.updated_at) <= REGISTRATION_TTL);
            guard.insert(
                device_id,
                PeerRegistration {
                    public_key_b64,
                    observed_addr,
                    lan_addr,
                    updated_at: now,
                },
            );
        }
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

    fn take_or_park_relay(&self, token: String, stream: TcpStream) -> Option<TcpStream> {
        let Ok(mut guard) = self.waiting_relay.lock() else {
            return None;
        };
        let now = Instant::now();
        guard.retain(|_, (_, ts)| now.duration_since(*ts) <= RELAY_WAIT_TTL);
        if let Some((peer_stream, _)) = guard.remove(&token) {
            Some(peer_stream)
        } else {
            guard.insert(token, (stream, now));
            None
        }
    }
}

/// Runs the signaling + blind relay TCP server until the listener is closed.
///
/// # Errors
/// Returns an `std::io::Error` if binding `bind_addr` fails.
pub fn run_server(bind_addr: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind_addr)?;
    let state = Arc::new(RelayState::new());
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        let state = Arc::clone(&state);
        thread::spawn(move || {
            handle_client(stream, &state);
        });
    }
    Ok(())
}

/// Handles one incoming signaling or blind-relay client connection.
pub fn handle_client(stream: TcpStream, state: &RelayState) {
    let Ok(peer_addr) = stream.peer_addr() else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut line = String::new();
    let Ok(read_len) = reader
        .by_ref()
        .take(MAX_LINE_BYTES as u64)
        .read_line(&mut line)
    else {
        return;
    };
    if read_len == 0 || line.trim().is_empty() {
        return;
    }
    let Ok(request) = serde_json::from_str::<SignalRequest>(line.trim()) else {
        let _ = write_response(
            &stream,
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
                    &stream,
                    &SignalResponse::Error {
                        message: "missing device_id, public_key_b64, or listen_port".to_owned(),
                    },
                );
                return;
            }
            let observed_ip = peer_addr.ip().to_string();
            state.register(device_id, public_key_b64, &observed_ip, listen_port, lan_ip);
            let _ = write_response(&stream, &SignalResponse::Registered { observed_ip });
        }
        SignalRequest::Lookup { device_id } => {
            let response = state.lookup(&device_id);
            let _ = write_response(&stream, &response);
        }
        SignalRequest::RelayBind { session_token } => {
            if session_token.len() < 16 {
                let _ = write_response(
                    &stream,
                    &SignalResponse::Error {
                        message: "session_token too short".to_owned(),
                    },
                );
                return;
            }
            if let Some(peer_stream) = state.take_or_park_relay(session_token, stream) {
                let _ = write_response(&peer_stream, &SignalResponse::RelayPaired);
                if let Ok(local_stream) = reader.into_inner().try_clone() {
                    let _ = write_response(&local_stream, &SignalResponse::RelayPaired);
                    bridge_streams(&peer_stream, &local_stream);
                }
            }
        }
    }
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

    #[test]
    fn register_and_lookup_returns_observed_and_lan_endpoints() {
        let state = RelayState::new();
        state.register(
            "KMJ-111-222-333".to_owned(),
            "pub_key_b64".to_owned(),
            "203.0.113.10",
            21118,
            Some("192.168.1.50".to_owned()),
        );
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
    fn blind_relay_pairs_two_tcp_clients_and_forwards_encrypted_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let state = Arc::new(RelayState::new());
        let server_state = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().take(2).flatten() {
                let s = Arc::clone(&server_state);
                thread::spawn(move || handle_client(stream, &s));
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
