//! Windows client for the Super Admin managed relay.

use std::{
    io::{self, Cursor, ErrorKind, Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};

use serde::Deserialize;

use crate::{
    device_identity::DeviceIdentity,
    managed_relay_join::{JoinRole, JoinStatus, decode_status, encode_join},
    trusted_device_store::TrustedDeviceStore,
};
use tungstenite::{
    Message, WebSocket, http::Uri, protocol::WebSocketConfig, stream::MaybeTlsStream,
};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};

const SETTINGS_URL: &str = "https://kmjtechno.com/api/v1/omnidesk/settings";
const IO_LIMIT: Duration = Duration::from_secs(3);
const MAX_SOCKET_MESSAGE: usize = 64 * 1024;
const HOST_WAIT_LIMIT: Duration = Duration::from_secs(12);
const CANCEL_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Deserialize)]
struct Settings {
    version: u32,
    relay_enabled: bool,
    relay_url: Option<String>,
    #[serde(default)]
    relay_lite_mode: bool,
}

/// Server address published by Main Platform Super Admin.
#[derive(Debug)]
pub struct ManagedRelay {
    uri: Uri,
    lite_view: bool,
}

impl ManagedRelay {
    /// Reads the first-party settings without sending account or device credentials.
    ///
    /// # Errors
    /// Fails closed when settings are disabled, invalid, or unavailable.
    pub fn fetch() -> io::Result<Self> {
        let native = rustls_native_certs::load_native_certs();
        if native.certs.is_empty() || !native.errors.is_empty() {
            return Err(io::Error::from(ErrorKind::InvalidData));
        }
        let roots: Vec<_> = native
            .certs
            .iter()
            .map(|cert| Certificate::from_der(cert.as_ref()).to_owned())
            .collect();
        let agent = ureq::Agent::config_builder()
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::Rustls)
                    .unversioned_rustls_crypto_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .root_certs(RootCerts::new_with_certs(&roots))
                    .build(),
            )
            .max_redirects(0)
            .timeout_global(Some(IO_LIMIT))
            .build()
            .new_agent();
        let mut response = agent
            .get(SETTINGS_URL)
            .header("Accept", "application/json")
            .call()
            .map_err(io::Error::other)?;
        if response.status() != 200 {
            return Err(io::Error::from(ErrorKind::InvalidData));
        }
        let mut body = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(4097)
            .read_to_end(&mut body)?;
        Self::from_settings(&body)
    }

    fn from_settings(body: &[u8]) -> io::Result<Self> {
        if body.len() > 4096 {
            return Err(io::Error::from(ErrorKind::InvalidData));
        }
        let settings: Settings = serde_json::from_slice(body).map_err(io::Error::other)?;
        if settings.version != 1 || !settings.relay_enabled {
            return Err(io::Error::from(ErrorKind::NotConnected));
        }
        let mut relay = Self::from_url(settings.relay_url.as_deref().unwrap_or_default())?;
        relay.lite_view = settings.relay_lite_mode;
        Ok(relay)
    }

    fn from_url(value: &str) -> io::Result<Self> {
        let invalid = || io::Error::from(ErrorKind::InvalidData);
        if value.len() > 255 || value.trim() != value || !value.starts_with("wss://") {
            return Err(invalid());
        }
        let uri: Uri = value.parse().map_err(|_| invalid())?;
        let host = uri.host().ok_or_else(invalid)?;
        let (labels, tld) = host.rsplit_once('.').ok_or_else(invalid)?;
        if uri
            .authority()
            .is_none_or(|authority| authority.as_str() != host)
            || uri.query().is_some()
            || !value.ends_with(uri.path())
            || uri.path() != "/relay"
            || !(host == "kmjtechno.com" || host.ends_with(".kmjtechno.com"))
            || !uri
                .path()
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/_-".contains(&byte))
            || !(2..=63).contains(&tld.len())
            || !tld.bytes().all(|byte| byte.is_ascii_lowercase())
            || !labels.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
        {
            return Err(invalid());
        }
        Ok(Self {
            uri,
            lite_view: false,
        })
    }

    /// Join the broker with an independently enrolled, unexpired peer.
    ///
    /// The returned stream is not session authorization. Callers must still
    /// perform encrypted identity and password proof and host consent.
    ///
    /// # Errors
    /// Fails on invalid trust, cancellation, TLS or rendezvous errors.
    pub fn join(
        &self,
        identity: &DeviceIdentity,
        store: &TrustedDeviceStore,
        peer_id: &str,
        role: JoinRole,
        now: u64,
        should_continue: impl Fn() -> bool,
    ) -> io::Result<ManagedRelayStream> {
        let peer = store
            .get(peer_id)
            .filter(|record| record.is_trusted_at(now))
            .ok_or_else(|| io::Error::from(ErrorKind::PermissionDenied))?;
        if !should_continue() {
            return Err(io::Error::from(ErrorKind::Interrupted));
        }
        let mut stream = self.connect()?;
        let mut challenge = [0; 36];
        stream.read_join_bytes(&mut challenge, IO_LIMIT, &should_continue)?;
        let frame = encode_join(&challenge, identity, &peer.public_key, role)
            .map_err(|_| io::Error::from(ErrorKind::InvalidData))?;
        if !should_continue() {
            return Err(io::Error::from(ErrorKind::Interrupted));
        }
        stream.write_all(&frame)?;
        stream.flush()?;
        stream.await_ready(role, &should_continue)?;
        Ok(stream)
    }

    fn connect(&self) -> io::Result<ManagedRelayStream> {
        let host = self
            .uri
            .host()
            .ok_or_else(|| io::Error::from(ErrorKind::InvalidData))?;
        let addresses = (host, 443).to_socket_addrs()?;
        let deadline = Instant::now() + IO_LIMIT;
        let socket = addresses
            .filter(|address| public_relay_ip(address.ip()))
            .find_map(|address| {
                let remaining = deadline.saturating_duration_since(Instant::now());
                (!remaining.is_zero())
                    .then(|| TcpStream::connect_timeout(&address, remaining).ok())
                    .flatten()
            })
            .ok_or_else(|| io::Error::from(ErrorKind::TimedOut))?;
        socket.set_read_timeout(Some(IO_LIMIT))?;
        socket.set_write_timeout(Some(IO_LIMIT))?;
        socket.set_nodelay(true)?;
        let tcp = socket.try_clone()?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_SOCKET_MESSAGE))
            .max_frame_size(Some(MAX_SOCKET_MESSAGE));
        let (ws, _) =
            tungstenite::client_tls_with_config(self.uri.to_string(), socket, Some(config), None)
                .map_err(|error| io::Error::other(error.to_string()))?;
        Ok(ManagedRelayStream {
            ws,
            tcp,
            lite_view: self.lite_view,
            buffered: Cursor::new(tungstenite::Bytes::new()),
        })
    }
}

// A managed WSS relay must resolve to a public Internet destination.
// Reject non-global/special-use ranges before opening TCP, including
// shared carrier-grade NAT and benchmark/doc networks that is_private()
// alone does not cover. IPv4-mapped IPv6 is canonicalized first.
const fn public_relay_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [first, second, third, _] = ip.octets();
            !(first == 0
                || first == 10
                || first == 127
                || first >= 224
                || (first == 100 && second >= 64 && second <= 127)
                || (first == 169 && second == 254)
                || (first == 172 && second >= 16 && second <= 31)
                || (first == 192
                    && (second == 168
                        || (second == 0 && (third == 0 || third == 2))
                        || (second == 88 && third == 99)))
                || (first == 198
                    && (second == 18 || second == 19 || (second == 51 && third == 100)))
                || (first == 203 && second == 0 && third == 113))
        }
        IpAddr::V6(ip) => {
            let parts = ip.segments();
            // Restrict to global-unicast-shaped destinations, excluding
            // IETF assignments, RFC 3849/RFC 9637 documentation networks
            // and 6to4 (2002::/16), which embeds an IPv4 destination and
            // could tunnel to an address rejected by the IPv4 policy.
            let ietf_or_old_docs = parts[0] == 0x2001 && (parts[1] < 0x0200 || parts[1] == 0x0db8);
            let six_to_four = parts[0] == 0x2002;
            let new_docs = parts[0] == 0x3fff && (parts[1] & 0xf000) == 0;
            (parts[0] & 0xe000) == 0x2000 && !ietf_or_old_docs && !six_to_four && !new_docs
        }
    }
}

#[derive(Debug)]
/// A TLS-verified broker stream, not an authenticated desktop session.
pub struct ManagedRelayStream {
    ws: WebSocket<MaybeTlsStream<TcpStream>>,
    tcp: TcpStream,
    lite_view: bool,
    buffered: Cursor<tungstenite::Bytes>,
}

impl ManagedRelayStream {
    /// Returns the owner-selected low-bandwidth preference.
    #[must_use]
    pub const fn lite_view(&self) -> bool {
        self.lite_view
    }

    fn read_join_bytes(
        &mut self,
        mut target: &mut [u8],
        timeout: Duration,
        should_continue: &impl Fn() -> bool,
    ) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        while !target.is_empty() {
            if !should_continue() {
                return Err(io::Error::from(ErrorKind::Interrupted));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::from(ErrorKind::TimedOut));
            }
            self.tcp
                .set_read_timeout(Some(remaining.min(CANCEL_INTERVAL)))?;
            match self.read(target) {
                Ok(0) => return Err(io::Error::from(ErrorKind::UnexpectedEof)),
                Ok(size) => target = &mut target[size..],
                Err(error)
                    if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn await_ready(
        &mut self,
        role: JoinRole,
        should_continue: &impl Fn() -> bool,
    ) -> io::Result<()> {
        let mut status = [0; 4];
        self.read_join_bytes(&mut status, IO_LIMIT, should_continue)?;
        let first = decode_status(&status, role, false)
            .map_err(|_| io::Error::from(ErrorKind::PermissionDenied))?;
        if first == JoinStatus::Waiting {
            self.read_join_bytes(&mut status, HOST_WAIT_LIMIT, should_continue)?;
            if decode_status(&status, role, true) != Ok(JoinStatus::Ready) {
                return Err(io::Error::from(ErrorKind::PermissionDenied));
            }
        }
        if !should_continue() {
            return Err(io::Error::from(ErrorKind::Interrupted));
        }
        self.tcp.set_read_timeout(Some(IO_LIMIT))
    }
}

fn socket_error(error: tungstenite::Error) -> io::Error {
    match error {
        tungstenite::Error::Io(error) => error,
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
            io::Error::from(ErrorKind::UnexpectedEof)
        }
        error => io::Error::new(ErrorKind::InvalidData, error),
    }
}

// Check the time budget before advancing the buffered WebSocket cursor.
// Returning a timeout *after* consuming plaintext silently loses bytes from
// the framed, encrypted session and corrupts subsequent reads.
fn read_buffered_before(
    buffered: &mut Cursor<tungstenite::Bytes>,
    target: &mut [u8],
    deadline: Instant,
) -> io::Result<usize> {
    if Instant::now() >= deadline {
        return Err(io::Error::from(ErrorKind::TimedOut));
    }
    buffered.read(target)
}

impl Read for ManagedRelayStream {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        if target.is_empty() {
            return Ok(0);
        }
        let previous_read = self.tcp.read_timeout()?;
        let previous_write = self.tcp.write_timeout()?;
        let deadline = Instant::now() + previous_read.unwrap_or(IO_LIMIT);
        // Bound repeated WebSocket control messages by the caller's
        // remaining read budget instead of restarting it for each ping.
        let result = (|| {
            loop {
                let size = read_buffered_before(&mut self.buffered, target, deadline)?;
                if size > 0 {
                    return Ok(size);
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::from(ErrorKind::TimedOut));
                }
                self.tcp.set_read_timeout(Some(remaining))?;
                match self.ws.read().map_err(socket_error)? {
                    Message::Binary(bytes) if !bytes.is_empty() => {
                        self.buffered = Cursor::new(bytes);
                    }
                    Message::Ping(_) | Message::Pong(_) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(io::Error::from(ErrorKind::TimedOut));
                        }
                        self.tcp.set_write_timeout(Some(
                            previous_write.map_or(remaining, |limit| limit.min(remaining)),
                        ))?;
                        self.ws.flush().map_err(socket_error)?;
                    }
                    Message::Close(_) => return Ok(0),
                    _ => return Err(io::Error::from(ErrorKind::InvalidData)),
                }
            }
        })();
        let restored_read = self.tcp.set_read_timeout(previous_read);
        let restored_write = self.tcp.set_write_timeout(previous_write);
        let read = result?;
        restored_read?;
        restored_write?;
        Ok(read)
    }
}

impl Write for ManagedRelayStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let size = bytes.len().min(MAX_SOCKET_MESSAGE);
        if size > 0 {
            self.ws
                .send(Message::Binary(bytes[..size].to_vec().into()))
                .map_err(socket_error)?;
        }
        Ok(size)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.ws.flush().map_err(socket_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_relay_read_does_not_consume_buffered_session_bytes() {
        let mut buffered = Cursor::new(tungstenite::Bytes::from_static(b"ABCDEF"));
        let mut target = [0; 3];
        let expired = Instant::now();
        for _ in 0..2 {
            assert_eq!(
                read_buffered_before(&mut buffered, &mut target, expired)
                    .unwrap_err()
                    .kind(),
                ErrorKind::TimedOut
            );
            assert_eq!(buffered.position(), 0);
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            read_buffered_before(&mut buffered, &mut target, deadline).unwrap(),
            3
        );
        assert_eq!(&target, b"ABC");
        assert_eq!(buffered.position(), 3);
        assert_eq!(
            read_buffered_before(&mut buffered, &mut target, deadline).unwrap(),
            3
        );
        assert_eq!(&target, b"DEF");
        assert_eq!(buffered.position(), 6);
    }

    #[test]
    fn main_platform_can_select_lite_view_and_older_settings_keep_the_default() {
        let older =
            br#"{"version":1,"relay_enabled":true,"relay_url":"wss://relay.kmjtechno.com/relay"}"#;
        let lite = br#"{"version":1,"relay_enabled":true,"relay_url":"wss://relay.kmjtechno.com/relay","relay_lite_mode":true}"#;
        let malformed = br#"{"version":1,"relay_enabled":true,"relay_url":"wss://relay.kmjtechno.com/relay","relay_lite_mode":"true"}"#;
        assert!(!ManagedRelay::from_settings(older).unwrap().lite_view);
        assert!(ManagedRelay::from_settings(lite).unwrap().lite_view);
        assert!(ManagedRelay::from_settings(malformed).is_err());
    }

    #[test]
    fn managed_relay_settings_require_a_current_enabled_secure_endpoint() {
        assert!(ManagedRelay::from_settings(br#"{"version":1,"relay_enabled":true,"relay_url":"wss://relay.kmjtechno.com/relay"}"#).is_ok());
        for settings in [
            br#"{"version":1,"relay_enabled":false,"relay_url":"wss://relay.kmjtechno.com/relay"}"#
                .as_slice(),
            br#"{"version":2,"relay_enabled":true,"relay_url":"wss://relay.kmjtechno.com/relay"}"#,
            br#"{"version":1,"relay_enabled":true,"relay_url":null}"#,
        ] {
            assert!(ManagedRelay::from_settings(settings).is_err());
        }
        for url in [
            "ws://relay.kmjtechno.com/relay",
            "wss://relay.kmjtechno.com/relay?query=secret",
            "wss://name@relay.kmjtechno.com/relay",
            "wss://127.0.0.1/relay",
            "wss://relay.kmjtechno.com:8443/relay",
            "wss://relay.kmjtechno.com/relay#fragment",
            "wss://kmjtechno.com.attacker.example/relay",
            "wss://relay.kmjtechno.com/other",
            "wss://RELAY.kmjtechno.com/relay",
        ] {
            assert!(ManagedRelay::from_url(url).is_err(), "{url}");
        }
        for address in [
            "::1",
            "::ffff:10.0.0.1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
            "2001::1",
            "2001:2::1",
            "2002:7f00:1::1",
            "2002:c0a8:101::1",
            "2002:4860:4860::1",
            "3fff::1",
            "3fff:fff::1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.10",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
        ] {
            assert!(!public_relay_ip(address.parse().unwrap()), "{address}");
        }
        // Cloudflare-style public relay endpoints remain reachable over
        // IPv4 and native IPv6, including IPv4 mapped IPv6.
        for address in [
            "1.1.1.1",
            "104.16.128.1",
            "172.64.0.1",
            "::ffff:1.1.1.1",
            "2003::1",
            "2606:4700::1111",
        ] {
            assert!(public_relay_ip(address.parse().unwrap()), "{address}");
        }
    }
}
