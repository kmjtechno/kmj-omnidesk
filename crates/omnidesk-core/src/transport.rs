use std::{
    collections::VecDeque,
    io::{ErrorKind, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    time::Duration,
};

const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_LOOPBACK_QUEUED_BYTES: usize = 2 * MAX_FRAME_BYTES;
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Opt-in attended auth-only host decision has a strictly bounded 30-second
/// visible consent window plus up to five seconds for wire scheduling.
const TCP_CONSENT_IO_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Loopback,
    Lan,
    Direct,
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    EmptyPayload,
    PayloadTooLarge,
    Closed,
    Io(ErrorKind),
}

pub trait Transport {
    /// Returns the currently selected transport path.
    fn path_kind(&self) -> PathKind;

    /// Whether this connection has independently established BOTH
    /// authenticated peer identity and confidential, integrity-protected
    /// encryption. This is a security claim by the transport implementation,
    /// not evidence inferred from the path kind or a password proof.
    ///
    /// Raw TCP, relay labels and in-memory loopback transports MUST return
    /// false. A future audited secure transport may override this only after
    /// verifying its live handshake, peer identity and channel binding.
    /// Fail closed by default for every existing transport implementation.
    fn is_peer_authenticated_and_encrypted(&self) -> bool {
        false
    }
    /// Sends one bounded transport payload.
    ///
    /// # Errors
    ///
    /// Returns an error when the transport is closed or the payload is invalid.
    fn send(&mut self, payload: &[u8]) -> Result<(), TransportError>;
    /// Receives one complete transport payload when available.
    ///
    /// # Errors
    ///
    /// Returns an error when the transport is closed or an invalid frame/I/O failure occurs.
    fn receive(&mut self) -> Result<Option<Vec<u8>>, TransportError>;
    /// Receive one frame under a narrower, caller-owned pre-authentication cap.
    /// TCP implementations reject the length prefix before allocating payloads.
    ///
    /// # Errors
    /// Returns [`TransportError::PayloadTooLarge`] for frames above the caller's explicit bound.
    fn receive_bounded(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, TransportError> {
        match self.receive()? {
            Some(payload) if payload.len() > max_bytes => Err(TransportError::PayloadTooLarge),
            other => Ok(other),
        }
    }
    /// Closes the transport and discards any queued local payloads.
    fn close(&mut self);
}

#[derive(Debug, Default)]
pub struct LoopbackTransport {
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    closed: bool,
}

impl Transport for LoopbackTransport {
    fn path_kind(&self) -> PathKind {
        PathKind::Loopback
    }

    fn send(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }
        if payload.is_empty() {
            return Err(TransportError::EmptyPayload);
        }
        if payload.len() > MAX_FRAME_BYTES
            || self
                .queued_bytes
                .checked_add(payload.len())
                .is_none_or(|sum| sum > MAX_LOOPBACK_QUEUED_BYTES)
        {
            return Err(TransportError::PayloadTooLarge);
        }

        self.queue.push_back(payload.to_vec());
        self.queued_bytes += payload.len();
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }

        let payload = self.queue.pop_front();
        if let Some(ref frame) = payload {
            self.queued_bytes -= frame.len();
        }
        Ok(payload)
    }

    fn close(&mut self) {
        self.queue.clear();
        self.queued_bytes = 0;
        self.closed = true;
    }
}

/// Length-delimited TCP transport used for the first measurable LAN path.
///
/// This transport deliberately provides framing and bounded allocation only.
/// Authentication and control authorization remain session-layer requirements;
/// callers must not treat a successful TCP connection as authorization.
#[derive(Debug)]
pub struct TcpLanTransport {
    stream: TcpStream,
    closed: bool,
}

impl TcpLanTransport {
    /// Opens a bounded-time TCP LAN connection.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the peer cannot be connected or configured.
    pub fn connect(address: SocketAddr, timeout: Duration) -> Result<Self, TransportError> {
        let stream =
            TcpStream::connect_timeout(&address, timeout).map_err(|error| io_error(&error))?;
        Self::from_stream(stream)
    }

    /// Wraps an established TCP stream as a LAN transport.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when safe bounded stream configuration fails.
    pub fn from_stream(stream: TcpStream) -> Result<Self, TransportError> {
        stream.set_nodelay(true).map_err(|error| io_error(&error))?;
        // Authentication is still synchronous on the native UI path. A
        // half-open or malicious peer must not block the main thread forever.
        // A future async encrypted transport can own its own I/O policy.
        stream
            .set_read_timeout(Some(TCP_IO_TIMEOUT))
            .map_err(|error| io_error(&error))?;
        stream
            .set_write_timeout(Some(TCP_IO_TIMEOUT))
            .map_err(|error| io_error(&error))?;
        Ok(Self {
            stream,
            closed: false,
        })
    }

    /// Keep handshake and password proof reads bounded to the short default
    /// deadline. It must not be raised for unauthenticated connections.
    ///
    /// # Errors
    /// Fails closed when the underlying socket cannot be configured.
    pub fn configure_attended_auth_timeout(&self) -> Result<(), TransportError> {
        self.stream
            .set_read_timeout(Some(TCP_IO_TIMEOUT))
            .map_err(|error| io_error(&error))?;
        self.stream
            .set_write_timeout(Some(TCP_IO_TIMEOUT))
            .map_err(|error| io_error(&error))
    }

    /// Increase the read deadline for ONE explicitly enabled, diagnostic
    /// attended-host consent exchange. The default TCP policy remains 5s.
    ///
    /// # Errors
    /// Fails closed if socket timeout reconfiguration is not supported.
    pub fn configure_attended_consent_timeout(&self) -> Result<(), TransportError> {
        self.stream
            .set_read_timeout(Some(TCP_CONSENT_IO_TIMEOUT))
            .map_err(|error| io_error(&error))?;
        self.stream
            .set_write_timeout(Some(TCP_IO_TIMEOUT))
            .map_err(|error| io_error(&error))
    }

    const fn ensure_open(&self) -> Result<(), TransportError> {
        if self.closed {
            Err(TransportError::Closed)
        } else {
            Ok(())
        }
    }

    fn read_frame(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, TransportError> {
        self.ensure_open()?;
        let mut header = [0_u8; 4];
        if let Err(error) = self.stream.read_exact(&mut header) {
            // Even a timeout may have consumed part of this length prefix.
            // Close instead of attempting to parse a desynchronized stream.
            self.close();
            if error.kind() == ErrorKind::UnexpectedEof {
                return Err(TransportError::Closed);
            }
            return Err(io_error(&error));
        }
        let length = usize::try_from(u32::from_be_bytes(header))
            .map_err(|_| TransportError::PayloadTooLarge)?;
        if length == 0 {
            // A malformed frame leaves no safe framing state to resume.
            self.close();
            return Err(TransportError::EmptyPayload);
        }
        // Reject untrusted length prefixes BEFORE allocating or reading body.
        if length > max_bytes.min(MAX_FRAME_BYTES) {
            self.close();
            return Err(TransportError::PayloadTooLarge);
        }
        let mut payload = vec![0_u8; length];
        if let Err(error) = self.stream.read_exact(&mut payload) {
            self.close();
            return Err(io_error(&error));
        }
        Ok(Some(payload))
    }
}

impl Transport for TcpLanTransport {
    fn path_kind(&self) -> PathKind {
        PathKind::Lan
    }

    fn send(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        self.ensure_open()?;

        if payload.is_empty() {
            return Err(TransportError::EmptyPayload);
        }
        if payload.len() > MAX_FRAME_BYTES {
            return Err(TransportError::PayloadTooLarge);
        }

        let length = u32::try_from(payload.len()).map_err(|_| TransportError::PayloadTooLarge)?;
        let result = self
            .stream
            .write_all(&length.to_be_bytes())
            .and_then(|()| self.stream.write_all(payload))
            .and_then(|()| self.stream.flush());
        if let Err(error) = result {
            // A partial length prefix or body must never be followed by another
            // frame on the same TCP stream; it would desynchronize the peer.
            self.close();
            return Err(io_error(&error));
        }
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        self.read_frame(MAX_FRAME_BYTES)
    }

    fn receive_bounded(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, TransportError> {
        self.read_frame(max_bytes)
    }

    fn close(&mut self) {
        if !self.closed {
            let _ = self.stream.shutdown(Shutdown::Both);
            self.closed = true;
        }
    }
}

/// Unified host transport supporting real TCP/LAN and isolated Loopback.
#[derive(Debug)]
pub enum HostTransport {
    Tcp(TcpLanTransport),
    Loopback(LoopbackTransport),
}

impl HostTransport {
    /// Opens a TCP LAN transport.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if the connection cannot be established.
    pub fn connect_tcp(address: SocketAddr, timeout: Duration) -> Result<Self, TransportError> {
        TcpLanTransport::connect(address, timeout).map(Self::Tcp)
    }

    /// Wraps an established TCP stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on socket configuration error.
    pub fn from_tcp_stream(stream: TcpStream) -> Result<Self, TransportError> {
        TcpLanTransport::from_stream(stream).map(Self::Tcp)
    }

    /// Preserve the five-second deadline while peer identity and host
    /// temporary-password proof are still unauthenticated.
    ///
    /// # Errors
    /// Fails closed on a TCP socket policy error.
    pub fn configure_attended_auth_timeout(&self) -> Result<(), TransportError> {
        match self {
            Self::Tcp(transport) => transport.configure_attended_auth_timeout(),
            Self::Loopback(_) => Ok(()),
        }
    }

    /// Configure a bounded 35-second read deadline only for opt-in host
    /// consent diagnostics, never as an implicit production session grant.
    ///
    /// # Errors
    /// Returns a fail-closed error if TCP socket configuration fails.
    pub fn configure_attended_consent_timeout(&self) -> Result<(), TransportError> {
        match self {
            Self::Tcp(transport) => transport.configure_attended_consent_timeout(),
            Self::Loopback(_) => Ok(()),
        }
    }

    /// Creates an in-memory loopback transport.
    #[must_use]
    pub fn loopback() -> Self {
        Self::Loopback(LoopbackTransport::default())
    }
}

impl Transport for HostTransport {
    fn path_kind(&self) -> PathKind {
        match self {
            Self::Tcp(t) => t.path_kind(),
            Self::Loopback(t) => t.path_kind(),
        }
    }

    fn send(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        match self {
            Self::Tcp(t) => t.send(payload),
            Self::Loopback(t) => t.send(payload),
        }
    }

    fn receive(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        match self {
            Self::Tcp(t) => t.receive(),
            Self::Loopback(t) => t.receive(),
        }
    }

    fn receive_bounded(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, TransportError> {
        match self {
            Self::Tcp(t) => t.receive_bounded(max_bytes),
            Self::Loopback(t) => t.receive_bounded(max_bytes),
        }
    }

    fn close(&mut self) {
        match self {
            Self::Tcp(t) => t.close(),
            Self::Loopback(t) => t.close(),
        }
    }
}

fn io_error(error: &std::io::Error) -> TransportError {
    TransportError::Io(error.kind())
}

#[cfg(test)]
mod tests {
    use std::{net::TcpListener, thread, time::Duration};

    use super::*;

    #[test]
    fn loopback_preserves_payload_order() {
        let mut transport = LoopbackTransport::default();
        transport.send(b"one").expect("send one");
        transport.send(b"two").expect("send two");

        assert_eq!(transport.receive().expect("receive"), Some(b"one".to_vec()));
        assert_eq!(transport.receive().expect("receive"), Some(b"two".to_vec()));
        assert_eq!(transport.receive().expect("receive"), None);
    }

    #[test]
    fn loopback_enforces_frame_and_cumulative_memory_budget() {
        let mut transport = LoopbackTransport::default();
        let max_frame = vec![42_u8; MAX_FRAME_BYTES];
        let too_large = vec![1_u8; MAX_FRAME_BYTES + 1];
        assert_eq!(
            transport.send(&too_large),
            Err(TransportError::PayloadTooLarge)
        );
        assert_eq!(transport.queued_bytes, 0);
        transport.send(&max_frame).expect("first frame");
        transport.send(&max_frame).expect("second frame");
        assert_eq!(transport.queued_bytes, MAX_LOOPBACK_QUEUED_BYTES);
        assert_eq!(transport.send(b"x"), Err(TransportError::PayloadTooLarge));
        assert_eq!(
            transport.receive().unwrap().as_ref().map(Vec::len),
            Some(MAX_FRAME_BYTES)
        );
        transport
            .send(b"x")
            .expect("capacity recovered after dequeue");
        assert_eq!(transport.queued_bytes, MAX_FRAME_BYTES + 1);
        transport.close();
        assert_eq!(transport.queued_bytes, 0);
        assert_eq!(transport.receive(), Err(TransportError::Closed));
    }

    #[test]
    fn closed_transport_fails_closed_and_drops_queue() {
        let mut transport = LoopbackTransport::default();
        transport.send(b"sensitive").expect("send");
        transport.close();

        assert_eq!(transport.send(b"late"), Err(TransportError::Closed));
        assert_eq!(transport.receive(), Err(TransportError::Closed));
    }

    #[test]
    fn empty_payload_is_rejected() {
        let mut transport = LoopbackTransport::default();
        assert_eq!(transport.send(&[]), Err(TransportError::EmptyPayload));
    }

    #[test]
    fn tcp_lan_transport_round_trips_framed_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind LAN proof listener");
        let address = listener.local_addr().expect("listener address");

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept LAN proof client");
            let mut transport = TcpLanTransport::from_stream(stream).expect("server transport");

            assert_eq!(transport.path_kind(), PathKind::Lan);
            assert_eq!(
                transport.receive().expect("receive ping"),
                Some(b"ping".to_vec())
            );
            transport.send(b"pong").expect("send pong");
        });

        let mut client =
            TcpLanTransport::connect(address, Duration::from_secs(2)).expect("client transport");
        assert_eq!(client.path_kind(), PathKind::Lan);
        client.send(b"ping").expect("send ping");
        assert_eq!(
            client.receive().expect("receive pong"),
            Some(b"pong".to_vec())
        );
        client.close();
        assert_eq!(client.send(b"late"), Err(TransportError::Closed));

        server.join().expect("LAN proof server");
    }

    #[test]
    fn failed_tcp_frame_write_closes_connection_before_another_send() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind write-failure listener");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || listener.accept().expect("accept").0);
        let mut client =
            TcpLanTransport::connect(address, Duration::from_secs(2)).expect("connect");
        let _peer = server.join().expect("server accepted");
        client
            .stream
            .shutdown(Shutdown::Write)
            .expect("simulate local socket write failure");
        assert!(matches!(
            client.send(b"partial"),
            Err(TransportError::Io(_))
        ));
        assert_eq!(client.send(b"retry"), Err(TransportError::Closed));
    }

    #[test]
    fn tcp_lan_transport_bounds_blocked_reads_and_writes() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("local address");
        let server = thread::spawn(move || listener.accept().expect("accept").0);
        let transport = TcpLanTransport::connect(address, Duration::from_secs(2)).expect("connect");
        let _peer = server.join().expect("peer");

        assert_eq!(
            transport.stream.read_timeout().expect("read timeout"),
            Some(TCP_IO_TIMEOUT)
        );
        assert_eq!(
            transport.stream.write_timeout().expect("write timeout"),
            Some(TCP_IO_TIMEOUT)
        );
        transport
            .configure_attended_auth_timeout()
            .expect("short proof deadline");
        assert_eq!(
            transport.stream.read_timeout().expect("proof read timeout"),
            Some(TCP_IO_TIMEOUT)
        );
        transport
            .configure_attended_consent_timeout()
            .expect("post-proof consent deadline");
        assert_eq!(
            transport
                .stream
                .read_timeout()
                .expect("consent read timeout"),
            Some(TCP_CONSENT_IO_TIMEOUT)
        );
        transport
            .configure_attended_auth_timeout()
            .expect("reset to short deadline");
        assert_eq!(
            transport
                .stream
                .read_timeout()
                .expect("restored read timeout"),
            Some(TCP_IO_TIMEOUT)
        );
    }

    #[test]
    fn tcp_partial_length_prefix_disconnects_before_next_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind partial-prefix listener");
        let addr = listener.local_addr().expect("listener addr");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept partial prefix");
            let mut transport = TcpLanTransport::from_stream(stream).expect("server transport");
            assert_eq!(transport.receive_bounded(4096), Err(TransportError::Closed));
            assert_eq!(transport.send(b"later"), Err(TransportError::Closed));
        });
        let mut client = TcpStream::connect(addr).expect("connect partial prefix");
        client.write_all(&[0, 0]).expect("write half header");
        client.shutdown(Shutdown::Write).expect("close write half");
        server.join().expect("partial header rejected");
    }

    #[test]
    fn tcp_pre_auth_rejects_oversized_length_before_payload_allocation() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind pre-auth listener");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept pre-auth client");
            let mut transport = TcpLanTransport::from_stream(stream).expect("server transport");
            assert_eq!(
                transport.receive_bounded(4096),
                Err(TransportError::PayloadTooLarge)
            );
            assert_eq!(transport.send(b"late"), Err(TransportError::Closed));
        });
        let mut client = TcpStream::connect(address).expect("connect pre-auth client");
        client
            .write_all(&8192_u32.to_be_bytes())
            .expect("write oversized length prefix only");
        server.join().expect("early rejection without body read");
    }

    #[test]
    fn tcp_lan_transport_rejects_oversized_frame_before_write() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let address = listener.local_addr().expect("listener address");

        let server = thread::spawn(move || listener.accept().expect("accept").0);
        let mut client =
            TcpLanTransport::connect(address, Duration::from_secs(2)).expect("client transport");
        let _server_stream = server.join().expect("server stream");

        let oversized = vec![0_u8; MAX_FRAME_BYTES + 1];
        assert_eq!(
            client.send(&oversized),
            Err(TransportError::PayloadTooLarge)
        );
    }
}
