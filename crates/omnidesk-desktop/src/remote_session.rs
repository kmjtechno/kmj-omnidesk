//! Live encrypted screen streaming and remote input wire protocol.
//!
//! Uses `UnauthenticatedNoiseChannel` (already authenticated via mutual Ed25519
//! identity + attended password proof + visible host consent) to stream
//! chunked PNG screen frames from Host to Client and input events back.

use std::{
    io::{Cursor, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender},
    },
    time::{Duration, Instant},
};

use image::{
    ImageEncoder,
    codecs::png::{CompressionType, FilterType, PngEncoder},
};
#[cfg(windows)]
use omnidesk_core::{media::CaptureAdapter, windows_capture::WindowsDesktopCapture};
use omnidesk_core::{
    media::Frame, noise_encrypted_transport::UnauthenticatedNoiseChannel, transport::Transport,
};
use serde::{Deserialize, Serialize};

pub const MAX_CHUNK_PAYLOAD: usize = 48_000;
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireMessage {
    ScreenChunk {
        frame_id: u32,
        total_len: u32,
        offset: u32,
        width: u32,
        height: u32,
        payload: Vec<u8>,
    },
    PointerMove {
        x: i32,
        y: i32,
    },
    PointerButton {
        button: u8,
        pressed: bool,
    },
    KeyEvent {
        key_code: u16,
        pressed: bool,
    },
    Disconnect,
}

impl WireMessage {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::ScreenChunk {
                frame_id,
                total_len,
                offset,
                width,
                height,
                payload,
            } => {
                let mut out = Vec::with_capacity(21 + payload.len());
                out.push(1);
                out.extend_from_slice(&frame_id.to_le_bytes());
                out.extend_from_slice(&total_len.to_le_bytes());
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(&width.to_le_bytes());
                out.extend_from_slice(&height.to_le_bytes());
                out.extend_from_slice(payload);
                out
            }
            Self::PointerMove { x, y } => {
                let mut out = Vec::with_capacity(9);
                out.push(2);
                out.extend_from_slice(&x.to_le_bytes());
                out.extend_from_slice(&y.to_le_bytes());
                out
            }
            Self::PointerButton { button, pressed } => {
                vec![3, *button, u8::from(*pressed)]
            }
            Self::KeyEvent { key_code, pressed } => {
                let mut out = Vec::with_capacity(4);
                out.push(4);
                out.extend_from_slice(&key_code.to_le_bytes());
                out.push(u8::from(*pressed));
                out
            }
            Self::Disconnect => vec![5],
        }
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&tag, rest) = bytes.split_first()?;
        match tag {
            1 if rest.len() >= 20 => Some(Self::ScreenChunk {
                frame_id: u32::from_le_bytes(rest[0..4].try_into().ok()?),
                total_len: u32::from_le_bytes(rest[4..8].try_into().ok()?),
                offset: u32::from_le_bytes(rest[8..12].try_into().ok()?),
                width: u32::from_le_bytes(rest[12..16].try_into().ok()?),
                height: u32::from_le_bytes(rest[16..20].try_into().ok()?),
                payload: rest[20..].to_vec(),
            }),
            2 if rest.len() == 8 => Some(Self::PointerMove {
                x: i32::from_le_bytes(rest[0..4].try_into().ok()?),
                y: i32::from_le_bytes(rest[4..8].try_into().ok()?),
            }),
            3 if rest.len() == 2 => Some(Self::PointerButton {
                button: rest[0],
                pressed: rest[1] != 0,
            }),
            4 if rest.len() == 3 => Some(Self::KeyEvent {
                key_code: u16::from_le_bytes(rest[0..2].try_into().ok()?),
                pressed: rest[2] != 0,
            }),
            5 if rest.is_empty() => Some(Self::Disconnect),
            _ => None,
        }
    }
}

/// Encodes a captured BGRA `Frame` into a fast-compressed RGB8 PNG buffer.
#[must_use]
pub fn encode_bgra_to_png(frame: &Frame) -> Option<Vec<u8>> {
    let width = usize::try_from(frame.width()).ok()?;
    let height = usize::try_from(frame.height()).ok()?;
    let stride = usize::try_from(frame.stride()).ok()?;
    let mut rgb = Vec::with_capacity(width.checked_mul(height)?.checked_mul(3)?);
    let data = frame.data();
    for row in 0..height {
        let row_start = row.checked_mul(stride)?;
        let row_end = row_start.checked_add(width.checked_mul(4)?)?;
        let slice = data.get(row_start..row_end)?;
        for px in slice.chunks_exact(4) {
            rgb.extend_from_slice(&[px[2], px[1], px[0]]);
        }
    }
    let mut out = Vec::with_capacity(rgb.len() / 4);
    let encoder = PngEncoder::new_with_quality(
        Cursor::new(&mut out),
        CompressionType::Fast,
        FilterType::NoFilter,
    );
    encoder
        .write_image(
            &rgb,
            frame.width(),
            frame.height(),
            image::ColorType::Rgb8.into(),
        )
        .ok()?;
    Some(out)
}

/// Decodes a received PNG frame into `(width, height, 0x00RRGGBB pixels)`.
#[must_use]
pub fn decode_png_to_argb(png_bytes: &[u8]) -> Option<(usize, usize, Vec<u32>)> {
    let img = image::load_from_memory(png_bytes).ok()?.to_rgba8();
    let width = usize::try_from(img.width()).ok()?;
    let height = usize::try_from(img.height()).ok()?;
    let mut pixels = Vec::with_capacity(width.checked_mul(height)?);
    for px in img.as_raw().chunks_exact(4) {
        let red = u32::from(px[0]);
        let green = u32::from(px[1]);
        let blue = u32::from(px[2]);
        pixels.push((red << 16) | (green << 8) | blue);
    }
    Some((width, height, pixels))
}

/// Splits an encoded PNG frame into bounded `ScreenChunk` wire messages.
#[must_use]
pub fn chunk_png_frame(frame_id: u32, width: u32, height: u32, png: &[u8]) -> Vec<WireMessage> {
    let Ok(total_len) = u32::try_from(png.len()) else {
        return Vec::new();
    };
    png.chunks(MAX_CHUNK_PAYLOAD)
        .enumerate()
        .filter_map(|(idx, slice)| {
            let offset = u32::try_from(idx.checked_mul(MAX_CHUNK_PAYLOAD)?).ok()?;
            Some(WireMessage::ScreenChunk {
                frame_id,
                total_len,
                offset,
                width,
                height,
                payload: slice.to_vec(),
            })
        })
        .collect()
}

/// Reassembles incoming `ScreenChunk` messages into complete PNG frames.
#[derive(Default)]
pub struct FrameReassembler {
    current_frame_id: u32,
    buffer: Vec<u8>,
    received: usize,
}

impl FrameReassembler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, msg: WireMessage) -> Option<Vec<u8>> {
        let WireMessage::ScreenChunk {
            frame_id,
            total_len,
            offset,
            payload,
            ..
        } = msg
        else {
            return None;
        };
        let total = usize::try_from(total_len).ok()?;
        let off = usize::try_from(offset).ok()?;
        if total == 0 || total > MAX_FRAME_BYTES || off.checked_add(payload.len())? > total {
            return None;
        }
        if frame_id != self.current_frame_id || self.buffer.len() != total {
            self.current_frame_id = frame_id;
            self.buffer.clear();
            self.buffer.resize(total, 0);
            self.received = 0;
        }
        self.buffer[off..off + payload.len()].copy_from_slice(&payload);
        self.received = self.received.saturating_add(payload.len());
        if self.received >= total {
            let complete = std::mem::take(&mut self.buffer);
            self.received = 0;
            Some(complete)
        } else {
            None
        }
    }
}

/// Applies an authorized remote input message onto the local Windows desktop.
#[cfg(windows)]
#[must_use]
pub fn apply_remote_input(msg: &WireMessage) -> bool {
    match *msg {
        WireMessage::PointerMove { x, y } => omnidesk_win_input::move_pointer(x, y),
        WireMessage::PointerButton { button, pressed } => {
            omnidesk_win_input::mouse_button(button, pressed)
        }
        WireMessage::KeyEvent { key_code, pressed } => {
            omnidesk_win_input::key_event(key_code, pressed)
        }
        WireMessage::ScreenChunk { .. } | WireMessage::Disconnect => false,
    }
}

/// Remote input is unavailable on non-Windows hosts.
#[cfg(not(windows))]
#[must_use]
pub const fn apply_remote_input(_msg: &WireMessage) -> bool {
    false
}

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

/// Lightweight signaling + blind-relay client for `omnidesk-relay`.
pub struct SignalClient;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MainPlatformRelaySettings {
    pub version: u32,
    pub relay_enabled: bool,
    pub relay_url: Option<String>,
    pub relay_lite_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MainPlatformKeysResponse {
    pub protocol_version: String,
    pub contract_version: String,
    pub product_id: String,
    pub algorithm: String,
    pub keys: Vec<serde_json::Value>,
}

/// Local-first HTTPS client for KMJ Main Platform relay discovery & Licensing Hub.
pub struct MainPlatformClient;

impl MainPlatformClient {
    pub const BASE_URL: &'static str = "https://kmjtechno.com";
    pub const SETTINGS_PATH: &'static str = "/api/v1/omnidesk/settings";
    pub const KEYS_PATH: &'static str = "/api/v1/licensing/keys";
    pub const ACTIVATIONS_PATH: &'static str = "/api/v1/licensing/omnidesk/activations";
    pub const RENEW_PATH: &'static str = "/api/v1/licensing/omnidesk/leases/renew";

    /// Fetches `/api/v1/omnidesk/settings` from Main Platform.
    ///
    /// # Errors
    /// Returns an error if the HTTPS request fails or returns invalid JSON.
    pub fn fetch_relay_settings() -> Result<MainPlatformRelaySettings, String> {
        let url = format!("{}{}", Self::BASE_URL, Self::SETTINGS_PATH);
        let body = http_request("GET", &url, None)?;
        serde_json::from_str::<MainPlatformRelaySettings>(&body)
            .map_err(|err| format!("Main Platform settings decode: {err}"))
    }

    /// Fetches `/api/v1/licensing/keys` from Main Platform.
    ///
    /// # Errors
    /// Returns an error if the HTTPS request fails or returns invalid JSON.
    pub fn fetch_licensing_keys() -> Result<MainPlatformKeysResponse, String> {
        let url = format!("{}{}", Self::BASE_URL, Self::KEYS_PATH);
        let body = http_request("GET", &url, None)?;
        serde_json::from_str::<MainPlatformKeysResponse>(&body)
            .map_err(|err| format!("Main Platform keys decode: {err}"))
    }

    /// Sends a JSON POST request to a Main Platform licensing endpoint (`ACTIVATIONS_PATH` or `RENEW_PATH`).
    ///
    /// # Errors
    /// Returns an error if the HTTPS request fails or returns invalid JSON.
    pub fn post_json(path: &str, payload: &serde_json::Value) -> Result<serde_json::Value, String> {
        let url = format!("{}{}", Self::BASE_URL, path);
        let body_str =
            serde_json::to_string(payload).map_err(|err| format!("JSON encode: {err}"))?;
        let resp = http_request("POST", &url, Some(&body_str))?;
        serde_json::from_str::<serde_json::Value>(&resp)
            .map_err(|err| format!("Main Platform response decode: {err}"))
    }
}

fn http_request(method: &str, url: &str, body: Option<&str>) -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let curl = std::env::var_os("SystemRoot")
            .map_or_else(
                || std::path::PathBuf::from(r"C:\Windows"),
                std::path::PathBuf::from,
            )
            .join("System32")
            .join("curl.exe");
        let mut cmd = std::process::Command::new(curl);
        cmd.args(["-sS", "--max-time", "5", "-X", method, url]);
        if let Some(json_body) = body {
            cmd.args(["-H", "Content-Type: application/json", "-d", json_body]);
        }
        cmd.creation_flags(CREATE_NO_WINDOW);
        let output = cmd
            .output()
            .map_err(|err| format!("HTTPS invoke failed: {err}"))?;
        if !output.status.success() {
            return Err(format!(
                "HTTPS request failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        String::from_utf8(output.stdout).map_err(|err| format!("HTTPS UTF-8 error: {err}"))
    }
    #[cfg(not(windows))]
    {
        let _ = (method, url, body);
        Err("HTTPS client only configured on Windows".to_owned())
    }
}

// Legacy plaintext signaling is private loopback QA only. Never reinterpret
// managed WSS metadata as a TCP endpoint or downgrade on discovery failure.
fn private_signal_addr(value: &str) -> Option<SocketAddr> {
    value
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
}

fn connect_private_signal(server: &str) -> Result<TcpStream, String> {
    let addr = private_signal_addr(server).ok_or("Public plaintext signaling is disabled")?;
    TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|err| format!("Signal connect: {err}"))
}

// Read only the bounded response frame, never consume subsequent Noise bytes.
fn read_signal_response(
    mut stream: &TcpStream,
    timeout: Duration,
) -> Result<SignalResponse, String> {
    let deadline = Instant::now() + timeout;
    let mut frame = Vec::with_capacity(2048);
    let mut byte = [0_u8; 1];
    for _ in 0..2048 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("Signal deadline exceeded".to_owned());
        }
        stream
            .set_read_timeout(Some(remaining))
            .and_then(|()| stream.read_exact(&mut byte))
            .map_err(|err| format!("Signal read: {err}"))?;
        if byte[0] == b'\n' {
            return serde_json::from_slice(&frame).map_err(|err| format!("Signal decode: {err}"));
        }
        frame.push(byte[0]);
    }
    Err("Signal response too large".to_owned())
}

impl SignalClient {
    /// Returns an explicitly configured private loopback QA address, if any.
    /// Managed WSS requires a separate authenticated transport implementation.
    #[must_use]
    pub fn server_addr() -> Option<String> {
        let explicit = std::env::var("OMNIDESK_SIGNAL_SERVER").ok()?;
        private_signal_addr(&explicit).map(|addr| addr.to_string())
    }

    /// Sends one private legacy signaling request.
    ///
    /// # Errors
    /// Returns an error if the address is not loopback or the response is invalid.
    pub fn exchange(server: &str, request: &SignalRequest) -> Result<SignalResponse, String> {
        let mut stream = connect_private_signal(server)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|err| format!("Signal timeout: {err}"))?;
        let line = serde_json::to_string(request).map_err(|err| format!("Signal encode: {err}"))?;
        stream
            .write_all(line.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .map_err(|err| format!("Signal write: {err}"))?;
        read_signal_response(&stream, Duration::from_secs(5))
    }

    /// Connects a private blind-relayed TCP stream paired via `session_token`.
    ///
    /// # Errors
    /// Returns an error if the address is not loopback or pairing fails.
    pub fn connect_relay(server: &str, session_token: &str) -> Result<TcpStream, String> {
        let mut stream = connect_private_signal(server)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|err| format!("Relay timeout: {err}"))?;
        let line = serde_json::to_string(&SignalRequest::RelayBind {
            session_token: session_token.to_owned(),
        })
        .map_err(|err| format!("Relay encode: {err}"))?;
        stream
            .write_all(line.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .map_err(|err| format!("Relay write: {err}"))?;
        match read_signal_response(&stream, Duration::from_secs(15))? {
            SignalResponse::RelayPaired => Ok(stream),
            _ => Err("Relay pairing rejected".to_owned()),
        }
    }
}

#[cfg(windows)]
fn frame_fingerprint(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in data.iter().step_by(64) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Streams captured Windows desktop frames over an encrypted Noise channel
/// while applying incoming remote mouse/keyboard events when `allow_input` is true.
#[cfg(windows)]
pub fn run_host_stream_loop<T: Transport>(
    channel: &mut UnauthenticatedNoiseChannel<T>,
    allow_input: bool,
    stop: &Arc<AtomicBool>,
) {
    let mut capture = WindowsDesktopCapture;
    let mut frame_id: u32 = 1;
    let mut last_hash: Option<u64> = None;
    while !stop.load(Ordering::Acquire) {
        while channel.has_pending_data() {
            match channel.receive() {
                Ok(Some(bytes)) => {
                    if let Some(msg) = WireMessage::decode(&bytes) {
                        if matches!(msg, WireMessage::Disconnect) {
                            stop.store(true, Ordering::Release);
                            return;
                        }
                        if allow_input {
                            let _ = apply_remote_input(&msg);
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    stop.store(true, Ordering::Release);
                    return;
                }
            }
        }
        if let Ok(frame) = capture.capture() {
            let hash = frame_fingerprint(frame.data());
            if last_hash != Some(hash)
                && let Some(png) = encode_bgra_to_png(&frame)
            {
                last_hash = Some(hash);
                for chunk in chunk_png_frame(frame_id, frame.width(), frame.height(), &png) {
                    if channel.send(&chunk.encode()).is_err() {
                        stop.store(true, Ordering::Release);
                        return;
                    }
                }
                frame_id = frame_id.wrapping_add(1);
            }
        }
        std::thread::sleep(Duration::from_millis(33));
    }
}

/// Receives encrypted screen frames into `frame_tx` and forwards local input events
/// from `input_rx` back to the host over the Noise channel.
pub fn run_client_stream_loop<T: Transport>(
    channel: &mut UnauthenticatedNoiseChannel<T>,
    frame_tx: &SyncSender<(usize, usize, Vec<u32>)>,
    input_rx: &Receiver<WireMessage>,
    stop: &Arc<AtomicBool>,
) {
    let mut reassembler = FrameReassembler::new();
    while !stop.load(Ordering::Acquire) {
        while let Ok(input_msg) = input_rx.try_recv() {
            if channel.send(&input_msg.encode()).is_err() {
                stop.store(true, Ordering::Release);
                return;
            }
        }
        if channel.has_pending_data() {
            match channel.receive() {
                Ok(Some(bytes)) => {
                    if let Some(msg) = WireMessage::decode(&bytes) {
                        if matches!(msg, WireMessage::Disconnect) {
                            stop.store(true, Ordering::Release);
                            break;
                        }
                        if let Some(png) = reassembler.push(msg)
                            && let Some(decoded) = decode_png_to_argb(&png)
                        {
                            let _ = frame_tx.try_send(decoded);
                        }
                    }
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => {
                    stop.store(true, Ordering::Release);
                    break;
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_messages_round_trip() {
        let samples = vec![
            WireMessage::ScreenChunk {
                frame_id: 7,
                total_len: 4,
                offset: 0,
                width: 1920,
                height: 1080,
                payload: vec![1, 2, 3, 4],
            },
            WireMessage::PointerMove { x: 420, y: 310 },
            WireMessage::PointerButton {
                button: 1,
                pressed: true,
            },
            WireMessage::KeyEvent {
                key_code: 0x41,
                pressed: false,
            },
            WireMessage::Disconnect,
        ];
        for msg in samples {
            let encoded = msg.encode();
            let decoded = WireMessage::decode(&encoded).expect("decode");
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn bgra_png_round_trip_and_reassembly() {
        let frame =
            Frame::new_bgra(2, 1, 8, vec![30, 20, 10, 255, 60, 50, 40, 255]).expect("frame");
        let png = encode_bgra_to_png(&frame).expect("png");
        let chunks = chunk_png_frame(1, 2, 1, &png);
        assert_ne!(chunks.len(), 0);
        let mut reassembler = FrameReassembler::new();
        let mut out = None;
        for chunk in chunks {
            out = reassembler.push(chunk);
        }
        let complete = out.expect("reassembled png");
        let (w, h, pixels) = decode_png_to_argb(&complete).expect("argb");
        assert_eq!((w, h), (2, 1));
        assert_eq!(pixels, vec![0x000a_141e, 0x0028_323c]);
    }

    #[test]
    fn legacy_signal_rejects_public_and_wss_without_network_io() {
        for value in [
            "",
            "kmjtechno.com:21116",
            "wss://relay.kmjtechno.com/relay",
            "192.0.2.1:21116",
            "127.0.0.1:0",
        ] {
            assert!(private_signal_addr(value).is_none());
            assert!(
                SignalClient::exchange(
                    value,
                    &SignalRequest::Lookup {
                        device_id: "test".to_owned(),
                    },
                )
                .is_err()
            );
        }
        assert!(private_signal_addr("127.0.0.1:21116").is_some());
        assert!(private_signal_addr("[::1]:21116").is_some());
    }

    #[test]
    fn main_platform_settings_and_keys_deserialize() {
        let settings: MainPlatformRelaySettings = serde_json::from_str(
            r#"{"version":1,"relay_enabled":true,"relay_url":"wss://relay.kmjtechno.com/relay","relay_lite_mode":false}"#,
        )
        .expect("settings");
        assert!(settings.relay_enabled);
        assert_eq!(
            settings.relay_url.as_deref(),
            Some("wss://relay.kmjtechno.com/relay")
        );

        let keys: MainPlatformKeysResponse = serde_json::from_str(
            r#"{"protocol_version":"KSLP-v1","contract_version":"kmj.omnidesk.license.v1","product_id":"KMJ_OMNIDESK","algorithm":"Ed25519","keys":[]}"#,
        )
        .expect("keys");
        assert_eq!(keys.product_id, "KMJ_OMNIDESK");
        assert_eq!(keys.algorithm, "Ed25519");
    }
}
