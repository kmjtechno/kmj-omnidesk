//! Live encrypted screen streaming and remote input wire protocol.
//!
//! Uses `UnauthenticatedNoiseChannel` (already authenticated via mutual Ed25519
//! identity + attended password proof + visible host consent) to stream
//! chunked PNG screen frames from Host to Client and input events back.

use std::{
    io::{BufRead, BufReader, Cursor, Write},
    net::TcpStream,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender},
    },
    time::Duration,
};

use image::{ImageEncoder, codecs::png::PngEncoder};
use omnidesk_core::{
    media::{CaptureAdapter, Frame},
    noise_encrypted_transport::UnauthenticatedNoiseChannel,
    transport::Transport,
    windows_capture::WindowsDesktopCapture,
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

/// Encodes a captured BGRA `Frame` into a PNG byte buffer for encrypted streaming.
#[must_use]
pub fn encode_bgra_to_png(frame: &Frame) -> Option<Vec<u8>> {
    let w = usize::try_from(frame.width()).ok()?;
    let h = usize::try_from(frame.height()).ok()?;
    let stride = usize::try_from(frame.stride()).ok()?;
    let mut rgba = Vec::with_capacity(w.checked_mul(h)?.checked_mul(4)?);
    let data = frame.data();
    for row in 0..h {
        let row_start = row.checked_mul(stride)?;
        let row_end = row_start.checked_add(w.checked_mul(4)?)?;
        let slice = data.get(row_start..row_end)?;
        for px in slice.chunks_exact(4) {
            rgba.extend_from_slice(&[px[2], px[1], px[0], 255]);
        }
    }
    let mut out = Vec::new();
    let encoder = PngEncoder::new(Cursor::new(&mut out));
    encoder
        .write_image(
            &rgba,
            frame.width(),
            frame.height(),
            image::ColorType::Rgba8.into(),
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

impl SignalClient {
    /// Returns the configured signaling server (`OMNIDESK_SIGNAL_SERVER` or `kmjtechno.com:21116`).
    #[must_use]
    pub fn server_addr() -> String {
        std::env::var("OMNIDESK_SIGNAL_SERVER").unwrap_or_else(|_| "kmjtechno.com:21116".to_owned())
    }

    /// Sends one signaling request (`Register` or `Lookup`) and reads the JSON response.
    ///
    /// # Errors
    /// Returns a human-readable error if the relay server is unreachable or returns invalid JSON.
    pub fn exchange(server: &str, request: &SignalRequest) -> Result<SignalResponse, String> {
        let mut stream =
            TcpStream::connect(server).map_err(|err| format!("Signal connect: {err}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let line = serde_json::to_string(request).map_err(|err| format!("Signal encode: {err}"))?;
        stream
            .write_all(line.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .map_err(|err| format!("Signal write: {err}"))?;
        let mut reader = BufReader::new(stream);
        let mut response_line = String::new();
        reader
            .read_line(&mut response_line)
            .map_err(|err| format!("Signal read: {err}"))?;
        serde_json::from_str::<SignalResponse>(response_line.trim())
            .map_err(|err| format!("Signal decode: {err}"))
    }

    /// Connects a blind-relayed TCP stream paired via `session_token`.
    ///
    /// # Errors
    /// Returns a human-readable error if pairing fails or times out.
    pub fn connect_relay(server: &str, session_token: &str) -> Result<TcpStream, String> {
        let mut stream =
            TcpStream::connect(server).map_err(|err| format!("Relay connect: {err}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let line = serde_json::to_string(&SignalRequest::RelayBind {
            session_token: session_token.to_owned(),
        })
        .map_err(|err| format!("Relay encode: {err}"))?;
        stream
            .write_all(line.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .map_err(|err| format!("Relay write: {err}"))?;
        let cloned = stream
            .try_clone()
            .map_err(|err| format!("Relay clone: {err}"))?;
        let mut reader = BufReader::new(cloned);
        let mut response_line = String::new();
        reader
            .read_line(&mut response_line)
            .map_err(|err| format!("Relay pair read: {err}"))?;
        match serde_json::from_str::<SignalResponse>(response_line.trim()) {
            Ok(SignalResponse::RelayPaired) => Ok(stream),
            Ok(other) => Err(format!("Relay unexpected response: {other:?}")),
            Err(err) => Err(format!("Relay pair decode: {err}")),
        }
    }
}

/// Streams captured Windows desktop frames over an encrypted Noise channel
/// while applying incoming remote mouse/keyboard events when `allow_input` is true.
pub fn run_host_stream_loop<T: Transport>(
    channel: &mut UnauthenticatedNoiseChannel<T>,
    allow_input: bool,
    stop: &Arc<AtomicBool>,
) {
    let mut capture = WindowsDesktopCapture;
    let mut frame_id: u32 = 1;
    while !stop.load(Ordering::Acquire) {
        if let Ok(frame) = capture.capture()
            && let Some(png) = encode_bgra_to_png(&frame)
        {
            for chunk in chunk_png_frame(frame_id, frame.width(), frame.height(), &png) {
                if channel.send(&chunk.encode()).is_err() {
                    stop.store(true, Ordering::Release);
                    break;
                }
            }
            frame_id = frame_id.wrapping_add(1);
        }
        // Drain any pending input event from client without blocking capture cadence.
        if let Ok(Some(bytes)) = channel.receive()
            && let Some(msg) = WireMessage::decode(&bytes)
        {
            if matches!(msg, WireMessage::Disconnect) {
                stop.store(true, Ordering::Release);
                break;
            }
            if allow_input {
                let _ = apply_remote_input(&msg);
            }
        }
        std::thread::sleep(Duration::from_millis(80));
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
            Ok(None) => std::thread::sleep(Duration::from_millis(16)),
            Err(_) => {
                stop.store(true, Ordering::Release);
                break;
            }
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
}
