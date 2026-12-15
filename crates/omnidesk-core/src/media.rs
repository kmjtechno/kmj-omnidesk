//! Bounded capture-to-render contracts for the first measurable desktop pipeline.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_FRAME_QUEUE_BYTES: usize = 2 * MAX_FRAME_BYTES;
const MAX_FRAME_QUEUE_CAPACITY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Bgra8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    InvalidDimensions,
    InvalidStride,
    SizeMismatch,
    FrameTooLarge,
    QueueCapacityZero,
    QueueCapacityTooLarge,
    QueueFull,
    AdapterFailure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    width: u32,
    height: u32,
    stride: u32,
    format: PixelFormat,
    data: Vec<u8>,
}

impl Frame {
    /// Creates a bounded BGRA frame.
    ///
    /// # Errors
    ///
    /// Returns an error for zero dimensions, invalid stride, mismatched payload
    /// length, or a payload above the hard frame-size limit.
    pub fn new_bgra(
        width: u32,
        height: u32,
        stride: u32,
        data: Vec<u8>,
    ) -> Result<Self, FrameError> {
        if width == 0 || height == 0 {
            return Err(FrameError::InvalidDimensions);
        }

        let minimum_stride = width.checked_mul(4).ok_or(FrameError::FrameTooLarge)?;
        if stride < minimum_stride {
            return Err(FrameError::InvalidStride);
        }

        let expected = usize::try_from(stride)
            .ok()
            .and_then(|row| {
                usize::try_from(height)
                    .ok()
                    .and_then(|rows| row.checked_mul(rows))
            })
            .ok_or(FrameError::FrameTooLarge)?;
        if expected > MAX_FRAME_BYTES {
            return Err(FrameError::FrameTooLarge);
        }
        if data.len() != expected {
            return Err(FrameError::SizeMismatch);
        }

        Ok(Self {
            width,
            height,
            stride,
            format: PixelFormat::Bgra8,
            data,
        })
    }

    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    #[must_use]
    pub const fn stride(&self) -> u32 {
        self.stride
    }

    #[must_use]
    pub const fn format(&self) -> PixelFormat {
        self.format
    }

    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRegion {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFrame {
    pub payload: Vec<u8>,
    pub regions: Vec<DirtyRegion>,
}

pub trait CaptureAdapter {
    /// Captures the next desktop frame.
    ///
    /// # Errors
    ///
    /// Returns an adapter failure when capture cannot produce a valid frame.
    fn capture(&mut self) -> Result<Frame, FrameError>;
}

pub trait EncoderAdapter {
    /// Encodes a frame and its changed regions.
    ///
    /// # Errors
    ///
    /// Returns an adapter failure when encoding fails.
    fn encode(
        &mut self,
        frame: &Frame,
        regions: &[DirtyRegion],
    ) -> Result<EncodedFrame, FrameError>;
}

pub trait DecoderAdapter {
    /// Decodes one encoded frame.
    ///
    /// # Errors
    ///
    /// Returns an adapter failure when decoding fails or output is invalid.
    fn decode(&mut self, frame: &EncodedFrame) -> Result<Frame, FrameError>;
}

pub trait RenderAdapter {
    /// Renders one decoded frame.
    ///
    /// # Errors
    ///
    /// Returns an adapter failure when rendering fails.
    fn render(&mut self, frame: &Frame) -> Result<(), FrameError>;
}

#[derive(Debug)]
pub struct BoundedFrameQueue {
    capacity: usize,
    queued_bytes: usize,
    frames: VecDeque<Frame>,
}

impl BoundedFrameQueue {
    /// Creates a frame queue with a fixed non-zero capacity.
    ///
    /// # Errors
    ///
    /// Returns an error for zero or unreasonably large queue capacity.
    pub fn new(capacity: usize) -> Result<Self, FrameError> {
        if capacity == 0 {
            return Err(FrameError::QueueCapacityZero);
        }
        if capacity > MAX_FRAME_QUEUE_CAPACITY {
            return Err(FrameError::QueueCapacityTooLarge);
        }
        Ok(Self {
            capacity,
            queued_bytes: 0,
            frames: VecDeque::with_capacity(capacity),
        })
    }

    /// Adds a frame without allowing unbounded growth.
    ///
    /// # Errors
    ///
    /// Returns `FrameError::QueueFull` when the fixed capacity is exhausted.
    pub fn push(&mut self, frame: Frame) -> Result<(), FrameError> {
        let frame_bytes = frame.data().len();
        if self.frames.len() >= self.capacity
            || self
                .queued_bytes
                .checked_add(frame_bytes)
                .is_none_or(|sum| sum > MAX_FRAME_QUEUE_BYTES)
        {
            return Err(FrameError::QueueFull);
        }
        self.frames.push_back(frame);
        self.queued_bytes += frame_bytes;
        Ok(())
    }

    pub fn pop(&mut self) -> Option<Frame> {
        let frame = self.frames.pop_front()?;
        self.queued_bytes -= frame.data().len();
        Some(frame)
    }

    #[must_use]
    pub const fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Drop every queued frame when a session disconnects or changes peer.
    pub fn clear(&mut self) {
        self.frames.clear();
        self.queued_bytes = 0;
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PreviousFrame {
    width: u32,
    height: u32,
    stride: u32,
    pixels: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct StaticFrameSuppressor {
    previous: Option<PreviousFrame>,
}

impl StaticFrameSuppressor {
    /// After reconnect or monitor switch, the first frame is always required.
    pub fn reset(&mut self) {
        self.previous = None;
    }

    pub fn should_send(&mut self, frame: &Frame) -> bool {
        if self.previous.as_ref().is_some_and(|previous| {
            previous.width == frame.width()
                && previous.height == frame.height()
                && previous.stride == frame.stride()
                && previous.pixels.as_slice() == frame.data()
        }) {
            return false;
        }
        self.previous = Some(PreviousFrame {
            width: frame.width(),
            height: frame.height(),
            stride: frame.stride(),
            pixels: frame.data().to_vec(),
        });
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipelineMeasurement {
    pub elapsed: Duration,
    pub input_bytes: usize,
    pub output_bytes: usize,
}

/// Measures one deterministic pipeline operation.
///
/// # Errors
///
/// Returns the adapter error produced by the measured operation.
pub fn measure_pipeline<F>(
    input_bytes: usize,
    operation: F,
) -> Result<PipelineMeasurement, FrameError>
where
    F: FnOnce() -> Result<usize, FrameError>,
{
    let started = Instant::now();
    let output_bytes = operation()?;
    Ok(PipelineMeasurement {
        elapsed: started.elapsed(),
        input_bytes,
        output_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(byte: u8) -> Frame {
        Frame::new_bgra(2, 2, 8, vec![byte; 16]).expect("valid frame")
    }

    #[test]
    fn frame_validation_is_bounded_and_deterministic() {
        assert_eq!(
            Frame::new_bgra(0, 2, 8, vec![0; 16]),
            Err(FrameError::InvalidDimensions)
        );
        assert_eq!(
            Frame::new_bgra(2, 2, 4, vec![0; 8]),
            Err(FrameError::InvalidStride)
        );
        assert_eq!(
            Frame::new_bgra(2, 2, 8, vec![0; 15]),
            Err(FrameError::SizeMismatch)
        );
    }

    #[test]
    fn session_restart_clears_pending_frames_and_static_suppression() {
        let mut queue = BoundedFrameQueue::new(2).expect("queue");
        let first = frame(1);
        queue
            .push(first.clone())
            .expect("enqueue before disconnect");
        assert_eq!(queue.len(), 1);
        queue.clear();
        assert_eq!(queue.queued_bytes(), 0);
        assert!(queue.is_empty());
        queue.push(first.clone()).expect("fresh session queue");

        let mut suppressor = StaticFrameSuppressor::default();
        assert!(suppressor.should_send(&first));
        assert!(!suppressor.should_send(&first));
        suppressor.reset();
        assert!(suppressor.should_send(&first));
    }

    #[test]
    fn frame_queue_refuses_unbounded_capacity_without_allocating() {
        assert!(matches!(
            BoundedFrameQueue::new(usize::MAX),
            Err(FrameError::QueueCapacityTooLarge)
        ));
    }

    #[test]
    fn frame_queue_tracks_bytes_and_reuses_memory_budget() {
        let mut queue = BoundedFrameQueue::new(2).expect("bounded queue");
        let first = frame(1);
        let frame_bytes = first.data().len();
        queue.push(first).expect("first frame");
        assert_eq!(queue.queued_bytes(), frame_bytes);
        assert_eq!(queue.pop().expect("pop frame").data().len(), frame_bytes);
        assert_eq!(queue.queued_bytes(), 0);
        queue.queued_bytes = MAX_FRAME_QUEUE_BYTES;
        assert_eq!(queue.push(frame(2)), Err(FrameError::QueueFull));
        queue.queued_bytes = usize::MAX;
        assert_eq!(queue.push(frame(3)), Err(FrameError::QueueFull));
    }

    #[test]
    fn static_frame_suppression_includes_dimensions_and_stride() {
        let pixels = vec![42_u8; 16];
        let wide = Frame::new_bgra(2, 2, 8, pixels.clone()).expect("wide");
        let tall = Frame::new_bgra(1, 4, 4, pixels).expect("tall");
        let mut suppressor = StaticFrameSuppressor::default();
        assert!(suppressor.should_send(&wide));
        assert!(!suppressor.should_send(&wide));
        assert!(suppressor.should_send(&tall));
        assert!(!suppressor.should_send(&tall));
    }

    #[test]
    fn frame_queue_cannot_grow_past_capacity() {
        let mut queue = BoundedFrameQueue::new(1).expect("queue");
        queue.push(frame(1)).expect("first frame");
        assert_eq!(queue.push(frame(2)), Err(FrameError::QueueFull));
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn identical_static_frame_is_suppressed() {
        let mut suppressor = StaticFrameSuppressor::default();
        let first = frame(7);
        let same = frame(7);
        let changed = frame(8);

        assert!(suppressor.should_send(&first));
        assert!(!suppressor.should_send(&same));
        assert!(suppressor.should_send(&changed));
    }

    #[test]
    fn benchmark_harness_records_bytes_and_elapsed_time() {
        let measurement = measure_pipeline(16, || Ok(8)).expect("measurement");
        assert_eq!(measurement.input_bytes, 16);
        assert_eq!(measurement.output_bytes, 8);
    }
}
