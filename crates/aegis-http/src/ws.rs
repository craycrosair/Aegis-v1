// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! WebSocket frames as bytes (RFC 6455), read on the side of a relay that
//! forwards every byte untouched. The reader never changes what is sent: it
//! only reassembles messages for history, unmasking client frames and, where
//! the connection negotiated `permessage-deflate` (RFC 7692), inflating
//! compressed messages.
//!
//! Everything is bounded: a message keeps at most `keep` bytes, a compressed
//! message is held to `max_compressed` before inflating, and inflating stops
//! at `keep`. A stream that stops making sense as WebSocket (a reserved
//! opcode, a control frame that is too long) ends recording for that
//! direction; forwarding is not affected.

use flate2::{Decompress, FlushDecompress, Status};

/// The longest a control frame may be (RFC 6455 section 5.5).
const MAX_CONTROL: u64 = 125;

/// Which way a message went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsSide {
    /// Browser to server: frames are masked.
    Client,
    /// Server to browser.
    Server,
}

/// A message's kind, from the opcode of its first frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsKind {
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

/// One whole message, as history keeps it.
#[derive(Clone, PartialEq, Eq)]
pub struct WsMessage {
    pub kind: WsKind,
    /// The payload, unmasked and inflated, at most `keep` bytes.
    pub data: Vec<u8>,
    /// The payload's full size after inflating, or on the wire when it could
    /// not be inflated.
    pub size: u64,
    /// `data` holds less than the whole payload.
    pub truncated: bool,
    /// The message was sent compressed (`permessage-deflate`).
    pub compressed: bool,
    /// A compressed message whose payload could not be inflated; `data` then
    /// holds the compressed bytes.
    pub inflate_failed: bool,
}

impl std::fmt::Debug for WsMessage {
    // Payloads can carry session tokens; keep them out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsMessage")
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("kept", &self.data.len())
            .field("truncated", &self.truncated)
            .field("compressed", &self.compressed)
            .finish_non_exhaustive()
    }
}

/// What `permessage-deflate` the server accepted, from its
/// `Sec-WebSocket-Extensions` answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Deflate {
    pub enabled: bool,
    /// The client resets its compressor after each message.
    pub client_no_context_takeover: bool,
    /// The server resets its compressor after each message.
    pub server_no_context_takeover: bool,
}

impl Deflate {
    /// Reads the server's `Sec-WebSocket-Extensions` value. Only the first
    /// `permessage-deflate` offer counts, as only one can be in use.
    #[must_use]
    pub fn from_extensions(value: &[u8]) -> Self {
        let text = String::from_utf8_lossy(value);
        for ext in text.split(',') {
            let mut params = ext.split(';').map(str::trim);
            if !params
                .next()
                .is_some_and(|n| n.eq_ignore_ascii_case("permessage-deflate"))
            {
                continue;
            }
            let mut d = Self {
                enabled: true,
                ..Self::default()
            };
            for p in params {
                let name = p.split('=').next().unwrap_or("").trim();
                if name.eq_ignore_ascii_case("client_no_context_takeover") {
                    d.client_no_context_takeover = true;
                } else if name.eq_ignore_ascii_case("server_no_context_takeover") {
                    d.server_no_context_takeover = true;
                }
            }
            return d;
        }
        Self::default()
    }
}

#[derive(Debug)]
enum Stage {
    /// Collecting the 2..14 header bytes of a frame.
    Header,
    /// Reading `left` payload bytes of the current frame.
    Payload { left: u64 },
    /// The stream stopped being WebSocket; nothing more is read.
    Stopped,
}

#[derive(Debug)]
struct Frame {
    fin: bool,
    opcode: u8,
    masked: bool,
    key: [u8; 4],
    /// Payload bytes of this frame seen so far, for unmasking.
    offset: u64,
    /// Kept payload of a control frame.
    control: Vec<u8>,
}

#[derive(Debug, Default)]
struct Partial {
    kind: Option<WsKind>,
    compressed: bool,
    data: Vec<u8>,
    size: u64,
    /// More payload arrived than could be held.
    overflow: bool,
}

/// Reads one direction of a WebSocket connection, a chunk at a time.
pub struct WsReader {
    side: WsSide,
    keep: usize,
    max_compressed: usize,
    stage: Stage,
    header: Vec<u8>,
    frame: Option<Frame>,
    message: Partial,
    deflate: bool,
    reset_each: bool,
    inflater: Option<Decompress>,
    /// A compressed message was lost with context takeover in use, so later
    /// ones cannot be inflated either.
    inflate_broken: bool,
}

impl std::fmt::Debug for WsReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsReader")
            .field("side", &self.side)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl WsReader {
    /// A reader for one direction. `keep` bounds what each message keeps;
    /// `max_compressed` bounds a compressed message before it is inflated.
    #[must_use]
    pub fn new(side: WsSide, deflate: Deflate, keep: usize, max_compressed: usize) -> Self {
        let reset_each = match side {
            WsSide::Client => deflate.client_no_context_takeover,
            WsSide::Server => deflate.server_no_context_takeover,
        };
        Self {
            side,
            keep,
            max_compressed,
            stage: Stage::Header,
            header: Vec::with_capacity(14),
            frame: None,
            message: Partial::default(),
            deflate: deflate.enabled,
            reset_each,
            inflater: deflate.enabled.then(|| Decompress::new(false)),
            inflate_broken: false,
        }
    }

    /// Which direction this reader reads.
    #[must_use]
    pub fn side(&self) -> WsSide {
        self.side
    }

    /// Whether the stream stopped parsing as WebSocket.
    #[must_use]
    pub fn stopped(&self) -> bool {
        matches!(self.stage, Stage::Stopped)
    }

    /// Reads a chunk of the stream and returns every message it completed.
    pub fn feed(&mut self, mut bytes: &[u8]) -> Vec<WsMessage> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            match self.stage {
                Stage::Stopped => break,
                Stage::Header => {
                    let need = self.header_len().saturating_sub(self.header.len());
                    let take = need.min(bytes.len());
                    self.header.extend_from_slice(&bytes[..take]);
                    bytes = &bytes[take..];
                    if self.header.len() == self.header_len() {
                        self.start_frame(&mut out);
                    }
                }
                Stage::Payload { left } => {
                    let take = usize::try_from(left).unwrap_or(usize::MAX).min(bytes.len());
                    self.payload(&bytes[..take]);
                    bytes = &bytes[take..];
                    let left = left - take as u64;
                    if left == 0 {
                        self.end_frame(&mut out);
                    } else {
                        self.stage = Stage::Payload { left };
                    }
                }
            }
        }
        out
    }

    /// The header length the bytes so far call for.
    fn header_len(&self) -> usize {
        if self.header.len() < 2 {
            return 2;
        }
        let masked = self.header[1] & 0x80 != 0;
        let ext = match self.header[1] & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        2 + ext + if masked { 4 } else { 0 }
    }

    fn start_frame(&mut self, out: &mut Vec<WsMessage>) {
        let h = std::mem::take(&mut self.header);
        let fin = h[0] & 0x80 != 0;
        let rsv1 = h[0] & 0x40 != 0;
        let opcode = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let (len, at) = match h[1] & 0x7f {
            126 => (u64::from(u16::from_be_bytes([h[2], h[3]])), 4),
            127 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(&h[2..10]);
                (u64::from_be_bytes(b), 10)
            }
            n => (u64::from(n), 2),
        };
        let mut key = [0u8; 4];
        if masked {
            key.copy_from_slice(&h[at..at + 4]);
        }
        let control = opcode >= 0x8;
        let valid = match opcode {
            0x0 => self.message.kind.is_some(),
            0x1 | 0x2 => self.message.kind.is_none(),
            0x8..=0xa => fin && len <= MAX_CONTROL,
            _ => false,
        };
        // Only the first frame of a data message may set RSV1, and only where
        // compression was negotiated.
        let rsv_ok = !rsv1 || (self.deflate && matches!(opcode, 0x1 | 0x2));
        if !valid || !rsv_ok || len >= 1 << 63 {
            self.stage = Stage::Stopped;
            return;
        }
        if !control && opcode != 0 {
            self.message = Partial {
                kind: Some(if opcode == 1 {
                    WsKind::Text
                } else {
                    WsKind::Binary
                }),
                compressed: rsv1,
                ..Partial::default()
            };
        }
        self.frame = Some(Frame {
            fin,
            opcode,
            masked,
            key,
            offset: 0,
            control: Vec::new(),
        });
        if len == 0 {
            self.end_frame(out);
        } else {
            self.stage = Stage::Payload { left: len };
        }
    }

    fn payload(&mut self, bytes: &[u8]) {
        let Some(frame) = self.frame.as_mut() else {
            return;
        };
        let mut chunk = bytes.to_vec();
        if frame.masked {
            for (i, b) in chunk.iter_mut().enumerate() {
                *b ^= frame.key[((frame.offset + i as u64) % 4) as usize];
            }
        }
        frame.offset += bytes.len() as u64;
        if frame.opcode >= 0x8 {
            frame.control.extend_from_slice(&chunk);
            return;
        }
        let m = &mut self.message;
        m.size += chunk.len() as u64;
        let cap = if m.compressed {
            self.max_compressed
        } else {
            self.keep
        };
        let room = cap.saturating_sub(m.data.len());
        if chunk.len() > room {
            m.overflow = true;
        }
        m.data.extend_from_slice(&chunk[..room.min(chunk.len())]);
    }

    fn end_frame(&mut self, out: &mut Vec<WsMessage>) {
        self.stage = Stage::Header;
        let Some(frame) = self.frame.take() else {
            return;
        };
        if frame.opcode >= 0x8 {
            let kind = match frame.opcode {
                0x8 => WsKind::Close,
                0x9 => WsKind::Ping,
                _ => WsKind::Pong,
            };
            let size = frame.control.len() as u64;
            out.push(WsMessage {
                kind,
                data: frame.control,
                size,
                truncated: false,
                compressed: false,
                inflate_failed: false,
            });
            return;
        }
        if !frame.fin {
            return;
        }
        let m = std::mem::take(&mut self.message);
        let Some(kind) = m.kind else { return };
        out.push(self.finish(kind, m));
    }

    fn finish(&mut self, kind: WsKind, m: Partial) -> WsMessage {
        if !m.compressed {
            return WsMessage {
                kind,
                truncated: m.overflow,
                size: m.size,
                data: m.data,
                compressed: false,
                inflate_failed: false,
            };
        }
        let failed = |m: Partial, keep: usize| {
            let mut data = m.data;
            let truncated = m.overflow || data.len() > keep;
            data.truncate(keep);
            WsMessage {
                kind,
                data,
                size: m.size,
                truncated,
                compressed: true,
                inflate_failed: true,
            }
        };
        if m.overflow || self.inflate_broken {
            // Without the whole compressed payload the inflater's window is
            // lost; with context takeover, so is every later message.
            if !self.reset_each {
                self.inflate_broken = true;
            }
            return failed(m, self.keep);
        }
        let Some(inflater) = self.inflater.as_mut() else {
            return failed(m, self.keep);
        };
        if self.reset_each {
            inflater.reset(false);
        }
        match inflate(inflater, &m.data, self.keep) {
            Ok((data, size, truncated)) => WsMessage {
                kind,
                data,
                size,
                truncated,
                compressed: true,
                inflate_failed: false,
            },
            Err(()) => {
                if !self.reset_each {
                    self.inflate_broken = true;
                }
                failed(m, self.keep)
            }
        }
    }
}

/// Inflates one `permessage-deflate` message: its payload with the empty
/// final block it lost on the wire (RFC 7692 section 7.2.2). Keeps at most
/// `keep` bytes but runs to the end, so the shared window stays right for the
/// next message. Returns the kept bytes, the full size and whether bytes were
/// left out.
fn inflate(z: &mut Decompress, payload: &[u8], keep: usize) -> Result<(Vec<u8>, u64, bool), ()> {
    /// Inflating more than this from one message is treated as a bomb.
    const MAX_INFLATED: u64 = 256 * 1024 * 1024;
    let mut input = payload.to_vec();
    input.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
    let mut kept = Vec::with_capacity(keep.min(64 * 1024));
    let mut size = 0u64;
    let mut buf = vec![0u8; 32 * 1024];
    let mut at = 0usize;
    loop {
        let before_in = z.total_in();
        let before_out = z.total_out();
        let status = z
            .decompress(&input[at..], &mut buf, FlushDecompress::Sync)
            .map_err(|_| ())?;
        let used = usize::try_from(z.total_in() - before_in).map_err(|_| ())?;
        let made = usize::try_from(z.total_out() - before_out).map_err(|_| ())?;
        at += used;
        size += made as u64;
        if size > MAX_INFLATED {
            return Err(());
        }
        let room = keep.saturating_sub(kept.len());
        kept.extend_from_slice(&buf[..made.min(room)]);
        if status == Status::StreamEnd || (at >= input.len() && made < buf.len()) {
            break;
        }
        if used == 0 && made == 0 {
            // Nothing more comes out: done if the input is used up, stuck if not.
            if at >= input.len() {
                break;
            }
            return Err(());
        }
    }
    let truncated = size > kept.len() as u64;
    Ok((kept, size, truncated))
}

/// One frame exactly as it arrived, for a relay that holds whole frames.
#[derive(Clone, PartialEq, Eq)]
pub struct RawFrame {
    /// The frame's bytes, header and (still masked) payload.
    pub bytes: Vec<u8>,
    pub fin: bool,
    /// RSV1: the message is compressed (`permessage-deflate`).
    pub rsv1: bool,
    pub opcode: u8,
    header_len: usize,
    mask: Option<[u8; 4]>,
}

impl std::fmt::Debug for RawFrame {
    // Payloads can carry session tokens; keep them out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawFrame")
            .field("opcode", &self.opcode)
            .field("fin", &self.fin)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl RawFrame {
    /// The payload, unmasked.
    #[must_use]
    pub fn payload(&self) -> Vec<u8> {
        let body = &self.bytes[self.header_len..];
        match self.mask {
            Some(key) => body
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % 4])
                .collect(),
            None => body.to_vec(),
        }
    }

    /// Whether the sender masked it, as a client must.
    #[must_use]
    pub fn masked(&self) -> bool {
        self.mask.is_some()
    }

    /// A whole text or binary message in this one frame, uncompressed: the
    /// kind of frame a relay can hold and replace.
    #[must_use]
    pub fn whole_message(&self) -> Option<WsKind> {
        if !self.fin || self.rsv1 {
            return None;
        }
        match self.opcode {
            0x1 => Some(WsKind::Text),
            0x2 => Some(WsKind::Binary),
            _ => None,
        }
    }
}

/// Cuts a byte stream into whole frames without changing a byte. A frame
/// longer than `max_payload`, or bytes that are not a valid frame for this
/// side (a reserved opcode or bit, a missing or unexpected mask, a long or
/// fragmented control frame), end splitting: what is left is handed back to
/// be passed on as bytes, so nothing ever waits on a frame that will not
/// come.
#[derive(Debug)]
pub struct FrameSplitter {
    pending: Vec<u8>,
    max_payload: u64,
    side: WsSide,
}

/// What [`FrameSplitter::feed`] found.
#[derive(Debug, Default)]
pub struct Split {
    pub frames: Vec<RawFrame>,
    /// Set once a frame was too long to hold: these bytes, and everything
    /// after them, are to be passed on unsplit.
    pub rest: Option<Vec<u8>>,
}

impl FrameSplitter {
    /// Frames from `side`: a client's are masked, a server's are not.
    #[must_use]
    pub fn new(side: WsSide, max_payload: usize) -> Self {
        Self {
            pending: Vec::new(),
            max_payload: max_payload as u64,
            side,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Split {
        self.pending.extend_from_slice(bytes);
        let mut split = Split::default();
        loop {
            let h = &self.pending;
            if h.is_empty() {
                break;
            }
            let opcode = h[0] & 0x0f;
            let control = opcode >= 0x8;
            let valid_first = h[0] & 0x30 == 0
                && matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xa)
                && !(control && h[0] & 0xc0 != 0x80);
            if !valid_first {
                split.rest = Some(std::mem::take(&mut self.pending));
                break;
            }
            if h.len() < 2 {
                break;
            }
            let masked = h[1] & 0x80 != 0;
            if masked != matches!(self.side, WsSide::Client) || (control && h[1] & 0x7f > 125) {
                split.rest = Some(std::mem::take(&mut self.pending));
                break;
            }
            let (len, at) = match h[1] & 0x7f {
                126 if h.len() >= 4 => (u64::from(u16::from_be_bytes([h[2], h[3]])), 4),
                127 if h.len() >= 10 => {
                    let mut n = [0u8; 8];
                    n.copy_from_slice(&h[2..10]);
                    (u64::from_be_bytes(n), 10)
                }
                126 | 127 => break,
                n => (u64::from(n), 2),
            };
            if len > self.max_payload {
                split.rest = Some(std::mem::take(&mut self.pending));
                break;
            }
            let header_len = at + if masked { 4 } else { 0 };
            // `len` is at most `max_payload`, a usize.
            let total = header_len + usize::try_from(len).unwrap_or(usize::MAX);
            if h.len() < total {
                break;
            }
            let mask = masked.then(|| [h[at], h[at + 1], h[at + 2], h[at + 3]]);
            let bytes: Vec<u8> = self.pending.drain(..total).collect();
            split.frames.push(RawFrame {
                fin: bytes[0] & 0x80 != 0,
                rsv1: bytes[0] & 0x40 != 0,
                opcode: bytes[0] & 0x0f,
                header_len,
                mask,
                bytes,
            });
        }
        split
    }
}

/// One whole, unfragmented frame carrying `payload` uncompressed: FIN set,
/// no reserved bits. A client's frame must be masked (RFC 6455 section
/// 5.3), a server's must not; `mask` decides which.
pub fn encode_frame(kind: WsKind, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let opcode = match kind {
        WsKind::Text => 0x1,
        WsKind::Binary => 0x2,
        WsKind::Close => 0x8,
        WsKind::Ping => 0x9,
        WsKind::Pong => 0xa,
    };
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    let m = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => out.push(m | n as u8),
        n if n <= 0xffff => {
            out.push(m | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(m | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    fn frame(fin: bool, opcode: u8, rsv1: bool, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![(u8::from(fin) << 7) | (u8::from(rsv1) << 6) | opcode];
        let m = if mask.is_some() { 0x80 } else { 0 };
        match payload.len() {
            n if n < 126 => out.push(m | n as u8),
            n if n <= 0xffff => {
                out.push(m | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(m | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        match mask {
            Some(key) => {
                out.extend_from_slice(&key);
                out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
            }
            None => out.extend_from_slice(payload),
        }
        out
    }

    fn reader(side: WsSide) -> WsReader {
        WsReader::new(side, Deflate::default(), 1024, 4096)
    }

    #[test]
    fn masked_text_split_across_reads_is_reassembled() {
        let bytes = frame(true, 1, false, Some([1, 2, 3, 4]), b"hello world");
        let mut r = reader(WsSide::Client);
        let mut got = Vec::new();
        for b in &bytes {
            got.extend(r.feed(std::slice::from_ref(b)));
        }
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, WsKind::Text);
        assert_eq!(got[0].data, b"hello world");
        assert_eq!(got[0].size, 11);
    }

    #[test]
    fn fragments_and_interleaved_control_frames() {
        let mut bytes = frame(false, 2, false, None, b"ab");
        bytes.extend(frame(true, 9, false, None, b"p"));
        bytes.extend(frame(false, 0, false, None, b"cd"));
        bytes.extend(frame(true, 0, false, None, b"ef"));
        bytes.extend(frame(true, 8, false, None, &[0x03, 0xe8]));
        let got = reader(WsSide::Server).feed(&bytes);
        let kinds: Vec<_> = got.iter().map(|m| m.kind).collect();
        assert_eq!(kinds, [WsKind::Ping, WsKind::Binary, WsKind::Close]);
        assert_eq!(got[1].data, b"abcdef");
        assert_eq!(got[2].data, [0x03, 0xe8]);
    }

    #[test]
    fn long_payloads_are_kept_up_to_the_limit_and_counted() {
        let payload = vec![b'x'; 70_000];
        let got = reader(WsSide::Server).feed(&frame(true, 1, false, None, &payload));
        assert_eq!(got[0].size, 70_000);
        assert_eq!(got[0].data.len(), 1024);
        assert!(got[0].truncated);
    }

    #[test]
    fn nonsense_stops_reading_without_panicking() {
        let mut r = reader(WsSide::Server);
        // Reserved opcode 3.
        assert!(r.feed(&[0x83, 0x00, 0x81, 0x01, b'a']).is_empty());
        assert!(r.stopped());
        // A continuation with nothing to continue.
        let mut r = reader(WsSide::Server);
        r.feed(&frame(true, 0, false, None, b"x"));
        assert!(r.stopped());
        // RSV1 without negotiated compression.
        let mut r = reader(WsSide::Server);
        r.feed(&frame(true, 1, true, None, b"x"));
        assert!(r.stopped());
        // A control frame over 125 bytes.
        let mut r = reader(WsSide::Server);
        r.feed(&frame(true, 9, false, None, &[0; 126]));
        assert!(r.stopped());
    }

    fn deflate_message(c: &mut Compress, text: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; text.len() + 64];
        let before = c.total_out();
        c.compress(text, &mut out, FlushCompress::Sync).unwrap();
        out.truncate(usize::try_from(c.total_out() - before).unwrap());
        assert!(out.ends_with(&[0, 0, 0xff, 0xff]));
        out.truncate(out.len() - 4);
        out
    }

    #[test]
    fn permessage_deflate_with_context_takeover() {
        let deflate = Deflate::from_extensions(b"permessage-deflate; client_max_window_bits=15");
        assert!(deflate.enabled && !deflate.server_no_context_takeover);
        let mut c = Compress::new(Compression::default(), false);
        let a = deflate_message(&mut c, b"{\"op\":\"hello\",\"op2\":\"hello\"}");
        // The second message refers back into the first one's window.
        let b = deflate_message(&mut c, b"{\"op\":\"hello\"}");
        let mut r = WsReader::new(WsSide::Server, deflate, 1024, 4096);
        let mut bytes = frame(true, 1, true, None, &a);
        bytes.extend(frame(true, 1, true, None, &b));
        let got = r.feed(&bytes);
        assert_eq!(got[0].data, b"{\"op\":\"hello\",\"op2\":\"hello\"}");
        assert_eq!(got[1].data, b"{\"op\":\"hello\"}");
        assert!(got.iter().all(|m| m.compressed && !m.inflate_failed));
    }

    #[test]
    fn no_context_takeover_resets_between_messages() {
        let deflate =
            Deflate::from_extensions(b"x-other, permessage-deflate; server_no_context_takeover");
        assert!(deflate.server_no_context_takeover);
        let mut r = WsReader::new(WsSide::Server, deflate, 1024, 4096);
        for text in [&b"first message"[..], b"second message"] {
            let mut c = Compress::new(Compression::default(), false);
            let got = r.feed(&frame(true, 1, true, None, &deflate_message(&mut c, text)));
            assert_eq!(got[0].data, text);
        }
    }

    #[test]
    fn a_lost_compressed_message_marks_the_rest_uninflatable() {
        let deflate = Deflate::from_extensions(b"permessage-deflate");
        let mut c = Compress::new(Compression::none(), false);
        let big = deflate_message(&mut c, &vec![b'z'; 5000]);
        let small = deflate_message(&mut c, b"after");
        let mut r = WsReader::new(WsSide::Server, deflate, 1024, 4096);
        let got = r.feed(&frame(true, 1, true, None, &big));
        assert!(got[0].inflate_failed && got[0].truncated);
        let got = r.feed(&frame(true, 1, true, None, &small));
        assert!(
            got[0].inflate_failed,
            "the window is gone after a lost message"
        );
    }

    #[test]
    fn an_inflated_message_filling_the_buffer_exactly_is_kept() {
        let deflate = Deflate::from_extensions(b"permessage-deflate");
        let text = vec![b'q'; 32 * 1024];
        let mut c = Compress::new(Compression::default(), false);
        let wire = deflate_message(&mut c, &text);
        let mut r = WsReader::new(WsSide::Server, deflate, 64 * 1024, 64 * 1024);
        let got = r.feed(&frame(true, 2, true, None, &wire));
        assert!(!got[0].inflate_failed);
        assert_eq!(got[0].data, text);
    }

    proptest::proptest! {
        #[test]
        fn any_bytes_are_read_without_panicking(
            chunks in proptest::collection::vec(proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64), 0..32),
            deflate in proptest::prelude::any::<bool>(),
        ) {
            let d = Deflate { enabled: deflate, ..Deflate::default() };
            let mut r = WsReader::new(WsSide::Client, d, 256, 512);
            for c in &chunks {
                for m in r.feed(c) {
                    proptest::prop_assert!(m.data.len() <= 512);
                }
            }
        }
    }

    #[test]
    fn extensions_without_deflate_leave_it_off() {
        assert!(!Deflate::from_extensions(b"").enabled);
        assert!(!Deflate::from_extensions(b"x-webkit-deflate-frame").enabled);
    }

    #[test]
    fn encoded_frames_read_back_the_same_message() {
        for (kind, payload) in [
            (WsKind::Text, b"hello".to_vec()),
            (WsKind::Binary, vec![7u8; 300]),
            (WsKind::Binary, vec![1u8; 70_000]),
            (WsKind::Close, vec![0x03, 0xe8]),
        ] {
            let mut client = WsReader::new(WsSide::Client, Deflate::default(), 1 << 20, 1 << 20);
            let wire = encode_frame(kind, &payload, Some([1, 2, 3, 4]));
            assert_eq!(wire[1] & 0x80, 0x80, "client frames are masked");
            let got = client.feed(&wire);
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].kind, kind);
            assert_eq!(got[0].data, payload);

            let mut server = WsReader::new(WsSide::Server, Deflate::default(), 1 << 20, 1 << 20);
            let got = server.feed(&encode_frame(kind, &payload, None));
            assert_eq!(got[0].data, payload);
        }
    }

    #[test]
    fn splitting_keeps_every_byte_and_finds_frame_edges_across_chunks() {
        let a = encode_frame(WsKind::Text, b"first", Some([9, 8, 7, 6]));
        let b = encode_frame(WsKind::Ping, b"", Some([0, 0, 0, 0]));
        let c = encode_frame(WsKind::Binary, &[5u8; 300], Some([1, 1, 1, 1]));
        let wire: Vec<u8> = [a.clone(), b.clone(), c.clone()].concat();
        // Byte by byte, the hardest cut.
        let mut splitter = FrameSplitter::new(WsSide::Client, 1024);
        let mut frames = Vec::new();
        for byte in &wire {
            let split = splitter.feed(std::slice::from_ref(byte));
            assert!(split.rest.is_none());
            frames.extend(split.frames);
        }
        let bytes: Vec<Vec<u8>> = frames.iter().map(|f| f.bytes.clone()).collect();
        assert_eq!(bytes, vec![a, b, c]);
        assert_eq!(frames[0].payload(), b"first");
        assert_eq!(frames[0].whole_message(), Some(WsKind::Text));
        assert!(frames[0].masked());
        assert_eq!(frames[1].whole_message(), None);
        assert_eq!(frames[2].payload(), vec![5u8; 300]);
    }

    #[test]
    fn bytes_that_are_not_frames_for_this_side_are_handed_back_at_once() {
        // Plain text after an upgrade: a reserved opcode, nothing waits.
        let split = FrameSplitter::new(WsSide::Client, 1024).feed(b"frame bytes");
        assert!(split.frames.is_empty());
        assert_eq!(split.rest.as_deref(), Some(&b"frame bytes"[..]));
        // A server frame that is masked, or a client frame that is not.
        let masked = encode_frame(WsKind::Text, b"x", Some([1, 2, 3, 4]));
        assert!(
            FrameSplitter::new(WsSide::Server, 64)
                .feed(&masked)
                .rest
                .is_some()
        );
        let bare = encode_frame(WsKind::Text, b"x", None);
        assert!(
            FrameSplitter::new(WsSide::Client, 64)
                .feed(&bare)
                .rest
                .is_some()
        );
        // A fragmented ping.
        let mut ping = encode_frame(WsKind::Ping, b"", None);
        ping[0] &= 0x7f;
        assert!(
            FrameSplitter::new(WsSide::Server, 64)
                .feed(&ping)
                .rest
                .is_some()
        );
        // Whole frames before the bad bytes are still split off.
        let good = encode_frame(WsKind::Text, b"ok", None);
        let split = FrameSplitter::new(WsSide::Server, 64).feed(&[&good[..], b"\x03junk"].concat());
        assert_eq!(split.frames.len(), 1);
        assert_eq!(split.rest.as_deref(), Some(&b"\x03junk"[..]));
    }

    #[test]
    fn a_frame_too_long_to_hold_hands_the_rest_back() {
        let small = encode_frame(WsKind::Text, b"ok", None);
        let big = encode_frame(WsKind::Binary, &[0u8; 2000], None);
        let mut splitter = FrameSplitter::new(WsSide::Server, 1024);
        let split = splitter.feed(&[small.clone(), big.clone()].concat());
        assert_eq!(split.frames.len(), 1);
        assert_eq!(split.frames[0].bytes, small);
        assert_eq!(split.rest, Some(big));
    }

    #[test]
    fn fragments_and_compressed_frames_are_not_whole_messages() {
        let mut first = encode_frame(WsKind::Text, b"part", None);
        first[0] &= 0x7f; // FIN off
        let mut squeezed = encode_frame(WsKind::Text, b"zz", None);
        squeezed[0] |= 0x40; // RSV1 on
        let split = FrameSplitter::new(WsSide::Server, 64).feed(&[first, squeezed].concat());
        assert_eq!(split.frames[0].whole_message(), None);
        assert_eq!(split.frames[1].whole_message(), None);
    }
}
