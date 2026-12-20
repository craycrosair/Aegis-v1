// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! HTTP/1.1 as bytes. Aegis forwards and stores what was sent, so this codec
//! never rewrites a message it parses: a parsed head keeps its exact bytes, and
//! bodies are copied as they arrive while a decoded copy is kept for history.
//!
//! The proxy path is strict (`docs/WP3_DESIGN.md` section 5, SR-07): bare line
//! feeds, obsolete line folding, conflicting lengths and unknown transfer
//! codings are refused, not repaired, because repairing is how request
//! smuggling starts. Every read is bounded (SR-06).
//!
//! No I/O beyond the generic readers and writers it is handed.

mod body;
mod decode;
mod head;
mod text;
mod ws;

pub use body::{BodyCapture, Framing, copy_body, request_framing, response_framing};
pub use decode::{DecodeError, decode_content};
pub use head::{
    HeadReader, Header, Limits, ParseError, RequestHead, ResponseHead, Version, header_value,
    is_token, parse_request_head, parse_response_head,
};
pub use text::{TextMessage, TextParseError, escape_for_display, parse_text_message};
pub use ws::{
    Deflate, FrameSplitter, RawFrame, Split, WsKind, WsMessage, WsReader, WsSide, encode_frame,
};
