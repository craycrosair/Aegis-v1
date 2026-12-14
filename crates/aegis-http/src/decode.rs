// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
use std::io::Read;

/// Why a stored body could not be shown decoded. The raw bytes stay stored
/// either way.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("unsupported content coding {0:?}")]
    Unsupported(String),
    #[error("the body is not valid {0}")]
    Corrupt(&'static str),
    #[error("the decoded body would exceed {0} bytes")]
    TooLarge(usize),
}

/// Removes the content codings in `content_encoding` (as sent, in order of
/// application) from `body`, producing at most `max_out` bytes. Supports
/// gzip, x-gzip, deflate (zlib or raw), br and identity. Returns `Ok(None)`
/// when there is nothing to decode.
pub fn decode_content(
    content_encoding: Option<&[u8]>,
    body: &[u8],
    max_out: usize,
) -> Result<Option<Vec<u8>>, DecodeError> {
    let Some(value) = content_encoding else {
        return Ok(None);
    };
    let codings: Vec<String> = value
        .split(|&b| b == b',')
        .map(|c| String::from_utf8_lossy(c.trim_ascii()).to_ascii_lowercase())
        .filter(|c| !c.is_empty() && c != "identity")
        .collect();
    if codings.is_empty() {
        return Ok(None);
    }
    let mut data = body.to_vec();
    // Codings were applied in listed order, so remove them in reverse.
    for coding in codings.iter().rev() {
        data = match coding.as_str() {
            "gzip" | "x-gzip" => bounded(
                flate2::read::MultiGzDecoder::new(&data[..]),
                max_out,
                "gzip",
            )?,
            "deflate" => match bounded(
                flate2::read::ZlibDecoder::new(&data[..]),
                max_out,
                "deflate",
            ) {
                Ok(out) => out,
                // Some servers send raw deflate under this name.
                Err(DecodeError::Corrupt(_)) => bounded(
                    flate2::read::DeflateDecoder::new(&data[..]),
                    max_out,
                    "deflate",
                )?,
                Err(other) => return Err(other),
            },
            "br" => bounded(
                brotli_decompressor::Decompressor::new(&data[..], 4096),
                max_out,
                "brotli",
            )?,
            other => return Err(DecodeError::Unsupported(other.to_owned())),
        };
    }
    Ok(Some(data))
}

fn bounded(reader: impl Read, max_out: usize, name: &'static str) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::new();
    let limit = u64::try_from(max_out).unwrap_or(u64::MAX).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|_| DecodeError::Corrupt(name))?;
    if out.len() > max_out {
        return Err(DecodeError::TooLarge(max_out));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn gzip_and_deflate_round_trip() {
        let text = b"hello hello hello hello";
        assert_eq!(
            decode_content(Some(b"gzip"), &gzip(text), 1024),
            Ok(Some(text.to_vec()))
        );
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(text).unwrap();
        assert_eq!(
            decode_content(Some(b"deflate"), &z.finish().unwrap(), 1024),
            Ok(Some(text.to_vec()))
        );
        let mut raw =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        raw.write_all(text).unwrap();
        assert_eq!(
            decode_content(Some(b"deflate"), &raw.finish().unwrap(), 1024),
            Ok(Some(text.to_vec()))
        );
    }

    #[test]
    fn brotli_decodes() {
        // "hello" compressed with brotli quality 11 (from `brotli -c`).
        let encoded = [0x0b, 0x02, 0x80, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x03];
        assert_eq!(
            decode_content(Some(b"br"), &encoded, 1024),
            Ok(Some(b"hello".to_vec()))
        );
    }

    #[test]
    fn stacked_codings_are_removed_in_reverse() {
        let twice = gzip(&gzip(b"abc"));
        assert_eq!(
            decode_content(Some(b"gzip, gzip"), &twice, 1024),
            Ok(Some(b"abc".to_vec()))
        );
    }

    #[test]
    fn bombs_unknown_and_corrupt_input_fail_cleanly() {
        let bomb = gzip(&vec![0u8; 1 << 20]);
        assert_eq!(
            decode_content(Some(b"gzip"), &bomb, 1000),
            Err(DecodeError::TooLarge(1000))
        );
        assert!(matches!(
            decode_content(Some(b"zstd"), b"x", 10),
            Err(DecodeError::Unsupported(_))
        ));
        assert!(matches!(
            decode_content(Some(b"gzip"), b"nope", 10),
            Err(DecodeError::Corrupt(_))
        ));
        assert_eq!(decode_content(None, b"x", 10), Ok(None));
        assert_eq!(decode_content(Some(b"identity"), b"x", 10), Ok(None));
    }
}
