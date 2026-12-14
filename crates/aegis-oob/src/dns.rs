// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! A small DNS message reader and writer, enough to answer the A queries a
//! target's resolver sends when it looks up an Aegis callback host. It parses
//! the first question of a query and builds a reply that points every A query
//! at the server's own address, so the lookup itself is the signal.

use std::net::Ipv4Addr;

/// The record type for an IPv4 address.
pub const TYPE_A: u16 = 1;

/// The first question of a DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    /// Recursion-desired bit of the request, mirrored back in the reply.
    pub recursion_desired: bool,
    /// The queried name, lower-cased and dotted, without a trailing dot.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Reads the header and first question of a DNS query. Returns `None` when the
/// bytes are too short, carry no question, or hold a malformed name.
pub fn parse_query(buf: &[u8]) -> Option<Query> {
    if buf.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    // A response (QR=1) is not a query we answer.
    if flags & 0x8000 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount == 0 {
        return None;
    }
    let recursion_desired = flags & 0x0100 != 0;
    let (name, after) = read_name(buf, 12)?;
    if after + 4 > buf.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([buf[after], buf[after + 1]]);
    let qclass = u16::from_be_bytes([buf[after + 2], buf[after + 3]]);
    Some(Query {
        id,
        recursion_desired,
        name,
        qtype,
        qclass,
    })
}

/// Reads a DNS name starting at `at`, returning the dotted name and the offset
/// just past it. Compression pointers are not followed: a query's first
/// question never uses one, and refusing keeps the reader from looping.
fn read_name(buf: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        let len = *buf.get(at)? as usize;
        if len == 0 {
            at += 1;
            break;
        }
        // The two high bits mark a compression pointer, which we do not follow.
        if len & 0xC0 != 0 {
            return None;
        }
        at += 1;
        let end = at + len;
        let label = buf.get(at..end)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        at = end;
    }
    Some((labels.join("."), at))
}

/// Builds a reply to `query`. An A query is answered with one record pointing
/// at `answer`; any other type gets an answerless reply so the lookup is still
/// recorded. The reply echoes the query's single question.
pub fn build_response(query: &Query, raw_query: &[u8], answer: Ipv4Addr, ttl: u32) -> Vec<u8> {
    // The question spans from byte 12 to the end of the name plus its type and
    // class; reuse those bytes verbatim so the reply matches the query.
    let question_end = name_end(raw_query, 12).map_or(raw_query.len(), |e| e + 4);
    let question = &raw_query[12..question_end.min(raw_query.len())];

    let answers = if query.qtype == TYPE_A && query.qclass == 1 {
        1u16
    } else {
        0
    };
    let mut flags = 0x8400u16; // QR=1, AA=1.
    if query.recursion_desired {
        flags |= 0x0100; // mirror RD.
    }

    let mut out = Vec::with_capacity(question.len() + 28);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&answers.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(question);

    if answers == 1 {
        out.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question's name
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&answer.octets());
    }
    out
}

/// The offset of the byte just past the name that starts at `at`.
fn name_end(buf: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *buf.get(at)? as usize;
        if len == 0 {
            return Some(at + 1);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        at += 1 + len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for `abc.oob.example` of type A.
    fn sample_query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["abc", "oob", "example"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&TYPE_A.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[test]
    fn parses_the_first_question() {
        let q = parse_query(&sample_query()).unwrap();
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.name, "abc.oob.example");
        assert_eq!(q.qtype, TYPE_A);
        assert_eq!(q.qclass, 1);
        assert!(q.recursion_desired);
    }

    #[test]
    fn a_response_is_not_parsed_as_a_query() {
        let mut buf = sample_query();
        buf[2] |= 0x80; // set QR
        assert!(parse_query(&buf).is_none());
    }

    #[test]
    fn an_uppercase_name_is_lowercased() {
        let mut q = vec![0x00, 0x01, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["ABC", "Oob"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&TYPE_A.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(parse_query(&q).unwrap().name, "abc.oob");
    }

    #[test]
    fn an_a_query_is_answered_with_the_address() {
        let raw = sample_query();
        let q = parse_query(&raw).unwrap();
        let resp = build_response(&q, &raw, Ipv4Addr::new(203, 0, 113, 7), 60);
        // Same id, QR+AA set, one question, one answer.
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[2] & 0x80, 0x80);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        // The address is the last four bytes.
        assert_eq!(&resp[resp.len() - 4..], &[203, 0, 113, 7]);
    }

    #[test]
    fn a_non_a_query_gets_no_answer_record() {
        let mut raw = vec![0x00, 0x01, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["x", "oob"] {
            raw.push(label.len() as u8);
            raw.extend_from_slice(label.as_bytes());
        }
        raw.push(0);
        raw.extend_from_slice(&28u16.to_be_bytes()); // AAAA
        raw.extend_from_slice(&1u16.to_be_bytes());
        let q = parse_query(&raw).unwrap();
        let resp = build_response(&q, &raw, Ipv4Addr::new(1, 2, 3, 4), 60);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
    }

    #[test]
    fn a_short_buffer_is_rejected() {
        assert!(parse_query(&[0, 1, 2]).is_none());
    }

    #[test]
    fn a_compression_pointer_in_the_question_is_refused() {
        let mut raw = vec![0x00, 0x01, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        raw.extend_from_slice(&[0xC0, 0x0C]); // pointer where a label should be
        assert!(parse_query(&raw).is_none());
    }
}
