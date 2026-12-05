//! RAGE9 PSO (`PSIN` + chained big-endian 4CC chunks) structural parser.
//!
//! Each PSO document in RPF9 (such as the 1,012 script PSOs in `script_concat.rpf`)
//! is a sequence of IFF-framed chunks:
//!   `[4-byte ASCII 4CC][4-byte big-endian total chunk length (including 8-byte header)][payload]`
//!
//! Common RAGE9 PSO 4CC tags:
//!   - `PSIN`: Instance data section (always the opening chunk of a PSO document)
//!   - `LSCH` / `PSCH`: Little-endian / big-endian schema definitions
//!   - `LENM` / `PENM`: Little-endian / big-endian enum tables
//!   - `PMAP`: Section / pointer map
//!   - `STRS` / `STRE` / `STRF`: String tables (null-terminated ASCII strings)
//!   - `PSIG` / `CHKS` / `PSOF`: Signature / checksum / metadata chunks

use crate::error::{Error, Result};

/// One IFF-framed chunk inside a PSO document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PsoChunk {
    /// Four-character ASCII tag (e.g. `PSIN`, `LSCH`, `LENM`, `PMAP`, `STRS`).
    pub tag: [u8; 4],
    /// Offset of this chunk relative to the start of the PSO document.
    pub rel_offset: usize,
    /// Total chunk byte length (including the 8-byte tag+length header).
    pub length: usize,
}

impl PsoChunk {
    pub fn tag_str(&self) -> &str {
        std::str::from_utf8(&self.tag).unwrap_or("????")
    }
}

/// Parsed RAGE9 PSO document starting with a `PSIN` chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PsoDocument {
    /// Absolute start offset within the parent buffer.
    pub start: usize,
    /// Exact total byte length across all chained chunks.
    pub total_len: usize,
    /// Ordered list of chunks in this PSO document.
    pub chunks: Vec<PsoChunk>,
}

/// Known secondary chunk tags that belong to the same RAGE9 PSO document after `PSIN`.
pub fn is_known_pso_continuation_tag(tag: &[u8; 4]) -> bool {
    matches!(
        tag,
        b"LSCH"
            | b"LENM"
            | b"LSNS"
            | b"LGID"
            | b"LRSC"
            | b"LSTR"
            | b"PSCH"
            | b"PENM"
            | b"PMAP"
            | b"STRS"
            | b"STRE"
            | b"STRF"
            | b"PSIG"
            | b"CHKS"
            | b"PSOF"
            | b"PMET"
            | b"PEXT"
    )
}

/// Parses a RAGE9 PSO document starting at `data[start..end]`.
///
/// Requires the first chunk to be `PSIN` with a valid big-endian length `>= 8`
/// fitting inside `data[start..end]`, then consumes all immediately following
/// known PSO continuation chunks (`LSCH`, `LENM`, `PMAP`, `STRS`, etc.).
pub fn parse_pso_document(data: &[u8], start: usize, end: usize) -> Result<PsoDocument> {
    let limit = end.min(data.len());
    if start + 8 > limit {
        return Err(Error::Pso {
            at: start,
            message: "truncated PSO header".into(),
        });
    }
    if &data[start..start + 4] != b"PSIN" {
        return Err(Error::Pso {
            at: start,
            message: "expected PSIN opening chunk".into(),
        });
    }
    let first_len = u32::from_be_bytes(data[start + 4..start + 8].try_into().unwrap()) as usize;
    if first_len < 8 || start.saturating_add(first_len) > limit {
        return Err(Error::Pso {
            at: start,
            message: format!("invalid PSIN chunk length 0x{first_len:x}"),
        });
    }

    let mut chunks = vec![PsoChunk {
        tag: *b"PSIN",
        rel_offset: 0,
        length: first_len,
    }];
    let mut cur = start + first_len;

    while cur + 8 <= limit {
        let tag: [u8; 4] = data[cur..cur + 4].try_into().unwrap();
        if !is_known_pso_continuation_tag(&tag) {
            break;
        }
        let len = u32::from_be_bytes(data[cur + 4..cur + 8].try_into().unwrap()) as usize;
        if len < 8 || cur.saturating_add(len) > limit {
            break;
        }
        chunks.push(PsoChunk {
            tag,
            rel_offset: cur - start,
            length: len,
        });
        cur += len;
    }

    Ok(PsoDocument {
        start,
        total_len: cur - start,
        chunks,
    })
}

/// Extracts printable ASCII strings (`>= min_len` bytes) from any byte slice.
pub fn extract_ascii_strings(bytes: &[u8], min_len: usize) -> Vec<String> {
    let min_len = min_len.max(1);
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                if let Ok(s) = String::from_utf8(std::mem::take(&mut cur)) {
                    out.push(s);
                }
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= min_len {
        if let Ok(s) = String::from_utf8(cur) {
            out.push(s);
        }
    }
    out
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-')
}

#[inline]
fn is_trim_punct(b: u8) -> bool {
    matches!(b, b'.' | b'/' | b'-')
}

fn push_ident_candidate(cur: &mut Vec<u8>, min_len: usize, out: &mut Vec<String>) {
    let mut start = 0usize;
    let mut end = cur.len();
    while start < end && is_trim_punct(cur[start]) {
        start += 1;
    }
    while end > start && is_trim_punct(cur[end - 1]) {
        end -= 1;
    }
    let slice = &cur[start..end];
    if slice.len() >= min_len
        && slice.iter().any(|b| b.is_ascii_alphabetic())
        && !slice.windows(2).any(|w| w == b".." || w == b"//")
    {
        if let Ok(s) = std::str::from_utf8(slice) {
            out.push(s.to_string());
        }
    }
    cur.clear();
}

/// Extracts name-like identifier / path tokens (`[A-Za-z0-9_./-]`, containing at least
/// one ASCII letter and trimmed of leading/trailing punctuation) from `bytes`.
///
/// This filters out random punctuation noise (such as `{)FCd`, `R5E$W`, `8,h;`) and cleanly
/// splits XML/JSON markup (`<Item>tv/news_nar_wzl_rob_bank</Item>`) into hashable tokens.
pub fn extract_identifier_strings(bytes: &[u8], min_len: usize) -> Vec<String> {
    let min_len = min_len.max(1);
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if is_ident_byte(b) {
            cur.push(b);
        } else if !cur.is_empty() {
            push_ident_candidate(&mut cur, min_len, &mut out);
        }
    }
    if !cur.is_empty() {
        push_ident_candidate(&mut cur, min_len, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chained_psin_lsch_lenm_document() {
        let mut buf = Vec::new();
        // PSIN (16 bytes)
        buf.extend_from_slice(b"PSIN");
        buf.extend_from_slice(&16u32.to_be_bytes());
        buf.extend_from_slice(&[0xaa; 8]);
        // LSCH (12 bytes)
        buf.extend_from_slice(b"LSCH");
        buf.extend_from_slice(&12u32.to_be_bytes());
        buf.extend_from_slice(&[0xbb; 4]);
        // LENM (12 bytes)
        buf.extend_from_slice(b"LENM");
        buf.extend_from_slice(&12u32.to_be_bytes());
        buf.extend_from_slice(&[0xcc; 4]);
        // Trailing padding + next PSIN
        buf.extend_from_slice(&[0xee; 8]);
        buf.extend_from_slice(b"PSIN");
        buf.extend_from_slice(&8u32.to_be_bytes());

        let doc = parse_pso_document(&buf, 0, buf.len()).expect("parse PSO");
        assert_eq!(doc.total_len, 40);
        assert_eq!(doc.chunks.len(), 3);
        assert_eq!(doc.chunks[0].tag_str(), "PSIN");
        assert_eq!(doc.chunks[1].tag_str(), "LSCH");
        assert_eq!(doc.chunks[2].tag_str(), "LENM");
    }
}
