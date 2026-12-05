//! Lossless 16-byte-aligned RPF9 payload span partitioner & magic sniffer.
//!
//! Partitions any pack's payload range into ascending, non-overlapping spans:
//!   - `NestedRpf9`: embedded `9FPR` sub-archive (parsed recursively into its own [`Pack`])
//!   - `PsoDocument`: RAGE9 `PSIN` + chained chunks (`LSCH`, `LENM`, `PMAP`, `STRS`, ...)
//!   - `ZlibChain`: RFC 1950 zlib stream or stitched 64 KiB paged zlib chain (Adler-32 verified)
//!   - `ZeroRun`: 16-byte-aligned all-zero padding region
//!   - `RawSpan`: unclassified / stored / encrypted payload span

use crate::header::Header;
use crate::pso::parse_pso_document;
use crate::zlib::{inflate_zlib, looks_like_zlib};
use crate::{ALIGN, MAGIC};

/// 64 KiB page size used by RPF9 paged zlib chains.
pub const ZLIB_PAGE_SIZE: usize = 65_536;

/// Default per-stream decompression safety cap (64 MiB).
pub const MAX_INFLATE_BYTES: usize = 64 << 20;

/// Coarse span category in an RPF9 payload partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanKind {
    NestedRpf9,
    PsoDocument,
    ZlibChain,
    ZeroRun,
    RawSpan,
}

impl SpanKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SpanKind::NestedRpf9 => "nested_rpf9",
            SpanKind::PsoDocument => "pso",
            SpanKind::ZlibChain => "zlib",
            SpanKind::ZeroRun => "zero",
            SpanKind::RawSpan => "raw",
        }
    }
}

/// Best-effort content format sniffed from the opening bytes of a decoded/raw payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    Rpf9,
    Pso,
    Xml,
    Json,
    Ttpf,
    Awc,
    Bik,
    Riff,
    Rbf0,
    Rsc,
    Oodle,
    Text,
    Binary,
}

impl PayloadKind {
    pub fn ext(self) -> &'static str {
        match self {
            PayloadKind::Rpf9 => "rpf",
            PayloadKind::Pso => "pso",
            PayloadKind::Xml => "xml",
            PayloadKind::Json => "json",
            PayloadKind::Ttpf => "ttpf",
            PayloadKind::Awc => "awc",
            PayloadKind::Bik => "bik",
            PayloadKind::Riff => "riff",
            PayloadKind::Rbf0 => "rbf",
            PayloadKind::Rsc => "rsc",
            PayloadKind::Oodle => "oodle",
            PayloadKind::Text => "txt",
            PayloadKind::Binary => "bin",
        }
    }

    pub fn label(self) -> &'static str {
        self.ext()
    }
}

/// Sniffs a payload's format from its opening signature bytes.
pub fn sniff_magic(bytes: &[u8]) -> PayloadKind {
    if bytes.starts_with(&MAGIC) {
        PayloadKind::Rpf9
    } else if bytes.starts_with(b"PSIN") {
        PayloadKind::Pso
    } else if bytes.starts_with(b"<?xml") || bytes.starts_with(b"\xef\xbb\xbf<?xml") {
        PayloadKind::Xml
    } else if bytes.starts_with(b"TTPF") || bytes.starts_with(b"ETPF") {
        PayloadKind::Ttpf
    } else if bytes.starts_with(b"ADAT") {
        PayloadKind::Awc
    } else if bytes.starts_with(b"BIK") || bytes.starts_with(b"KB2") {
        PayloadKind::Bik
    } else if bytes.starts_with(b"RIFF") {
        PayloadKind::Riff
    } else if bytes.starts_with(b"RBF0") {
        PayloadKind::Rbf0
    } else if bytes.starts_with(b"RSC") {
        PayloadKind::Rsc
    } else if bytes.len() >= 2 && bytes[0] == 0x8c && matches!(bytes[1], 0x06 | 0x0a | 0x0c | 0x0e)
    {
        PayloadKind::Oodle
    } else if is_likely_json(bytes) {
        PayloadKind::Json
    } else if is_likely_text(bytes) {
        PayloadKind::Text
    } else {
        PayloadKind::Binary
    }
}

fn is_likely_json(bytes: &[u8]) -> bool {
    let trimmed = bytes
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .take(64)
        .collect::<Vec<u8>>();
    matches!(trimmed.first(), Some(b'{') | Some(b'['))
        && trimmed.iter().all(|&b| {
            b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7e).contains(&b) || b >= 0x80
        })
}

fn is_likely_text(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let sample = &bytes[..bytes.len().min(256)];
    let printable = sample
        .iter()
        .filter(|&&b| b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7e).contains(&b))
        .count();
    printable * 10 >= sample.len() * 9
}

/// One accounted span inside an RPF9 pack's payload region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    /// Span index within its owning pack.
    pub index: usize,
    /// Span classification.
    pub kind: SpanKind,
    /// Absolute byte start offset in the archive.
    pub start: usize,
    /// Absolute byte end offset in the archive (exclusive).
    pub end: usize,
    /// Exact payload bytes before trailing alignment padding (equals `end - start` for raw/zero/nested).
    pub stored_bytes: usize,
    /// Decoded byte length (for `ZlibChain` or `PsoDocument`).
    pub decoded_bytes: Option<usize>,
    /// Number of stitched zlib pages (for `ZlibChain`) or PSO chunks (for `PsoDocument`).
    pub part_count: usize,
    /// Sniffed payload signature.
    pub payload_kind: PayloadKind,
    /// Index of the child pack in [`crate::Archive::packs`] when `kind == SpanKind::NestedRpf9`.
    pub nested_pack_index: Option<usize>,
}

impl Span {
    /// Returns `true` when this span holds decoded or plaintext content (`PsoDocument`,
    /// `ZlibChain`, or an uncompressed `RawSpan` sniffed as XML, JSON, or ASCII text),
    /// and `false` for opaque/encrypted binary raw spans, zero padding, and nested containers.
    pub fn is_decoded_readable(&self) -> bool {
        matches!(self.kind, SpanKind::PsoDocument | SpanKind::ZlibChain)
            || (self.kind == SpanKind::RawSpan
                && matches!(
                    self.payload_kind,
                    PayloadKind::Xml | PayloadKind::Json | PayloadKind::Text
                ))
    }
}

/// Rounds `n` up to the next 16-byte boundary.
#[inline]
pub fn align_up(n: usize) -> usize {
    (n + (ALIGN - 1)) & !(ALIGN - 1)
}

/// Decodes a single zlib stream or a stitched 64 KiB paged zlib chain starting at `data[start..end]`.
///
/// Returns `(decoded_bytes, consumed_aligned_end, exact_stored_bytes, page_count)` when valid.
pub fn decode_zlib_chain(
    data: &[u8],
    start: usize,
    end: usize,
) -> Option<(Vec<u8>, usize, usize, usize)> {
    let mut cur = start;
    let mut out = Vec::new();
    let mut pages = 0usize;
    let mut last_exact_end = start;

    loop {
        if cur >= end || !looks_like_zlib(&data[cur..end]) {
            break;
        }
        let budget = MAX_INFLATE_BYTES.saturating_sub(out.len());
        let inf = inflate_zlib(&data[cur..end], cur, budget).ok()?;
        if inf.bytes.is_empty() && pages == 0 {
            return None;
        }
        pages += 1;
        let page_len = inf.bytes.len();
        out.extend_from_slice(&inf.bytes);
        last_exact_end = cur + inf.consumed;
        let next_aligned = align_up(last_exact_end).min(end);

        // Full 64 KiB page followed by zero padding to 16B boundary may continue a paged chain.
        let pad_is_zero = data[last_exact_end..next_aligned].iter().all(|&b| b == 0);
        if page_len >= ZLIB_PAGE_SIZE
            && page_len.is_multiple_of(ZLIB_PAGE_SIZE)
            && pad_is_zero
            && next_aligned < end
            && looks_like_zlib(&data[next_aligned..end])
        {
            cur = next_aligned;
            continue;
        }
        return Some((out, next_aligned, last_exact_end - start, pages));
    }
    if pages == 0 {
        None
    } else {
        Some((
            out,
            align_up(last_exact_end).min(end),
            last_exact_end - start,
            pages,
        ))
    }
}

/// Finds all 16-byte-aligned valid nested `9FPR` header offsets inside `data[start..end]`.
pub fn find_nested_rpf9_offsets(data: &[u8], start: usize, end: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut pos = align_up(start);
    while pos + 0x40 <= end {
        if data[pos..pos + 4] == MAGIC && Header::parse_bounded(data, pos, end).is_ok() {
            out.push(pos);
            // Skip past the nested header's front region before continuing scan
            let pstart = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            pos = align_up(pos.saturating_add(pstart.max(0x40)));
            continue;
        }
        pos += ALIGN;
    }
    out
}

/// Partitions `data[payload_start..payload_end]` into non-overlapping spans,
/// treating any pre-identified nested packs as `NestedRpf9` spans.
pub fn partition_payload(
    data: &[u8],
    payload_start: usize,
    payload_end: usize,
    nested_ranges: &[(usize, usize, usize)], // (start, end, pack_index)
) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut pos = payload_start;
    let mut nested_cursor = 0usize;

    while pos < payload_end {
        // 1. Check if we hit a known nested RPF9 pack boundary
        if let Some(&(ns, ne, pack_idx)) = nested_ranges.get(nested_cursor) {
            if pos == ns {
                spans.push(Span {
                    index: spans.len(),
                    kind: SpanKind::NestedRpf9,
                    start: ns,
                    end: ne,
                    stored_bytes: ne - ns,
                    decoded_bytes: None,
                    part_count: 1,
                    payload_kind: PayloadKind::Rpf9,
                    nested_pack_index: Some(pack_idx),
                });
                pos = ne;
                nested_cursor += 1;
                continue;
            }
        }
        let seg_end = nested_ranges
            .get(nested_cursor)
            .map(|&(ns, _, _)| ns.min(payload_end))
            .unwrap_or(payload_end);

        // 2. All-zero 16-byte run
        if pos + ALIGN <= seg_end && data[pos..pos + ALIGN].iter().all(|&b| b == 0) {
            let zstart = pos;
            pos += ALIGN;
            while pos + ALIGN <= seg_end && data[pos..pos + ALIGN].iter().all(|&b| b == 0) {
                pos += ALIGN;
            }
            spans.push(Span {
                index: spans.len(),
                kind: SpanKind::ZeroRun,
                start: zstart,
                end: pos,
                stored_bytes: pos - zstart,
                decoded_bytes: None,
                part_count: 1,
                payload_kind: PayloadKind::Binary,
                nested_pack_index: None,
            });
            continue;
        }

        // 3. RAGE9 PSO document (`PSIN` + chained chunks)
        if pos + 8 <= seg_end && &data[pos..pos + 4] == b"PSIN" {
            if let Ok(doc) = parse_pso_document(data, pos, seg_end) {
                let next_aligned = align_up(pos + doc.total_len).min(seg_end);
                spans.push(Span {
                    index: spans.len(),
                    kind: SpanKind::PsoDocument,
                    start: pos,
                    end: next_aligned,
                    stored_bytes: doc.total_len,
                    decoded_bytes: Some(doc.total_len),
                    part_count: doc.chunks.len(),
                    payload_kind: PayloadKind::Pso,
                    nested_pack_index: None,
                });
                pos = next_aligned;
                continue;
            }
        }

        // 4. Verified RFC 1950 zlib stream or 64 KiB paged zlib chain
        if pos + 6 <= seg_end && looks_like_zlib(&data[pos..seg_end]) {
            if let Some((decoded, next_aligned, exact_stored, pages)) =
                decode_zlib_chain(data, pos, seg_end)
            {
                let pkind = sniff_magic(&decoded);
                spans.push(Span {
                    index: spans.len(),
                    kind: SpanKind::ZlibChain,
                    start: pos,
                    end: next_aligned,
                    stored_bytes: exact_stored,
                    decoded_bytes: Some(decoded.len()),
                    part_count: pages,
                    payload_kind: pkind,
                    nested_pack_index: None,
                });
                pos = next_aligned;
                continue;
            }
        }

        // 5. Raw / unclassified span: advance in 16-byte steps until the next recognized boundary
        let rstart = pos;
        pos = (pos + ALIGN).min(seg_end);
        while pos < seg_end {
            // Stop at a zero run of >= 32 bytes, a PSIN header, or a valid zlib stream
            if pos + 32 <= seg_end && data[pos..pos + 32].iter().all(|&b| b == 0) {
                break;
            }
            if pos + 8 <= seg_end
                && &data[pos..pos + 4] == b"PSIN"
                && parse_pso_document(data, pos, seg_end).is_ok()
            {
                break;
            }
            if pos + 6 <= seg_end
                && looks_like_zlib(&data[pos..seg_end])
                && decode_zlib_chain(data, pos, seg_end).is_some()
            {
                break;
            }
            pos = (pos + ALIGN).min(seg_end);
        }
        let pkind = sniff_magic(&data[rstart..pos]);
        spans.push(Span {
            index: spans.len(),
            kind: SpanKind::RawSpan,
            start: rstart,
            end: pos,
            stored_bytes: pos - rstart,
            decoded_bytes: None,
            part_count: 1,
            payload_kind: pkind,
            nested_pack_index: None,
        });
    }

    spans
}
