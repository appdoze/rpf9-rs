//! High-level RPF9 archive reader, recursive nested-pack tree, extraction, and string/hash search.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::ops::Range;
use std::path::Path;

use crate::error::{Error, Result};
use crate::header::Header;
use crate::joaat;
use crate::pso::{
    extract_ascii_strings, extract_identifier_strings, parse_pso_document, PsoDocument,
};
use crate::spans::{
    align_up, decode_zlib_chain, find_nested_rpf9_offsets, partition_payload, Span, SpanKind,
};

/// One RPF9 pack (either the root archive at offset 0 or a nested `9FPR` sub-archive).
#[derive(Clone, Debug)]
pub struct Pack {
    /// Index of this pack in [`Archive::packs`] (`0` is always the root archive).
    pub index: usize,
    /// Parent pack index (`None` for the root archive).
    pub parent: Option<usize>,
    /// Nesting depth (`0` for root, `1` for direct children, etc.).
    pub depth: usize,
    /// Parsed 64-byte header of this pack.
    pub header: Header,
    /// Absolute start offset of this pack in the file.
    pub start: usize,
    /// Absolute end offset of this pack in the file (exclusive, including its trailer).
    pub end: usize,
    /// Lossless partition of this pack's payload (`payload_start .. end - trailer_size`).
    pub spans: Vec<Span>,
}

impl Pack {
    /// Absolute payload byte range (excluding front metadata and trailer).
    pub fn payload_range(&self) -> Range<usize> {
        let s = self.start + self.header.payload_start as usize;
        let e = self
            .end
            .saturating_sub(self.header.trailer_size as usize)
            .max(s);
        s..e
    }

    /// Absolute trailer byte range.
    pub fn trailer_range(&self) -> Range<usize> {
        let e = self.end;
        let s = e.saturating_sub(self.header.trailer_size as usize);
        s..e
    }

    /// Count of non-zero, non-nested content spans (PSO + Zlib + Raw).
    pub fn content_span_count(&self) -> usize {
        self.spans
            .iter()
            .filter(|s| {
                matches!(
                    s.kind,
                    SpanKind::PsoDocument | SpanKind::ZlibChain | SpanKind::RawSpan
                )
            })
            .count()
    }
}

/// A matched printable string discovered inside an RPF9 archive along with its JOAAT-32 hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StringMatch {
    pub pack_index: usize,
    pub span_index: usize,
    pub span_offset: usize,
    pub text: String,
    pub joaat_lower: u32,
    pub joaat_exact: u32,
}

/// Options controlling [`Archive::scan_strings_with_options`].
#[derive(Clone, Debug)]
pub struct StringScanOptions {
    /// Restrict scanning to one pack index (`None` = all packs).
    pub pack_filter: Option<usize>,
    /// Minimum string length in bytes (default: `4`).
    pub min_len: usize,
    /// Optional cap on returned matches (`None` = unlimited).
    pub limit: Option<usize>,
    /// Also scan opaque/undecoded `RawSpan` binary payloads (default: `false`).
    pub include_raw: bool,
    /// Extract name-like identifier/path tokens only (default: `true`).
    pub ident_only: bool,
    /// Merge case-variant spellings that hash the same in lowercase (default: `true`).
    pub dedup_lower_hash: bool,
}

impl Default for StringScanOptions {
    fn default() -> Self {
        Self {
            pack_filter: None,
            min_len: 4,
            limit: None,
            include_raw: false,
            ident_only: true,
            dedup_lower_hash: true,
        }
    }
}

/// Result of [`Archive::scan_strings_with_options`], including explicit truncation status
/// and the count of undecoded raw spans skipped when `include_raw` is `false`.
#[derive(Clone, Debug)]
pub struct StringScanResult {
    pub matches: Vec<StringMatch>,
    pub truncated: bool,
    pub limit: Option<usize>,
    pub skipped_raw_spans: usize,
}

/// Parsed RPF9 archive holding the backing bytes and recursive pack tree.
#[derive(Clone, Debug)]
pub struct Archive {
    data: Vec<u8>,
    packs: Vec<Pack>,
}

impl Archive {
    /// Opens and parses an RPF9 archive from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let data = fs::read(path)?;
        Self::from_bytes(data)
    }

    /// Parses an RPF9 archive from owned bytes.
    pub fn from_bytes(data: Vec<u8>) -> Result<Self> {
        let root_hdr = Header::parse(&data, 0)?;
        let mut packs = Vec::new();
        parse_pack_recursive(&data, root_hdr, None, 0, 0, data.len(), &mut packs)?;
        Ok(Self { data, packs })
    }

    /// Backing raw archive bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// All discovered packs (`packs[0]` is the root archive).
    pub fn packs(&self) -> &[Pack] {
        &self.packs
    }

    /// Convenience accessor for the root pack (`packs[0]`).
    pub fn root(&self) -> &Pack {
        &self.packs[0]
    }

    /// Returns decoded payload bytes for a span (`ZlibChain` is inflated & stitched;
    /// `PsoDocument` returns exact PSO bytes; others return stored bytes).
    pub fn read_span(&self, span: &Span) -> Result<Vec<u8>> {
        match span.kind {
            SpanKind::ZlibChain => {
                let (decoded, _, _, _) = decode_zlib_chain(&self.data, span.start, span.end)
                    .ok_or_else(|| Error::Zlib {
                        at: span.start,
                        message: "failed to inflate verified zlib span".into(),
                    })?;
                Ok(decoded)
            }
            SpanKind::PsoDocument => {
                let end = (span.start + span.stored_bytes).min(self.data.len());
                Ok(self.data[span.start..end].to_vec())
            }
            _ => Ok(self.data[span.start..span.end].to_vec()),
        }
    }

    /// Parses a span as a [`PsoDocument`] (works for both uncompressed `PsoDocument` spans
    /// and zlib-compressed `PSIN` payloads).
    pub fn read_pso(&self, span: &Span) -> Result<(PsoDocument, Vec<u8>)> {
        let bytes = self.read_span(span)?;
        let doc = parse_pso_document(&bytes, 0, bytes.len())?;
        Ok((doc, bytes))
    }

    /// Finds a span by absolute byte offset across all packs (or a specific pack).
    pub fn find_span_by_offset(
        &self,
        pack_filter: Option<usize>,
        offset: usize,
    ) -> Option<(usize, &Span)> {
        for pack in &self.packs {
            if let Some(pf) = pack_filter {
                if pack.index != pf {
                    continue;
                }
            }
            if let Some(sp) = pack.spans.iter().find(|s| s.start == offset) {
                return Some((pack.index, sp));
            }
        }
        None
    }

    /// Extracts selected spans from `pack_filter` (or all packs) into `out_dir`,
    /// returning the number of files written.
    pub fn extract_spans(
        &self,
        out_dir: impl AsRef<Path>,
        pack_filter: Option<usize>,
        kind_filter: Option<SpanKind>,
        index_filter: Option<usize>,
        limit: Option<usize>,
        force: bool,
    ) -> Result<usize> {
        let out_dir = out_dir.as_ref();
        if out_dir.exists() && !force {
            if let Ok(mut rd) = fs::read_dir(out_dir) {
                if rd.next().is_some() {
                    return Err(Error::InvalidLayout {
                        reason: "output directory is not empty (pass --force to overwrite)",
                    });
                }
            }
        }
        fs::create_dir_all(out_dir)?;

        let mut written = 0usize;
        for pack in &self.packs {
            if let Some(pf) = pack_filter {
                if pack.index != pf {
                    continue;
                }
            }
            for sp in &pack.spans {
                if matches!(sp.kind, SpanKind::ZeroRun | SpanKind::NestedRpf9)
                    && kind_filter.is_none()
                {
                    continue;
                }
                if let Some(kf) = kind_filter {
                    if sp.kind != kf {
                        continue;
                    }
                }
                if let Some(ix) = index_filter {
                    if sp.index != ix {
                        continue;
                    }
                }
                let bytes = self.read_span(sp)?;
                let filename = format!(
                    "pack{:02}_{:05}_0x{:08x}.{}",
                    pack.index,
                    sp.index,
                    sp.start,
                    sp.payload_kind.ext()
                );
                fs::write(out_dir.join(filename), &bytes)?;
                written += 1;
                if let Some(lim) = limit {
                    if written >= lim {
                        return Ok(written);
                    }
                }
            }
        }
        Ok(written)
    }

    /// Scans content spans using default clean options (decoded spans only, name-like
    /// identifiers, lowercase-hash deduplication) and an optional caller-supplied limit.
    pub fn scan_strings(
        &self,
        pack_filter: Option<usize>,
        min_len: usize,
        want_hashes: Option<&HashSet<u32>>,
        limit: Option<usize>,
    ) -> Vec<StringMatch> {
        let opts = StringScanOptions {
            pack_filter,
            min_len,
            limit,
            ..StringScanOptions::default()
        };
        self.scan_strings_with_options(&opts, want_hashes).matches
    }

    /// Scans archive spans for strings according to `opts`, optionally filtering to strings
    /// whose lowercase or exact JOAAT-32 hash is in `want_hashes`.
    pub fn scan_strings_with_options(
        &self,
        opts: &StringScanOptions,
        want_hashes: Option<&HashSet<u32>>,
    ) -> StringScanResult {
        let mut results = Vec::new();
        let mut seen_exact: HashSet<String> = HashSet::new();
        let mut seen_lower: HashSet<(u32, String)> = HashSet::new();
        let mut truncated = false;
        let mut skipped_raw_spans = 0usize;

        'packs: for pack in &self.packs {
            if let Some(pf) = opts.pack_filter {
                if pack.index != pf {
                    continue;
                }
            }
            for sp in &pack.spans {
                let eligible = if opts.include_raw {
                    matches!(
                        sp.kind,
                        SpanKind::PsoDocument | SpanKind::ZlibChain | SpanKind::RawSpan
                    )
                } else {
                    if sp.kind == SpanKind::RawSpan && !sp.is_decoded_readable() {
                        skipped_raw_spans += 1;
                    }
                    sp.is_decoded_readable()
                };
                if !eligible {
                    continue;
                }
                let Ok(bytes) = self.read_span(sp) else {
                    continue;
                };
                let extracted = if opts.ident_only {
                    extract_identifier_strings(&bytes, opts.min_len)
                } else {
                    extract_ascii_strings(&bytes, opts.min_len)
                };
                for s in extracted {
                    let hl = joaat::hash(&s);
                    let he = joaat::hash_exact(&s);
                    if let Some(want) = want_hashes {
                        if !want.contains(&hl) && !want.contains(&he) {
                            continue;
                        }
                    }
                    if opts.dedup_lower_hash {
                        if !seen_lower.insert((hl, s.to_ascii_lowercase())) {
                            continue;
                        }
                    } else if !seen_exact.insert(s.clone()) {
                        continue;
                    }
                    if let Some(lim) = opts.limit {
                        if results.len() >= lim {
                            truncated = true;
                            break 'packs;
                        }
                    }
                    results.push(StringMatch {
                        pack_index: pack.index,
                        span_index: sp.index,
                        span_offset: sp.start,
                        text: s,
                        joaat_lower: hl,
                        joaat_exact: he,
                    });
                }
            }
        }
        StringScanResult {
            matches: results,
            truncated,
            limit: opts.limit,
            skipped_raw_spans,
        }
    }

    /// Summarizes span counts by `SpanKind` and `PayloadKind` across the whole archive.
    pub fn summary_counts(&self) -> (BTreeMap<&'static str, usize>, BTreeMap<&'static str, usize>) {
        let mut by_span = BTreeMap::new();
        let mut by_payload = BTreeMap::new();
        for pack in &self.packs {
            for sp in &pack.spans {
                *by_span.entry(sp.kind.as_str()).or_insert(0) += 1;
                if matches!(
                    sp.kind,
                    SpanKind::PsoDocument | SpanKind::ZlibChain | SpanKind::RawSpan
                ) {
                    *by_payload.entry(sp.payload_kind.label()).or_insert(0) += 1;
                }
            }
        }
        (by_span, by_payload)
    }
}

fn parse_pack_recursive(
    data: &[u8],
    header: Header,
    parent: Option<usize>,
    depth: usize,
    start: usize,
    end: usize,
    packs: &mut Vec<Pack>,
) -> Result<usize> {
    let my_idx = packs.len();
    let payload_start = start + header.payload_start as usize;
    let payload_end = end
        .saturating_sub(header.trailer_size as usize)
        .max(payload_start);

    // Reserve slot so pack indices stay in pre-order (root=0, children=1..N)
    packs.push(Pack {
        index: my_idx,
        parent,
        depth,
        header,
        start,
        end,
        spans: Vec::new(),
    });

    // Discover top-level nested 9FPR sub-archives within this pack's payload (prevent runaway recursion)
    let nested_offsets = if depth < 8 {
        find_nested_rpf9_offsets(data, payload_start, payload_end)
    } else {
        Vec::new()
    };

    // Each nested pack runs from its offset to the start of the next nested pack (or payload_end)
    let mut nested_ranges = Vec::with_capacity(nested_offsets.len());
    for i in 0..nested_offsets.len() {
        let ns = nested_offsets[i];
        let ne = if i + 1 < nested_offsets.len() {
            nested_offsets[i + 1]
        } else {
            payload_end
        };
        if let Ok(child_hdr) = Header::parse_bounded(data, ns, ne) {
            let child_idx =
                parse_pack_recursive(data, child_hdr, Some(my_idx), depth + 1, ns, ne, packs)?;
            nested_ranges.push((ns, align_up(ne).min(payload_end), child_idx));
        }
    }

    let spans = partition_payload(data, payload_start, payload_end, &nested_ranges);
    packs[my_idx].spans = spans;
    Ok(my_idx)
}

/// Utility helper for tests/tools to verify a payload kind label.
pub fn parse_span_kind(s: &str) -> Option<SpanKind> {
    match s.trim().to_ascii_lowercase().as_str() {
        "pso" | "psin" => Some(SpanKind::PsoDocument),
        "zlib" => Some(SpanKind::ZlibChain),
        "nested" | "nested_rpf9" | "rpf9" => Some(SpanKind::NestedRpf9),
        "raw" => Some(SpanKind::RawSpan),
        "zero" => Some(SpanKind::ZeroRun),
        _ => None,
    }
}

/// Ensures every payload byte in a pack is covered by its spans without gaps or overlaps.
pub fn verify_lossless_partition(pack: &Pack) -> bool {
    let range = pack.payload_range();
    let mut cur = range.start;
    for sp in &pack.spans {
        if sp.start != cur || sp.end < sp.start || sp.end > range.end {
            return false;
        }
        cur = sp.end;
    }
    cur == range.end
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zlib::adler32;
    use crate::PayloadKind;

    fn make_stored_zlib(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01, 0x01];
        let len = payload.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(payload);
        out.extend_from_slice(&adler32(payload).to_be_bytes());
        out
    }

    fn build_synthetic_pack(payload: &[u8], entry_count: u32, trailer_size: u32) -> Vec<u8> {
        let header = Header {
            at: 0,
            payload_start: 0x60,
            split: 0x50,
            trailer_size,
            id: 0x1122_3344_5566_7788,
            generation_word: 0x0004_7000,
            constant_1c: 0x150,
            version_high: 3,
            version_low: 1,
            entry_count,
            profile_id: 0xdead_beef,
            flags: 0x0007_0f01,
            constant_30: 0x10,
            zero_34: 0,
            reserved: [0, 0],
        };
        let mut buf = vec![0u8; 0x60];
        buf[..0x40].copy_from_slice(&header.to_bytes());
        buf.extend_from_slice(payload);
        let aligned = align_up(buf.len());
        buf.resize(aligned + trailer_size as usize, 0);
        buf
    }

    #[test]
    fn parses_nested_packs_pso_and_zlib_losslessly() {
        // Build inner pack containing 1 PSIN+LSCH document and 1 zlib-compressed XML stream
        let mut inner_payload = Vec::new();
        inner_payload.extend_from_slice(b"PSIN");
        inner_payload.extend_from_slice(&20u32.to_be_bytes());
        inner_payload.extend_from_slice(b"raceswon\0\0\0\0");
        inner_payload.extend_from_slice(b"LSCH");
        inner_payload.extend_from_slice(&20u32.to_be_bytes());
        inner_payload.extend_from_slice(b"story000\0\0\0\0");
        // Align to 16B
        let a1 = align_up(inner_payload.len());
        inner_payload.resize(a1, 0);
        let xml = b"<?xml version=\"1.0\"?><Root>hello_rpf9_test</Root>";
        let z = make_stored_zlib(xml);
        inner_payload.extend_from_slice(&z);
        let a2 = align_up(inner_payload.len());
        inner_payload.resize(a2, 0);

        let inner_pack = build_synthetic_pack(&inner_payload, 2, 0x20);
        // Wrap inner_pack inside outer pack after 0x20 zero padding
        let mut outer_payload = vec![0u8; 0x20];
        outer_payload.extend_from_slice(&inner_pack);
        let outer = build_synthetic_pack(&outer_payload, 1, 0x40);

        let arch = Archive::from_bytes(outer).expect("parse nested RPF9");
        assert_eq!(arch.packs().len(), 2);
        assert!(verify_lossless_partition(&arch.packs()[0]));
        assert!(verify_lossless_partition(&arch.packs()[1]));

        let child = &arch.packs()[1];
        assert_eq!(child.parent, Some(0));
        assert_eq!(child.depth, 1);
        assert_eq!(child.spans.len(), 2);
        assert_eq!(child.spans[0].kind, SpanKind::PsoDocument);
        assert_eq!(child.spans[0].part_count, 2);
        assert_eq!(child.spans[1].kind, SpanKind::ZlibChain);
        assert_eq!(child.spans[1].payload_kind, PayloadKind::Xml);
        assert_eq!(arch.read_span(&child.spans[1]).unwrap(), xml);

        // JOAAT hash matching across PSO + inflated XML (identifier tokenizer splits XML tags cleanly!)
        let mut want = HashSet::new();
        want.insert(joaat::hash("raceswon"));
        want.insert(joaat::hash("hello_rpf9_test"));
        let hits = arch.scan_strings(None, 4, Some(&want), None);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].text, "raceswon");
        assert_eq!(hits[1].text, "hello_rpf9_test");
    }

    fn make_stored_zlib_multi(payload: &[u8]) -> Vec<u8> {
        // Multi-block stored zlib stream (for 64 KiB page >= 65535 single-block limit)
        let mut out = vec![0x78, 0x01];
        let mut pos = 0usize;
        while pos < payload.len() {
            let chunk_len = (payload.len() - pos).min(65535);
            let is_last = pos + chunk_len == payload.len();
            out.push(if is_last { 0x01 } else { 0x00 });
            let l = chunk_len as u16;
            out.extend_from_slice(&l.to_le_bytes());
            out.extend_from_slice(&(!l).to_le_bytes());
            out.extend_from_slice(&payload[pos..pos + chunk_len]);
            pos += chunk_len;
        }
        out.extend_from_slice(&adler32(payload).to_be_bytes());
        out
    }

    #[test]
    fn stitches_64kib_paged_zlib_chain() {
        let mut page1 = vec![b'A'; 65_536];
        page1[..4].copy_from_slice(b"PSIN");
        let page2 = b"SECOND_PAGE_TAIL".to_vec();
        let mut payload = make_stored_zlib_multi(&page1);
        let a1 = align_up(payload.len());
        payload.resize(a1, 0);
        payload.extend_from_slice(&make_stored_zlib(&page2));
        let a2 = align_up(payload.len());
        payload.resize(a2, 0);

        let rpf = build_synthetic_pack(&payload, 1, 0x10);
        let arch = Archive::from_bytes(rpf).expect("parse paged chain");
        let root = arch.root();
        assert!(verify_lossless_partition(root));
        assert_eq!(root.spans.len(), 1);
        assert_eq!(root.spans[0].kind, SpanKind::ZlibChain);
        assert_eq!(root.spans[0].part_count, 2);
        assert_eq!(root.spans[0].decoded_bytes, Some(65_536 + page2.len()));
        assert_eq!(root.spans[0].payload_kind, PayloadKind::Pso);

        let full = arch.read_span(&root.spans[0]).expect("stitch pages");
        assert_eq!(full.len(), 65_536 + page2.len());
        assert!(full.starts_with(b"PSIN"));
        assert!(full.ends_with(b"SECOND_PAGE_TAIL"));
    }
}
