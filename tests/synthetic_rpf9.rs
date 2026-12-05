//! Synthetic, zero-game-file integration tests for `rpf9` (Q1, Q2, Q3).
//!
//! Every fixture here is constructed in memory from scratch (no proprietary keys,
//! no retail archives, no copyrighted assets).

use std::collections::HashSet;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use rpf9::archive::{verify_lossless_partition, Archive, StringScanOptions};
use rpf9::entry::{detect_entry_table, has_graph_magic, parse_entry_table, GRAPH_MAGIC};
use rpf9::header::Header;
use rpf9::joaat;
use rpf9::pso::{extract_identifier_strings, parse_pso_document};
use rpf9::spans::{align_up, sniff_magic, PayloadKind, SpanKind, ZLIB_PAGE_SIZE};
use rpf9::zlib::{adler32, inflate_zlib, looks_like_zlib};
use rpf9::{ALIGN, HEADER_SIZE, MAGIC};

/// Builds a valid RFC 1950 zlib stream using uncompressed DEFLATE stored blocks (`BTYPE=00`).
/// Supports payloads larger than 65,535 bytes (such as 64 KiB pages) by chunking into 65,535B blocks.
fn make_zlib_stored(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 32);
    out.extend_from_slice(&[0x78, 0x01]); // CMF=0x78 (deflate 32K), FLG=0x01 (check bits valid)
    if payload.is_empty() {
        out.push(0x01); // BFINAL=1, BTYPE=00
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
    } else {
        let chunks: Vec<&[u8]> = payload.chunks(65_535).collect();
        for (i, ch) in chunks.iter().enumerate() {
            let bfinal = if i + 1 == chunks.len() { 1u8 } else { 0u8 };
            out.push(bfinal);
            let len = ch.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(ch);
        }
    }
    out.extend_from_slice(&adler32(payload).to_be_bytes());
    out
}

/// Builds a valid 64-byte RPF9 pack wrapping `front_a`, `front_b`, `payload`, and `trailer`.
fn make_rpf9_pack(
    id: u64,
    entry_count: u32,
    front_a: &[u8],
    front_b: &[u8],
    payload: &[u8],
    trailer: &[u8],
) -> Vec<u8> {
    assert!(
        front_a.len().is_multiple_of(ALIGN),
        "front_a must be 16B aligned"
    );
    assert!(
        front_b.len().is_multiple_of(ALIGN),
        "front_b must be 16B aligned"
    );
    let split = (HEADER_SIZE + front_a.len()) as u32;
    let payload_start = split + front_b.len() as u32;
    let trailer_size = trailer.len() as u32;

    let mut hdr = vec![0u8; HEADER_SIZE];
    hdr[0x00..0x04].copy_from_slice(&MAGIC);
    hdr[0x04..0x08].copy_from_slice(&payload_start.to_le_bytes());
    hdr[0x08..0x0c].copy_from_slice(&split.to_le_bytes());
    hdr[0x0c..0x10].copy_from_slice(&trailer_size.to_le_bytes());
    hdr[0x10..0x18].copy_from_slice(&id.to_le_bytes());
    hdr[0x18..0x1c].copy_from_slice(&0x0001_0001u32.to_le_bytes());
    hdr[0x1c..0x20].copy_from_slice(&0x150u32.to_le_bytes());
    hdr[0x20..0x22].copy_from_slice(&1u16.to_le_bytes());
    hdr[0x22..0x24].copy_from_slice(&2u16.to_le_bytes());
    hdr[0x24..0x28].copy_from_slice(&entry_count.to_le_bytes());
    hdr[0x28..0x2c].copy_from_slice(&0u32.to_le_bytes());
    hdr[0x2c..0x30].copy_from_slice(&0x0007_0f01u32.to_le_bytes());
    hdr[0x30..0x34].copy_from_slice(&0x10u32.to_le_bytes());

    let mut out = Vec::with_capacity(
        HEADER_SIZE + front_a.len() + front_b.len() + payload.len() + trailer.len(),
    );
    out.extend_from_slice(&hdr);
    out.extend_from_slice(front_a);
    out.extend_from_slice(front_b);
    out.extend_from_slice(payload);
    out.extend_from_slice(trailer);
    out
}

/// Builds a synthetic 7-chunk RAGE9 PSO document (`PSIN` + `LSCH` + `LENM` + `LSNS` + `LGID` + `LRSC` + `CHKS`).
fn make_pso_7chunk(strings: &[&str]) -> Vec<u8> {
    // Real PSIN payloads start with binary header words before string data.
    let mut psin_body = vec![0u8; 4];
    for s in strings {
        psin_body.extend_from_slice(s.as_bytes());
        psin_body.push(0);
    }
    while !psin_body.len().is_multiple_of(4) {
        psin_body.push(0);
    }
    let mut doc = Vec::new();
    let push_chunk = |dst: &mut Vec<u8>, tag: &[u8; 4], body: &[u8]| {
        dst.extend_from_slice(tag);
        dst.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        dst.extend_from_slice(body);
    };
    push_chunk(&mut doc, b"PSIN", &psin_body);
    push_chunk(&mut doc, b"LSCH", &[0x01, 0x02, 0x03, 0x04]);
    push_chunk(&mut doc, b"LENM", &[0x05, 0x06, 0x07, 0x08]);
    push_chunk(&mut doc, b"LSNS", &[0x09, 0x0a, 0x0b, 0x0c]);
    push_chunk(&mut doc, b"LGID", &[0x0d, 0x0e, 0x0f, 0x10]);
    push_chunk(&mut doc, b"LRSC", &[0x11, 0x12, 0x13, 0x14]);
    push_chunk(&mut doc, b"CHKS", &[0xde, 0xad, 0xbe, 0xef]);
    doc
}

fn push_aligned(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(bytes);
    while !buf.len().is_multiple_of(ALIGN) {
        buf.push(0);
    }
}

#[test]
fn synthetic_nested_rpf9_lossless_partition_and_64k_stitched_zlib() {
    // 1. Build a nested RPF9 pack containing a 7-chunk PSO and a 2-page 64 KiB stitched zlib chain.
    let mut child_payload = Vec::new();
    let child_pso = make_pso_7chunk(&["nested_alpha_token", "skel_l_foot", "DNF", "dnf", "DnF"]);
    push_aligned(&mut child_payload, &child_pso);
    child_payload.extend_from_slice(&[0u8; 32]); // zero padding run

    // 2-page stitched zlib chain: page 1 is exactly 65,536 bytes, page 2 is 512 bytes.
    let mut page1 = vec![b' '; ZLIB_PAGE_SIZE];
    page1[0..5].copy_from_slice(b"<?xml");
    page1[64..84].copy_from_slice(b"flowchapter1complete");
    let mut page2 = vec![b' '; 512];
    page2[0..20].copy_from_slice(b"flowchapter2complete");
    let z1 = make_zlib_stored(&page1);
    let z2 = make_zlib_stored(&page2);
    push_aligned(&mut child_payload, &z1);
    push_aligned(&mut child_payload, &z2);

    let child_pack = make_rpf9_pack(
        0x2222,
        2,
        &[0x11; 16],
        &[0x22; 16],
        &child_payload,
        &[0x99; 16],
    );

    // 2. Build root payload:
    //    - Plain uncompressed XML span (like common.rpf's 72 plain XML files)
    //    - Zero run
    //    - Opaque high-entropy binary raw span with garbage punctuation tokens (`{)FCd`, `R5E$W`, `8,h;`)
    //    - Zero run
    //    - Nested RPF9 sub-archive
    let mut root_payload = Vec::new();
    let xml_doc = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Feed>\n  <Clip>tv/news_nar_wzl_rob_bank</Clip>\n  <Venue>policestation</Venue>\n</Feed>\n";
    push_aligned(&mut root_payload, xml_doc);
    root_payload.extend_from_slice(&[0u8; 32]);

    let mut raw_junk = vec![0x8c, 0x0a, 0xff, 0xfe, 0x01, 0x02, 0x03, 0x04];
    raw_junk.extend_from_slice(b"{)FCd\x00R5E$W\x008,h;\x00raw_only_secret_name\x00");
    raw_junk.extend_from_slice(&[0xfe, 0xed, 0xfa, 0xce, 0xba, 0xad, 0xf0, 0x0d]);
    push_aligned(&mut root_payload, &raw_junk);
    root_payload.extend_from_slice(&[0u8; 32]);

    push_aligned(&mut root_payload, &child_pack);

    let root_bytes = make_rpf9_pack(
        0x1111,
        4,
        &[0xaa; 32],
        &[0xbb; 16],
        &root_payload,
        &[0xcc; 32],
    );

    // Parse archive and verify recursive pack discovery + lossless accounting
    let arch = Archive::from_bytes(root_bytes).expect("parse synthetic RPF9 archive");
    assert_eq!(arch.packs().len(), 2, "expected root + 1 nested pack");
    assert_eq!(arch.packs()[0].depth, 0);
    assert_eq!(arch.packs()[1].depth, 1);
    assert_eq!(arch.packs()[1].parent, Some(0));

    for pack in arch.packs() {
        assert!(
            verify_lossless_partition(pack),
            "lossless partition must hold for every pack"
        );
    }

    // Verify plain XML span sniffed in root pack
    let xml_span = arch.packs()[0]
        .spans
        .iter()
        .find(|s| s.payload_kind == PayloadKind::Xml)
        .expect("root pack should classify plain XML span");
    assert!(xml_span.is_decoded_readable());

    // Verify opaque raw span is NOT decoded-readable
    let raw_span = arch.packs()[0]
        .spans
        .iter()
        .find(|s| s.kind == SpanKind::RawSpan && s.payload_kind != PayloadKind::Xml)
        .expect("root pack should have opaque raw span");
    assert!(!raw_span.is_decoded_readable());

    // Verify 7-chunk PSO in child pack
    let pso_span = arch.packs()[1]
        .spans
        .iter()
        .find(|s| s.kind == SpanKind::PsoDocument)
        .expect("child pack should contain PSO span");
    let (doc, _) = arch.read_pso(pso_span).expect("read child PSO");
    assert_eq!(doc.chunks.len(), 7);
    assert_eq!(doc.chunks[0].tag_str(), "PSIN");
    assert_eq!(doc.chunks[6].tag_str(), "CHKS");

    // Verify 2-page 64 KiB stitched zlib chain in child pack
    let zlib_span = arch.packs()[1]
        .spans
        .iter()
        .find(|s| s.kind == SpanKind::ZlibChain)
        .expect("child pack should contain stitched zlib chain");
    assert_eq!(zlib_span.part_count, 2, "expected 2 stitched 64 KiB pages");
    assert_eq!(zlib_span.decoded_bytes, Some(ZLIB_PAGE_SIZE + 512));
    let inflated = arch.read_span(zlib_span).expect("inflate stitched chain");
    assert_eq!(inflated.len(), ZLIB_PAGE_SIZE + 512);
    assert!(inflated.starts_with(b"<?xml"));
    assert_eq!(
        &inflated[ZLIB_PAGE_SIZE..ZLIB_PAGE_SIZE + 20],
        b"flowchapter2complete"
    );

    // Q2: Default string scan (decoded-only, ident-only, lowercase-dedup):
    //   - MUST find plain XML tokens (`tv/news_nar_wzl_rob_bank`, `policestation`),
    //     PSO tokens (`nested_alpha_token`, `skel_l_foot`, `DNF`), and zlib tokens
    //     (`flowchapter1complete`, `flowchapter2complete`).
    //   - MUST NOT include raw-span garbage (`{)FCd`, `R5E$W`, `8,h;`) or `raw_only_secret_name`.
    //   - MUST merge `DNF`, `dnf`, `DnF` into a single match.
    let opts = StringScanOptions {
        min_len: 3,
        ..StringScanOptions::default()
    };
    let res = arch.scan_strings_with_options(&opts, None);
    assert!(!res.truncated);
    assert_eq!(
        res.skipped_raw_spans, 1,
        "Q4: should report 1 skipped undecoded raw span"
    );
    let texts: Vec<&str> = res.matches.iter().map(|m| m.text.as_str()).collect();
    assert!(
        texts.contains(&"tv/news_nar_wzl_rob_bank"),
        "missing XML path token: {texts:?}"
    );
    assert!(
        texts.contains(&"policestation"),
        "missing XML venue token: {texts:?}"
    );
    assert!(
        texts.contains(&"nested_alpha_token"),
        "missing PSO token: {texts:?}"
    );
    assert!(
        texts.contains(&"skel_l_foot"),
        "missing PSO bone token: {texts:?}"
    );
    assert!(
        texts.contains(&"flowchapter1complete"),
        "missing zlib page-1 token: {texts:?}"
    );
    assert!(
        texts.contains(&"flowchapter2complete"),
        "missing zlib page-2 token: {texts:?}"
    );
    assert!(!texts
        .iter()
        .any(|t| t.contains("{)FCd") || t.contains("R5E$W") || t.contains("8,h;")));
    assert!(
        !texts.contains(&"raw_only_secret_name"),
        "default scan must skip opaque raw spans"
    );
    let dnf_count = texts
        .iter()
        .filter(|t| t.eq_ignore_ascii_case("dnf"))
        .count();
    assert_eq!(
        dnf_count, 1,
        "Q2: case variants DNF/dnf/DnF must merge to 1 match"
    );

    // Opt-in `--keep-case-dupes` emits all 3 spellings
    let keep_case = StringScanOptions {
        min_len: 3,
        dedup_lower_hash: false,
        ..StringScanOptions::default()
    };
    let res_case = arch.scan_strings_with_options(&keep_case, None);
    let dnf_case_count = res_case
        .matches
        .iter()
        .filter(|m| m.text.eq_ignore_ascii_case("dnf"))
        .count();
    assert_eq!(dnf_case_count, 3);

    // Opt-in `--include-raw` finds `raw_only_secret_name` while still filtering punctuation junk under ident_only=true
    let inc_raw = StringScanOptions {
        min_len: 3,
        include_raw: true,
        ..StringScanOptions::default()
    };
    let res_raw = arch.scan_strings_with_options(&inc_raw, None);
    assert_eq!(res_raw.skipped_raw_spans, 0);
    let raw_texts: Vec<&str> = res_raw.matches.iter().map(|m| m.text.as_str()).collect();
    assert!(raw_texts.contains(&"raw_only_secret_name"));
    assert!(!raw_texts
        .iter()
        .any(|t| t.contains("{)FCd") || t.contains("R5E$W")));

    // Hash-filtered lookup matches target hashes accurately
    let mut want = HashSet::new();
    want.insert(joaat::hash("tv/news_nar_wzl_rob_bank"));
    want.insert(joaat::hash("flowchapter2complete"));
    let matched = arch.scan_strings_with_options(&StringScanOptions::default(), Some(&want));
    let matched_names: HashSet<&str> = matched.matches.iter().map(|m| m.text.as_str()).collect();
    assert_eq!(matched_names.len(), 2);
    assert!(matched_names.contains("tv/news_nar_wzl_rob_bank"));
    assert!(matched_names.contains("flowchapter2complete"));
}

#[test]
fn q1_strings_unlimited_by_default_and_explicit_limit_reports_truncation() {
    // Build a synthetic PSO with 260 distinct identifiers (> the old hidden 200 cap)
    let owned: Vec<String> = (0..260).map(|i| format!("synthetic_item_{i:04}")).collect();
    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    let mut payload = Vec::new();
    push_aligned(&mut payload, &make_pso_7chunk(&refs));
    let raw = make_rpf9_pack(0x3333, 1, &[], &[], &payload, &[]);
    let arch = Archive::from_bytes(raw).expect("parse archive");

    // Default: NO limit (returns all 260 identifiers + 7 PSO 4CC tags = 267, truncated = false)
    let all = arch.scan_strings_with_options(&StringScanOptions::default(), None);
    let total = all.matches.len();
    assert_eq!(total, 267);
    assert!(!all.truncated);
    assert_eq!(all.limit, None);

    // Explicit limit < total: truncated = true
    let cut = arch.scan_strings_with_options(
        &StringScanOptions {
            limit: Some(50),
            ..StringScanOptions::default()
        },
        None,
    );
    assert_eq!(cut.matches.len(), 50);
    assert!(cut.truncated);
    assert_eq!(cut.limit, Some(50));

    // Explicit limit == total: truncated = false (nothing dropped)
    let exact = arch.scan_strings_with_options(
        &StringScanOptions {
            limit: Some(total),
            ..StringScanOptions::default()
        },
        None,
    );
    assert_eq!(exact.matches.len(), total);
    assert!(!exact.truncated);
}

#[test]
fn q2_identifier_extractor_rejects_noise_and_splits_xml() {
    let sample = b"<Root attr=\"ant_chase_autolaunch\">{)FCd R5E$W 8,h; ..bad.. //nope// 123456 --valid_name-- tv/promo_time</Root>";
    let ids = extract_identifier_strings(sample, 4);
    assert!(ids.contains(&"Root".to_string()));
    assert!(ids.contains(&"attr".to_string()));
    assert!(ids.contains(&"ant_chase_autolaunch".to_string()));
    assert!(ids.contains(&"valid_name".to_string()));
    assert!(ids.contains(&"tv/promo_time".to_string()));
    assert!(
        !ids.iter().any(|s| s == "123456"),
        "digits-only token must be skipped"
    );
    assert!(!ids
        .iter()
        .any(|s| s.contains('{') || s.contains('$') || s.contains(';')));
    assert!(!ids.iter().any(|s| s.contains("..") || s.contains("//")));
}

#[test]
fn decrypted_24byte_entry_table_detection_and_sizing() {
    let mut plain = vec![0u8; 32];
    plain[0..16].copy_from_slice(&GRAPH_MAGIC);
    assert!(has_graph_magic(&plain));

    // Append 3 valid 24-byte entries pointing at offsets 0x100, 0x300, 0x200 (out of order to test sorting)
    let offsets_blocks = [0x10u32, 0x30u32, 0x20u32];
    for (idx, &ob) in offsets_blocks.iter().enumerate() {
        let mut rec = [0u8; 24];
        rec[0..4].copy_from_slice(&((idx as u32 + 1) * 64).to_le_bytes()); // size_hint
        rec[4..8].copy_from_slice(&0u32.to_le_bytes()); // zero0
        rec[8..12].copy_from_slice(&ob.to_le_bytes()); // off_blocks
        rec[12..16].copy_from_slice(&0x0000_ff00u32.to_le_bytes()); // flags
        rec[16..20].copy_from_slice(&(idx as u32).to_le_bytes()); // aux
        rec[20..24].copy_from_slice(&0u32.to_le_bytes()); // zero1
        plain.extend_from_slice(&rec);
    }

    let pack_len = 0x500u64;
    let (at, run) = detect_entry_table(&plain, pack_len, 3);
    assert_eq!(at, 32);
    assert_eq!(run, 3);

    let entries = parse_entry_table(&plain, at, run, 3, pack_len);
    assert_eq!(entries.len(), 3);
    // Offset 0x100 -> next 0x200 => size 0x100
    assert_eq!(entries[0].offset, 0x100);
    assert_eq!(entries[0].size, 0x100);
    // Offset 0x300 -> payload_end 0x500 => size 0x200
    assert_eq!(entries[1].offset, 0x300);
    assert_eq!(entries[1].size, 0x200);
    // Offset 0x200 -> next 0x300 => size 0x100
    assert_eq!(entries[2].offset, 0x200);
    assert_eq!(entries[2].size, 0x100);
}

#[test]
fn header_pso_and_zlib_error_paths() {
    // Header errors
    assert!(Header::parse(&[0u8; 16], 0).is_err()); // truncated
    let mut bad_magic = vec![0u8; 0x80];
    bad_magic[0..4].copy_from_slice(b"RPF8");
    assert!(Header::parse(&bad_magic, 0).is_err());

    let mut bad_split = make_rpf9_pack(1, 0, &[], &[], &[0u8; 16], &[]);
    bad_split[0x08..0x0c].copy_from_slice(&0x30u32.to_le_bytes()); // split < 0x40
    assert!(Header::parse(&bad_split, 0).is_err());

    let mut unaligned_front = make_rpf9_pack(1, 0, &[0u8; 16], &[], &[0u8; 16], &[]);
    unaligned_front[0x08..0x0c].copy_from_slice(&0x48u32.to_le_bytes()); // not 16B aligned
    assert!(Header::parse(&unaligned_front, 0).is_err());

    let mut bad_trailer = make_rpf9_pack(1, 0, &[], &[], &[0u8; 16], &[]);
    bad_trailer[0x0c..0x10].copy_from_slice(&0x200u32.to_le_bytes()); // trailer > payload
    assert!(Header::parse(&bad_trailer, 0).is_err());

    // PSO errors
    assert!(parse_pso_document(b"PSIN", 0, 4).is_err()); // truncated
    assert!(parse_pso_document(b"NOPE\x00\x00\x00\x08", 0, 8).is_err()); // bad opening tag
    assert!(parse_pso_document(b"PSIN\x00\x00\x00\x04", 0, 8).is_err()); // len < 8
    assert!(parse_pso_document(b"PSIN\x00\x00\x01\x00", 0, 8).is_err()); // len > buffer

    // Zlib errors
    assert!(!looks_like_zlib(&[0x78, 0x00])); // fails FCHECK
    assert!(inflate_zlib(&[0x78, 0x00, 0x01, 0, 0, 0xff, 0xff, 0, 0, 0, 1], 0, 1024).is_err());
    // Reserved BTYPE=3 must fail
    assert!(inflate_zlib(&[0x78, 0x01, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01], 0, 1024).is_err());
    // Inflate budget cap enforced
    let big = make_zlib_stored(&vec![b'X'; 4096]);
    assert!(inflate_zlib(&big, 0, 512).is_err());
    assert_eq!(
        inflate_zlib(&big, 0, 4096)
            .expect("exact budget")
            .bytes
            .len(),
        4096
    );
}

#[test]
fn extract_spans_and_magic_sniffer() {
    assert_eq!(sniff_magic(b"9FPRxxxx"), PayloadKind::Rpf9);
    assert_eq!(sniff_magic(b"PSIN\x00\x00\x00\x08"), PayloadKind::Pso);
    assert_eq!(sniff_magic(b"<?xml version=\"1.0\"?>"), PayloadKind::Xml);
    assert_eq!(sniff_magic(b"{\"hello\": 1}"), PayloadKind::Json);
    assert_eq!(sniff_magic(b"TTPFxxxx"), PayloadKind::Ttpf);
    assert_eq!(sniff_magic(b"ADATxxxx"), PayloadKind::Awc);
    assert_eq!(sniff_magic(b"RIFFxxxx"), PayloadKind::Riff);
    assert_eq!(sniff_magic(&[0x8c, 0x0a, 0x00, 0x00]), PayloadKind::Oodle);
    assert_eq!(align_up(0x41), 0x50);

    // Round-trip extract_spans into a unique temp directory and verify non-empty refusal without force
    let mut payload = Vec::new();
    push_aligned(&mut payload, &make_pso_7chunk(&["extract_probe_name"]));
    let raw = make_rpf9_pack(0x4444, 1, &[], &[], &payload, &[]);
    let arch = Archive::from_bytes(raw).expect("parse archive");

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rpf9_rs_test_extract_{stamp}"));
    let _ = fs::remove_dir_all(&dir);

    let n = arch
        .extract_spans(
            &dir,
            Some(0),
            Some(SpanKind::PsoDocument),
            None,
            None,
            false,
        )
        .expect("extract PSO");
    assert_eq!(n, 1);

    // Extracting again into non-empty directory without force must refuse
    assert!(arch
        .extract_spans(
            &dir,
            Some(0),
            Some(SpanKind::PsoDocument),
            None,
            None,
            false
        )
        .is_err());

    // With force=true it succeeds
    let n2 = arch
        .extract_spans(&dir, Some(0), Some(SpanKind::PsoDocument), None, None, true)
        .expect("extract PSO with force");
    assert_eq!(n2, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_inspect_strings_json_truncation_and_hash() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_rpf9");
    let mut payload = Vec::new();
    push_aligned(
        &mut payload,
        &make_pso_7chunk(&[
            "cli_alpha_one",
            "cli_beta_two",
            "CLI_ALPHA_ONE",
            "cli_gamma_three",
        ]),
    );
    let raw = make_rpf9_pack(0x5555, 1, &[], &[], &payload, &[]);

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let rpf_path = std::env::temp_dir().join(format!("rpf9_cli_test_{stamp}.rpf"));
    fs::write(&rpf_path, &raw).expect("write temp synthetic rpf");

    // 1. inspect --json
    let out_ins = Command::new(bin)
        .args(["inspect", rpf_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run rpf9 inspect");
    assert!(out_ins.status.success());
    let ins_str = String::from_utf8_lossy(&out_ins.stdout);
    assert!(ins_str.contains("\"lossless\":true"));

    // 2. strings --json (no default limit, dedups CLI_ALPHA_ONE)
    let out_all = Command::new(bin)
        .args(["strings", rpf_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run rpf9 strings");
    assert!(out_all.status.success());
    let all_str = String::from_utf8_lossy(&out_all.stdout);
    assert!(all_str.contains("\"truncated\": false"));
    assert!(all_str.contains("\"limit\": null"));
    assert!(all_str.contains("\"skipped_raw_spans\": 0"));
    assert!(all_str.contains("cli_alpha_one"));
    assert!(!all_str.contains("CLI_ALPHA_ONE"));

    // 3. strings --limit 2 --json must report truncated: true
    let out_lim = Command::new(bin)
        .args([
            "strings",
            rpf_path.to_str().unwrap(),
            "--limit",
            "2",
            "--json",
        ])
        .output()
        .expect("run rpf9 strings --limit 2");
    assert!(out_lim.status.success());
    let lim_str = String::from_utf8_lossy(&out_lim.stdout);
    assert!(lim_str.contains("\"count\": 2"));
    assert!(lim_str.contains("\"truncated\": true"));
    assert!(lim_str.contains("\"limit\": 2"));

    // 4. hash subcommand
    let out_hash = Command::new(bin)
        .args(["hash", "savedChallengeSets"])
        .output()
        .expect("run rpf9 hash");
    assert!(out_hash.status.success());
    let hash_str = String::from_utf8_lossy(&out_hash.stdout);
    assert!(hash_str.contains("0x0d01aa6b"));

    let _ = fs::remove_file(&rpf_path);
}
