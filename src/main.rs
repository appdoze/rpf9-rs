use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::process;

use rpf9::archive::{parse_span_kind, verify_lossless_partition, Archive, StringScanOptions};
use rpf9::joaat;
use rpf9::pso::extract_ascii_strings;
use rpf9::SpanKind;

fn usage() {
    eprintln!(
        "rpf9 v{} — Zero-dependency clean-room Rust reader for RAGE9 RPF9 (9FPR) archives\n\
\n\
Usage:\n\
  rpf9 inspect <archive.rpf> [--json]\n\
  rpf9 list    <archive.rpf> [--pack N] [--kind pso|zlib|nested|raw|zero] [--limit N] [--json]\n\
  rpf9 extract <archive.rpf> --out <dir> [--pack N] [--kind pso|zlib|raw] [--index N] [--limit N] [--force]\n\
  rpf9 dump    <archive.rpf> --offset <0x...> [--pack N] [--raw | --hexdump [--max 256]]\n\
  rpf9 pso     <archive.rpf> [--pack N] [--index N | --offset <0x...>] [--strings] [--json]\n\
  rpf9 strings <archive.rpf> [--pack N] [--min-len 4] [--match-hashes <file>] [--limit N] [--include-raw] [--all-ascii] [--keep-case-dupes] [--json]\n\
               (default: decoded PSO/zlib/XML/text spans, identifier filter, lowercase dedup;\n\
                pass --include-raw to also scan plain text inside undecoded binary spans)\n\
  rpf9 hash    <text>\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_usize_arg(raw: &str) -> Result<usize, String> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).map_err(|_| format!("invalid hex integer: {raw}"))
    } else {
        t.parse::<usize>()
            .map_err(|_| format!("invalid integer: {raw}"))
    }
}

fn print_hexdump(bytes: &[u8], max_bytes: usize) {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    for (row, chunk) in slice.chunks(16).enumerate() {
        print!("{:08x}  ", row * 16);
        for i in 0..16 {
            if let Some(&b) = chunk.get(i) {
                print!("{b:02x} ");
            } else {
                print!("   ");
            }
            if i == 7 {
                print!(" ");
            }
        }
        print!(" |");
        for &b in chunk {
            let c = if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            };
            print!("{c}");
        }
        println!("|");
    }
    if bytes.len() > max_bytes {
        println!(
            "... ({} more bytes omitted; pass --max to view more)",
            bytes.len() - max_bytes
        );
    }
}

fn load_hash_file(path: &str) -> Result<HashSet<u32>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read hash file {path}: {e}"))?;
    let mut set = HashSet::new();
    for line in text.lines() {
        for tok in line.split(|c: char| c.is_whitespace() || c == ',' || c == '\t' || c == ';') {
            if let Some(h) = joaat::parse_hash(tok) {
                set.insert(h);
            }
        }
    }
    if set.is_empty() {
        return Err(format!("no valid 32-bit hex hashes found in {path}"));
    }
    Ok(set)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        usage();
        return;
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("rpf9 {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let code = match run(&args) {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("error: {msg}");
            1
        }
    };
    process::exit(code);
}

fn run(args: &[String]) -> Result<(), String> {
    let cmd = args[0].as_str();
    let rest = &args[1..];

    match cmd {
        "hash" => {
            if rest.is_empty() {
                return Err("hash requires a string argument".into());
            }
            let input = rest.join(" ");
            let hl = joaat::hash(&input);
            let he = joaat::hash_exact(&input);
            println!("input:       {input}");
            println!("joaat_lower: 0x{hl:08x}  ($0x{hl:08x})");
            println!("joaat_exact: 0x{he:08x}  ($0x{he:08x})");
            Ok(())
        }

        "inspect" => {
            let mut file = None;
            let mut as_json = false;
            for a in rest {
                if a == "--json" {
                    as_json = true;
                } else if !a.starts_with('-') && file.is_none() {
                    file = Some(a.clone());
                } else {
                    return Err(format!("unknown argument: {a}"));
                }
            }
            let path = file.ok_or("inspect requires <archive.rpf>")?;
            let arch = Archive::open(&path).map_err(|e| e.to_string())?;
            let (by_span, by_payload) = arch.summary_counts();

            if as_json {
                println!("{{");
                println!("  \"file\": {},", json_escape(&path));
                println!("  \"size_bytes\": {},", arch.data().len());
                println!("  \"pack_count\": {},", arch.packs().len());
                println!("  \"packs\": [");
                for (i, p) in arch.packs().iter().enumerate() {
                    let pr = p.payload_range();
                    let comma = if i + 1 < arch.packs().len() { "," } else { "" };
                    println!(
                        "    {{\"index\":{},\"parent\":{},\"depth\":{},\"start\":\"0x{:x}\",\"end\":\"0x{:x}\",\"size\":{},\"payload_start\":\"0x{:x}\",\"split\":\"0x{:x}\",\"trailer_size\":{},\"entry_count\":{},\"flags\":\"0x{:x}\",\"version\":[{},{}],\"id\":\"0x{:016x}\",\"payload_bytes\":{},\"spans\":{},\"content_spans\":{},\"lossless\":{}}}{comma}",
                        p.index,
                        p.parent.map(|v| v.to_string()).unwrap_or_else(|| "null".into()),
                        p.depth,
                        p.start,
                        p.end,
                        p.end - p.start,
                        p.header.payload_start,
                        p.header.split,
                        p.header.trailer_size,
                        p.header.entry_count,
                        p.header.flags,
                        p.header.version_high,
                        p.header.version_low,
                        p.header.id,
                        pr.end - pr.start,
                        p.spans.len(),
                        p.content_span_count(),
                        verify_lossless_partition(p)
                    );
                }
                println!("  ],");
                print!("  \"spans_by_kind\": {{");
                for (i, (k, v)) in by_span.iter().enumerate() {
                    if i > 0 {
                        print!(",");
                    }
                    print!("{}:{}", json_escape(k), v);
                }
                println!("}},");
                print!("  \"payloads_by_magic\": {{");
                for (i, (k, v)) in by_payload.iter().enumerate() {
                    if i > 0 {
                        print!(",");
                    }
                    print!("{}:{}", json_escape(k), v);
                }
                println!("}}");
                println!("}}");
            } else {
                println!(
                    "RPF9 Archive: {} ({} bytes, {} pack(s))",
                    path,
                    arch.data().len(),
                    arch.packs().len()
                );
                for p in arch.packs() {
                    let indent = "  ".repeat(p.depth);
                    let pr = p.payload_range();
                    println!(
                        "{indent}Pack #{} @ 0x{:08x}..0x{:08x} ({} bytes) | entries={} | v{}.{} | flags=0x{:x} | frontA={}B frontB={}B trailer={}B | payload={}B | spans={} (content={}, lossless={})",
                        p.index,
                        p.start,
                        p.end,
                        p.end - p.start,
                        p.header.entry_count,
                        p.header.version_high,
                        p.header.version_low,
                        p.header.flags,
                        p.header.front_a_range().len(),
                        p.header.front_b_range().len(),
                        p.header.trailer_size,
                        pr.end - pr.start,
                        p.spans.len(),
                        p.content_span_count(),
                        verify_lossless_partition(p)
                    );
                }
                println!("Spans by kind: {:?}", by_span);
                println!("Payloads by magic: {:?}", by_payload);
            }
            Ok(())
        }

        "list" => {
            let mut file = None;
            let mut pack_filter = None;
            let mut kind_filter = None;
            let mut limit = None;
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--pack" => {
                        i += 1;
                        pack_filter = Some(parse_usize_arg(
                            rest.get(i).ok_or("--pack requires a value")?,
                        )?);
                    }
                    "--kind" => {
                        i += 1;
                        let k = rest.get(i).ok_or("--kind requires a value")?;
                        if !k.eq_ignore_ascii_case("all") {
                            kind_filter = Some(
                                parse_span_kind(k)
                                    .ok_or_else(|| format!("unknown span kind: {k}"))?,
                            );
                        }
                    }
                    "--limit" => {
                        i += 1;
                        limit = Some(parse_usize_arg(
                            rest.get(i).ok_or("--limit requires a value")?,
                        )?);
                    }
                    "--json" => as_json = true,
                    a if !a.starts_with('-') && file.is_none() => file = Some(a.to_string()),
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let path = file.ok_or("list requires <archive.rpf>")?;
            let arch = Archive::open(&path).map_err(|e| e.to_string())?;
            let mut rows = Vec::new();
            for p in arch.packs() {
                if let Some(pf) = pack_filter {
                    if p.index != pf {
                        continue;
                    }
                }
                for sp in &p.spans {
                    if let Some(kf) = kind_filter {
                        if sp.kind != kf {
                            continue;
                        }
                    }
                    rows.push((p.index, sp));
                    if let Some(lim) = limit {
                        if rows.len() >= lim {
                            break;
                        }
                    }
                }
                if let Some(lim) = limit {
                    if rows.len() >= lim {
                        break;
                    }
                }
            }
            if as_json {
                println!("[");
                for (idx, (pidx, sp)) in rows.iter().enumerate() {
                    let comma = if idx + 1 < rows.len() { "," } else { "" };
                    println!(
                        "  {{\"pack\":{pidx},\"index\":{},\"kind\":{},\"magic\":{},\"start\":\"0x{:08x}\",\"end\":\"0x{:08x}\",\"stored\":{},\"decoded\":{},\"parts\":{}}}{comma}",
                        sp.index,
                        json_escape(sp.kind.as_str()),
                        json_escape(sp.payload_kind.label()),
                        sp.start,
                        sp.end,
                        sp.stored_bytes,
                        sp.decoded_bytes.map(|v| v.to_string()).unwrap_or_else(|| "null".into()),
                        sp.part_count
                    );
                }
                println!("]");
            } else {
                println!(
                    "{:<5} {:<6} {:<12} {:<7} {:<12} {:<10} {:<10} PARTS",
                    "PACK", "INDEX", "KIND", "MAGIC", "OFFSET", "STORED", "DECODED"
                );
                for (pidx, sp) in rows {
                    let dec = sp
                        .decoded_bytes
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".into());
                    println!(
                        "{:<5} {:<6} {:<12} {:<7} 0x{:08x}   {:<10} {:<10} {}",
                        pidx,
                        sp.index,
                        sp.kind.as_str(),
                        sp.payload_kind.label(),
                        sp.start,
                        sp.stored_bytes,
                        dec,
                        sp.part_count
                    );
                }
            }
            Ok(())
        }

        "extract" => {
            let mut file = None;
            let mut out_dir = None;
            let mut pack_filter = None;
            let mut kind_filter = None;
            let mut index_filter = None;
            let mut limit = None;
            let mut force = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--out" => {
                        i += 1;
                        out_dir = Some(rest.get(i).ok_or("--out requires a directory")?.clone());
                    }
                    "--pack" => {
                        i += 1;
                        pack_filter = Some(parse_usize_arg(
                            rest.get(i).ok_or("--pack requires a value")?,
                        )?);
                    }
                    "--kind" => {
                        i += 1;
                        let k = rest.get(i).ok_or("--kind requires a value")?;
                        if !k.eq_ignore_ascii_case("all") {
                            kind_filter = Some(
                                parse_span_kind(k)
                                    .ok_or_else(|| format!("unknown span kind: {k}"))?,
                            );
                        }
                    }
                    "--index" => {
                        i += 1;
                        index_filter = Some(parse_usize_arg(
                            rest.get(i).ok_or("--index requires a value")?,
                        )?);
                    }
                    "--limit" => {
                        i += 1;
                        limit = Some(parse_usize_arg(
                            rest.get(i).ok_or("--limit requires a value")?,
                        )?);
                    }
                    "--force" => force = true,
                    a if !a.starts_with('-') && file.is_none() => file = Some(a.to_string()),
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let path = file.ok_or("extract requires <archive.rpf>")?;
            let out = out_dir.ok_or("extract requires --out <dir>")?;
            let arch = Archive::open(&path).map_err(|e| e.to_string())?;
            let n = arch
                .extract_spans(&out, pack_filter, kind_filter, index_filter, limit, force)
                .map_err(|e| e.to_string())?;
            println!("Extracted {n} span(s) to {out}");
            Ok(())
        }

        "dump" => {
            let mut file = None;
            let mut offset = None;
            let mut pack_filter = None;
            let mut raw = false;
            let mut max_hex = 256usize;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--offset" => {
                        i += 1;
                        offset = Some(parse_usize_arg(
                            rest.get(i).ok_or("--offset requires a value")?,
                        )?);
                    }
                    "--pack" => {
                        i += 1;
                        pack_filter = Some(parse_usize_arg(
                            rest.get(i).ok_or("--pack requires a value")?,
                        )?);
                    }
                    "--raw" => raw = true,
                    "--hexdump" => raw = false,
                    "--max" => {
                        i += 1;
                        max_hex = parse_usize_arg(rest.get(i).ok_or("--max requires a value")?)?;
                    }
                    a if !a.starts_with('-') && file.is_none() => file = Some(a.to_string()),
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let path = file.ok_or("dump requires <archive.rpf>")?;
            let off = offset.ok_or("dump requires --offset <0x...>")?;
            let arch = Archive::open(&path).map_err(|e| e.to_string())?;
            let (pidx, sp) = arch
                .find_span_by_offset(pack_filter, off)
                .ok_or_else(|| format!("no span starting at 0x{off:x}"))?;
            let bytes = arch.read_span(sp).map_err(|e| e.to_string())?;
            if raw {
                io::stdout()
                    .write_all(&bytes)
                    .map_err(|e| format!("write stdout: {e}"))?;
            } else {
                println!(
                    "Pack #{} span #{} ({}, magic={}) @ 0x{:08x} ({} decoded bytes):",
                    pidx,
                    sp.index,
                    sp.kind.as_str(),
                    sp.payload_kind.label(),
                    sp.start,
                    bytes.len()
                );
                print_hexdump(&bytes, max_hex);
            }
            Ok(())
        }

        "pso" => {
            let mut file = None;
            let mut pack_filter = None;
            let mut index_filter = None;
            let mut offset_filter = None;
            let mut show_strings = false;
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--pack" => {
                        i += 1;
                        pack_filter = Some(parse_usize_arg(
                            rest.get(i).ok_or("--pack requires a value")?,
                        )?);
                    }
                    "--index" => {
                        i += 1;
                        index_filter = Some(parse_usize_arg(
                            rest.get(i).ok_or("--index requires a value")?,
                        )?);
                    }
                    "--offset" => {
                        i += 1;
                        offset_filter = Some(parse_usize_arg(
                            rest.get(i).ok_or("--offset requires a value")?,
                        )?);
                    }
                    "--strings" => show_strings = true,
                    "--json" => as_json = true,
                    a if !a.starts_with('-') && file.is_none() => file = Some(a.to_string()),
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let path = file.ok_or("pso requires <archive.rpf>")?;
            let arch = Archive::open(&path).map_err(|e| e.to_string())?;

            let target = if let Some(off) = offset_filter {
                arch.find_span_by_offset(pack_filter, off)
            } else {
                let mut found = None;
                for p in arch.packs() {
                    if let Some(pf) = pack_filter {
                        if p.index != pf {
                            continue;
                        }
                    }
                    for sp in &p.spans {
                        if let Some(ix) = index_filter {
                            if sp.index == ix {
                                found = Some((p.index, sp));
                                break;
                            }
                        } else if sp.kind == SpanKind::PsoDocument {
                            found = Some((p.index, sp));
                            break;
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                }
                found
            };

            let (pidx, sp) = target.ok_or("no matching PSO span found")?;
            let (doc, bytes) = arch.read_pso(sp).map_err(|e| e.to_string())?;
            let strings = if show_strings {
                extract_ascii_strings(&bytes, 4)
            } else {
                Vec::new()
            };

            if as_json {
                println!("{{");
                println!("  \"pack\": {pidx},");
                println!("  \"span_index\": {},", sp.index);
                println!("  \"offset\": \"0x{:08x}\",", sp.start);
                println!("  \"total_bytes\": {},", doc.total_len);
                println!("  \"chunks\": [");
                for (ci, ch) in doc.chunks.iter().enumerate() {
                    let comma = if ci + 1 < doc.chunks.len() { "," } else { "" };
                    println!(
                        "    {{\"tag\":{},\"rel_offset\":\"0x{:x}\",\"length\":{}}}{comma}",
                        json_escape(ch.tag_str()),
                        ch.rel_offset,
                        ch.length
                    );
                }
                println!("  ]");
                println!("}}");
            } else {
                println!(
                    "PSO Document (Pack #{} span #{} @ 0x{:08x}, {} bytes, {} chunks):",
                    pidx,
                    sp.index,
                    sp.start,
                    doc.total_len,
                    doc.chunks.len()
                );
                for ch in &doc.chunks {
                    println!(
                        "  {}  +0x{:06x}  {} bytes (0x{:x})",
                        ch.tag_str(),
                        ch.rel_offset,
                        ch.length,
                        ch.length
                    );
                }
                if show_strings {
                    println!("Strings ({}):", strings.len());
                    for s in &strings {
                        println!("  0x{:08x}  {}", joaat::hash(s), s);
                    }
                }
            }
            Ok(())
        }

        "strings" => {
            let mut file = None;
            let mut opts = StringScanOptions::default();
            let mut hash_file = None;
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--pack" => {
                        i += 1;
                        opts.pack_filter = Some(parse_usize_arg(
                            rest.get(i).ok_or("--pack requires a value")?,
                        )?);
                    }
                    "--min-len" => {
                        i += 1;
                        opts.min_len =
                            parse_usize_arg(rest.get(i).ok_or("--min-len requires a value")?)?;
                    }
                    "--match-hashes" => {
                        i += 1;
                        hash_file = Some(
                            rest.get(i)
                                .ok_or("--match-hashes requires a file path")?
                                .clone(),
                        );
                    }
                    "--limit" => {
                        i += 1;
                        let n = parse_usize_arg(rest.get(i).ok_or("--limit requires a value")?)?;
                        opts.limit = if n == 0 { None } else { Some(n) };
                    }
                    "--include-raw" => opts.include_raw = true,
                    "--all-ascii" => opts.ident_only = false,
                    "--keep-case-dupes" => opts.dedup_lower_hash = false,
                    "--json" => as_json = true,
                    a if !a.starts_with('-') && file.is_none() => file = Some(a.to_string()),
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let path = file.ok_or("strings requires <archive.rpf>")?;
            let want = match hash_file {
                Some(ref hf) => Some(load_hash_file(hf)?),
                None => None,
            };
            let arch = Archive::open(&path).map_err(|e| e.to_string())?;
            let res = arch.scan_strings_with_options(&opts, want.as_ref());
            if as_json {
                println!("{{");
                println!("  \"count\": {},", res.matches.len());
                println!("  \"truncated\": {},", res.truncated);
                println!(
                    "  \"limit\": {},",
                    res.limit
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "null".into())
                );
                println!("  \"skipped_raw_spans\": {},", res.skipped_raw_spans);
                println!("  \"matches\": [");
                for (hi, h) in res.matches.iter().enumerate() {
                    let comma = if hi + 1 < res.matches.len() { "," } else { "" };
                    println!(
                        "    {{\"pack\":{},\"span\":{},\"offset\":\"0x{:08x}\",\"joaat_lower\":\"0x{:08x}\",\"joaat_exact\":\"0x{:08x}\",\"text\":{}}}{comma}",
                        h.pack_index,
                        h.span_index,
                        h.span_offset,
                        h.joaat_lower,
                        h.joaat_exact,
                        json_escape(&h.text)
                    );
                }
                println!("  ]");
                println!("}}");
            } else {
                for h in &res.matches {
                    println!(
                        "pack={:<2} span={:<5} @0x{:08x}  0x{:08x} (exact 0x{:08x})  {}",
                        h.pack_index,
                        h.span_index,
                        h.span_offset,
                        h.joaat_lower,
                        h.joaat_exact,
                        h.text
                    );
                }
                if res.truncated {
                    eprintln!(
                        "Total matched strings: {} (truncated at --limit {}; omit --limit or pass --limit 0 for all)",
                        res.matches.len(),
                        res.limit.unwrap_or(0)
                    );
                } else {
                    eprintln!("Total matched strings: {}", res.matches.len());
                }
                if res.skipped_raw_spans > 0 {
                    eprintln!(
                        "Note: skipped {} undecoded raw binary span(s); pass --include-raw to also scan plain text inside binary assets",
                        res.skipped_raw_spans
                    );
                }
            }
            Ok(())
        }

        other => Err(format!("unknown subcommand {other:?} (run `rpf9 --help`)")),
    }
}
