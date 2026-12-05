# `rpf9-rs` — Clean-Room, Zero-Dependency Rust RPF9 (`9FPR`) Reader

A standalone, **100% pure-Rust standard library** (`[dependencies]` intentionally empty) library and CLI for inspecting, partitioning, decompressing, and analyzing **RAGE9 RPF9 (`9FPR` / `0x52504639`)** archives.

## Design Principles
- **Zero third-party dependencies:** Includes a clean-room RFC 1950 (zlib) + RFC 1951 (DEFLATE) inflater with Adler-32 checksum verification, RAGE9 PSO chunk parser, and JOAAT-32 hasher using only `std`.
- **Zero embedded keys or copyrighted assets:** Never bundles proprietary encryption keys, decryption tables, or game files.
- **Recursive nested-pack support:** Automatically discovers and recursively parses embedded `9FPR` sub-archives (such as the nested packs inside `script_concat.rpf`).
- **Lossless payload accounting:** Partitions every pack's payload range into non-overlapping, gap-free spans (`NestedRpf9`, `PsoDocument`, `ZlibChain` with 64 KiB page stitching, `ZeroRun`, and `RawSpan`).
- **Optional external table parser:** Includes a 24-byte entry-table detector and parser (`rpf9::entry`) for callers who decrypt Front A/B metadata externally.

## Build & Test

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

## CLI Usage

```powershell
# Inspect archive & nested pack tree (add --json for machine-readable output)
.\target\release\rpf9.exe inspect .\script_concat.rpf
.\target\release\rpf9.exe inspect .\script_concat.rpf --json

# List recovered spans / PSO documents / zlib chains
.\target\release\rpf9.exe list .\script_concat.rpf --pack 2 --kind pso --limit 25

# Deep-inspect a RAGE9 PSO document (PSIN / LSCH / LENM / PMAP / STRS...)
.\target\release\rpf9.exe pso .\script_concat.rpf --pack 2 --index 0 --strings

# Hexdump or raw-dump a span by offset
.\target\release\rpf9.exe dump .\script_concat.rpf --offset 0x00381420 --hexdump --max 256

# Extract decoded spans safely (refuses non-empty --out without --force)
.\target\release\rpf9.exe extract .\script_concat.rpf --pack 2 --kind pso --limit 10 --out .\extracted

# Extract name-like strings & match JOAAT-32 hashes (no default limit; merges case variants)
# Default scans decoded spans only (PSO, inflated zlib, plain XML/JSON/text).
# Pass --include-raw to also search plain text embedded inside undecoded binary spans
# (finds additional venue, skeleton, and trigger names in archives like common.rpf while
# keeping the identifier filter active). Other options: --limit N, --all-ascii, --keep-case-dupes, --json
.\target\release\rpf9.exe strings .\script_concat.rpf --min-len 4 --match-hashes .\unknown_hashes.txt
.\target\release\rpf9.exe strings .\common.rpf --include-raw --min-len 4 --match-hashes .\unknown_hashes.txt

# Compute both lowercase and case-sensitive JOAAT-32 hashes
.\target\release\rpf9.exe hash savedChallengeSets
```

## Credits & Format References
Container layout and public RPF9 documentation informed by community reverse-engineering specifications:
- `lynxnathan/rage-tools-vi` (MIT) — RPF9 header & lossless span-accounting documentation
- `zeozeozeo/rpf9` (Unlicense) — RPF9 header, 24-byte entry-table layout, and 64 KiB paged zlib chaining notes
