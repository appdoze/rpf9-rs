//! Clean-room, zero-dependency Rust reader and inspector for RAGE9 RPF9 (`9FPR`) archives.
//!
//! This crate intentionally bundles **zero** proprietary keys or decryption tables.
//! It parses RPF9 container headers, discovers nested `9FPR` packs recursively,
//! partitions payloads into lossless 16-byte-aligned spans (`NestedRpf9`, `PsoDocument`,
//! `ZlibChain` with 64 KiB page stitching, `ZeroRun`, and `RawSpan`), inspects RAGE9
//! `PSIN` PSO documents, and extracts strings / JOAAT-32 hash matches.
//!
//! For archives whose metadata tables have been decrypted externally, [`entry`] also
//! provides 24-byte entry-table detection and parsing.

pub mod archive;
pub mod entry;
pub mod error;
pub mod header;
pub mod joaat;
pub mod pso;
pub mod spans;
pub mod zlib;

/// Little-endian 4-byte RPF9 magic (`b"9FPR"` = `0x52504639`).
pub const MAGIC: [u8; 4] = *b"9FPR";

/// Fixed primary RPF9 header size in bytes (`0x40`).
pub const HEADER_SIZE: usize = 0x40;

/// Metadata record alignment / block granularity in bytes (`0x10`).
pub const ALIGN: usize = 0x10;

pub use archive::{Archive, Pack, StringMatch, StringScanOptions, StringScanResult};
pub use entry::Entry;
pub use error::{Error, Result};
pub use header::Header;
pub use pso::{PsoChunk, PsoDocument};
pub use spans::{sniff_magic, PayloadKind, Span, SpanKind};
