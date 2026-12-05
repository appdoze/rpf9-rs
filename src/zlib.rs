//! Pure-Rust, zero-dependency RFC 1950 (zlib) + RFC 1951 (DEFLATE) inflater
//! with Adler-32 checksum verification and exact consumed-byte tracking.

use crate::error::{Error, Result};

/// Result of successfully inflating a single RFC 1950 zlib stream.
#[derive(Debug, Clone)]
pub struct Inflated {
    pub bytes: Vec<u8>,
    pub consumed: usize,
}

/// Fast header check for an RFC 1950 zlib stream (CM=8, CINFO<=7, FCHECK % 31 == 0, no FDICT).
pub fn looks_like_zlib(data: &[u8]) -> bool {
    if data.len() < 6 {
        return false;
    }
    let cmf = data[0];
    let flg = data[1];
    let cm = cmf & 0x0f;
    let cinfo = cmf >> 4;
    let fdict = (flg & 0x20) != 0;
    cm == 8 && cinfo <= 7 && !fdict && ((u16::from(cmf) << 8) | u16::from(flg)) % 31 == 0
}

/// Computes RFC 1950 Adler-32 checksum.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

/// Inflates a single RFC 1950 zlib stream starting at `data[0]`, verifying its
/// trailing big-endian Adler-32 checksum and enforcing `max_out` bytes.
pub fn inflate_zlib(data: &[u8], base_offset: usize, max_out: usize) -> Result<Inflated> {
    if !looks_like_zlib(data) {
        return Err(Error::Zlib {
            at: base_offset,
            message: "invalid zlib header".into(),
        });
    }
    let mut reader = BitReader::new(&data[2..]);
    let mut out = Vec::new();
    inflate_deflate(&mut reader, &mut out, base_offset, max_out)?;
    reader.align_to_byte();
    let trailer_pos = 2 + reader.byte_pos();
    if trailer_pos + 4 > data.len() {
        return Err(Error::Zlib {
            at: base_offset,
            message: "truncated Adler-32 trailer".into(),
        });
    }
    let expected = u32::from_be_bytes([
        data[trailer_pos],
        data[trailer_pos + 1],
        data[trailer_pos + 2],
        data[trailer_pos + 3],
    ]);
    let actual = adler32(&out);
    if actual != expected {
        return Err(Error::Zlib {
            at: base_offset,
            message: format!("Adler-32 mismatch: got 0x{actual:08x}, expected 0x{expected:08x}"),
        });
    }
    Ok(Inflated {
        bytes: out,
        consumed: trailer_pos + 4,
    })
}

struct BitReader<'a> {
    buf: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn ensure(&mut self, n: u32) -> bool {
        while self.bit_cnt < n && self.pos < self.buf.len() {
            self.bit_buf |= u64::from(self.buf[self.pos]) << self.bit_cnt;
            self.pos += 1;
            self.bit_cnt += 8;
        }
        self.bit_cnt >= n
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        if !self.ensure(n) {
            return None;
        }
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Some(val)
    }

    #[inline]
    fn align_to_byte(&mut self) {
        let discard = self.bit_cnt & 7;
        self.bit_buf >>= discard;
        self.bit_cnt -= discard;
    }

    /// Current unread byte index inside `self.buf` (requires byte alignment).
    fn byte_pos(&self) -> usize {
        self.pos - (self.bit_cnt as usize / 8)
    }

    fn read_aligned_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        self.align_to_byte();
        let start = self.byte_pos();
        let end = start.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        self.pos = end;
        self.bit_buf = 0;
        self.bit_cnt = 0;
        Some(&self.buf[start..end])
    }
}

const MAX_BITS: usize = 15;

struct HuffTree {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffTree {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let l = len as usize;
            if l > MAX_BITS {
                return None;
            }
            if l > 0 {
                counts[l] += 1;
            }
        }
        // Check over-subscribed tree (RFC 1951 section 3.2.2)
        let mut left: i32 = 1;
        for &c in &counts[1..=MAX_BITS] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return None;
            }
        }
        let mut offsets = [0u16; MAX_BITS + 1];
        let mut total: u16 = 0;
        for bits in 1..=MAX_BITS {
            offsets[bits] = total;
            total = total.checked_add(counts[bits])?;
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = len as usize;
            if l > 0 {
                let idx = offsets[l] as usize;
                symbols[idx] = sym as u16;
                offsets[l] += 1;
            }
        }
        Some(Self { counts, symbols })
    }

    #[inline]
    fn decode(&self, r: &mut BitReader<'_>) -> Option<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for bits in 1..=MAX_BITS {
            let bit = r.read_bits(1)? as i32;
            code |= bit;
            let count = i32::from(self.counts[bits]);
            if code - count < first {
                return self.symbols.get((index + (code - first)) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

fn fixed_trees() -> (HuffTree, HuffTree) {
    let mut lit_lens = [0u8; 288];
    lit_lens[0..=143].fill(8);
    lit_lens[144..=255].fill(9);
    lit_lens[256..=279].fill(7);
    lit_lens[280..=287].fill(8);
    let dist_lens = [5u8; 32];
    (
        HuffTree::from_lengths(&lit_lens).unwrap(),
        HuffTree::from_lengths(&dist_lens).unwrap(),
    )
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn decode_dynamic_trees(r: &mut BitReader<'_>, at: usize) -> Result<(HuffTree, HuffTree)> {
    let hlit = r.read_bits(5).ok_or_else(|| Error::Zlib {
        at,
        message: "truncated dynamic header (HLIT)".into(),
    })? as usize
        + 257;
    let hdist = r.read_bits(5).ok_or_else(|| Error::Zlib {
        at,
        message: "truncated dynamic header (HDIST)".into(),
    })? as usize
        + 1;
    let hclen = r.read_bits(4).ok_or_else(|| Error::Zlib {
        at,
        message: "truncated dynamic header (HCLEN)".into(),
    })? as usize
        + 4;
    if hlit > 286 || hdist > 30 {
        return Err(Error::Zlib {
            at,
            message: "invalid HLIT/HDIST".into(),
        });
    }
    let mut cl_lens = [0u8; 19];
    for &idx in &CL_ORDER[..hclen] {
        cl_lens[idx] = r.read_bits(3).ok_or_else(|| Error::Zlib {
            at,
            message: "truncated code-length table".into(),
        })? as u8;
    }
    let cl_tree = HuffTree::from_lengths(&cl_lens).ok_or_else(|| Error::Zlib {
        at,
        message: "invalid code-length Huffman tree".into(),
    })?;

    let total = hlit + hdist;
    let mut lens = Vec::with_capacity(total);
    while lens.len() < total {
        let sym = cl_tree.decode(r).ok_or_else(|| Error::Zlib {
            at,
            message: "invalid code-length symbol".into(),
        })?;
        match sym {
            0..=15 => lens.push(sym as u8),
            16 => {
                let prev = *lens.last().ok_or_else(|| Error::Zlib {
                    at,
                    message: "repeat code 16 with no previous length".into(),
                })?;
                let rep = r.read_bits(2).ok_or_else(|| Error::Zlib {
                    at,
                    message: "truncated repeat 16".into(),
                })? as usize
                    + 3;
                if lens.len() + rep > total {
                    return Err(Error::Zlib {
                        at,
                        message: "repeat 16 overflows length table".into(),
                    });
                }
                lens.resize(lens.len() + rep, prev);
            }
            17 => {
                let rep = r.read_bits(3).ok_or_else(|| Error::Zlib {
                    at,
                    message: "truncated repeat 17".into(),
                })? as usize
                    + 3;
                if lens.len() + rep > total {
                    return Err(Error::Zlib {
                        at,
                        message: "repeat 17 overflows length table".into(),
                    });
                }
                lens.resize(lens.len() + rep, 0);
            }
            18 => {
                let rep = r.read_bits(7).ok_or_else(|| Error::Zlib {
                    at,
                    message: "truncated repeat 18".into(),
                })? as usize
                    + 11;
                if lens.len() + rep > total {
                    return Err(Error::Zlib {
                        at,
                        message: "repeat 18 overflows length table".into(),
                    });
                }
                lens.resize(lens.len() + rep, 0);
            }
            _ => {
                return Err(Error::Zlib {
                    at,
                    message: format!("unexpected code-length symbol {sym}"),
                });
            }
        }
    }
    if lens[256] == 0 {
        return Err(Error::Zlib {
            at,
            message: "missing end-of-block symbol 256".into(),
        });
    }
    let lit_tree = HuffTree::from_lengths(&lens[..hlit]).ok_or_else(|| Error::Zlib {
        at,
        message: "invalid literal/length Huffman tree".into(),
    })?;
    let dist_tree = HuffTree::from_lengths(&lens[hlit..]).ok_or_else(|| Error::Zlib {
        at,
        message: "invalid distance Huffman tree".into(),
    })?;
    Ok((lit_tree, dist_tree))
}

fn inflate_deflate(
    r: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    at: usize,
    max_out: usize,
) -> Result<()> {
    loop {
        let bfinal = r.read_bits(1).ok_or_else(|| Error::Zlib {
            at,
            message: "unexpected EOF reading BFINAL".into(),
        })?;
        let btype = r.read_bits(2).ok_or_else(|| Error::Zlib {
            at,
            message: "unexpected EOF reading BTYPE".into(),
        })?;

        match btype {
            0 => {
                let hdr = r.read_aligned_bytes(4).ok_or_else(|| Error::Zlib {
                    at,
                    message: "truncated stored block header".into(),
                })?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err(Error::Zlib {
                        at,
                        message: "stored block LEN/NLEN mismatch".into(),
                    });
                }
                if out.len().saturating_add(len as usize) > max_out {
                    return Err(Error::Zlib {
                        at,
                        message: format!("output exceeds safety cap ({max_out} bytes)"),
                    });
                }
                let raw = r
                    .read_aligned_bytes(len as usize)
                    .ok_or_else(|| Error::Zlib {
                        at,
                        message: "truncated stored block payload".into(),
                    })?;
                out.extend_from_slice(raw);
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()
                } else {
                    decode_dynamic_trees(r, at)?
                };
                loop {
                    let sym = lit_tree.decode(r).ok_or_else(|| Error::Zlib {
                        at,
                        message: "invalid literal/length Huffman code".into(),
                    })?;
                    match sym {
                        0..=255 => {
                            if out.len() >= max_out {
                                return Err(Error::Zlib {
                                    at,
                                    message: format!("output exceeds safety cap ({max_out} bytes)"),
                                });
                            }
                            out.push(sym as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let li = (sym - 257) as usize;
                            let extra_l = r.read_bits(LEN_EXTRA[li]).ok_or_else(|| Error::Zlib {
                                at,
                                message: "truncated length extra bits".into(),
                            })? as usize;
                            let length = LEN_BASE[li] as usize + extra_l;

                            let dsym = dist_tree.decode(r).ok_or_else(|| Error::Zlib {
                                at,
                                message: "invalid distance Huffman code".into(),
                            })? as usize;
                            if dsym >= 30 {
                                return Err(Error::Zlib {
                                    at,
                                    message: format!("invalid distance symbol {dsym}"),
                                });
                            }
                            let extra_d =
                                r.read_bits(DIST_EXTRA[dsym]).ok_or_else(|| Error::Zlib {
                                    at,
                                    message: "truncated distance extra bits".into(),
                                })? as usize;
                            let dist = DIST_BASE[dsym] as usize + extra_d;
                            if dist == 0 || dist > out.len() {
                                return Err(Error::Zlib {
                                    at,
                                    message: format!(
                                        "distance {dist} exceeds output length {}",
                                        out.len()
                                    ),
                                });
                            }
                            if out.len().saturating_add(length) > max_out {
                                return Err(Error::Zlib {
                                    at,
                                    message: format!("output exceeds safety cap ({max_out} bytes)"),
                                });
                            }
                            out.reserve(length);
                            let base = out.len() - dist;
                            for i in 0..length {
                                let b = out[base + i];
                                out.push(b);
                            }
                        }
                        _ => {
                            return Err(Error::Zlib {
                                at,
                                message: format!("invalid literal/length symbol {sym}"),
                            });
                        }
                    }
                }
            }
            _ => {
                return Err(Error::Zlib {
                    at,
                    message: "reserved DEFLATE BTYPE=3".into(),
                });
            }
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflate_fixed_and_stored_vectors() {
        // Python zlib.compress(b"Hello RPF9 World! " * 8, level=6)
        let fixed_hello: &[u8] = &[
            0x78, 0x9c, 0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0x08, 0x0a, 0x70, 0xb3, 0x54, 0x08,
            0xcf, 0x2f, 0xca, 0x49, 0x51, 0x54, 0xf0, 0x18, 0x50, 0x11, 0x00, 0xd0, 0x6c, 0x2c,
            0xf1,
        ];
        let want = b"Hello RPF9 World! ".repeat(8);
        assert!(looks_like_zlib(fixed_hello));
        let res = inflate_zlib(fixed_hello, 0, 1 << 20).expect("inflate fixed");
        assert_eq!(res.bytes, want);
        assert_eq!(res.consumed, fixed_hello.len());

        // Stored (uncompressed) zlib stream (level=0) for b"PSIN\x00\x00\x00\x10"
        let payload = b"PSIN\x00\x00\x00\x10";
        let mut stored = vec![0x78, 0x01, 0x01];
        let len = payload.len() as u16;
        stored.extend_from_slice(&len.to_le_bytes());
        stored.extend_from_slice(&(!len).to_le_bytes());
        stored.extend_from_slice(payload);
        stored.extend_from_slice(&adler32(payload).to_be_bytes());
        let res2 = inflate_zlib(&stored, 0, 1 << 20).expect("inflate stored");
        assert_eq!(res2.bytes, payload);
        assert_eq!(res2.consumed, stored.len());

        // Corrupted Adler-32 must fail
        let mut bad = stored.clone();
        *bad.last_mut().unwrap() ^= 0xff;
        assert!(inflate_zlib(&bad, 0, 1 << 20).is_err());
    }

    #[test]
    fn inflate_dynamic_huffman_vector() {
        let dyn_zlib: &[u8] = &[
            120, 156, 37, 208, 135, 114, 1, 1, 20, 70, 225, 87, 17, 68, 23, 68, 93, 209, 173, 21,
            196, 98, 137, 30, 171, 6, 209, 133, 141, 254, 236, 153, 123, 255, 23, 56, 51, 231, 211,
            101, 126, 220, 159, 151, 196, 62, 244, 101, 120, 95, 121, 39, 246, 242, 241, 173, 111,
            106, 222, 211, 179, 151, 234, 169, 176, 13, 116, 158, 164, 69, 108, 100, 149, 127, 133,
            158, 167, 126, 77, 126, 59, 42, 198, 220, 218, 215, 122, 136, 90, 100, 96, 254, 216, 5,
            231, 174, 218, 57, 62, 182, 117, 245, 217, 229, 107, 227, 86, 58, 132, 213, 231, 252,
            38, 53, 117, 42, 127, 209, 161, 191, 173, 163, 184, 165, 200, 241, 75, 130, 227, 43,
            47, 199, 251, 38, 142, 87, 79, 28, 151, 22, 28, 23, 122, 28, 119, 84, 56, 254, 16, 57,
            190, 11, 114, 124, 108, 227, 120, 227, 198, 241, 252, 134, 227, 209, 33, 199, 105, 96,
            98, 47, 211, 64, 243, 158, 166, 129, 194, 54, 64, 3, 177, 145, 149, 6, 60, 245, 43, 13,
            24, 115, 107, 26, 208, 34, 3, 26, 152, 187, 106, 52, 208, 213, 103, 105, 160, 116, 8,
            211, 64, 106, 234, 164, 1, 127, 91, 71, 3, 150, 226, 30, 58, 19, 232, 52, 161, 83, 128,
            78, 12, 58, 30, 232, 24, 161, 163, 65, 103, 14, 157, 46, 116, 74, 208, 73, 65, 199, 15,
            29, 11, 116, 46, 208, 89, 65, 167, 15, 157, 42, 116, 36, 232, 8, 208, 113, 64, 231, 1,
            157, 29, 116, 198, 208, 105, 64, 39, 15, 157, 40, 116, 220, 208, 49, 64, 231, 8, 157,
            25, 116, 58, 208, 145, 161, 147, 132, 142, 15, 58, 102, 232, 156, 161, 179, 132, 142,
            10, 29, 5, 58, 25, 232, 132, 160, 99, 135, 206, 29, 58, 91, 214, 81, 202, 146, 160,
            138, 45, 57, 89, 204, 165, 213, 140, 44, 254, 3, 11, 137, 190, 12,
        ];
        assert_eq!((dyn_zlib[2] >> 1) & 3, 2, "vector must use dynamic Huffman");
        let mut expected: Vec<u8> = (0usize..600)
            .map(|i| (((i * 37 + (i / 7) * 13) % 95) + 32) as u8)
            .collect();
        expected.extend_from_slice(b"RPF9_DYNAMIC_END");
        let res = inflate_zlib(dyn_zlib, 0, 1 << 20).expect("inflate dynamic Huffman");
        assert_eq!(res.bytes, expected);
        assert_eq!(res.consumed, dyn_zlib.len());
    }
}
