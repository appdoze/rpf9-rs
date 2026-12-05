//! RPF9 64-byte (`0x40`) container header parser and serializer.

use std::ops::Range;

use crate::error::{Error, Result};
use crate::{ALIGN, HEADER_SIZE, MAGIC};

/// Parsed 64-byte RPF9 (`9FPR`) archive header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Absolute offset of this header in the backing buffer (not serialized).
    pub at: usize,
    /// Relative offset from `at` where the payload region begins (end of Front B).
    pub payload_start: u32,
    /// Relative offset from `at` splitting Front A (`0x40..split`) and Front B (`split..payload_start`).
    pub split: u32,
    /// Byte length of the trailer region at the end of this pack.
    pub trailer_size: u32,
    /// 64-bit archive identifier (`+0x10..+0x18`).
    pub id: u64,
    /// Generation word (`+0x18`, typically `(generation << 16) | low`).
    pub generation_word: u32,
    /// Constant word at `+0x1C` (`0x150` in observed retail archives).
    pub constant_1c: u32,
    /// High 16-bit version field at `+0x20`.
    pub version_high: u16,
    /// Low 16-bit version field at `+0x22`.
    pub version_low: u16,
    /// Declared entry count (`N`, `+0x24`).
    pub entry_count: u32,
    /// Profile / key-slot identifier (`+0x28`).
    pub profile_id: u32,
    /// Format flags (`+0x2C`, e.g. `0x70f01`, `0x70f02`, `0x90f01`, `0x90f02`).
    pub flags: u32,
    /// Constant word at `+0x30` (`0x10` in observed retail archives).
    pub constant_30: u32,
    /// Zero word at `+0x34`.
    pub zero_34: u32,
    /// Reserved zero words at `+0x38..+0x40`.
    pub reserved: [u32; 2],
}

impl Header {
    /// Parses and validates an RPF9 header at byte offset `at` within `data` (bounded by `limit`).
    pub fn parse_bounded(data: &[u8], at: usize, limit: usize) -> Result<Self> {
        let bound = limit.min(data.len());
        let end =
            at.checked_add(HEADER_SIZE)
                .filter(|&e| e <= bound)
                .ok_or(Error::InvalidHeader {
                    at,
                    reason: "truncated header (< 0x40 bytes)",
                })?;
        let h = &data[at..end];
        if !h.starts_with(&MAGIC) {
            return Err(Error::InvalidHeader {
                at,
                reason: "bad magic (expected 9FPR / 0x52504639)",
            });
        }

        let payload_start = u32::from_le_bytes(h[0x04..0x08].try_into().unwrap());
        let split = u32::from_le_bytes(h[0x08..0x0c].try_into().unwrap());
        let trailer_size = u32::from_le_bytes(h[0x0c..0x10].try_into().unwrap());

        if (payload_start as usize) < HEADER_SIZE {
            return Err(Error::InvalidHeader {
                at,
                reason: "payload_start < 0x40",
            });
        }
        if (split as usize) < HEADER_SIZE {
            return Err(Error::InvalidHeader {
                at,
                reason: "split < 0x40",
            });
        }
        if split > payload_start {
            return Err(Error::InvalidHeader {
                at,
                reason: "split > payload_start",
            });
        }
        let pack_len = bound.saturating_sub(at);
        if (payload_start as usize) > pack_len {
            return Err(Error::InvalidHeader {
                at,
                reason: "payload_start exceeds pack length",
            });
        }
        if (trailer_size as usize) > pack_len.saturating_sub(payload_start as usize) {
            return Err(Error::InvalidHeader {
                at,
                reason: "trailer_size overlaps front region",
            });
        }
        if !(split as usize - HEADER_SIZE).is_multiple_of(ALIGN) {
            return Err(Error::InvalidHeader {
                at,
                reason: "Front A region is not 16-byte aligned",
            });
        }
        if !((payload_start - split) as usize).is_multiple_of(ALIGN) {
            return Err(Error::InvalidHeader {
                at,
                reason: "Front B region is not 16-byte aligned",
            });
        }

        let zero_34 = u32::from_le_bytes(h[0x34..0x38].try_into().unwrap());
        let reserved = [
            u32::from_le_bytes(h[0x38..0x3c].try_into().unwrap()),
            u32::from_le_bytes(h[0x3c..0x40].try_into().unwrap()),
        ];

        Ok(Self {
            at,
            payload_start,
            split,
            trailer_size,
            id: u64::from_le_bytes(h[0x10..0x18].try_into().unwrap()),
            generation_word: u32::from_le_bytes(h[0x18..0x1c].try_into().unwrap()),
            constant_1c: u32::from_le_bytes(h[0x1c..0x20].try_into().unwrap()),
            version_high: u16::from_le_bytes(h[0x20..0x22].try_into().unwrap()),
            version_low: u16::from_le_bytes(h[0x22..0x24].try_into().unwrap()),
            entry_count: u32::from_le_bytes(h[0x24..0x28].try_into().unwrap()),
            profile_id: u32::from_le_bytes(h[0x28..0x2c].try_into().unwrap()),
            flags: u32::from_le_bytes(h[0x2c..0x30].try_into().unwrap()),
            constant_30: u32::from_le_bytes(h[0x30..0x34].try_into().unwrap()),
            zero_34,
            reserved,
        })
    }

    /// Parses and validates an RPF9 header at `at` within `data`.
    pub fn parse(data: &[u8], at: usize) -> Result<Self> {
        Self::parse_bounded(data, at, data.len())
    }

    /// Generation number extracted from the upper 16 bits of `generation_word`.
    pub fn generation(&self) -> u16 {
        (self.generation_word >> 16) as u16
    }

    /// Front A absolute byte range (`at + 0x40 .. at + split`).
    pub fn front_a_range(&self) -> Range<usize> {
        (self.at + HEADER_SIZE)..(self.at + self.split as usize)
    }

    /// Front B absolute byte range (`at + split .. at + payload_start`).
    pub fn front_b_range(&self) -> Range<usize> {
        (self.at + self.split as usize)..(self.at + self.payload_start as usize)
    }

    /// Number of 16-byte blocks in Front A.
    pub fn front_a_blocks(&self) -> usize {
        (self.split as usize).saturating_sub(HEADER_SIZE) / ALIGN
    }

    /// Number of 16-byte blocks in Front B.
    pub fn front_b_blocks(&self) -> usize {
        (self.payload_start as usize).saturating_sub(self.split as usize) / ALIGN
    }

    /// Serializes this header back to its exact 64-byte little-endian representation.
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        out[0x00..0x04].copy_from_slice(&MAGIC);
        out[0x04..0x08].copy_from_slice(&self.payload_start.to_le_bytes());
        out[0x08..0x0c].copy_from_slice(&self.split.to_le_bytes());
        out[0x0c..0x10].copy_from_slice(&self.trailer_size.to_le_bytes());
        out[0x10..0x18].copy_from_slice(&self.id.to_le_bytes());
        out[0x18..0x1c].copy_from_slice(&self.generation_word.to_le_bytes());
        out[0x1c..0x20].copy_from_slice(&self.constant_1c.to_le_bytes());
        out[0x20..0x22].copy_from_slice(&self.version_high.to_le_bytes());
        out[0x22..0x24].copy_from_slice(&self.version_low.to_le_bytes());
        out[0x24..0x28].copy_from_slice(&self.entry_count.to_le_bytes());
        out[0x28..0x2c].copy_from_slice(&self.profile_id.to_le_bytes());
        out[0x2c..0x30].copy_from_slice(&self.flags.to_le_bytes());
        out[0x30..0x34].copy_from_slice(&self.constant_30.to_le_bytes());
        out[0x34..0x38].copy_from_slice(&self.zero_34.to_le_bytes());
        out[0x38..0x3c].copy_from_slice(&self.reserved[0].to_le_bytes());
        out[0x3c..0x40].copy_from_slice(&self.reserved[1].to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_header_serialization() {
        let h = Header {
            at: 0,
            payload_start: 0x260,
            split: 0x240,
            trailer_size: 0x80,
            id: 0xb298_3b97_82a4_3b43,
            generation_word: 0x0004_7000,
            constant_1c: 0x150,
            version_high: 3,
            version_low: 1,
            entry_count: 2,
            profile_id: 0xc0a9_2754,
            flags: 0x0007_0f01,
            constant_30: 0x10,
            zero_34: 0,
            reserved: [0, 0],
        };
        let mut buf = vec![0u8; 0x400];
        buf[..HEADER_SIZE].copy_from_slice(&h.to_bytes());
        let parsed = Header::parse(&buf, 0).expect("valid header");
        assert_eq!(parsed, h);
        assert_eq!(parsed.generation(), 4);
        assert_eq!(parsed.front_a_blocks(), 0x20);
        assert_eq!(parsed.front_b_blocks(), 0x02);
    }

    #[test]
    fn rejects_corrupt_headers() {
        let bad_magic = vec![0u8; 0x100];
        assert!(Header::parse(&bad_magic, 0).is_err());

        let mut bad_align = vec![0u8; 0x200];
        bad_align[..4].copy_from_slice(&MAGIC);
        bad_align[4..8].copy_from_slice(&0x100u32.to_le_bytes());
        bad_align[8..12].copy_from_slice(&0x48u32.to_le_bytes()); // unaligned split
        assert!(Header::parse(&bad_align, 0).is_err());
    }
}
