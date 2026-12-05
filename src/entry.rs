//! Optional 24-byte RPF9 entry-table parser for externally decrypted Front A/B buffers.
//!
//! No keys or decryption tables are embedded in this crate. If a caller has decrypted
//! a pack's Front A/B metadata buffer externally, these helpers locate and parse the
//! 24-byte entry records and compute physical entry sizes.

/// Byte size of one RPF9 entry-table record.
pub const ENTRY_RECORD_SIZE: usize = 24;

/// Fixed 16-byte graph-header magic observed at the start of decrypted node headers.
pub const GRAPH_MAGIC: [u8; 16] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x89, 0x09, 0xc5, 0xf2, 0xfa, 0x0d, 0xf7, 0x33,
];

/// One parsed 24-byte RPF9 entry-table record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub index: usize,
    /// Absolute byte offset of the entry payload within the pack (`word[2] * 16`).
    pub offset: u64,
    /// Physical span up to the next entry (or pack payload end).
    pub size: u64,
    /// Size hint word (`word[0]`).
    pub size_hint: u32,
    /// Entry flags (`word[3]`, commonly `0x0000ff00`).
    pub flags: u32,
    /// Auxiliary identifier (`word[4]`).
    pub aux: u32,
    /// Raw 24-byte record bytes.
    pub raw: [u8; ENTRY_RECORD_SIZE],
}

/// Returns whether a decrypted Front A/B buffer contains the observed graph-header magic.
pub fn has_graph_magic(plain: &[u8]) -> bool {
    plain.windows(GRAPH_MAGIC.len()).any(|w| w == GRAPH_MAGIC)
}

/// Scans a decrypted Front A/B buffer for the longest contiguous run of structurally
/// valid 24-byte entry records, returning `(byte_offset, record_count)`.
pub fn detect_entry_table(plain: &[u8], pack_len: u64, declared_entries: usize) -> (usize, usize) {
    let limit = declared_entries.saturating_add(2);
    let mut best = (0usize, 0usize);
    let mut start = 0usize;
    while start + ENTRY_RECORD_SIZE <= plain.len() {
        let mut run = 0usize;
        let mut at = start;
        while at + ENTRY_RECORD_SIZE <= plain.len() && run < limit {
            let rec = &plain[at..at + ENTRY_RECORD_SIZE];
            let zero0 = u32::from_le_bytes(rec[4..8].try_into().unwrap());
            let off_blocks = u32::from_le_bytes(rec[8..12].try_into().unwrap());
            let zero1 = u32::from_le_bytes(rec[20..24].try_into().unwrap());
            if zero0 != 0 || zero1 != 0 || off_blocks == 0 {
                break;
            }
            let abs_off = u64::from(off_blocks) * 16;
            if abs_off >= pack_len {
                break;
            }
            run += 1;
            at += ENTRY_RECORD_SIZE;
        }
        if run > best.1 {
            best = (start, run);
        }
        start += 4;
    }
    best
}

/// Parses up to `count` 24-byte entry records starting at `table_at` inside `plain`
/// and computes their physical spans up to `payload_end`.
pub fn parse_entry_table(
    plain: &[u8],
    table_at: usize,
    run: usize,
    count: usize,
    payload_end: u64,
) -> Vec<Entry> {
    let take = count.min(run);
    let mut entries = Vec::with_capacity(take);
    for index in 0..take {
        let at = table_at + index * ENTRY_RECORD_SIZE;
        let Some(slice) = plain.get(at..at + ENTRY_RECORD_SIZE) else {
            break;
        };
        let raw: [u8; ENTRY_RECORD_SIZE] = slice.try_into().unwrap();
        let word = |o: usize| u32::from_le_bytes(raw[o..o + 4].try_into().unwrap());
        let offset = u64::from(word(8)) * 16;
        if offset >= payload_end {
            continue;
        }
        entries.push(Entry {
            index,
            offset,
            size: 0,
            size_hint: word(0),
            flags: word(12),
            aux: word(16),
            raw,
        });
    }
    assign_entry_sizes(&mut entries, payload_end);
    entries
}

/// Computes physical sizes by sorting entries by offset and taking adjacent differences.
pub fn assign_entry_sizes(entries: &mut [Entry], payload_end: u64) {
    if entries.is_empty() {
        return;
    }
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| entries[i].offset);
    order.dedup_by_key(|&mut i| entries[i].offset);
    for pair in order.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        entries[a].size = entries[b].offset.saturating_sub(entries[a].offset);
    }
    let last = *order.last().unwrap();
    entries[last].size = payload_end.saturating_sub(entries[last].offset);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_parses_24_byte_records() {
        let mut plain = vec![0u8; 96];
        for i in 0..3 {
            let at = 12 + i * ENTRY_RECORD_SIZE;
            plain[at..at + 4].copy_from_slice(&((i as u32 + 1) * 256).to_le_bytes());
            plain[at + 8..at + 12].copy_from_slice(&(0x100u32 + (i as u32) * 0x20).to_le_bytes());
            plain[at + 12..at + 16].copy_from_slice(&0xff00u32.to_le_bytes());
            plain[at + 16..at + 20].copy_from_slice(&(i as u32).to_le_bytes());
        }
        let (at, run) = detect_entry_table(&plain, 0x10000, 3);
        assert_eq!((at, run), (12, 3));
        let entries = parse_entry_table(&plain, at, run, 3, 0x10000);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].offset, 0x1000);
        assert_eq!(entries[0].size, 0x200);
        assert_eq!(entries[1].offset, 0x1200);
        assert_eq!(entries[1].size, 0x200);
        assert_eq!(entries[2].offset, 0x1400);
        assert_eq!(entries[2].size, 0x10000 - 0x1400);
    }
}
