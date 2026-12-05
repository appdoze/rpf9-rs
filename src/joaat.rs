//! Jenkins One-At-A-Time (JOAAT-32) hashing used by RAGE / GTA VI.

/// Standard case-insensitive RAGE JOAAT-32 hash (lowercases ASCII `A..=Z`).
pub fn hash(s: &str) -> u32 {
    let mut h: u32 = 0;
    for b in s.bytes() {
        let c = if b.is_ascii_uppercase() { b + 32 } else { b };
        h = h.wrapping_add(u32::from(c));
        h = h.wrapping_add(h << 10);
        h ^= h >> 6;
    }
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h = h.wrapping_add(h << 15);
    h
}

/// Case-sensitive JOAAT-32 hash (used for camelCase RAGE struct field keys in JSAV/PSO).
pub fn hash_exact(s: &str) -> u32 {
    let mut h: u32 = 0;
    for b in s.bytes() {
        h = h.wrapping_add(u32::from(b));
        h = h.wrapping_add(h << 10);
        h ^= h >> 6;
    }
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h = h.wrapping_add(h << 15);
    h
}

/// Parses a hex hash (`0x1234abcd`, `$0x1234abcd`, or 8 hex digits) into `u32`.
pub fn parse_hash(s: &str) -> Option<u32> {
    let t = s.trim().trim_start_matches('$');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if t.len() == 8 {
        if let Ok(v) = u32::from_str_radix(t, 16) {
            return Some(v);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_rage_hashes() {
        // Standard lowercase RAGE hashes verified against GTA VI saves
        assert_eq!(hash("raceswon"), 0x2984_a514);
        assert_eq!(hash("RacesWon"), 0x2984_a514);
        assert_eq!(hash("story000"), 0x5b5e_effe);
        // Case-sensitive struct field hashes verified against PS5 Challenges 0x3000010d
        assert_eq!(hash_exact("savedChallengeSets"), 0x0d01_aa6b);
        assert_eq!(hash_exact("BaseId"), 0xf489_d8ba);
        assert_eq!(parse_hash("$0x2984a514"), Some(0x2984_a514));
        assert_eq!(parse_hash("0x5b5eeffe"), Some(0x5b5e_effe));
        assert_eq!(parse_hash("5b5eeffe"), Some(0x5b5e_effe));
    }
}
