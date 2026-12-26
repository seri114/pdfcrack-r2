//! hashcat-style masks.
//!
//! A mask is a byte string in which `?x` placeholders expand to a character
//! set; every other byte is literal. `?d?d?d` enumerates `000`..=`999` with
//! the rightmost placeholder cycling fastest, exactly like hashcat.
//!
//! | Token | Charset |
//! |-------|---------|
//! | `?d`  | `0-9` |
//! | `?l`  | `a-z` |
//! | `?u`  | `A-Z` |
//! | `?h`  | `0-9a-f` |
//! | `?H`  | `0-9A-F` |
//! | `?s`  | printable ASCII punctuation and symbols |
//! | `?a`  | all printable ASCII (`0x20..=0x7e`) |
//! | `?b`  | all 256 byte values |
//! | `?1`-`?4` | user-defined via [`CharSets::custom`] |
//! | `??`  | literal `?` |

use crate::r2::MAX_PASSWORD_LEN;
use std::fmt;

/// User-defined charsets for `?1`..=`?4`. Slots left as `None` make the
/// corresponding placeholder an error when used.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CharSets {
    pub custom: [Option<String>; 4],
}

/// Errors produced by [`Mask::parse`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum MaskError {
    #[error("empty mask")]
    Empty,
    #[error("mask ends with a lone `?`")]
    TrailingPlaceholder,
    #[error("unknown placeholder `?{0}` at byte {1}")]
    UnknownPlaceholder(char, usize),
    #[error("placeholder `?{0}` used at byte {1} but custom charset {0} is not defined")]
    UndefinedCustom(u8, usize),
    #[error("custom charset {0} is empty")]
    EmptyCustom(u8),
    #[error("mask expands to {0} bytes; passwords are truncated to {MAX_PASSWORD_LEN} bytes")]
    TooLong(usize),
    #[error("keyspace exceeds 2^64 candidates")]
    KeyspaceOverflow,
}

/// A parsed mask: one character set per password byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mask {
    sets: Vec<Vec<u8>>,
}

impl Mask {
    /// Parses `s` into a mask. Custom charsets in `cs` may themselves contain
    /// `?x` placeholders (e.g. `?l?d`).
    pub fn parse(s: &str, cs: &CharSets) -> Result<Self, MaskError> {
        let custom = [
            cs.custom[0].as_deref().map(|c| expand(c, 0)).transpose()?,
            cs.custom[1].as_deref().map(|c| expand(c, 1)).transpose()?,
            cs.custom[2].as_deref().map(|c| expand(c, 2)).transpose()?,
            cs.custom[3].as_deref().map(|c| expand(c, 3)).transpose()?,
        ];

        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return Err(MaskError::Empty);
        }
        let mut sets = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'?' {
                sets.push(vec![bytes[i]]);
                i += 1;
                continue;
            }
            let Some(&tok) = bytes.get(i + 1) else {
                return Err(MaskError::TrailingPlaceholder);
            };
            let c = tok as char;
            let set = match tok {
                b'?' => vec![b'?'],
                b'd' => b"0123456789".to_vec(),
                b'l' => (b'a'..=b'z').collect(),
                b'u' => (b'A'..=b'Z').collect(),
                b'h' => b"0123456789abcdef".to_vec(),
                b'H' => b"0123456789ABCDEF".to_vec(),
                b's' => b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~".to_vec(),
                b'a' => (0x20u8..=0x7e).collect(),
                b'b' => (0u8..=255).collect(),
                b'1'..=b'4' => match &custom[usize::from(tok - b'1')] {
                    Some(set) => set.clone(),
                    None => return Err(MaskError::UndefinedCustom(tok - b'0', i)),
                },
                _ => return Err(MaskError::UnknownPlaceholder(c, i)),
            };
            sets.push(set);
            i += 2;
        }

        if sets.len() > MAX_PASSWORD_LEN {
            return Err(MaskError::TooLong(sets.len()));
        }
        let m = Self { sets };
        if m.keyspace() > u64::MAX as u128 {
            return Err(MaskError::KeyspaceOverflow);
        }
        Ok(m)
    }

    /// Number of password bytes this mask produces.
    pub fn len(&self) -> usize {
        self.sets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Total number of candidates.
    pub fn keyspace(&self) -> u128 {
        self.sets.iter().map(|s| s.len() as u128).product()
    }

    /// Returns the prefix of this mask producing `n`-byte passwords.
    pub fn truncate(&self, n: usize) -> Mask {
        Mask { sets: self.sets[..n.min(self.sets.len())].to_vec() }
    }

    /// Writes candidate `index` (big-endian mixed radix) into `buf` and
    /// returns the length written.
    #[inline]
    pub fn write(&self, mut index: u64, buf: &mut [u8; MAX_PASSWORD_LEN]) -> usize {
        for (pos, set) in self.sets.iter().enumerate().rev() {
            let r = set.len() as u64;
            buf[pos] = set[(index % r) as usize];
            index /= r;
        }
        self.sets.len()
    }

    /// Convenience for tests: materialise candidate `index` as a `Vec<u8>`.
    pub fn candidate(&self, index: u64) -> Vec<u8> {
        let mut buf = [0u8; MAX_PASSWORD_LEN];
        let n = self.write(index, &mut buf);
        buf[..n].to_vec()
    }
}

impl fmt::Display for Mask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, set) in self.sets.iter().enumerate() {
            if i > 0 {
                write!(f, " ")?;
            }
            match set.as_slice() {
                b"0123456789" => write!(f, "?d")?,
                s if s.len() == 1 => write!(f, "{}", s[0] as char)?,
                s => write!(f, "[{}]", s.len())?,
            }
        }
        Ok(())
    }
}

/// Expands `?x` placeholders inside a custom charset definition.
fn expand(s: &str, slot: usize) -> Result<Vec<u8>, MaskError> {
    // Built-in placeholders only; custom sets cannot reference each other.
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'?' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let Some(&tok) = bytes.get(i + 1) else {
            return Err(MaskError::TrailingPlaceholder);
        };
        match tok {
            b'?' => out.push(b'?'),
            b'd' => out.extend_from_slice(b"0123456789"),
            b'l' => out.extend(b'a'..=b'z'),
            b'u' => out.extend(b'A'..=b'Z'),
            b'h' => out.extend_from_slice(b"0123456789abcdef"),
            b'H' => out.extend_from_slice(b"0123456789ABCDEF"),
            b's' => out.extend_from_slice(b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"),
            b'a' => out.extend(0x20u8..=0x7e),
            b'b' => out.extend(0u8..=255),
            _ => return Err(MaskError::UnknownPlaceholder(tok as char, i)),
        }
        i += 2;
    }
    if out.is_empty() {
        return Err(MaskError::EmptyCustom((slot + 1) as u8));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Mask {
        Mask::parse(s, &CharSets::default()).unwrap()
    }

    #[test]
    fn digits_cycle_rightmost_fastest() {
        let m = parse("?d?d");
        assert_eq!(m.len(), 2);
        assert_eq!(m.keyspace(), 100);
        assert_eq!(m.candidate(0), b"00");
        assert_eq!(m.candidate(7), b"07");
        assert_eq!(m.candidate(10), b"10");
        assert_eq!(m.candidate(99), b"99");
    }

    #[test]
    fn literals_are_kept() {
        let m = parse("ab-?d");
        assert_eq!(m.candidate(3), b"ab-3");
        assert_eq!(m.candidate(9), b"ab-9");
        assert_eq!(m.keyspace(), 10);
    }

    #[test]
    fn question_mark_escapes() {
        let m = parse("??");
        assert_eq!(m.candidate(0), b"?");
        assert_eq!(m.keyspace(), 1);
    }

    #[test]
    fn mixed_radix() {
        let m = parse("?d?l");
        assert_eq!(m.keyspace(), 260);
        assert_eq!(m.candidate(0), b"0a");
        assert_eq!(m.candidate(25), b"0z");
        assert_eq!(m.candidate(26), b"1a");
        assert_eq!(m.candidate(259), b"9z");
    }

    #[test]
    fn builtin_charsets() {
        assert_eq!(parse("?l").keyspace(), 26);
        assert_eq!(parse("?u").keyspace(), 26);
        assert_eq!(parse("?h").keyspace(), 16);
        assert_eq!(parse("?H").keyspace(), 16);
        assert_eq!(parse("?a").keyspace(), 95);
        assert_eq!(parse("?b").keyspace(), 256);
        assert_eq!(parse("?s").keyspace(), 32);
        assert_eq!(parse("?s").candidate(0), b"!");
    }

    #[test]
    fn custom_charsets() {
        let cs = CharSets { custom: [Some("?u?l?d".into()), None, None, None] };
        let m = Mask::parse("?1?1?d", &cs).unwrap();
        assert_eq!(m.keyspace(), 62 * 62 * 10);
        assert_eq!(m.candidate(0), b"AA0");
        assert_eq!(m.candidate(62 * 62 * 10 - 1), b"999");
    }

    #[test]
    fn custom_charset_may_be_literal() {
        let cs = CharSets { custom: [Some("xyz".into()), None, None, None] };
        assert_eq!(Mask::parse("?1?1", &cs).unwrap().candidate(0), b"xx");
    }

    #[test]
    fn errors() {
        assert_eq!(Mask::parse("", &CharSets::default()), Err(MaskError::Empty));
        assert_eq!(Mask::parse("abc?", &CharSets::default()), Err(MaskError::TrailingPlaceholder));
        assert_eq!(Mask::parse("?q", &CharSets::default()), Err(MaskError::UnknownPlaceholder('q', 0)));
        assert_eq!(Mask::parse("?2", &CharSets::default()), Err(MaskError::UndefinedCustom(2, 0)));
        assert_eq!(Mask::parse(&"?d".repeat(33), &CharSets::default()), Err(MaskError::TooLong(33)));
        assert_eq!(
            Mask::parse("?b", &CharSets { custom: [Some(String::new()), None, None, None] }).unwrap_err(),
            MaskError::EmptyCustom(1)
        );
    }

    #[test]
    fn keyspace_overflow() {
        // 256^8 = 2^64 is one past u64::MAX.
        assert_eq!(Mask::parse(&"?b".repeat(8), &CharSets::default()), Err(MaskError::KeyspaceOverflow));
        // 256^7 fits.
        assert_eq!(Mask::parse(&"?b".repeat(7), &CharSets::default()).unwrap().keyspace(), 1u128 << 56);
    }

    #[test]
    fn truncate() {
        let m = parse("prefix?d?d?d");
        assert_eq!(m.truncate(6).candidate(0), b"prefix");
        assert_eq!(m.truncate(8).candidate(123 % 100), b"prefix23");
        assert_eq!(m.truncate(99).len(), 9);
    }

    #[test]
    fn display() {
        assert_eq!(parse("Acme-?d?d?d").to_string(), "A c m e - ?d ?d ?d");
    }
}
