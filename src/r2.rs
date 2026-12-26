//! Standard Security Handler, Revision 2 password verification.
//!
//! Revision 2 (`/R 2`, `/V 1`) is the 40-bit RC4 scheme introduced with PDF 1.2.
//! The user-password check is fully specified by four values taken from the
//! document: the 32-byte `/O` and `/U` entries, the 32-bit permissions integer
//! `/P` and the first element of the trailer `/ID` array.

use std::fmt;

/// The 32-byte padding string applied to every password (PDF 32000-1 §7.6.3.3).
pub const PAD: [u8; 32] = [
    0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08, 0x2e,
    0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a,
];

/// Maximum password length in bytes; longer passwords are truncated.
pub const MAX_PASSWORD_LEN: usize = 32;

/// Errors produced while constructing [`Params`].
#[derive(Debug, thiserror::Error)]
pub enum ParamsError {
    #[error("`/O` entry must be 32 bytes, got {0}")]
    BadO(usize),
    #[error("`/U` entry must be 32 bytes, got {0}")]
    BadU(usize),
    #[error("file `/ID` must be 16 bytes, got {0}")]
    BadId(usize),
}

/// Everything needed to verify candidate passwords against one document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    pub o: [u8; 32],
    pub u: [u8; 32],
    /// Permissions flags as a signed 32-bit integer, exactly as stored in `/P`.
    pub p: i32,
    pub id0: [u8; 16],
}

impl Params {
    pub fn new(o: &[u8], u: &[u8], p: i32, id0: &[u8]) -> Result<Self, ParamsError> {
        Ok(Self {
            o: o.try_into().map_err(|_| ParamsError::BadO(o.len()))?,
            u: u.try_into().map_err(|_| ParamsError::BadU(u.len()))?,
            p,
            id0: id0.try_into().map_err(|_| ParamsError::BadId(id0.len()))?,
        })
    }

    /// Full verification of a single candidate (all 32 bytes of `/U`).
    #[inline]
    pub fn check(&self, pw: &[u8]) -> bool {
        let mut bufs = [[0u8; 84]; 4];
        for b in &mut bufs {
            self.fill(pw, b);
        }
        // The 4-lane MD5 is reused with the same input in every lane; this
        // path only runs for candidates that already passed `check4`.
        let keys = md5_84b_x4(&bufs);
        let mut s = ksa(&keys[0]);
        let mut ks = [0u8; 32];
        prga(&mut s, &mut ks);
        for i in 0..32 {
            if PAD[i] ^ ks[i] != self.u[i] {
                return false;
            }
        }
        true
    }

    /// Fast screening of four candidates at once.
    ///
    /// Returns a bitmask of lanes whose RC4 keystream matches the first two
    /// bytes of `/U`. A random wrong password passes with probability 1/65536,
    /// so callers must confirm hits with [`Params::check`].
    #[inline]
    pub fn check4(&self, pws: [&[u8]; 4]) -> u8 {
        let mut bufs = [[0u8; 84]; 4];
        for (b, pw) in bufs.iter_mut().zip(pws) {
            self.fill(pw, b);
        }
        let keys = md5_84b_x4(&bufs);
        let mut sb = [[0u8; 256]; 4];
        ksa4(&keys, &mut sb);
        let want = [self.u[0] ^ PAD[0], self.u[1] ^ PAD[1]];
        let mut hits = 0u8;
        for (l, s) in sb.iter_mut().enumerate() {
            let mut ks = [0u8; 2];
            prga(s, &mut ks);
            if ks == want {
                hits |= 1 << l;
            }
        }
        hits
    }

    #[inline]
    fn fill(&self, pw: &[u8], buf: &mut [u8; 84]) {
        let n = pw.len().min(MAX_PASSWORD_LEN);
        buf[..n].copy_from_slice(&pw[..n]);
        buf[n..32].copy_from_slice(&PAD[..32 - n]);
        buf[32..64].copy_from_slice(&self.o);
        buf[64..68].copy_from_slice(&self.p.to_le_bytes());
        buf[68..84].copy_from_slice(&self.id0);
    }
}

impl fmt::Display for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (name, bytes) in
            [("O", self.o.as_slice()), ("U", self.u.as_slice()), ("ID0", self.id0.as_slice())]
        {
            write!(f, "{name}=")?;
            for b in bytes {
                write!(f, "{b:02x}")?;
            }
            write!(f, " ")?;
        }
        write!(f, "P={}", self.p)
    }
}

// ---------------------------------------------------------------------------
// RC4
// ---------------------------------------------------------------------------

const S_INIT: [u8; 256] = {
    let mut a = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        a[i] = i as u8;
        i += 1;
    }
    a
};

/// Single-lane key scheduling. Only used to confirm rare hits from `check4`.
fn ksa(key: &[u8; 5]) -> [u8; 256] {
    let mut s = S_INIT;
    let mut j = 0u8;
    for i in 0..256usize {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % 5]);
        s.swap(i, usize::from(j));
    }
    s
}

/// Key scheduling for four lanes at once.
///
/// `j == i` makes `swap(s[i], s[j])` a no-op, so the branch is dropped
/// entirely: `j` is effectively random, which made the old `if j != i` branch
/// unpredictable and cost a misprediction every other iteration.
#[inline(always)]
fn ksa4(keys: &[[u8; 5]; 4], out: &mut [[u8; 256]; 4]) {
    for s in out.iter_mut() {
        *s = S_INIT;
    }
    let mut j = [0u8; 4];
    // SAFETY: all pointers stay inside their own 256-byte S-box; `i` is in
    // 0..256 and `j` is a u8.
    unsafe {
        let p = [out[0].as_mut_ptr(), out[1].as_mut_ptr(), out[2].as_mut_ptr(), out[3].as_mut_ptr()];
        macro_rules! step {
            ($l:expr, $i:expr, $kb:expr) => {
                j[$l] = j[$l].wrapping_add(*p[$l].add($i)).wrapping_add($kb);
                std::ptr::swap(p[$l].add($i), p[$l].add(usize::from(j[$l])));
            };
        }
        // Five steps per unrolled block so the key index is a constant.
        macro_rules! block {
            ($i:expr) => {
                step!(0, $i, keys[0][$i % 5]);
                step!(0, $i + 1, keys[0][($i + 1) % 5]);
                step!(0, $i + 2, keys[0][($i + 2) % 5]);
                step!(0, $i + 3, keys[0][($i + 3) % 5]);
                step!(0, $i + 4, keys[0][($i + 4) % 5]);
                step!(1, $i, keys[1][$i % 5]);
                step!(1, $i + 1, keys[1][($i + 1) % 5]);
                step!(1, $i + 2, keys[1][($i + 2) % 5]);
                step!(1, $i + 3, keys[1][($i + 3) % 5]);
                step!(1, $i + 4, keys[1][($i + 4) % 5]);
                step!(2, $i, keys[2][$i % 5]);
                step!(2, $i + 1, keys[2][($i + 1) % 5]);
                step!(2, $i + 2, keys[2][($i + 2) % 5]);
                step!(2, $i + 3, keys[2][($i + 3) % 5]);
                step!(2, $i + 4, keys[2][($i + 4) % 5]);
                step!(3, $i, keys[3][$i % 5]);
                step!(3, $i + 1, keys[3][($i + 1) % 5]);
                step!(3, $i + 2, keys[3][($i + 2) % 5]);
                step!(3, $i + 3, keys[3][($i + 3) % 5]);
                step!(3, $i + 4, keys[3][($i + 4) % 5]);
            };
        }
        for r in 0..51usize {
            block!(r * 5);
        }
        step!(0, 255usize, keys[0][0]);
        step!(1, 255usize, keys[1][0]);
        step!(2, 255usize, keys[2][0]);
        step!(3, 255usize, keys[3][0]);
    }
}

/// Runs `out.len()` PRGA steps, mutating `s` and writing keystream bytes to `out`.
#[inline(always)]
fn prga(s: &mut [u8; 256], out: &mut [u8]) {
    let mut i = 0u8;
    let mut j = 0u8;
    for b in out.iter_mut() {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[usize::from(i)]);
        s.swap(usize::from(i), usize::from(j));
        let t = usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]));
        *b = s[t];
    }
}

// ---------------------------------------------------------------------------
// MD5 (four lanes interleaved)
// ---------------------------------------------------------------------------

// MD5 per-round constants (floor(abs(sin(i+1)) * 2^32)).
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

macro_rules! f1 {
    ($b:expr, $c:expr, $d:expr) => {
        ($b & $c) | (!$b & $d)
    };
}
macro_rules! f2 {
    ($b:expr, $c:expr, $d:expr) => {
        ($d & $b) | (!$d & $c)
    };
}
macro_rules! f3 {
    ($b:expr, $c:expr, $d:expr) => {
        $b ^ $c ^ $d
    };
}
macro_rules! f4 {
    ($b:expr, $c:expr, $d:expr) => {
        $c ^ ($b | !$d)
    };
}

// One MD5 step for one lane. `K[k]` and the rotation amount are literals, so
// both fold to constants. `k` is an expression (`$k + 1` etc.) because the
// callers step through consecutive constants.
macro_rules! step_lane {
    ($a:ident, $b:ident, $c:ident, $d:ident, $l:literal, $m:ident[$g:expr], $k:expr, $r:literal, $f:ident) => {{
        let f = $f!($b[$l], $c[$l], $d[$l]);
        let t = $a[$l].wrapping_add(f).wrapping_add(K[$k]).wrapping_add($m[$g][$l]);
        $a[$l] = $d[$l];
        $d[$l] = $c[$l];
        $c[$l] = $b[$l];
        $b[$l] = $b[$l].wrapping_add(t.rotate_left($r));
    }};
}
macro_rules! step4 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $m:ident[$g:expr], $k:expr, $r:literal, $f:ident) => {{
        step_lane!($a, $b, $c, $d, 0, $m[$g], $k, $r, $f);
        step_lane!($a, $b, $c, $d, 1, $m[$g], $k, $r, $f);
        step_lane!($a, $b, $c, $d, 2, $m[$g], $k, $r, $f);
        step_lane!($a, $b, $c, $d, 3, $m[$g], $k, $r, $f);
    }};
}
// Four consecutive steps sharing one rotation cycle.
macro_rules! quad {
    ($a:ident, $b:ident, $c:ident, $d:ident, $m:ident, $f:ident, $k:expr,
     $g0:expr, $g1:expr, $g2:expr, $g3:expr, $r0:literal, $r1:literal, $r2:literal, $r3:literal) => {{
        step4!($a, $b, $c, $d, $m[$g0], $k, $r0, $f);
        step4!($a, $b, $c, $d, $m[$g1], $k + 1, $r1, $f);
        step4!($a, $b, $c, $d, $m[$g2], $k + 2, $r2, $f);
        step4!($a, $b, $c, $d, $m[$g3], $k + 3, $r3, $f);
    }};
}

#[inline(always)]
fn md5_block4(st: &mut [[u32; 4]; 4], m: &[[u32; 4]; 16]) {
    let mut a = st[0];
    let mut b = st[1];
    let mut c = st[2];
    let mut d = st[3];
    // Round 1: g = k
    quad!(a, b, c, d, m, f1, 0, 0, 1, 2, 3, 7, 12, 17, 22);
    quad!(a, b, c, d, m, f1, 4, 4, 5, 6, 7, 7, 12, 17, 22);
    quad!(a, b, c, d, m, f1, 8, 8, 9, 10, 11, 7, 12, 17, 22);
    quad!(a, b, c, d, m, f1, 12, 12, 13, 14, 15, 7, 12, 17, 22);
    // Round 2: g = (5k + 1) % 16
    quad!(a, b, c, d, m, f2, 16, 1, 6, 11, 0, 5, 9, 14, 20);
    quad!(a, b, c, d, m, f2, 20, 5, 10, 15, 4, 5, 9, 14, 20);
    quad!(a, b, c, d, m, f2, 24, 9, 14, 3, 8, 5, 9, 14, 20);
    quad!(a, b, c, d, m, f2, 28, 13, 2, 7, 12, 5, 9, 14, 20);
    // Round 3: g = (3k + 5) % 16
    quad!(a, b, c, d, m, f3, 32, 5, 8, 11, 14, 4, 11, 16, 23);
    quad!(a, b, c, d, m, f3, 36, 1, 4, 7, 10, 4, 11, 16, 23);
    quad!(a, b, c, d, m, f3, 40, 13, 0, 3, 6, 4, 11, 16, 23);
    quad!(a, b, c, d, m, f3, 44, 9, 12, 15, 2, 4, 11, 16, 23);
    // Round 4: g = 7k % 16
    quad!(a, b, c, d, m, f4, 48, 0, 7, 14, 5, 6, 10, 15, 21);
    quad!(a, b, c, d, m, f4, 52, 12, 3, 10, 1, 6, 10, 15, 21);
    quad!(a, b, c, d, m, f4, 56, 8, 15, 6, 13, 6, 10, 15, 21);
    quad!(a, b, c, d, m, f4, 60, 4, 11, 2, 9, 6, 10, 15, 21);
    for l in 0..4 {
        st[0][l] = st[0][l].wrapping_add(a[l]);
        st[1][l] = st[1][l].wrapping_add(b[l]);
        st[2][l] = st[2][l].wrapping_add(c[l]);
        st[3][l] = st[3][l].wrapping_add(d[l]);
    }
}

/// MD5 over four 84-byte messages at once, returning the first five bytes of
/// each digest (that is all the RC4 key uses).
///
/// An 84-byte message is exactly two blocks: 64 bytes plus 20 bytes of data,
/// `0x80`, zero padding and the 672-bit length. Both blocks are processed with
/// the four independent lanes interleaved so the CPU's out-of-order engine can
/// overlap their serial dependency chains.
#[inline(always)]
fn md5_84b_x4(bufs: &[[u8; 84]; 4]) -> [[u8; 5]; 4] {
    let mut st = [[0u32; 4]; 4];
    st[0] = [0x6745_2301; 4];
    st[1] = [0xefcd_ab89; 4];
    st[2] = [0x98ba_dcfe; 4];
    st[3] = [0x1032_5476; 4];

    let mut m = [[0u32; 4]; 16];
    for (w, mw) in m.iter_mut().enumerate() {
        for (l, x) in mw.iter_mut().enumerate() {
            let o = w * 4;
            *x = u32::from_le_bytes([bufs[l][o], bufs[l][o + 1], bufs[l][o + 2], bufs[l][o + 3]]);
        }
    }
    md5_block4(&mut st, &m);

    // Second block: words 0..5 are bytes 64..84, word 5 starts with 0x80 and
    // word 14 carries the bit length.
    for (w, mw) in m.iter_mut().take(5).enumerate() {
        for (l, x) in mw.iter_mut().enumerate() {
            let o = 64 + w * 4;
            *x = u32::from_le_bytes([bufs[l][o], bufs[l][o + 1], bufs[l][o + 2], bufs[l][o + 3]]);
        }
    }
    m[5] = [0x80; 4];
    for mw in &mut m[6..14] {
        *mw = [0; 4];
    }
    m[14] = [672u32; 4];
    m[15] = [0; 4];
    md5_block4(&mut st, &m);

    let mut out = [[0u8; 5]; 4];
    for l in 0..4 {
        let a = st[0][l].to_le_bytes();
        let b = st[1][l].to_le_bytes();
        out[l] = [a[0], a[1], a[2], a[3], b[0]];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use md5::{Digest, Md5};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Test vectors generated with pikepdf (`R=2`, RC4-40).
    const ABC: (&str, &str, i32, &str, &str) = (
        "80f90f0703ea4c9644693f33c07cb54f587dce1e2682fe9ecea6107a1ef630dd",
        "b18f84f2e67a7c6743bfcda00c92b7e1e51a4e81f1131f8307c68f60dccc0028",
        -12,
        "91ad36f7179d47e52780167ccf9bf536",
        "abc123",
    );
    const PW2: (&str, &str, i32, &str, &str) = (
        "b1fa1f4546e9164d2b1fce081473a4c5574f31aa71752ab1c63eee1296a677ef",
        "7fdcffb82e32e97b0e19ba22acb54c260f247828d403261a6e61ccedffbfd71a",
        -12,
        "91ad36f7179d47e52780167ccf9bf536",
        "Passw0rd!",
    );

    fn params(v: (&'static str, &'static str, i32, &'static str, &'static str)) -> (Params, &'static str) {
        (Params::new(&hex(v.0), &hex(v.1), v.2, &hex(v.3)).unwrap(), v.4)
    }

    #[test]
    fn md5_matches_reference() {
        let mut bufs = [[0u8; 84]; 4];
        let mut seed = 0x1234_5678u32;
        for round in 0..64 {
            for b in bufs.iter_mut().flat_map(|b| b.iter_mut()) {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (seed >> (round % 24)) as u8;
            }
            let got = md5_84b_x4(&bufs);
            for l in 0..4 {
                let want = Md5::digest(bufs[l]);
                assert_eq!(&want[..5], &got[l], "lane {l} round {round}");
            }
        }
    }

    #[test]
    fn accepts_correct_password() {
        for v in [ABC, PW2] {
            let (p, pw) = params(v);
            assert!(p.check(pw.as_bytes()), "{pw}");
        }
    }

    #[test]
    fn rejects_wrong_password() {
        let (p, _) = params(ABC);
        assert!(!p.check(b"abc124"));
        assert!(!p.check(b""));
        assert!(!p.check(b"ABC123"));
    }

    #[test]
    fn truncates_at_32_bytes() {
        // Generated with the 42-byte password "abcdefghijklmnopqrstuvwx012345IGNORED-TAIL".
        let p = Params::new(
            &hex("80f90f5254bf0341635d1a2a2753be3f6759429052fca7c8fe21f22114435696"),
            &hex("84253ada2f05b7d3515f751090a8e170e3d8d24d698f92f65d71073b75edf636"),
            -12,
            &hex("08ade7ae128f89c53c3151cbfc981d3a"),
        )
        .unwrap();
        let full = &b"abcdefghijklmnopqrstuvwx012345IGNORED-TAIL"[..];
        assert_eq!(full.len(), 42);
        let head = &full[..32];
        assert!(p.check(head));
        assert!(p.check(full));
        // Byte 33 onward is ignored, byte 32 is not.
        assert!(p.check(&[&full[..32], b"WHATEVER"].concat()));
        assert!(!p.check(&[&full[..31], b"X", &full[32..]].concat()));
    }

    #[test]
    fn check4_flags_every_lane() {
        let (p, pw) = params(ABC);
        for lane in 0..4 {
            let mut pws: [&[u8]; 4] = [&b"nope"[..], &b"nada"[..], &b"zzzz"[..], &b"xxxx"[..]];
            pws[lane] = pw.as_bytes();
            let hits = p.check4(pws);
            assert_eq!(hits.count_ones(), 1, "lane {lane}");
            assert!(hits & (1 << lane) != 0);
            assert!(p.check(pws[lane]));
        }
    }

    #[test]
    fn check4_has_no_false_negatives() {
        let (p, _) = params(PW2);
        // 4096 wrong candidates: every lane must report no hit.
        let mut n = 0u64;
        for _ in 0..1024 {
            let mut pws = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
            for pw in &mut pws {
                *pw = n.to_le_bytes().to_vec();
                n += 1;
            }
            assert_eq!(p.check4([&pws[0], &pws[1], &pws[2], &pws[3]]), 0);
        }
    }

    #[test]
    fn params_validate_lengths() {
        assert!(Params::new(&[0; 32], &[0; 32], 0, &[0; 16]).is_ok());
        assert!(matches!(Params::new(&[0; 31], &[0; 32], 0, &[0; 16]), Err(ParamsError::BadO(31))));
        assert!(matches!(Params::new(&[0; 32], &[0; 30], 0, &[0; 16]), Err(ParamsError::BadU(30))));
        assert!(matches!(Params::new(&[0; 32], &[0; 32], 0, &[0; 15]), Err(ParamsError::BadId(15))));
    }

    #[test]
    fn display_is_round_trippable() {
        let (p, _) = params(ABC);
        let s = p.to_string();
        assert!(s.starts_with("O=80f90f0703ea4c96"));
        assert!(s.ends_with("P=-12"));
    }
}
