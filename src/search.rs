//! Parallel search over a mask's keyspace.

use crate::mask::Mask;
use crate::r2::{Params, MAX_PASSWORD_LEN};
use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Candidates between progress reports.
const CHUNK: u64 = 250_000_000;

/// Runtime options for [`search`].
#[derive(Clone, Debug)]
pub struct SearchConfig {
    /// Worker threads. Defaults to all available cores.
    pub threads: usize,
    /// Print progress to stderr every ~250M candidates.
    pub progress: bool,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self { threads: rayon::current_num_threads(), progress: false }
    }
}

/// Outcome of one [`search`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The password, as raw bytes (truncated to 32).
    Found(Vec<u8>),
    /// Exhausted the keyspace without a match.
    Exhausted,
}

/// Enumerates every candidate of `mask` and returns the first match.
///
/// Four candidates are verified per iteration so the MD5 and RC4 key schedule
/// dependency chains overlap (see [`Params::check4`]). Hits from that fast
/// path are confirmed with the full 32-byte comparison before being returned.
pub fn search(params: &Params, mask: &Mask, cfg: &SearchConfig) -> Outcome {
    let total = mask.keyspace() as u64;
    if total == 0 {
        return Outcome::Exhausted;
    }
    let started = Instant::now();
    if cfg.progress {
        eprintln!("mask {} length {} keyspace {total}", mask, mask.len());
    }

    let pool = rayon::ThreadPoolBuilder::new().num_threads(cfg.threads).build().expect("thread pool");
    let stop = AtomicBool::new(false);
    let found: Mutex<Option<Vec<u8>>> = Mutex::new(None);

    let mut begin = 0u64;
    while begin < total {
        let end = begin.saturating_add(CHUNK).min(total);
        pool.install(|| {
            // Four candidates per group; the final group may repeat indices
            // past `end`, which only costs a few redundant checks.
            let groups = (end - begin).div_ceil(4);
            (0..groups).into_par_iter().find_any(|&g| {
                if stop.load(Ordering::Relaxed) {
                    return true;
                }
                let base = begin + g * 4;
                let mut bufs = [[0u8; MAX_PASSWORD_LEN]; 4];
                let mut lens = [0usize; 4];
                for (l, (buf, len)) in bufs.iter_mut().zip(lens.iter_mut()).enumerate() {
                    let idx = (base + l as u64).min(end - 1);
                    *len = mask.write(idx, buf);
                }
                let pws =
                    [&bufs[0][..lens[0]], &bufs[1][..lens[1]], &bufs[2][..lens[2]], &bufs[3][..lens[3]]];
                let hits = params.check4(pws);
                if hits == 0 {
                    return false;
                }
                for (l, pw) in pws.iter().enumerate() {
                    if hits & (1 << l) != 0 && params.check(pw) {
                        *found.lock().unwrap() = Some(pw.to_vec());
                        stop.store(true, Ordering::Relaxed);
                        return true;
                    }
                }
                false
            })
        });
        if let Some(pw) = found.lock().unwrap().clone() {
            if cfg.progress {
                eprintln!("found after {end} candidates in {:.1}s", started.elapsed().as_secs_f64());
            }
            return Outcome::Found(pw);
        }
        if cfg.progress {
            let el = started.elapsed().as_secs_f64();
            eprintln!("  {end} / {total} checked, {el:.1}s, {:.2} M/s", end as f64 / el / 1e6);
        }
        begin = end;
    }
    if cfg.progress {
        eprintln!("exhausted {total} candidates in {:.1}s", started.elapsed().as_secs_f64());
    }
    Outcome::Exhausted
}

/// Runs [`search`] for every prefix length of `mask` from `min` to `max`
/// (inclusive), shortest first.
pub fn search_incremental(
    params: &Params,
    mask: &Mask,
    min: usize,
    max: usize,
    cfg: &SearchConfig,
) -> Outcome {
    for len in min..=max.min(mask.len()) {
        if let Outcome::Found(pw) = search(params, &mask.truncate(len), cfg) {
            return Outcome::Found(pw);
        }
    }
    Outcome::Exhausted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdf;
    use crate::testutil::encrypted_r2_pdf;

    fn fixture(pw: &str) -> (tempfile::TempDir, Params) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enc.pdf");
        std::fs::write(&path, encrypted_r2_pdf(b"x", pw, "owner")).unwrap();
        let params = pdf::read_params(&path).unwrap();
        (dir, params)
    }

    fn cfg() -> SearchConfig {
        SearchConfig { threads: 4, progress: false }
    }

    fn mask(s: &str) -> Mask {
        Mask::parse(s, &Default::default()).unwrap()
    }

    #[test]
    fn finds_password_in_first_lane() {
        let (_d, p) = fixture("abc");
        assert_eq!(search(&p, &mask("?l?l?l"), &cfg()), Outcome::Found(b"abc".to_vec()));
    }

    #[test]
    fn finds_password_in_last_lane_of_last_group() {
        // 100 candidates = 25 exact groups; "99" is lane 3 of group 24.
        let (_d, p) = fixture("99");
        assert_eq!(search(&p, &mask("?d?d"), &cfg()), Outcome::Found(b"99".to_vec()));
    }

    #[test]
    fn handles_partial_last_group() {
        // 26 candidates -> 6 full groups + one group of 2 (indices clamped).
        let (_d, p) = fixture("z");
        assert_eq!(search(&p, &mask("?l"), &cfg()), Outcome::Found(b"z".to_vec()));
    }

    #[test]
    fn exhaustive_reports_miss() {
        let (_d, p) = fixture("zzz");
        assert_eq!(search(&p, &mask("?d?d"), &cfg()), Outcome::Exhausted);
    }

    #[test]
    fn single_candidate_mask() {
        let (_d, p) = fixture("a");
        assert_eq!(search(&p, &mask("a"), &cfg()), Outcome::Found(b"a".to_vec()));
        assert_eq!(search(&p, &mask("b"), &cfg()), Outcome::Exhausted);
    }

    #[test]
    fn incremental_shortest_first() {
        let (_d, p) = fixture("12345");
        let m = mask("?d?d?d?d?d");
        assert_eq!(search_incremental(&p, &m, 1, 5, &cfg()), Outcome::Found(b"12345".to_vec()));
    }

    #[test]
    fn incremental_respects_min() {
        let (_d, p) = fixture("12345");
        let m = mask("?d?d?d?d?d");
        assert_eq!(search_incremental(&p, &m, 6, 8, &cfg()), Outcome::Exhausted);
    }
}
