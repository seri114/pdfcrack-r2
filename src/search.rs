//! マスクの探索空間を並列に探索する。

use crate::mask::Mask;
use crate::r2::{Params, MAX_PASSWORD_LEN};
use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// 経過表示の間隔 (候補数)。
const CHUNK: u64 = 250_000_000;

/// [`search`] の実行時オプション。
#[derive(Clone, Debug)]
pub struct SearchConfig {
    /// ワーカースレッド数。デフォルトは全コア。
    pub threads: usize,
    /// 約2.5億候補ごとに経過を stderr へ出力する。
    pub progress: bool,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self { threads: rayon::current_num_threads(), progress: false }
    }
}

/// [`search`] 1回分の結果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// パスワード (生バイト。32バイトで打ち切り)。
    Found(Vec<u8>),
    /// 探索空間を使い切ったが一致しなかった。
    Exhausted,
}

/// `mask` の全候補を列挙し、最初に一致したものを返す。
///
/// MD5 と RC4 の鍵スケジュールはどちらも依存チェーンが逐次なので、1回の反復で
/// 4候補を同時に検証してチェーン同士を重ねる ([`Params::check4`])。この高速経路の
/// ヒットは、返す前に32バイト全文の比較で確認する。
pub fn search(params: &Params, mask: &Mask, cfg: &SearchConfig) -> Outcome {
    let total = mask.keyspace() as u64;
    if total == 0 {
        return Outcome::Exhausted;
    }
    let started = Instant::now();
    if cfg.progress {
        eprintln!("マスク {} / 長さ {} / 組み合わせ {total}", mask, mask.len());
    }

    let pool = rayon::ThreadPoolBuilder::new().num_threads(cfg.threads).build().expect("thread pool");
    let stop = AtomicBool::new(false);
    let found: Mutex<Option<Vec<u8>>> = Mutex::new(None);

    let mut begin = 0u64;
    while begin < total {
        let end = begin.saturating_add(CHUNK).min(total);
        pool.install(|| {
            // 1グループ = 4候補。最終グループは `end` を超える番号を繰り返すが、
            // 数回の無駄な照合で済む。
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
                eprintln!("{end} 個目までに発見 ({:.1} 秒)", started.elapsed().as_secs_f64());
            }
            return Outcome::Found(pw);
        }
        if cfg.progress {
            let el = started.elapsed().as_secs_f64();
            eprintln!("  {end} / {total} 照合済み、{el:.1} 秒、{:.2} M/秒", end as f64 / el / 1e6);
        }
        begin = end;
    }
    if cfg.progress {
        eprintln!("{total} 個をすべて照合 ({:.1} 秒)", started.elapsed().as_secs_f64());
    }
    Outcome::Exhausted
}

/// `mask` の接頭辞について長さ `min`〜`max` (両端を含む) のそれぞれで
/// [`search`] を実行する。短いものから順に。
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
        // 100候補 = ちょうど25グループ。"99" はグループ24のレーン3。
        let (_d, p) = fixture("99");
        assert_eq!(search(&p, &mask("?d?d"), &cfg()), Outcome::Found(b"99".to_vec()));
    }

    #[test]
    fn handles_partial_last_group() {
        // 26候補 → 6グループ + 2件の端数 (番号はクランプされる)。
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
