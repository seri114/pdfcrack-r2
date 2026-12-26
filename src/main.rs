use clap::Parser;
use pdfcrack_r2::cli::Cli;
use pdfcrack_r2::mask::{CharSets, Mask};
use pdfcrack_r2::{
    pdf,
    r2::Params,
    search::{self, Outcome, SearchConfig},
};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

/// ベンチマークで使うマスクの桁数。テストが debug ビルドで小さな探索空間を
/// 回せるよう、環境変数 `PDFCRACK_BENCH_DIGITS` で上書きできる。
const DEFAULT_BENCH_DIGITS: usize = 8;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("エラー: {err}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: &Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    if cli.benchmark {
        return benchmark(cli);
    }

    let pdf_path = cli.pdf.as_deref().ok_or("PDF ファイルを指定してください")?;

    if cli.info {
        return info(pdf_path);
    }

    let mask_str = cli.mask.as_deref().ok_or("--mask でマスクを指定してください")?;
    let params = pdf::read_params(pdf_path)?;
    let mask = Mask::parse(mask_str, &cli.charsets())?;

    if !cli.verbose {
        eprintln!("マスク {} / 長さ {} / 組み合わせ {}", mask, mask.len(), mask.keyspace());
    }

    let cfg = SearchConfig {
        threads: cli.threads.unwrap_or_else(rayon::current_num_threads),
        progress: cli.verbose,
    };
    let started = Instant::now();
    let outcome = if cli.increment {
        let max = cli.max_len.unwrap_or(mask.len()).min(mask.len());
        let min = cli.min_len.unwrap_or(1).min(max);
        search::search_incremental(&params, &mask, min, max, &cfg)
    } else {
        search::search(&params, &mask, &cfg)
    };

    match outcome {
        Outcome::Found(pw) => {
            println!("パスワード: {}", display_password(&pw));
            eprintln!("{:.1} 秒で見つかりました", started.elapsed().as_secs_f64());
            if let Some(out) = &cli.output {
                pdf::decrypt(pdf_path, &pw, out)?;
                eprintln!("復号したコピーを {} に書き出しました", out.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        Outcome::Exhausted => {
            eprintln!("見つかりませんでした ({:.1} 秒)", started.elapsed().as_secs_f64());
            Ok(ExitCode::from(1))
        }
    }
}

fn info(path: &Path) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let info = pdf::inspect(path)?;
    println!(
        "セキュリティハンドラ: {} (/V {} /R {}, {} ビット)",
        info.handler, info.version, info.revision, info.key_length_bits
    );
    if info.is_supported() {
        println!("対応              : する (Revision 2、RC4-40)");
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("対応              : 対象外。総当たりで復元できるのは Revision 2 (RC4-40) のみです");
        Ok(ExitCode::from(1))
    }
}

fn benchmark(cli: &Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let digits = match std::env::var("PDFCRACK_BENCH_DIGITS") {
        Ok(v) => v.parse()?,
        Err(_) => DEFAULT_BENCH_DIGITS,
    };
    let params = Params::new(&[0u8; 32], &[0u8; 32], -1, &[0u8; 16])?;
    let mask = Mask::parse(&"?d".repeat(digits), &CharSets::default())?;
    let candidates = mask.keyspace() as u64;
    let cfg =
        SearchConfig { threads: cli.threads.unwrap_or_else(rayon::current_num_threads), progress: false };
    let started = Instant::now();
    let outcome = search::search(&params, &mask, &cfg);
    let secs = started.elapsed().as_secs_f64();
    debug_assert_eq!(outcome, Outcome::Exhausted);
    println!(
        "{candidates} 個の候補を {secs:.2} 秒で照合: {:.2} M チェック/秒 ({} スレッド)",
        candidates as f64 / secs / 1e6,
        cfg.threads
    );
    Ok(ExitCode::SUCCESS)
}

/// パスワードが UTF-8 として妥当ならそのまま、そうでなければ16進で表示する。
fn display_password(pw: &[u8]) -> String {
    match std::str::from_utf8(pw) {
        Ok(s) => s.to_owned(),
        Err(_) => pw.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "),
    }
}
