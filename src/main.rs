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

/// Number of digits in the benchmark mask; `PDFCRACK_BENCH_DIGITS` overrides
/// it so tests can run a tiny keyspace in debug builds.
const DEFAULT_BENCH_DIGITS: usize = 8;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: &Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    if cli.benchmark {
        return benchmark(cli);
    }

    let pdf_path = cli.pdf.as_deref().ok_or("a PDF file is required")?;

    if cli.info {
        return info(pdf_path);
    }

    let mask_str = cli.mask.as_deref().ok_or("--mask is required")?;
    let params = pdf::read_params(pdf_path)?;
    let mask = Mask::parse(mask_str, &cli.charsets())?;

    if !cli.verbose {
        eprintln!("{}: keyspace {}", mask, mask.keyspace());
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
            println!("Password: {}", display_password(&pw));
            eprintln!("found in {:.1}s", started.elapsed().as_secs_f64());
            if let Some(out) = &cli.output {
                pdf::decrypt(pdf_path, &pw, out)?;
                eprintln!("decrypted copy written to {}", out.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        Outcome::Exhausted => {
            eprintln!("not found ({:.1}s)", started.elapsed().as_secs_f64());
            Ok(ExitCode::from(1))
        }
    }
}

fn info(path: &Path) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let info = pdf::inspect(path)?;
    println!(
        "Security handler : {} (/V {} /R {}, {}-bit)",
        info.handler, info.version, info.revision, info.key_length_bits
    );
    if info.is_supported() {
        println!("Supported        : yes (Revision 2, RC4-40)");
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("Supported        : no - only Revision 2 (RC4-40) can be brute-forced");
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
        "{candidates} candidates in {secs:.2}s = {:.2} M checks/s on {} threads",
        candidates as f64 / secs / 1e6,
        cfg.threads
    );
    Ok(ExitCode::SUCCESS)
}

/// Prints the password as UTF-8 when it is valid text, otherwise as hex.
fn display_password(pw: &[u8]) -> String {
    match std::str::from_utf8(pw) {
        Ok(s) => s.to_owned(),
        Err(_) => pw.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "),
    }
}
