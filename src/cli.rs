//! Command-line interface definition.

use clap::{Parser, ValueHint};
use std::path::PathBuf;

const ABOUT: &str = "Recover the password of a PDF encrypted with the legacy Standard Security \
                    Handler Revision 2 (RC4, 40-bit key) by brute force.";

const AFTER_HELP: &str = "\
Mask placeholders (hashcat syntax):
  ?d  0-9                 ?l  a-z                 ?u  A-Z
  ?h  0-9a-f              ?H  0-9A-F              ?s  punctuation/symbols
  ?a  printable ASCII     ?b  all 256 bytes       ?1-?4  custom charsets
  ??  literal ?           any other byte is literal

Examples:
  pdfcrack-r2 doc.pdf -m '?d?d?d?d?d?d?d?d'                # 8-digit number
  pdfcrack-r2 doc.pdf -m 'Name-?d?d?d?d?d?d?d?d?d'          # literal prefix + 9 digits
  pdfcrack-r2 doc.pdf -m '?u?l?l?l?l?l?d?d'                # capitalised word + 2 digits
  pdfcrack-r2 doc.pdf -m '?d?d?d?d?d?d?d?d' --increment    # 1..=8 digits, shortest first
  pdfcrack-r2 doc.pdf -m '?1?1?1?1?1?1?1?1' -1 '?l?d'      # 8 chars from a-z0-9
  pdfcrack-r2 doc.pdf --info                              # show encryption details
";

#[derive(Parser, Debug)]
#[command(name = "pdfcrack-r2", version, about = ABOUT, after_help = AFTER_HELP, term_width = 100)]
pub struct Cli {
    /// Encrypted PDF file
    #[arg(value_name = "PDF", value_hint = ValueHint::FilePath)]
    pub pdf: Option<PathBuf>,

    /// Candidate mask (see placeholders below)
    #[arg(short, long, value_name = "MASK")]
    pub mask: Option<String>,

    /// Charset for ?1 (may itself contain placeholders, e.g. '?l?d')
    #[arg(short = '1', long = "custom-charset1", value_name = "CHARSET")]
    pub charset1: Option<String>,

    /// Charset for ?2
    #[arg(short = '2', long = "custom-charset2", value_name = "CHARSET")]
    pub charset2: Option<String>,

    /// Charset for ?3
    #[arg(short = '3', long = "custom-charset3", value_name = "CHARSET")]
    pub charset3: Option<String>,

    /// Charset for ?4
    #[arg(short = '4', long = "custom-charset4", value_name = "CHARSET")]
    pub charset4: Option<String>,

    /// Try every prefix of the mask, shortest first
    #[arg(long)]
    pub increment: bool,

    /// Shortest prefix length with --increment [default: 1]
    #[arg(long, value_name = "N", requires = "increment")]
    pub min_len: Option<usize>,

    /// Longest prefix length with --increment [default: mask length]
    #[arg(long, value_name = "N", requires = "increment")]
    pub max_len: Option<usize>,

    /// Write a decrypted copy to FILE once the password is found
    #[arg(short, long, value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub output: Option<PathBuf>,

    /// Worker threads [default: all cores]
    #[arg(short, long, value_name = "N")]
    pub threads: Option<usize>,

    /// Show progress on stderr
    #[arg(short, long)]
    pub verbose: bool,

    /// Only report which encryption the file uses
    #[arg(long)]
    pub info: bool,

    /// Measure checks/s on this machine and exit
    #[arg(long)]
    pub benchmark: bool,
}

impl Cli {
    pub fn charsets(&self) -> crate::mask::CharSets {
        crate::mask::CharSets {
            custom: [
                self.charset1.clone(),
                self.charset2.clone(),
                self.charset3.clone(),
                self.charset4.clone(),
            ],
        }
    }
}
