//! Fast brute-force password recovery for PDF files encrypted with the legacy
//! Standard Security Handler, Revision 2 (RC4, 40-bit keys).
//!
//! PDF 32000-1 §7.6.3 defines how a user password is verified: derive a 40-bit
//! key from the password plus the document's `/O`, `/P` and file `/ID` entries,
//! RC4-encrypt a fixed padding string with that key and compare the result with
//! the `/U` entry. A candidate is the right password when all 32 bytes match.
//!
//! ```no_run
//! use pdfcrack_r2::mask::Mask;
//! use pdfcrack_r2::search::{self, Outcome};
//! use pdfcrack_r2::pdf;
//! use std::path::Path;
//!
//! let params = pdf::read_params(Path::new("secret.pdf"))?;
//! let mask = Mask::parse("Name-?d?d?d?d", &Default::default())?;
//! if let Outcome::Found(pw) = search::search(&params, &mask, &Default::default()) {
//!     println!("found: {}", String::from_utf8_lossy(&pw));
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod cli;
pub mod mask;
pub mod pdf;
pub mod r2;
pub mod search;

#[cfg(feature = "test-util")]
pub mod testutil;
