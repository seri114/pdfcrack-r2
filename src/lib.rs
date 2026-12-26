//! PDF の旧式暗号「Standard セキュリティハンドラ Revision 2」(RC4、40ビット鍵) で
//! 保護されたファイルのパスワードを、総当たりで高速に復元する。
//!
//! PDF 32000-1 §7.6.3 では、ユーザーパスワードの検証を次のように定めている。
//! パスワードと文書の `/O`・`/P`・トレーラの `/ID` から 40ビットの鍵を導出し、
//! 固定のパディング文字列をその鍵で RC4 暗号化した結果が `/U` と一致すれば正解。
//! 32バイトすべてが一致した候補がパスワードである。
//!
//! ```no_run
//! use pdfcrack_r2::mask::Mask;
//! use pdfcrack_r2::pdf;
//! use pdfcrack_r2::search::{self, Outcome};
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
