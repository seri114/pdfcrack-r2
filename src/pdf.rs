//! PDF ファイルから暗号パラメータを読み取り、復号したコピーを書き出す。

use crate::r2::{Params, ParamsError};
use lopdf::{Document, LoadOptions, Object};
use std::path::Path;

/// PDF の調査や復号の途中で発生するエラー。
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("PDF を読み込めません: {0}")]
    Io(#[from] std::io::Error),
    #[error("PDF が不正です: {0}")]
    Parse(#[from] lopdf::Error),
    #[error("この文書は暗号化されていません")]
    NotEncrypted,
    #[error("セキュリティハンドラ「{0}」には対応していません。対応しているのは Standard のみです")]
    UnsupportedHandler(String),
    #[error(
        "対応していない暗号方式です: /V {v} /R {r}。総当たりで復元できるのは Revision 2 (RC4、40ビット) \
         のみです。RC4-128 や AES-128/256 は現実的ではありません"
    )]
    UnsupportedRevision { v: i64, r: i64 },
    #[error("暗号化された文書にトレーラ /ID がありません")]
    MissingFileId,
    #[error("暗号化辞書が不正です: {0}")]
    BadParams(#[from] ParamsError),
    #[error("パスワードが違います")]
    WrongPassword,
    #[error("パスワードが UTF-8 ではありません。対応しているのは ASCII のマスクのみです")]
    NonUtf8Password,
    #[error("出力先が入力と同じパスです")]
    SamePath,
}

/// 文書が使っている暗号方式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionInfo {
    /// `/V`: 1 = RC4 40ビット、2 = 40ビット超の RC4、4 = RC4/AES-128、5 = AES-256。
    pub version: i64,
    /// `/R`: Standard セキュリティハンドラのリビジョン。
    pub revision: i64,
    /// `/Filter`。通常は `Standard`。
    pub handler: String,
    pub key_length_bits: u32,
}

impl EncryptionInfo {
    pub fn is_supported(&self) -> bool {
        self.version == 1 && self.revision == 2 && self.handler == "Standard"
    }
}

/// `--info` 用の、文書の暗号方式の簡単な説明。
pub fn inspect(path: &Path) -> Result<EncryptionInfo, Error> {
    let doc = Document::load(path)?;
    info_of(&encryption_dict(&doc)?)
}

/// `path` のパスワードを検証するのに必要なパラメータを取り出す。
pub fn read_params(path: &Path) -> Result<Params, Error> {
    let doc = Document::load(path)?;
    let enc = encryption_dict(&doc)?;
    let info = info_of(&enc)?;
    if info.handler != "Standard" {
        return Err(Error::UnsupportedHandler(info.handler));
    }
    if !info.is_supported() {
        return Err(Error::UnsupportedRevision { v: info.version, r: info.revision });
    }
    let o = enc.get(b"O").and_then(Object::as_str)?;
    let u = enc.get(b"U").and_then(Object::as_str)?;
    let p = enc.get(b"P").and_then(Object::as_i64)? as i32;
    let id0 = doc
        .trailer
        .get(b"ID")
        .and_then(Object::as_array)
        .ok()
        .and_then(|a| a.first())
        .and_then(|o| o.as_str().ok())
        .ok_or(Error::MissingFileId)?;
    Ok(Params::new(o, u, p, id0)?)
}

/// `input` を復号したコピーを `output` に書き出す。
///
/// 文書をいったん読み込んでから復号するのではなく、パスワード付きで読み込む。
/// lopdf は暗号化ファイルのオブジェクトを、パスワードが通るまで生バイトのまま
/// 保持するため、パスワードなしの `load` → `decrypt_raw` だと何も復号されず、
/// 空の文書が保存されてしまう。
pub fn decrypt(input: &Path, password: &[u8], output: &Path) -> Result<(), Error> {
    if input == output {
        return Err(Error::SamePath);
    }
    let password = String::from_utf8(password.to_vec()).map_err(|_| Error::NonUtf8Password)?;
    let mut doc =
        Document::load_with_options(input, LoadOptions { password: Some(password), ..Default::default() })
            .map_err(|e| match e {
                lopdf::Error::InvalidPassword => Error::WrongPassword,
                other => Error::Parse(other),
            })?;
    doc.save(output)?;
    Ok(())
}

fn encryption_dict(doc: &Document) -> Result<lopdf::Dictionary, Error> {
    let id = doc.trailer.get(b"Encrypt").and_then(Object::as_reference).map_err(|_| Error::NotEncrypted)?;
    Ok(doc.get_dictionary(id)?.clone())
}

fn info_of(enc: &lopdf::Dictionary) -> Result<EncryptionInfo, Error> {
    let version = enc.get(b"V").and_then(Object::as_i64).unwrap_or(0);
    let revision = enc.get(b"R").and_then(Object::as_i64).unwrap_or(0);
    let handler = enc
        .get(b"Filter")
        .and_then(Object::as_name)
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .unwrap_or_default();
    let key_length_bits = match version {
        1 => 40,
        _ => enc.get(b"Length").and_then(Object::as_i64).unwrap_or(40) as u32,
    };
    Ok(EncryptionInfo { version, revision, handler, key_length_bits })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{encrypted_r2_pdf, page_content};

    #[test]
    fn round_trip_r2() {
        let dir = tempfile::tempdir().unwrap();
        let enc = dir.path().join("enc.pdf");
        let dec = dir.path().join("dec.pdf");
        std::fs::write(&enc, encrypted_r2_pdf(b"hi", "s3cret", "owner")).unwrap();

        let info = inspect(&enc).unwrap();
        assert!(info.is_supported(), "{info:?}");
        assert_eq!(info.key_length_bits, 40);

        let params = read_params(&enc).unwrap();
        assert!(params.check(b"s3cret"));
        assert!(!params.check(b"nope"));

        decrypt(&enc, b"s3cret", &dec).unwrap();
        let plain = Document::load(&dec).unwrap();
        assert!(plain.trailer.get(b"Encrypt").is_err());
        // 暗号が外れただけでは足りず、中身も残っていなければならない。
        assert_eq!(plain.get_pages().len(), 1);
        assert_eq!(page_content(&plain, 1), b"hi");
    }

    #[test]
    fn wrong_password_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let enc = dir.path().join("enc.pdf");
        std::fs::write(&enc, encrypted_r2_pdf(b"hi", "s3cret", "owner")).unwrap();
        assert!(matches!(decrypt(&enc, b"bad", &dir.path().join("x.pdf")), Err(Error::WrongPassword)));
    }

    #[test]
    fn plain_pdf_is_not_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.pdf");
        Document::with_version("1.4").save(&plain).unwrap();
        assert!(matches!(read_params(&plain), Err(Error::NotEncrypted)));
        assert!(matches!(inspect(&plain), Err(Error::NotEncrypted)));
    }

    #[test]
    fn same_path_rejected() {
        let p = Path::new("/tmp/x.pdf");
        assert!(matches!(decrypt(p, b"x", p), Err(Error::SamePath)));
    }
}
