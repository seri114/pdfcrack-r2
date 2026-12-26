//! Reading encryption parameters from PDF files and writing decrypted copies.

use crate::r2::{Params, ParamsError};
use lopdf::{Document, LoadOptions, Object};
use std::path::Path;

/// Errors while inspecting or decrypting a PDF.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to read PDF: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid PDF: {0}")]
    Parse(#[from] lopdf::Error),
    #[error("the document is not encrypted")]
    NotEncrypted,
    #[error("unsupported security handler `{0}`; only the Standard security handler is supported")]
    UnsupportedHandler(String),
    #[error(
        "unsupported encryption: /V {v} /R {r}. Only Revision 2 (RC4, 40-bit) is brute-forceable; \
         RC4-128 and AES-128/256 are not"
    )]
    UnsupportedRevision { v: i64, r: i64 },
    #[error("encrypted document has no trailer /ID")]
    MissingFileId,
    #[error("invalid encryption dictionary: {0}")]
    BadParams(#[from] ParamsError),
    #[error("wrong password")]
    WrongPassword,
    #[error("password is not valid UTF-8; only ASCII masks are supported")]
    NonUtf8Password,
    #[error("output path is the same as the input path")]
    SamePath,
}

/// What kind of encryption a document uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionInfo {
    /// `/V`: 1 = 40-bit RC4, 2 = RC4 ≥ 40-bit, 4 = CF with RC4/AES-128, 5 = AES-256.
    pub version: i64,
    /// `/R`: revision of the Standard security handler.
    pub revision: i64,
    /// `/Filter`, normally `Standard`.
    pub handler: String,
    pub key_length_bits: u32,
}

impl EncryptionInfo {
    pub fn is_supported(&self) -> bool {
        self.version == 1 && self.revision == 2 && self.handler == "Standard"
    }
}

/// Minimal description of the document's encryption, for `--info`.
pub fn inspect(path: &Path) -> Result<EncryptionInfo, Error> {
    let doc = Document::load(path)?;
    info_of(&encryption_dict(&doc)?)
}

/// Extracts the parameters needed to verify passwords against `path`.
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

/// Writes a decrypted copy of `input` to `output`.
///
/// The document is loaded *with* the password rather than loaded and then
/// decrypted in place: `lopdf` keeps the objects of an encrypted file as raw
/// bytes until a password authenticates, so a passwordless `load` followed by
/// `decrypt_raw` would decrypt nothing and save an empty document.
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
        // The content must survive, not just the encryption be dropped.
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
