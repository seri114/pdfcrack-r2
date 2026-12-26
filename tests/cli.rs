//! 出来上がったバイナリを実際に動かす end-to-end テスト。

use assert_cmd::Command;
use pdfcrack_r2::testutil::{encrypted_r2_pdf, encrypted_rc4_128_pdf, page_content};
use predicates::prelude::*;

fn bin() -> Command {
    Command::cargo_bin("pdfcrack-r2").unwrap()
}

fn write(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn finds_password_with_literal_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let enc = write(&dir, "enc.pdf", &encrypted_r2_pdf(b"hello", "Kitcat-4277", "owner"));

    bin()
        .arg(&enc)
        .args(["-m", "Kitcat-?d?d?d?d"])
        .assert()
        .success()
        .stdout(predicate::str::contains("パスワード: Kitcat-4277"));
}

#[test]
fn finds_password_with_mixed_charsets() {
    let dir = tempfile::tempdir().unwrap();
    let enc = write(&dir, "enc.pdf", &encrypted_r2_pdf(b"hello", "Zq7", "owner"));

    bin()
        .arg(&enc)
        .args(["-m", "?u?l?d"])
        .assert()
        .success()
        .stdout(predicate::str::contains("パスワード: Zq7"));
}

#[test]
fn incremental_shortest_first() {
    let dir = tempfile::tempdir().unwrap();
    let enc = write(&dir, "enc.pdf", &encrypted_r2_pdf(b"x", "2020", "owner"));

    bin()
        .arg(&enc)
        .args(["-m", "?d?d?d?d?d?d", "--increment"])
        .assert()
        .success()
        .stdout(predicate::str::contains("パスワード: 2020"));
}

#[test]
fn custom_charset() {
    let dir = tempfile::tempdir().unwrap();
    let enc = write(&dir, "enc.pdf", &encrypted_r2_pdf(b"x", "x9y7", "owner"));

    bin()
        .arg(&enc)
        .args(["-m", "?1?1?1?1", "-1", "789xyz"])
        .assert()
        .success()
        .stdout(predicate::str::contains("パスワード: x9y7"));
}

#[test]
fn writes_decrypted_copy() {
    let dir = tempfile::tempdir().unwrap();
    let enc = write(&dir, "enc.pdf", &encrypted_r2_pdf(b"payload", "pw123", "owner"));
    let out = dir.path().join("dec.pdf");

    bin().arg(&enc).args(["-m", "?l?l?d?d?d", "-o"]).arg(&out).assert().success();

    let doc = lopdf::Document::load(&out).unwrap();
    assert!(doc.trailer.get(b"Encrypt").is_err(), "出力は暗号化されていないこと");
    assert_eq!(doc.get_pages().len(), 1, "ページツリーが復元後も残っていること");
    assert_eq!(page_content(&doc, 1), b"payload", "コンテンツストリームが復号されていること");
}

#[test]
fn not_found_exits_1() {
    let dir = tempfile::tempdir().unwrap();
    let enc = write(&dir, "enc.pdf", &encrypted_r2_pdf(b"x", "zzz", "owner"));

    bin().arg(&enc).args(["-m", "?d?d?d"]).assert().code(1).stdout(predicate::str::is_empty());
}

#[test]
fn info_reports_r2() {
    let dir = tempfile::tempdir().unwrap();
    let enc = write(&dir, "enc.pdf", &encrypted_r2_pdf(b"x", "pw", "owner"));

    bin().arg(&enc).arg("--info").assert().success().stdout(predicate::str::contains("/V 1 /R 2, 40 ビット"));
}

#[test]
fn refuses_rc4_128() {
    let dir = tempfile::tempdir().unwrap();
    let enc = write(&dir, "enc.pdf", &encrypted_rc4_128_pdf("pw", "owner"));

    bin()
        .arg(&enc)
        .arg("--info")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("Revision 2 (RC4-40) のみ"));

    bin()
        .arg(&enc)
        .args(["-m", "?d"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("対応していない暗号方式です: /V 2 /R 3"));
}

#[test]
fn mask_errors_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let enc = write(&dir, "enc.pdf", &encrypted_r2_pdf(b"x", "pw", "owner"));

    bin()
        .arg(&enc)
        .args(["-m", "?q?d"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("不明なプレースホルダー「?q」"));

    bin()
        .arg(&enc)
        .args(["-m", "?1"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("カスタム文字セット 1 は定義されていません"));
}

#[test]
fn benchmark_runs() {
    bin()
        .arg("--benchmark")
        .env("PDFCRACK_BENCH_DIGITS", "4")
        .assert()
        .success()
        .stdout(predicate::str::contains("10000 個の候補を"))
        .stdout(predicate::str::contains("M チェック/秒"));
}
