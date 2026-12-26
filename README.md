# pdfcrack-r2

[![CI](https://github.com/seri114/pdfcrack-r2/actions/workflows/ci.yml/badge.svg)](https://github.com/seri114/pdfcrack-r2/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.88%2B-blue.svg)](Cargo.toml)

PDF の旧式暗号「**Standard セキュリティハンドラ Revision 2**」(`/V 1 /R 2`) で
保護されたファイルのパスワードを、総当たりで高速に復元するツールです。
Acrobat 3 / 4 の時代に導入された RC4 40ビットの方式で、現在も給与明細や
源泉徴収票、金融機関や自治体のポータルなどでよく見かけます。

パスワードの形をマスクで指定すると、全 CPU コアで候補を片っ端から生成し、
文書の `/U` エントリと照合します。一致すればパスワードを表示し、必要なら
復号したコピーも書き出します。

```
$ pdfcrack-r2 payslip.pdf -m 'Hanako-?d?d?d?d?d?d?d?d?d'
パスワード: Hanako-482019357
53.2 秒で見つかりました
```

## 名前の「r2」は?

PDF の暗号方式は「セキュリティハンドラのリビジョン」で区別され、暗号辞書の
`/R` に書かれます。`r2` はその **Revision 2**、つまり `/R 2` のことです。
40ビット RC4 だけに対応していることが名前から分かるようにしました。

| `/R` | 方式 | 鍵長 | 総当たりでの復元 |
|------|------|------|----------------|
| **2** | RC4 | 40ビット | **本ツールの対象** |
| 3 | RC4 | 128ビット | 非対応 |
| 4 | RC4 / AES | 128ビット | 非対応 |
| 5, 6 | AES | 256ビット | 非対応 |

Revision 2 でも鍵そのものは40ビットですが、実際に探索するのは人が決めた
パスワードなので、効率はマスクの精度で決まります。RC4-128 や AES も「鍵を
導出してハッシュを比べる」という形は同じなので検証コードは拡張できますが、
そうしたファイルはほぼ常に強いランダムパスワードで守られており、マスクでは
歯が立ちません。`--info` でファイルの方式を確認できます。

```
$ pdfcrack-r2 modern.pdf --info
セキュリティハンドラ: Standard (/V 5 /R 6, 256 ビット)
対応              : 対象外。総当たりで復元できるのは Revision 2 (RC4-40) のみです
```

## インストール

**ビルド済みバイナリ**: [Releases](https://github.com/seri114/pdfcrack-r2/releases)
から、`vX.Y.Z` タグごとに次のアーカイブがダウンロードできます。
Unix は `.tar.gz`、Windows は `.zip` で、どちらにも README と LICENSE が
同梱されています。

| ファイル | 対象 |
|---------|------|
| `pdfcrack-r2-aarch64-apple-darwin` | Apple Silicon の macOS |
| `pdfcrack-r2-x86_64-apple-darwin` | Intel の macOS |
| `pdfcrack-r2-aarch64-unknown-linux-gnu` | ARM64 の Linux |
| `pdfcrack-r2-x86_64-unknown-linux-gnu` | x86-64 の Linux |
| `pdfcrack-r2-x86_64-pc-windows-msvc` | x86-64 の Windows |
| `*.sha256` | 各アーカイブのチェックサム |

**ソースから** (Rust 1.88 以上):

```sh
cargo install --git https://github.com/seri114/pdfcrack-r2
```

またはクローンして `cargo build --release`。実行ファイルは
`target/release/pdfcrack-r2` にできます。

## 使い方

```
pdfcrack-r2 [OPTIONS] [PDF]

Arguments:
  [PDF]                        暗号化された PDF ファイル

Options:
  -m, --mask <MASK>            候補のマスク (プレースホルダーは下記参照)
  -1, --custom-charset1 <CHARSET>  ?1 の文字セット (中に ?l などのプレースホルダーを含められる)
  -2, --custom-charset2 <CHARSET>  ?2 の文字セット
  -3, --custom-charset3 <CHARSET>  ?3 の文字セット
  -4, --custom-charset4 <CHARSET>  ?4 の文字セット
      --increment              マスクの各長さの接頭辞を、短いものから順にすべて試す
      --min-len <N>            --increment で試す最短の長さ [デフォルト: 1]
      --max-len <N>            --increment で試す最長の長さ [デフォルト: マスクの長さ]
  -o, --output <FILE>          パスワード発見後、復号したコピーを FILE に書き出す
  -t, --threads <N>            ワーカースレッド数 [デフォルト: 全コア]
  -v, --verbose                経過を stderr に表示する
      --info                   ファイルの暗号方式だけを調べて終了する
      --benchmark              このマシンの照合速度を測定して終了する
  -h, --help                   ヘルプ (マスクの構文も表示)
  -V, --version                バージョン
```

### マスク

マスクは hashcat と同じ構文です。プレースホルダー1個がパスワードの1バイトに
対応し、それ以外のバイトはそのまま文字として扱われます。いちばん右の
プレースホルダーが最も速く回ります。

| トークン | 文字セット | 文字数 |
|---------|-----------|-------|
| `?d`  | `0-9` | 10 |
| `?l`  | `a-z` | 26 |
| `?u`  | `A-Z` | 26 |
| `?h`  | `0-9a-f` | 16 |
| `?H`  | `0-9A-F` | 16 |
| `?s`  | 記号 | 32 |
| `?a`  | 印字可能な ASCII 全体 | 95 |
| `?b`  | 全 256 バイト | 256 |
| `?1`–`?4` | カスタム文字セット | — |
| `??`  | `?` そのもの | 1 |

カスタム文字セットは `-1`〜`-4` で定義し、中に組み込みのプレースホルダーを
使えます。`-1 '?l?d'` は `a-z0-9` の意味です。

### 例

```sh
# 8桁の数字すべて (生年月日、社員番号、郵便番号など)
pdfcrack-r2 doc.pdf -m '?d?d?d?d?d?d?d?d'

# 桁数が不明なら、1〜10桁を短い順に
pdfcrack-r2 doc.pdf -m '?d?d?d?d?d?d?d?d?d?d' --increment

# 既知の接頭辞 + 9桁
pdfcrack-r2 doc.pdf -m 'A123-?d?d?d?d?d?d?d?d?d'

# 先頭だけ大文字の6文字の語 + 2桁 (例: "Haruki42")
pdfcrack-r2 doc.pdf -m '?u?l?l?l?l?l?l?d?d'

# a-z0-9 からなる8文字
pdfcrack-r2 doc.pdf -m '?1?1?1?1?1?1?1?1' -1 '?l?d'

# 見つけたらそのまま復号コピーを書き出す
pdfcrack-r2 doc.pdf -m '1990?d?d?d?d' -o doc-decrypted.pdf
```

### 出力と終了コード

パスワードは stdout に `パスワード: <pw>` として出力します (UTF-8 として
妥当でなければ16進)。経過や所要時間は stderr なので、
`pdfcrack-r2 doc.pdf -m '...' | head -1` のようにスクリプトから使いやすく
なっています。

| コード | 意味 |
|-------|------|
| 0 | パスワードが見つかった |
| 1 | 全候補を試したが見つからなかった / `--info` で未対応のファイルだった |
| 2 | 引数の誤り、ファイルが読めない、未対応の暗号方式 |

## なぜ速いか

候補1件の検証には、84バイトの MD5 1回、RC4 の鍵スケジュール 1回、RC4 の
出力1〜2バイトが必要です。MD5 も RC4 の鍵スケジュールも依存チェーンが
完全に逐次なので、素直に実装すると CPU の大部分が遊んでしまいます。

`pdfcrack-r2` は1回の反復で4候補を検証し、独立したチェーンを交互に並べて
アウトオブオーダー実行に隙間を埋めさせます。MD5 のラウンド定数と回転量は
コンパイル時に畳み込みます。その結果、**Apple M1 (8コア) で約2,400万
チェック/秒**。素直な実装の約2倍、Python ループの約20倍です。

`pdfcrack-r2 --benchmark` で自分のマシンで測定できます。

## 制限

- 対応は Revision 2 (`/V 1 /R 2`) のみ。それ以外は黙って何もしないのではなく、
  理由を示して拒否します。
- マスクは ASCII のみ。日本語などを含むパスワードは作成側ソフトのエンコーディング
  に依存するため、対象外です。
- パスワードは PDF 仕様により32バイトで打ち切られます。32バイトを超える
  マスクはエラーにします。

## 使い方の心得

自分の文書、または開く権利のある文書のパスワードを復元するためだけに使って
ください (たとえば家族の確定申告用の書類など)。このツールは暗号を破るのでは
なく、あなたが指定した形のパスワードを当てていくものです。開く権利のない
ファイルに使わないでください。

## 開発

```sh
cargo build --release
cargo test            # 単体テスト + end-to-end テスト (暗号化済み PDF をその場で生成)
target/release/pdfcrack-r2 --benchmark
cargo fmt --all --check && cargo clippy --all-targets --all-features -- -D warnings
```

`test-util` は、Revision 2 と RC4-128 で暗号化した PDF をメモリ上に作る
補助関数を公開する Cargo フィーチャーです。テストスイートでは自動的に有効に
なり、デフォルトのビルドには含まれません。

### リリースの手順

`Cargo.toml` の `version` を上げて `main` にマージし、同じバージョンのタグを
push すると、GitHub Actions が Release を作成して各プラットフォームの
バイナリをアップロードします (`.github/workflows/release.yml`)。タグと
`Cargo.toml` のバージョンが一致しない場合は何もリリースされずに失敗します。
アップロード後、各 OS のランナーが成果物をダウンロードして実行確認します。
過去のリリースを確認し直すには `gh workflow run verify-release.yml -f tag=v0.1.0` です。

```sh
git tag v0.2.0 && git push origin v0.2.0
```

## ライセンス

MIT © 2026 seri114. 詳細は [LICENSE](LICENSE) を参照してください。
