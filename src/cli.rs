//! コマンドライン引数の定義。

use clap::{Parser, ValueHint};
use std::path::PathBuf;

const ABOUT: &str = "PDF の旧式暗号「Standard セキュリティハンドラ Revision 2」(RC4、40ビット鍵) \
                    のパスワードを総当たりで復元します。";

const AFTER_HELP: &str = "\
マスクのプレースホルダー (hashcat と同じ構文):
  ?d  0-9               ?l  a-z               ?u  A-Z
  ?h  0-9a-f            ?H  0-9A-F            ?s  記号
  ?a  印字可能な ASCII   ?b  全 256 バイト     ?1-?4  カスタム文字セット
  ??  「?」そのもの       上記以外のバイトはそのまま文字として扱われます

例:
  pdfcrack-r2 doc.pdf -m '?d?d?d?d?d?d?d?d'                # 8桁の数字
  pdfcrack-r2 doc.pdf -m 'Name-?d?d?d?d?d?d?d?d?d'          # 固定の接頭辞 + 9桁
  pdfcrack-r2 doc.pdf -m '?u?l?l?l?l?l?d?d'                # 先頭だけ大文字の語 + 2桁
  pdfcrack-r2 doc.pdf -m '?d?d?d?d?d?d?d?d' --increment    # 1〜8桁を短い順に
  pdfcrack-r2 doc.pdf -m '?1?1?1?1?1?1?1?1' -1 '?l?d'      # a-z0-9 からなる8文字
  pdfcrack-r2 doc.pdf --info                              # 暗号方式だけ確認
";

#[derive(Parser, Debug)]
#[command(name = "pdfcrack-r2", version, about = ABOUT, after_help = AFTER_HELP, term_width = 100)]
pub struct Cli {
    /// 暗号化された PDF ファイル
    #[arg(value_name = "PDF", value_hint = ValueHint::FilePath)]
    pub pdf: Option<PathBuf>,

    /// 候補のマスク (プレースホルダーは下記参照)
    #[arg(short, long, value_name = "MASK")]
    pub mask: Option<String>,

    /// ?1 の文字セット (中に ?l などのプレースホルダーを含められる)
    #[arg(short = '1', long = "custom-charset1", value_name = "CHARSET")]
    pub charset1: Option<String>,

    /// ?2 の文字セット
    #[arg(short = '2', long = "custom-charset2", value_name = "CHARSET")]
    pub charset2: Option<String>,

    /// ?3 の文字セット
    #[arg(short = '3', long = "custom-charset3", value_name = "CHARSET")]
    pub charset3: Option<String>,

    /// ?4 の文字セット
    #[arg(short = '4', long = "custom-charset4", value_name = "CHARSET")]
    pub charset4: Option<String>,

    /// マスクの各長さの接頭辞を、短いものから順にすべて試す
    #[arg(long)]
    pub increment: bool,

    /// --increment で試す最短の長さ [デフォルト: 1]
    #[arg(long, value_name = "N", requires = "increment")]
    pub min_len: Option<usize>,

    /// --increment で試す最長の長さ [デフォルト: マスクの長さ]
    #[arg(long, value_name = "N", requires = "increment")]
    pub max_len: Option<usize>,

    /// パスワード発見後、復号したコピーを FILE に書き出す
    #[arg(short, long, value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub output: Option<PathBuf>,

    /// ワーカースレッド数 [デフォルト: 全コア]
    #[arg(short, long, value_name = "N")]
    pub threads: Option<usize>,

    /// 経過を stderr に表示する
    #[arg(short, long)]
    pub verbose: bool,

    /// ファイルの暗号方式だけを調べて終了する
    #[arg(long)]
    pub info: bool,

    /// このマシンの照合速度を測定して終了する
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
