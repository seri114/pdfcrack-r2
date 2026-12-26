#!/usr/bin/env bash
# リリース成果物が実際に動くか確認する。
#
# カレントディレクトリに、あるターゲットの成果物 (アーカイブと .sha256) が
# ダウンロード済みであること。アーカイブを展開し、同じマシンで実行して
#   1. バージョン表示
#   2. --info で Revision 2 と判定
#   3. 既知のパスワードを持つサンプル PDF からの復元
#   4. 復元後の -o で暗号化されていないコピーが書ける
#   5. 見つからない場合に終了コード 1
# を確認する。GitHub Actions の各 OS のネイティブランナーから呼ぶことを想定
# しているため、bash と tar と GitHub CLI があれば追加のツールは不要。
#
# 使い方: verify-release.sh <サンプルPDF> <期待するバージョン (v なし)>

set -euo pipefail

fixture=$1
want=$2

asset=$( (ls *.tar.gz *.zip || true) 2>/dev/null | head -n 1)
sum=$(ls *.sha256 | head -n 1)
[[ -n "$asset" ]] || { echo "アーカイブが見つかりません" >&2; exit 1; }
echo "対象: $asset"

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c "$sum"
else
  shasum -a 256 -c "$sum"
fi

if [[ "$asset" == *.zip ]]; then
  # Windows ランナーの Git Bash には unzip がなく、その tar は .zip を読めない。
  # 最後は PowerShell に任せる。
  if command -v unzip >/dev/null 2>&1; then
    unzip -q "$asset"
  elif ! tar -xf "$asset" 2>/dev/null; then
    powershell -NoProfile -Command "Expand-Archive -LiteralPath '$asset' -DestinationPath ."
  fi
else
  tar xzf "$asset"
fi
bin=$(find . -type f \( -name pdfcrack-r2 -o -name pdfcrack-r2.exe \) | head -n 1)
[[ -n "$bin" ]] || { echo "バイナリが見つかりません" >&2; exit 1; }

echo "--- 実行環境: $(uname -s) $(uname -m)"
"$bin" --version | grep -q "$want" || { echo "バージョンが一致しません" >&2; exit 1; }
"$bin" --info "$fixture" | grep -q "/R 2" || { echo "--info が Revision 2 を認識しません" >&2; exit 1; }
"$bin" "$fixture" -m 'Hanako-?d?d?d?d' -o out.pdf 2>/dev/null | grep -qx 'パスワード: Hanako-4827' \
  || { echo "パスワードを復元できません" >&2; exit 1; }
if "$bin" --info out.pdf >/dev/null 2>&1; then
  echo "復号したコピーがまだ暗号化されています" >&2
  exit 1
fi
set +e
"$bin" "$fixture" -m '?d?d?d' >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" == 1 ]] || { echo "不一致のときの終了コードが 1 ではありません ($rc)" >&2; exit 1; }

echo "OK: $asset"
