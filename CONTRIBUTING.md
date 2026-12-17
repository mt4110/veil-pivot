# 貢献方法

[日本語](README.md) · [English](README_EN.md) · [設計書](DESIGN.md) · [安全上の報告](SECURITY.md)

[開発環境と依存検査](docs/development.md) に従って準備し、変更前後に `sh scripts/check.sh` を実行してください。設計への貢献では、**同じ条件を二人が読んで異なる判定を出せる例**が特に役に立ちます。式、試行表、報告のどこに差があるかを示してください。

## コミット前にOSV-Scannerを最新版に更新

macOS または Linux の開発環境で `curl` と `jq` を用意し、クローンごとに次を実行してください。

```sh
cargo install --locked --version 0.4.2 --root "$PWD/.tools-cache/rumdl" rumdl
git config --local core.hooksPath .githooks
```

pre-commit は実行ごとに [OSV-Scannerの公式リリース](https://github.com/google/osv-scanner/releases/latest) から最新安定版を確認し、SHA-256 を照合してから起動します。同じ版は照合済みキャッシュを再利用します。検査対象はステージ済みの `Cargo.lock` と、`rumdl` が扱う Markdown です。最新版の確認・取得・照合に失敗した場合や、どちらかの検査に失敗した場合はコミットを止めます。このフックは開発環境で使います。

GitHub Actions はプルリクエストと `main` への push で、同じ更新・検査スクリプトと `osv-scanner.toml` を使います。Markdown には `rumdl` v0.4.2 と同じ `.rumdl.toml` を使います。どちらかが失敗するとCIも失敗します。

`Cargo.lock` の検査は `scratch` イメージ内の静的 worker が使う Rust の依存にも適用されます。コンテナにOSパッケージの台帳はありません。

### すぐに修正できない脆弱性

[osv-scanner.toml](osv-scanner.toml) の例に従い、対象のアドバイザリーIDだけを一時的に除外できます。`effectiveUntil` に期限を設定し、`reason` に影響、緩和策、修正を追跡する Issue または上流の情報を書いてください。修正できた時点で例外を削除します。

## 反例の書き方

- 構成番号、系列、行番号を挙げます。たとえば `191 / l / 21–24`。
- 期待する結果とその理由を書きます。最新が1件だけ一致し、復元は3件一致する、というように判定を分けます。
- どの文、式、テストを変えると差がなくなるかを提案します。実際のネットワークや秘密を例に使わないでください。

## 変更を提案するとき

仕様と結果が変わる場合は [検証計画](docs/verification.md) に最小の反例を足し、以前の結果との互換性を説明してください。集計の母数や未試行の扱いを黙って変えないでください。公開向けの説明を変えるときは日本語と英語を同時に更新します。

実装段階では Rust と補助 Shell を使います。Python を必要とするコード、依存、生成、テスト、CI、配備、運用手順は追加しません。依存を増やす場合は目的、既存機能で代替できない理由、ライセンス、ビルド経路、保守状況を記載します。

PR では変更の目的、検証した環境と項目、未実施の項目を区別してください。実行出力、環境ダンプ、ホスト名、個人パス、実際の認証情報は含めません。隔離境界や結果の完全性に関する弱点は [非公開の報告手順](SECURITY.md) を使ってください。

## In English

A clone's pre-commit hook needs `curl`, `jq`, and the Rust Markdown linter `rumdl`. Use the two setup commands above. The hook checks the latest stable OSV-Scanner release on each run, verifies its SHA-256, scans the staged `Cargo.lock`, and lints the staged Markdown. A failed check stops the commit. For a temporary exception, add the advisory ID, an expiry date and a reason with the mitigation and tracking issue to [osv-scanner.toml](osv-scanner.toml).

On pull requests and pushes to `main`, GitHub Actions runs the same OSV update and scan script with `osv-scanner.toml` and lints Markdown with `rumdl` v0.4.2 and `.rumdl.toml`. Either failure fails CI.

A useful design report names a mask, lane and row, gives the expected decision, and points to the conflicting rule or example. Synthetic examples only. Keep the Japanese and English summaries in sync. Use Rust and supporting Shell without Python dependencies in the development or execution path. List tests performed and any gaps. Please report security-sensitive findings [privately](SECURITY.md).
