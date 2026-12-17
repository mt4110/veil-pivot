# 開発環境と依存検査

[README](../README.md) · [設計書](../DESIGN.md) · [実装の手順](../IMPLEMENTATION_PROMPT.md) · [受入試験](verification.md)

ビルド、CLI の `plan` とオフライン検査は Docker なしで実行できる。閉域ラボの実機手順は [ラボの準備](../lab/README.md) と [検証記録](verification.md) を参照。

## 最初の準備

[開発用の Rust 1.100.1](https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/) と Clippy、rustfmt を固定した。Cargo の最小対応版は 1.95.0 で、互換性試験に使う。システムの Cargo が rustup を経由しない場合もあるので、以下では版を明示する。グローバルの既定版は変更しない。

```sh
rustup toolchain install 1.100.1 --profile minimal --component clippy,rustfmt --no-self-update
rustup run 1.100.1 cargo fetch --locked
sh scripts/check.sh
sh scripts/audit.sh
```

- [check.sh](../scripts/check.sh) はロック済み依存を使うオフライン検査。整形、依存方向、両 Linux ターゲットの機能分離、Clippy、全テスト、最小機能の evidence、worker の単独検査を実行する。
- [audit.sh](../scripts/audit.sh) は開発時のオンライン検査。macOS arm64 と Linux x86_64 で [cargo-deny 0.22.3](https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.22.3) の公式アーカイブを初回だけ取得する。curl、tar、sha256sum を使い、アーカイブと展開後の実行ファイルの SHA-256 を照合する。キャッシュは Git 管理外の `.tools-cache/`。再実行時もバイナリを照合する。他の環境では同じ版の検証済みツールで `cargo deny --locked check -D warnings` を実行する。
- 監査は [RustSec](https://rustsec.org/) の公開データベースを更新し、ローカルで Cargo.lock と突き合わせる。未公表の欠陥やロジックの安全性は判定できない。依存変更時にはビルドスクリプトと手続きマクロの実行経路も確認する。
- サポートする版を変更する場合は [Rust のサポート方針](https://rust-lang.org/policies/security/) を参照し、toolchain、CI、文書、両 CPU の試験を一緒に更新する。ツール取得も監査も実験中には行わない。

## 依存方向

| メンバー | ワークスペース内の通常依存 | 直接の外部依存 |
|---|---|---|
| pivot-core | なし。no_std、unsafe 禁止 | なし |
| pivot-evidence | pivot-core | serde、serde_json。host でのみ sha2 |
| pivot-worker | pivot-core、pivot-evidence の共有型のみ | sha2、Linux のみ rustix + pipe、libc |
| veil-pivot | pivot-evidence + host | Linux のみ rustix + rand、libc、serde_json |
| xtask | なし。開発時だけ使用 | serde、serde_json |

[Cargo.toml](../Cargo.toml) で許容範囲を管理し、[Cargo.lock](../Cargo.lock) で推移依存を含めて版と SHA-256 を固定する。クレート内の `workspace = true` は共通の版・設定を継承する指定である。

| 外部クレート | ロック版 | 有効にする直接機能 | 用途 |
|---|---|---|---|
| serde | 1.0.230 | derive, std | 境界型の直列化・復号 |
| serde_json | 1.0.157 | std | JSON の読書き、Cargo メタデータ |
| sha2 | 0.11.3 | なし | SHA-256。ホストは提出されたバイト列を独立に照合 |
| rustix | 1.1.6 | event, fs, process, std, time と上表の差分 | Linux の FD、プロセス、時刻。ワーカーは pipe、ホストは乱数 |
| libc | 0.2.191 | なし | Linux の fork、シグナル、seccomp、Landlock、経路監視 |

直接の外部依存は既定機能を無効にし、必要機能を明示する。Rustix にない Linux API は OS 境界に限って libc を使い、各呼び出しの条件を記載する。

### 依存の検査を単独で実行する

```sh
rustup run 1.100.1 cargo xtask check-architecture
rustup run 1.100.1 cargo tree --locked --offline -p pivot-worker --target x86_64-unknown-linux-musl -e features
```

[xtask](../tools/xtask/src/main.rs) は [cargo metadata](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html) の結果を読み、メンバー、直接の依存先と種類、対象 OS、機能、パス、公開禁止、独自ビルドスクリプトや手続きマクロの混入を検査する。ワークスペース外の解決先は crates.io のみ許す。内部モジュール同士の呼び出しや、実行時にアクセスできる OS 資源までは検査しない。

Cargo は [同時に選択した依存の機能を統合する](https://doc.rust-lang.org/cargo/reference/features.html#feature-unification)。全体のテストとは別に、worker と CLI を個別に解決し、pivot-evidence の機能がそれぞれ空と host であることを検査する。**配布候補の worker は必ず単独でビルドする。** ワークスペース全体や全機能を同時に選んだ成果物を使わない。

依存を変更したときは不一致を無視せず、必要性を説明して manifest、ロック、[検査条件](../tools/xtask/src/main.rs)、[負例](../tools/xtask/src/tests.rs)、本表を一緒に見直す。生成された Cargo.lock は手で書き換えない。safe Rust を優先し、core、evidence、xtask は unsafe を禁止する。CLI と worker も既定で deny とし、将来避けられない OS 呼出しだけを狭く審査する。許可範囲、事前・事後条件、エラーと解放経路を明記し、クレート全体で緩めない。

## Linux 用のコンパイルと CI

```sh
rustup target add --toolchain 1.100.1 x86_64-unknown-linux-musl aarch64-unknown-linux-musl
rustup run 1.100.1 cargo build --release --locked --offline -p pivot-worker \
  --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
rustup toolchain install 1.95.0 --profile minimal --no-self-update
rustup run 1.95.0 cargo test --workspace --locked --offline
```

[Cargo 設定](../.cargo/config.toml) は2つの musl ターゲットで rust-lld を選択する。[CI](../.github/workflows/ci.yml) は main への push と PR を対象に、読み取り権限で上記の検査と x86_64 版の静的リンク確認を実行する。CI でラボを起動せず、配布・公開もしない。

## 依存監査とライセンス

[deny.toml](../deny.toml) は既知の脆弱性、取り下げ、複数版、未知の取得元、許可外のライセンスを検査する。現行の外部26件では全件に MIT の選択肢がある。unicode-ident 1.0.27 は追加で Unicode-3.0 の条件があり、[ライセンス原文](../licenses/unicode-ident-1.0.27-LICENSE-UNICODE.txt) を保存した。プロジェクトの [MIT](../LICENSE) と各依存の著作権・表示は別に扱う。バイナリ配布前には実際に同梱する依存、標準ライブラリ、静的リンク対象の表示を集め直す。

## 2026-12-17 の基盤検証記録

| 項目 | 確認した結果 |
|---|---|
| macOS arm64、Rust 1.100.1 と 1.95.0 | 両版でワークスペースの9テストに合格。1.100.1 で整形、Clippy、単独の機能分離を確認 |
| 依存の出所 | 外部26件の配布アーカイブの SHA-256 がロックと一致。build.rs 9件と手続きマクロ1件の標準ビルド経路を確認し、macOS/Linux で Python 必須の経路は見つからなかった |
| 既知の問題 | [RustSec 34c4348e](https://github.com/RustSec/advisory-db/commit/34c4348eb368207fb6b5322181ae126a39881ce6) を用いた cargo-deny 0.22.3 の4分類はエラー・警告0件。cargo-audit 0.22.2 でも該当報告なし |
| Linux x86_64 / AArch64 musl | クロス Clippy、worker の単独 release ビルド、ELF の LOAD を確認。INTERP と NEEDED は検出されず |
| 設定ファイル | actionlint、ShellCheck、Compose 5.0.0-desktop.1 の config で構文と正規化結果を確認 |
| 未実施 | リモート CI、Linux 上の実行、イメージ生成、隔離の成立、受入試験の完走、配布 |

上表は開発基盤の当時の記録。ポリシー計算の実装後の結果と Linux の残作業は [U01〜U10、L01〜L06 の検証記録](verification.md) を参照する。
