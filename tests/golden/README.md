# 固定の期待値

[backup-sha256.json](backup-sha256.json) は [設計書 §8](../../DESIGN.md#8-バックアップを照合する) の5組をキー、内容の種別、SHA-256 の順で保存する。[Rust テスト](../../crates/pivot-evidence/tests/backup_digest.rs) は末尾の LF を含めて照合する。

今後の plan と report はそれぞれ同じ条件の JSON と Markdown を対にする。実装の出力を検算なしで期待値に置き換えない。テスト用の合成時刻や出力を実験の測定値として扱わない。
