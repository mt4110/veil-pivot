# Security policy

Veil Pivot が扱うのは、合成データと固定の防御ポリシーです。実在する接続先、資格情報、セッション、組織のログやバックアップを受け取る機能は対象外です。

## 非公開で知らせてほしい問題

- 隔離検査を通らずに実験を始められる、外部へ通信できる、実験領域の外に書き込める。
- 未完走、ログ欠落、別の実行の混入、復元失敗を成功と表示する。
- 結果ファイルに実行環境の識別情報や秘密が残る。

該当する場合は実験を停止し、公開 Issue や PR に詳細を載せないでください。GitHub の **Security → Report a vulnerability** が有効ならその経路を使ってください。利用できない場合は、公開の場では連絡経路の開設だけを依頼してください。

対象のリビジョン、影響を受ける判定、期待と実際の差、合成入力だけで伝わる最小例が役に立ちます。生の環境ダンプ、実際の秘密、第三者の情報は添付しないでください。現時点でサポート期間を約束したリリースはありません。

## Reporting privately

Stop the experiment if isolation fails, writes escape the lab, or an incomplete or corrupted run is reported as successful. Use GitHub's **Security → Report a vulnerability** if available. Otherwise, request a private channel without posting details publicly. Include the revision, affected verdict, expected and observed behavior, and a minimal synthetic example. Omit raw system dumps, credentials and personal information. No release currently has a guaranteed support window.
