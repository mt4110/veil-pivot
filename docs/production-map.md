# 構成Bと本番サービスの対応

[概要](../README.md) · [設計と判定条件](../DESIGN.md)

**Cloudflare One の無料枠だけで構成Bの全条件は満たせない。** [Free の上限は50ユーザー](https://www.cloudflare.com/plans/zero-trust-services/)で、[Access の mTLS](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/mutual-tls-authentication/) は Zero Trust の従量課金プランまたは Enterprise が必要になる。ゾーン単位の mTLS とは提供条件が異なる。

以下は2026年12月17日に公式資料で確認した対応例。ラボは閉域で合成データと固定ポリシーを評価する。実サービスへの接続、実際の鍵所持の証明、契約・設定の確認は行わない。右列は導入先で別途確認する条件であり、ラボの測定結果からは判定できない。

## アプリへの経路と認可

| 構成Bで判定すること | 本番で対応する機能 | 導入先で確認すること |
| --- | --- | --- |
| VPN側から保護アプリに直接届かない | [Cloudflare Tunnel](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/) の外向き接続。オリジンの受信をコネクタ経由に限定し、[Protect with Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/) または[オリジンでのJWT検証](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)を使用する。 | 公開IPを外してもLANやVPN内の経路は残り得る。直通経路がなく、署名・発行者・対象アプリ・時刻条件を満たす要求だけが処理される。 |
| 各要求で本人と対象アプリの許可条件を確認し、該当しなければ拒否する | 管理画面、業務API、HTTPファイル共有を別々の自己ホスト型アプリに登録する。[Generic OIDC](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/generic-oidc/) と[既定拒否のAccessポリシー](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/)で、対象者を Include、必須条件を Require に設定する。 | 正規業務は通り、権限外のアプリは拒否される。別の Allow や Bypass が必須条件を迂回しない。OIDC属性はログイン時の情報なので、異動・失効の反映時間も確かめる。 |
| 端末条件を満たす | [Access mTLS](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/mutual-tls-authentication/) の Valid Certificate または Common Name を本人確認と併用する。[Device posture](https://developers.cloudflare.com/cloudflare-one/reusable-components/posture-checks/) は端末の健全性を別に判定する。 | CA登録だけでは証明書は必須にならない。証明書要件がすべての許可経路に適用される。端末状態は取得済みの値を使うため、更新間隔と結果の有効期限を確認する。 |
| セッションの発行先と要求元の端末証明が一致する | [RFC 8705 §3](https://www.rfc-editor.org/rfc/rfc8705.html#section-3) では、OAuthアクセストークンを発行時の証明書に束縛する。保護資源側でmTLSによる秘密鍵の所持証明を求め、相手証明書を照合する。JWTでは `cnf` 内の `x5t#S256` が証明書のSHA-256指紋を表す。 | ほかの条件が同じなら、発行時と同じ証明書で許可され、**別の有効な証明書**では拒否される。証明書の有効性や共通名の一致だけでは、この条件を確認できない。 |
| 発行時刻から300秒未満のセッションだけを受理する | [Access のセッション管理](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/session-management/)ではポリシーまたはアプリの有効期間を設定する。グローバルセッションの下限は15分。 | 300秒はラボの設計値。元のセッションは `発行時刻 ≤ 現在時刻 < 発行時刻 + 300秒` の範囲だけ有効で、ちょうど300秒で失効する。自動再発行やOne Clientの認証継続と区別して確認する。 |
| 管理権限と追加認証の両方を必要とする | 管理アプリの許可ポリシーに[独立したMFA](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/mfa-requirements/)を設定し、許容する認証器と認証の有効期間を定める。 | 一般利用者と追加認証を満たさない管理者は拒否される。[IdPの認証結果を受け入れる設定](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/independent-mfa/)と既存のMFAセッションを確認する。ログイン時の要求は操作ごとの再認証を保証しない。 |

[Binding Cookie](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/) は `CF_Authorization` と対になる `CF_Binding` を要求する。片方だけの利用を拒否できるが、両方がそろった場合に端末秘密鍵の所持まで証明する機能ではない。RFC 8705 はOAuthアクセストークンの対応例であり、Accessのブラウザーセッションが同じ保証を持つとは扱わない。

## バックアップの分離と復元

| 構成Bで判定すること | 本番で対応する機能 | 導入先で確認すること |
| --- | --- | --- |
| 業務側の権限でバックアップを変更・削除できない | Amazon S3 の[接続元制限](https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies-vpc-endpoint.html)と[操作別の権限制御](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)を併用する。業務、保存、復元のロールを分ける。 | 業務ロールに書き込み、[削除・ライフサイクル変更](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html)、保持設定変更、保存・復元ロールの引き受けを許可しない。復元用の経路と権限は独立に確認する。 |
| 保持中の保護版が残る | [S3 Versioning と Object Lock の COMPLIANCE モード](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)を使用し、対象の各版で保持期限を確認する。 | 期限までは保護版の削除・上書き・期間短縮ができない。新しい版や削除マーカーは追加され得る。現在版の可読性と保護版の生存を分けて記録する。 |
| 全件を隔離先に復元でき、復元後のSHA-256が一致する | 業務系から独立した復元用IDで[保存済みの版IDを指定して取得](https://docs.aws.amazon.com/AmazonS3/latest/userguide/RetrievingObjectVersions.html)する。[コピーで復元した版](https://docs.aws.amazon.com/AmazonS3/latest/userguide/RestoringPreviousVersions.html)には新しい版IDが付く。 | 別に保護した保存時の一覧と、復元したキー集合・各内容のSHA-256を照合する。欠落・余分なキー・読取不能を一致に含めない。[復号鍵の喪失](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)はObject Lockの保護外。 |

[MinIO Communityのリポジトリ](https://github.com/minio/minio)は2026年4月25日にアーカイブされた。構成Bの要件は保護版の保持と復元であり、特定の実装の採用を前提にしない。

## ログの範囲と取得条件

ラボでは試行ごとに判定、記録した層、記録の有無、試行から記録までの時間を対応付ける。導入先では許可・拒否の両方で、次の記録を突き合わせる。

- [Access認証ログ](https://developers.cloudflare.com/cloudflare-one/insights/logs/dashboard-logs/access-authentication-logs/)では時刻、対象アプリ、主体、許否、Ray IDを確認する。認証後の個々の操作には要求ログとアプリ監査が必要。非ユーザー認証の拒否は画面や通常のREST APIに出ない場合があり、GraphQL Analytics APIも確認する。
- [FreeでのAccessログ保持](https://developers.cloudflare.com/cloudflare-one/insights/logs/)は24時間。[Logpush](https://developers.cloudflare.com/logs/logpush/pricing/)を使う場合は対象データセットと課金条件を確認する。プロキシに届かなかった試行は経路側の記録で確認する。
- [CloudTrailのS3データイベント](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)は既定で無効で追加料金がかかる。対象の読取・書込・削除が記録対象に含まれることを確認する。記録が見つからない場合、拒否や無被害の証拠には使わない。
