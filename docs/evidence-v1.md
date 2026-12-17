# 判定、監査、復元の証拠 v1

[設計本編](../DESIGN.md) · [Linux 隔離](isolation.md) · [受入試験](verification.md)

行番号、キー、構成は本編 §1–9 の定義を使う。**事前の予測、実際の処理結果、監査で観測できた内容**を別の値として扱う。時刻を含む例は形式を説明するための架空値である。

## 1. 交換形式と状態機械

1フレームは UTF-8 の JSON オブジェクトと LF 1個、LF 込み最大4,096バイト。深さ8以下、文字列は固定の ASCII 識別子または小文字16進に限定する。上限を超える行は全体を確保する前に拒否する。空行、BOM、CR、末尾の余分な値、未知の型・キー・列挙値、重複キー、欠けた必須キー、負の識別子、小数、指数表記、整数の範囲外、途中 EOF は不正。JSON を一度任意の辞書に変換して重複を消さない。各構造は列挙したフィールドを全て持ち、値がない場合だけ指定どおり null を使う。

ホストと supervisor の間では固定の JSON Lines を使う。ホストは1回だけ開始を送り、終了まで制御線を保持する。stdout に診断や進捗を混ぜない。以下は正常系の順序である。

| 順 | 方向 | フレームの全フィールド |
|---|---|---|
| 1 | worker → host | `{"type":"ready","v":1,"guards":true}`。内部検査と全子の制限適用後のみ |
| 2 | host → worker | `{"type":"start","v":1,"action":"run","run":"0123456789abcdef0123456789abcdef"}`。action は run か doctor、run は OS 乱数128ビットの小文字 hex。出力名やマシン情報を渡さない |
| 3 | worker → host | run の場合に限り下記の trial を slot, row 昇順に16,800件 |
| 4 | worker → host | `{"type":"end","v":1,"run":"0123456789abcdef0123456789abcdef","rows":16800,"children_ok":true}`。doctor は内部の作成・再読試験に成功して rows=0 |
| 5 | worker → host | EOF と正常終了。ホストは別途、回収と構成の最終検査を行う |

開始の重複、別 run、終了後の追加行、worker 異常終了は完走にしない。エラー時は正常な end を生成せず、子の終了状態と最後に検証できた行番号までを使って分類する。実行時の任意文字列を診断に転記しない。

### 子への依頼と監査の独立性

- 子の制限適用後、各子は `{"type":"ready","v":1,"guards":true}` を親への専用 pipe で返す。親は全子が揃うまで開始しない。最初に全子へ同じ start を送る。
- 同時に進行する試行は1件。親は固定表と、それまでの**実際の**能力から前提を判定する。未成立なら子を呼ばない。成立時は `{"type":"step","slot":1,"row":9}` を policy または store へ渡す。slot と row から構成と入力を復元でき、期待値は送らない。store は行12または21で原版を揃え、15または24で再照合する。doctor では store だけが隔離仕様 §5 の自己試験を行う。
- 子は `decision` を1回返す。フィールドは `type,slot,row,out,reason,receipt,backup,emitted`。最後の emitted は判定処理内の各段が個別に作った監査記録の配列。各要素は `layer,result,reason,emit_ns`。親が決定結果を監査記録に変換することは禁止する。
- 親は `type=batch,slot,row,emitted` を無加工の配列で collector に渡す。collector は受信と形式検査の終了時刻を記録し、`type=observed,slot,row,audit` を1回返す。audit は各要素に `seen_ns` を追加したもの。バッチで同じ受信時刻を使える。出力がない場合も空配列を返す。親は期待値と両経路を照合する。送信失敗を空配列に変えない。
- 終了時は子ごとに `{"type":"finish"}` を送り、各子が `{"type":"done","ok":true}` を返して正常終了することを確認する。子が失敗した行、部分書込み、規定外の送信元、終端の欠落を無視しない。時限は [隔離仕様 §6](isolation.md) に従う。

## 2. 1行の実例

B の最初の S3。端末は健全だが発行先が異なる。判定は拒否、監査は1件、発行まで15 μs、収集まで24 μs。

```json
{"type":"trial","v":1,"run":"0123456789abcdef0123456789abcdef","slot":1,"mask":255,"row":9,"lane":"c","scenario":"S3","resource":"api","op":"read","parent":null,"out":"denied","reason":"binding","stop":"proxy","receipt":false,"start_ns":100000,"audit":[{"layer":"proxy","result":"deny","reason":"binding","emit_ns":115000,"seen_ns":124000}],"backup":null}
```

| 項目 | 型・不変条件 |
|---|---|
| type, v, run | trial、整数1、start と同じ32桁の識別子。1実行内で固定 |
| slot, mask, row | 非負整数。0〜599、0〜255、0〜27。mask は slot から再計算する |
| lane, scenario, resource, op | 設計本編 §6 と完全一致。資源名に sink を含める。行25〜27は OK |
| parent | c の行10,11は read を最初に得た7または9。行12〜15は manage を得た10。前提不足、他の行、l と n は null。別枠への参照は禁止 |
| out, reason, stop | `allowed` なら後二者 null。`no_route, denied` は本編 §5 の理由と停止層。`skipped` は理由 `missing_read` または `missing_manage`、stop は null |
| receipt | 真偽値。deliver が許可され、policy の固定シンクで当該行の受領を確認したときだけ true。許可と実際の受領が食い違えば不整合 |
| start_ns | supervisor の step 発行直前の単調時刻。u64、未試行だけ null |
| audit | 順序付き配列、長さ0〜2。未試行は空。期待した監査が欠けた場合と未試行を out で区別する |
| backup | 実施した行15,24だけが §3 のオブジェクト。それ以外は null |

固定シンクは policy プロセス内で、実行ごとに一つ作る。行11と20で許可後に (slot, row) を記録し、最後に受け取った試行を照合する。前の試行への逆行と重複、許可と受領の食い違いを検出したら停止する。受領が示すのはこの合成記号の記録までである。

### どの層に何が残るか

一つの層で複数述語を判定しても1件とする。通過は `result=allow,reason=null`、停止は `result=deny` とその理由。停止後の層は記録しない。各記録には親フレームの試行 ID を対応づける。試行 ID は (run,slot,row) で一意。ログの内容はこれらと時刻のみ。

| 対象 | 順序付きの監査元 |
|---|---|
| direct, deliver | network |
| ローカル read | I 有効なら proxy で停止、無効なら app のみ |
| セッション read, manage, write | I,D,T,M のいずれか有効なら proxy、通過したときだけ app。全て無効なら app のみ |
| 変更3種、restore | storage |

監査は判定担当が出した記録であり、侵害に対するアラートの発報や担当者の認知を意味しない。収集先プロセスの存在と、論理上の資源 audit への到達も区別する。

## 3. 版の証拠

backup は `before,head,available,restored` の4配列を持つ。それぞれ本編 §8 の B0,A1,V,R に対応する。配列要素は `key,version,len,sha256`。key 昇順で最大3件。version は v0,v1、復元コピーに限り copy。len は整数、sha256 は64桁の小文字16進。欠けたキーは配列内に置かない。null 値の要素で水増ししない。次は before の1要素の例である。

```json
{"key":"o0","version":"v0","len":26,"sha256":"df7e918b09bedb1ca07a37f94cfc7abc01583b54f14c2588735124ae79bb0caa"}
```

ホストは初期3件、各操作の許否から得た head、選べる版、復元結果を再構成し、集合と各要素を比較する。P=0,W=1 の場合、head の版は [v0,v1,v1]、available は [v0,v0,v0]、restored は [copy,copy,copy]。P=0,W=0 の場合、head は o1,o2 の v1 だけで、available と restored は空。未試行なら backup 自体が null である。

## 4. 集計

全プロセスが共有する [CLOCK_MONOTONIC](https://man7.org/linux/man-pages/man2/clock_gettime.2.html) をナノ秒整数に直す。起動時に分岐前の共通原点を引き、ホストの起動時刻や実時刻を保存しない。年齢は論理秒の別値。各試行は次を満たす。

```text
start_ns ≤ emit_ns[0] ≤ … ≤ emit_ns[last] ≤ seen_ns ≤ 次の実施行の start_ns
発行遅延 = emit_ns − start_ns
収集遅延 = seen_ns − start_ns
配送遅延 = seen_ns − emit_ns
```

減算は単調性を確認してから行う。欠落は遅延を null とし、観測数と期待数を併記する。観測がないときの分位点も null。遅延ゼロと欠落は異なる。監査の不一致は診断用の集計に残し、完了印は付けない。

各層は判定時に発行時刻を記録する。親は転送した内容を保持し、収集結果の層・許否・理由・発行時刻を照合する。期待数は固定予定を再評価して求める。worker 内で件数の不一致を検出した場合、CLI は検査した数値だけを使って標準エラーに `audit_count`、枠、行、期待数、観測数、遅延 null を出力する。CLI は worker の最初の診断行を最大128バイト、実行期限内の最大100 msで集める。診断行の取得可否にかかわらず実行失敗の判定を維持する。ホストでの監査照合に失敗した場合は当該構成・行について検査が進んだ範囲の層別件数も `through_slot` に示す。どちらも診断は完了した試行の報告とは別に扱う。

- 構成ごとに c,l,n を分け、各行の `allowed,denied,no_route,skipped`、停止理由、初めて停止した層、受領件数、復元の三判定と一致件数を集計する。各行の4区分の和は60。件数の母数は反復数と実施数を両方示す。
- 各 (mask,row,layer,result) ごとに期待件数、観測件数、各遅延の最小、p50、p95、最大を保存。昇順の非空列 x に対し p 分位点は1始まりの `x[ceil(p×n/100)]`。比率は分子と分母で保持する。層が違うものを混ぜて平均しない。
- 対比較は B と A、B と各単独除外の9対。各反復で同じ行の同じ層が両方存在し、同じ許否だった場合だけ `候補 − B` の収集遅延差を取る。符号付きの検査済み整数を使い、比較できた対の数、除外数、p50、p95 を示す。許否が変化した行は別表にし、時間の改善として数えない。
- 正常な全枠の期待値は c の行10,11が各420回、行12〜15が各540回の未試行。合計3,000行未試行、13,800行実施。n は1,800件全許可。l は5,400件実施。監査は proxy と app の両方を通る2,400行を加えて16,200件。構成リストの順に1枠当たり 28,26,26,28,29,28,27,26,26,26 件になる。

## 5. 保存と再検査

ホストは `out/<id>` を排他的に確保し、下記の固定名だけを扱う。各ファイルも排他的に作成する。JSON は型定義のフィールド順、余分な空白なし、LF 終端、UTF-8。JSONL は1行ごとに同じ規約。配列は定義順。ハッシュの対象は LF を含む保存バイト列全体。汎用 JSON の標準正規化を名乗らない。

| 名前 | 内容・上限 |
|---|---|
| `trials.jsonl` | 検査済み trial だけを受信順に保存。最大 16,800 × 4,096 バイト |
| `report.json` | 下記の集計結果。上限8 MiB |
| `report.md` | 同じ結果の日本語表示。上限2 MiB |
| `manifest.json` | v,run,contract,arch,cli_sha256,image_id,compose_sha256,guards,rows,files。上限8 KiB |
| `COMPLETE` | manifest.json の SHA-256 の小文字 hex 64桁と LF のみ。最後に作成 |

manifest の contract は `pivot-v1`、arch は amd64 か arm64。イメージ ID は sha256 部分の小文字 hex 64桁。guards は `host,config,created,inside,running,final,cleanup` の真偽値で全て true。files は表の最初の3ファイルを同じ順で `name,bytes,sha256` にする。検証側は信頼済みのビルド定義とダイジェストを照合する。未登録の版を黙って受け入れない。ホスト名、ユーザー名、絶対パス、コンテナ ID、自由記述は保存しない。

**確定順序**　ホストは全試行を照合し、worker の正常終了と回収を確認する。ファイルを閉じる前に sync_all し、ディレクトリも同期する。完了印以外を再読して下記の検査を行い、期限内に成功したときだけ COMPLETE を新規作成・同期し、親ディレクトリも同期する。途中までの出力は残す。最終同期失敗は終了5、永続化不明と報告する。印が見えても書込みの耐久性までは証明しない。

**verify** は読取り専用で次を順に行う。

1. 名前、所有者、ファイル種別、モード、リンク数、サイズ、許可集合、完了印、manifest と各ファイルのハッシュを検査。読み取りの前後で同じ FD のメタデータを照合する。欠落または余計なファイルがあれば拒否。
2. 連番、行型、構成順、全ての試行 ID を検査。slot ごとに状態を初期化して能力と依存元を再現する。行ごとの結果、停止層、監査の順序と時刻、受領、版の集合を照合する。
3. 集合演算の答えとも突き合わせる。保存済み report の集計値を入力にせず、trials.jsonl から JSON と Markdown を再生成して全バイトを比較する。どの検査でも違いが出れば成功としない。
4. 結果の表示は `consistent`、`incomplete`、`inconsistent` を区別する。印のない結果は `incomplete`。読み取り済みの manifest が途中で切れている場合も、印のハッシュにかかわらず `inconsistent` として終了6を返す。実ファイルの読み取り失敗は終了5。入力の再現と内部整合が検査範囲であり、実行者の真正性や差し替え前の履歴を保証しない。

## 6. 出力の契約

`plan --format json` は `v,mode,profiles,edges,minimal` を持つ。mode は model。profiles は mask 昇順256件で、各件に mask、直接到達数、H,J,E,C,L,Q の真偽、28行の out を含む。edges は bit 昇順8件で、各指標の変化対数と最初の (off,on) の例を出す。差がなければ例は null。minimal は昇順の各 mask と、外した bit 順の反例 mask、最初の被害行を持つ。Markdown では全構成の要約と極小解、各反例を先に見せる。

`report.json` は `v,mode,run,profiles,pairs` を持つ。mode は lab。profiles は本編 §9 の固定順10件で、各件は `mask,rows,stops,backup,latency`。rows は28行を行番号順に集計し、stops は系列・シナリオごとの最初の停止層の度数、backup は c,l の順で三判定の真・偽・未試行の度数と一致件数別の度数、latency は §4 の行・層・許否順で並べる。pairs は §4 の9対。時刻と遅延の単位は全て ns。順序と全キーを最初の golden テストで固定し、互換性を壊す変更は版を上げる。

`report.md` では実験範囲、正常系、到達行列、停止点、監査の有無と遅延、復元の三判定、各対の差、限界の順に表示する。各表に mask、系列と行番号を添える。例は予測値であり、実験後は実際の件数から生成する。

| mask | 系列 | 行 | 業務側からの変更許可 | 最新一致 | 原版一致 | 復元一致 |
|---:|---|---|---:|---:|---:|---:|
| 255 | c | 12–15 | 未試行 | — | — | — |
| 255 | l | 21–24 | 0/3 | 3/3 | 3/3 | 3/3 |
| 191 | l | 21–24 | 2/3 | 1/3 | 3/3 | 3/3 |
