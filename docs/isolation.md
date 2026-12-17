# Linux ラボの隔離と運用

[設計本編](../DESIGN.md) · [証拠と検証](evidence-v1.md) · [概要](../README.md)

隔離の対象は `doctor` と `run`。純粋計算の `plan`、保存済み結果を読む `verify` は Docker を呼ばない。A、B、各派生構成で切り替えるのは判定規則だけで、物理的な隔離条件は全て同じにする。実機での結果は [検証記録](verification.md) に示す。

## 1. 信頼境界とオフライン準備

ホスト管理者、カーネル、コンテナ実行系、固定ビルドと配布時の検証元を信頼する。誤配置、意図しない経路・マウント、範囲外の書き込み、子の異常、証拠の欠落を検出して止める。カーネルや管理者の侵害、任意コードの封じ込め、記憶媒体からの消去は保証しない。

1. **準備環境**で Rust のロック済み依存、ツールチェーン、Docker Engine・Compose V2、対象アーキテクチャ用のイメージを揃える。OSS に限定し、依存、ライセンス、ビルド経路を確認する。実行時のビルドは禁止。イメージは `scratch` に静的リンクした `/pivot-worker` だけを配置する。シェル、パッケージ管理、証明書、秘密、追加コマンド、公開ポート、宣言済みボリュームを含めない。
2. 信頼できる別経路のビルド記録に、ツールの版、CLI、Compose 原本、イメージ搬入用 tar の各 SHA-256、対象 OS・CPU、固定ローカルタグとイメージ ID を対応付ける。準備時に照合し、専用機に[イメージを読み込む](https://docs.docker.com/reference/cli/docker/image/load/)。タグの一致だけで受け入れない。起動ごとに CLI に固定した許可値と原本・ローカルイメージを照合する。欠落時は取得せず終了する。
3. **実行環境**は専用 Linux 機か、外向き NIC・共有フォルダ・転送用エージェントのない Linux VM とする。物理接続、仮想デバイス、管理経路、休止・スナップショットを管理者が事前に確認する。実行中の構成変更、他のワークロード、外部ストレージ、スワップ、コアダンプを許さない。ホストを自動で再設定しない。
4. v1 の対象は linux/amd64 または linux/arm64、4 KiB ページ、Linux 6.2 以降、cgroup v2、seccomp フィルター、Landlock ABI 3 以上とする。機能を実際に検査し、版番号だけで通さない。専用の Docker Engine はローカル Unix ソケットだけを使用し、既定のブリッジも作らない設定とする（[dockerd のブリッジ設定](https://docs.docker.com/reference/cli/dockerd/#run-multiple-daemons)）。ホストとコンテナでネットワーク機器は `lo` だけを許す。

ホストの `crates/veil-pivot` は[強い権限を持つ Docker の制御](https://docs.docker.com/engine/security/#docker-daemon-attack-surface)を担う。専用の実行者だけが操作する。権限不足時の自動昇格やグループ変更は禁止。コンテナに Docker ソケット、作業ツリー、結果ディレクトリを渡さない。

## 2. Compose の契約

固定の `lab/compose.yaml` にサービス `worker` を 1 つだけ定める。[Compose のコンテナ設定](https://docs.docker.com/reference/compose-file/container-spec/)を次の値に固定する。対象エンジンでの実効値も検査する。

| 項目 | 必須条件 |
| --- | --- |
| 起動 | 固定イメージ、`pull_policy: never`、エントリポイントは配列で `/pivot-worker` のみ、`stdin_open: true`、`tty: false`、`init: false`、`restart: "no"`、ヘルスチェックなし、ログドライバー `none` |
| 境界 | `network_mode: none`、`ipc: none`、専用の PID・マウント・UTS・cgroup 名前空間。ネットワーク追加、ポート転送、ホストとの名前空間共有なし |
| 権限 | `user: "65532:65532"`、追加グループなし、`privileged: false`、`cap_drop: [ALL]`、`security_opt` に `no-new-privileges:true`、[Docker 既定の seccomp](https://docs.docker.com/engine/security/seccomp/) を維持。デバイス追加なし |
| 記憶域 | `read_only: true`。追加マウントは `tmpfs` の短縮記法で `/lab:rw,nosuid,nodev,noexec,mode=0700,uid=65532,gid=65532,size=134217728,nr_inodes=32768` のみ。bind、永続・匿名ボリューム、configs、secrets なし |
| 上限 | `cpus: 1.0`、`mem_limit` と `memswap_limit` はともに 512 MiB、`pids_limit: 32`、`ulimits` の core は soft/hard ともに 0、nofile はともに 128 |

通常の [internal ブリッジにはホスト側の接点が残り得る](https://docs.docker.com/engine/network/port-publishing/#gateway-modes)。[none ドライバー](https://docs.docker.com/engine/network/drivers/none/)でループバックだけを残し、さらにプロセスでソケットを禁止する。[IPC の none](https://docs.docker.com/reference/cli/docker/container/run/#ipc-settings---ipc) は共有メモリ用の `/dev/shm` を作らない。ランタイム標準の `/proc`、`/sys`、`/dev`、名前解決用ファイル等は存在し得るため、rootfs の読み取り専用設定だけに依存しない。[tmpfs の制限と swap](https://docs.docker.com/engine/storage/tmpfs/)を踏まえ、マウントオプションの脱落やスワップ有効時は開始しない。

## 3. 試行を許可する条件

開始条件を `G = host_ok ∧ config_ok ∧ created_ok ∧ inside_ok ∧ running_ok` とする。全て今回のコンテナで確認した場合だけ真とする。未取得、解析不能、未知の構成、タイムアウトを成功とみなさない。判定前は固定の検査以外を実行しない。

1. **host_ok** — ホスト上で対象環境、交換領域なし、ローカルの固定 Docker 接続先、搬入物、実行権限を確認する。ホストのリンク・アドレス・全経路表をローカルのカーネル情報から確認する。IPv4/IPv6 とも `lo` 以外の機器、ループバック以外のアドレス、外へ転送可能な経路が一つでもあれば中止する。カーネルの到達不能を表す経路は転送経路に数えない。物理的な切断自体はこの検査で証明できない。
2. **config_ok** — CLI は検証済みの固定バイナリを直接起動し、引数を配列で渡す。実行環境を消去して固定のローカル接続先、空の専用クライアント設定、信頼済み実行パス、[環境ファイルの無効化](https://docs.docker.com/compose/how-tos/environment-variables/envvars/#compose_disable_env_file)だけを与える。プロキシ、リモート context、変数展開、別ファイルの参照・上書き、任意引数は許さない。検証した同一バイト列を毎回 `-f -` で与え、`-p` には OS 乱数 128 ビットを小文字 hex にした `vp-<乱数>` を使う。既存プロジェクトと衝突したら停止する。[config の JSON](https://docs.docker.com/reference/cli/docker/compose/config/)を正規化し、許可したサービス・設定と一致することを確認する。
3. **created_ok** — [compose create](https://docs.docker.com/reference/cli/docker/compose/create/) に `--no-build --pull never --no-recreate worker` を指定する。起動前に当該プロジェクト・サービスの新規 ID が一つだけであることを確認し、完全な ID を保持する。以降は ID、プロジェクト・サービスのラベル、イメージ ID が一致する個体に限定する。inspect の状態が `created`、実効設定が第 2 節どおり、追加の環境値・マウント・ネットワーク接続・起動処理なしを確認する。ランタイムが付加する値は固定した版の既知の形式だけを認める。
4. **inside_ok** — [container start](https://docs.docker.com/reference/cli/docker/container/start/) に `--attach --interactive` と完全な ID を渡す。コンテナ内 PID 1 の `crates/pivot-worker` が第 4・5 節の検査を行い、全て通れば READY を返して待つ。検査結果の再利用は禁止する。
5. **running_ok** — ホストは READY 受領後に同じ ID、実行中、再起動なし、設定不変、ネットワーク接続は `none` のみ、割当 IP・ゲートウェイ・公開ポートなしを再照合する。ホスト側の経路条件も再検査する。ここで初めて `doctor` または `run` に対応する開始制御を 1 回送る。フレームの規約は[証拠仕様](evidence-v1.md)に従う。

`doctor` は専用の新規コンテナで検査のみを行い回収する。`run` は事前に `doctor` が成功していても全条件を再検査する。実行中はホストのリンク・経路変更を監視し、外部経路の出現や監視欠落で停止する。終了時にも構成とホスト条件を再検査する。外部アドレス宛の疎通、名前解決、認証試行は検査に含めない。

## 4. コンテナ内部の検査と権限

単一スレッドの supervisor を PID 1 とする。起動直後に Docker の制限を確認し、同一バイナリ内で3個の子を生成する。各プロセスが制御入力を読む前に Landlock と追加の seccomp フィルターを適用する。全ソケット操作、名前空間の作成・切替、マウント、外部実行、ptrace、他プロセスのメモリや FD の取得、io_uring、BPF の利用を拒否する。異種 ABI は拒否し、対象 CPU のネイティブな呼出しだけを許す。

- [プロセス状態](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)で実・実効・保存・ファイルシステム UID/GID が全て 65532、補助グループに他の ID なし、全 capability 集合が空、`NoNewPrivs=1`、`Seccomp=2` を確認する。自身の PID 名前空間の PID 1 であること、メモリ・CPU・PID 上限が実効であることも確認する。
- `/proc/self/net/dev` の機器は `lo` だけ、同じ名前空間の IPv4・IPv6 アドレスと経路もループバック内に限定する。IPv6 が無効なら無効状態を確認し、情報の読み取り失敗と区別する。標準入出力と検査中に自ら開いた FD 以外を継承していないことを確認する。
- [マウント表](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html)と `fstatfs` から rootfs の読み取り専用、`/lab` の種別、容量、inode 数、所有者、モード、フラグ、空であること、配下に別マウントがないことを確認する。標準のシステム用マウントは許可表で限定し、検査で読む情報を固定する。

親が子ごとに往復 2 本の匿名 pipe を作ってから分岐する。各子は親との読取端と書込端だけを残し、標準入出力、兄弟の端、検査用 FD を閉じる。親も不要端を閉じる。新しい外部プログラムは起動しない。全員が同じ [time namespace](https://man7.org/linux/man-pages/man7/time_namespaces.7.html) を継承し、遅延計測に `CLOCK_MONOTONIC` を使う。

| 役割 | 開始後の責務 | 残すアクセス |
| --- | --- | --- |
| supervisor | 固定順に 1 行ずつ指示、独立した期待値との照合、監査の無加工中継、子の監督・回収 | ホストとの制御・証拠用標準入出力、各子との pipe、子の終了待ちと停止 |
| policy | 経路・各ゲート・アプリと合成シンクの判定 | 親との pipe のみ |
| store | 保存ポリシーの判定、世代管理と実ファイルの照合 | 親との pipe、第 5 節のディレクトリとファイルのみ |
| collector | policy または store が出した監査の受付・記録 | 親との pipe のみ |

各プロセスは準備後に seccomp を追加し、通常のメモリ管理、時計、終了、シグナル、制限した FD の読み書き・待機と表の責務に必要な呼出しだけを許す。以後は全員でプロセス生成を禁止し、store 以外のファイルオープンを禁止する。store もパスを開く手段は `openat2` に限る。[seccomp はポインターの指すパスを読めない](https://docs.kernel.org/userspace-api/seccomp_filter.html)ため、パス検証と [Landlock](https://man7.org/linux/man-pages/man7/landlock.7.html) を併用する。

全員が追加制限の適用後に `AF_INET`、`AF_INET6`、`AF_UNIX` のソケット生成がそれぞれ `EPERM` になることを確認する。生成できた場合は接続も送信もせず直ちに閉じて失敗とする。親は子 3 個の検査完了を確認するまで READY を出さない。監査の欠落を親で補完しない。各 pipe は送信者が 1 個だけで、部分読書きに対応し、[EOF・EPIPE](https://man7.org/linux/man-pages/man7/pipe.7.html)や規約外フレームを成功扱いしない。

## 5. 保存領域の閉じ方

ファイル名の許可集合を次のように定める。ディレクトリは各パスの親だけを許す。API はスロット番号、系列、領域、キーを型で受け、外部の文字列やパスを組み立てに使わない。

~~~text
s = 000..599 の ASCII 3 桁、 t ∈ {c,l}
K(vault) = K(restore) = {o0,o1,o2}
K(data)  = {o1,o2}
F = { /lab/r/s/t/k | r ∈ {vault,data,restore}, k ∈ K(r) }
~~~

1. store は `umask 077` を設定する。検査済みの rootfs から固定要素 `lab` を symlink を辿らずディレクトリ FD として開く。ここだけは意図したマウント境界を越えるため、[statx のマウント ID](https://man7.org/linux/man-pages/man2/statx.2.html) をマウント表と突き合わせる。以後はこの FD を基準にする。
2. 空の `/lab` に許可したディレクトリだけを起動時に新規作成する。検証済みの親 FD に対し、固定した単一成分を `mkdirat` で 0700 として作る。既存なら中止する。配下を開く全ての操作で [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html) の `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` を使う。各ディレクトリが同一マウント、所有者、所定モードであることを確認し、途中の FD は都度閉じる。失敗時の簡易なパス連結への変更は禁止する。
3. store は Landlock の ABI 3 までの全ファイルシステム権限を規則の対象とし、`vault`・`data`・`restore` の下だけに読取り、ディレクトリ読取り、通常ファイル作成、書込みを許す。事前オープンした不要な FD を全て閉じる。追加の seccomp でディレクトリ作成、削除、リンク、改名、切詰め、領域操作、権限・所有者変更を禁止する。以後、対象 FD と規定のキー以外は処理しない。
4. ファイルは `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`、作成モード 0400 で一度だけ開く。新規作成時に得た FD に固定の合成内容を最大 64 バイト書き、閉じる。照合するときは読み取り専用で開き直し、通常ファイル、同じマウント・所有者、0400、リンク数 1、作成時と同じ inode、規定の長さと EOF を確認する。ハッシュは再読した全バイトから計算する。既存ファイルへの書込みと再試行時の上書きは禁止する。
5. 1 枠ごとに状態をリセットし、実行対象の系列に限り、c と l の原版を別々に `vault` へ作る。S6 の許可時だけ o0 は参照を外し、o1・o2 は `data` に新しい版を作って参照先を変える。`restore` には、論理的に全原版を選べる場合に限って、その原版から新しい 3 件を作る。**原版が物理的に残ることと復元できることは別である。** 選択不可の版を開いて復元したり、初期データから再生成して補ったりしない。判定規則は[本編](../DESIGN.md)に従う。

最大でディレクトリは `3 × (1 + 600 + 1,200) = 5,403`、通常ファイルは `1,200 × (3 + 2 + 3) = 9,600`。4 KiB ページをファイルごとに 1 枚使う場合のデータ領域は 37.5 MiB。管理情報も含めた実メモリは別途検証する。`doctor` 単独時だけは開始制御後、同じ作成・照合手順で `vault/000/c/o0` を 1 件確認する。試行と共有しない。

## 6. 時限、停止、回収、完了

**期限**はホスト側の処理開始から `doctor` 60 秒、`run` 600 秒とし、準備、実行、回収、検証、確定を含む。コンテナ起動から READY まで 30 秒、READY 後の開始待ちは 10 秒を上限とし、常に先に到来する期限を適用する。遅延計測とは別に、休止中の時間も含む [CLOCK_BOOTTIME](https://man7.org/linux/man-pages/man2/timer_create.2.html) を使う。Docker 子プロセス、pipe 読書き、子の終了待ちを無期限にブロックさせない。ホストは最後まで制御線を保持し、PID 1 は切断を検知したら試行を止める。[Compose での標準入力の設定](https://github.com/docker/compose/blob/v2/pkg/compose/create.go)によりホスト異常終了時の EOF が即時に届くとは限らないため、PID 1 も起動から 600 秒の独立期限を持つ。

**停止**は SIGINT、SIGTERM、子の予期しない終了、隔離条件の破れ、期限切れ、入出力・証拠エラーのいずれでも開始する。PID 1 は明示的に終了シグナルを受け付け、新しい行を発行せず、pipe を閉じて子を停止・回収する。ホストは必要に応じて、所有を再確認できた完全な ID だけに[終了猶予 3 秒の stop](https://docs.docker.com/reference/cli/docker/container/stop/) を要求する。異常時は停止処理のためだけに追加で最長 10 秒を認める。時間超過を正常終了に戻さない。

**回収**は正常時も異常時も共通とする。停止状態、終了コード、OOM・再起動の有無を検査し、所有が一致する今回の停止済み一時コンテナだけを[通常の個別回収](https://docs.docker.com/reference/cli/docker/container/rm/)の対象とする。未起動で失敗した場合は `created` も対象になる。完全な ID の消失と、今回のプロジェクトに残存コンテナ・ネットワーク・ボリュームがないことを確認する。tmpfs はコンテナの停止で解放し、内部ファイルを個別に削除しない。強制削除、一括回収、別の実行や既存のイメージ・成果物の変更は禁止する。

CLI の強制終了、デーモン停止等で回収を確認できないときは未完了とする。次回は専用機に残った同種のリソースを検出したら開始を拒否する。管理者がローカルで ID、ラベル、イメージ、状態を照合し、所有を特定できた個体だけを停止・回収する。所有不明の対象は操作しない。失敗した出力を残し、自動再開・自動再試行は行わない。

起動前の残存検査はコンテナ、ネットワーク、ボリュームの3種類を対象とする。通常の中断はホスト CLI への SIGINT または SIGTERM を使う。Docker クライアント側の標準入力を閉じる操作だけでは、コンテナに EOF が届かない場合がある。

**保存**はホスト CLI のみが行う。`--out` は ASCII の `^[a-z][a-z0-9-]{0,31}$` に完全一致する識別子とする。固定作業ディレクトリの FD から `./out`、`<id>` の順に第 5 節と同じ相対参照制約で扱う。実行者所有で他者が書き込めないローカル領域に限定し、作成時はディレクトリ 0700、通常ファイル 0600、排他的に新規作成する。`run` は `<id>` の既存・衝突を拒否し、`verify` は読み取り専用とする。検証済みの定型証拠とそこから生成した規定の結果だけを保存する。Docker の出力、環境ダンプ、絶対パス、実ホストの識別情報は公開・保存せず、エラーは定型の種別で返す。

`COMPLETE` は、全試行と照合、正常終了、回収確認、保存後の検証が全て期限内に成功したときだけ最後に作る。作成直前と最終同期後に期限と中断を検査する。同期中の中断では印が残り得るため、CLI の終了値も確認する。最終同期の失敗時には `durability_unknown` で永続化不明を通知する。

終了コードは完走 0、入力 2、事前条件 3、実行中の隔離違反・回収不能・期限切れ 4、入出力 5、証拠不整合・判定不一致 6、SIGINT 130、SIGTERM 143。停止要求で回収にも失敗した場合はシグナルのコードを維持し、回収未確認を別途表示する。その他のエラーと回収失敗が重なった場合は 4 を優先する。

## 7. 隔離の受入条件

危険な構成を起動して確認しない。設定値と検査結果の異常はテスト用の合成入力で与え、実機側は安全な境界内で確認する。試験専用の入力経路を配布 CLI に含めない。

| 対象・方法 | 必須の観測結果 |
| --- | --- |
| 合成した設定・inspect に追加 NIC、IP、転送、別イメージ、特権、bind、異なる UID、書込み可能な rootfs を一項目ずつ混入 | 起動前に拒否。起動後の検査結果だけ改変した場合も開始制御 0 件 |
| 合成したホスト条件で IPv4 だけ、IPv6 だけに外部経路を追加。監視欠落も注入 | 前者はどちらも開始不可。実行中の監視欠落は停止し、完了印なし |
| 専用 Linux で `doctor` と `run` の各プロセスを確認 | ループバックのみ。3 種のソケット生成は全て拒否。store 以外はファイルを開けず、store は所定の新規作成と再読取りに成功 |
| 型境界に未知キー、範囲外 slot、系列 n、絶対パス、親参照を入力。検査結果に symlink、複数リンク、別マウント、既存ファイルを注入 | 対象外ファイルの作成・変更は 0 件。文字列検査、FD の検査、排他的作成の各層を個別に確認 |
| 閉域の試験ビルドで制御線切断、子の異常終了、出力先の容量不足、期限切れ、SIGINT・SIGTERM を個別に発生 | 完了印なし。停止・回収または回収不能の明示。既存結果を保持 |
| 正常な 600 枠を 1 回完走し、別 ID で再実行 | 各回で新しい空の tmpfs、各枠の独立した状態、個別回収後の残存なし。前回結果の変更なし |
