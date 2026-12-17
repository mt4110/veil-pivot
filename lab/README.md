# Linux ラボを準備する

[隔離の仕様](../docs/isolation.md) · [検証記録](../docs/verification.md)

実行環境の受入は **Linux x86_64**。使用するイメージ ID と搬入用 tar のハッシュは [images.lock](images.lock) に登録する。ARM64 の worker はクロスビルドで確認済み。現在の許可リストに ARM64 のイメージはない。

## 専用機の条件

外向き NIC、転送エージェント、共有フォルダのない専用 Linux を使う。Docker Engine はローカル `/run/docker.sock`、ブリッジ無効、cgroup v2。IPv4 と IPv6 のインターフェースと経路はループバックに限定し、ホストと worker の実効条件を毎回検査する。Docker CLI はルート所有で書込み権限を限定した `/usr/bin/docker`、Docker クライアント設定はルート所有の空の `/etc/veil-pivot/docker` を使う。

Docker を起動する前に、置く cgroup からメモリ・CPU・PID のコントローラが利用できることを確認する。ホスト側はスワップを使用せず、worker 側ではメモリ 512 MiB とスワップ 0 の設定の両方を確認する。必要な設定操作は専用機の管理者が準備時に行う。

## 取得と搬入

準備用マシンでロック済み依存を取得しておく。現在の互換性検査は Rust 1.95.0、配布候補のビルドは Rust 1.100.1 を使う。GNU tar、readelf、sha256sum があるパッケージング環境で次を実行する。

```sh
rustup target add --toolchain 1.100.1 x86_64-unknown-linux-musl
rustup run 1.100.1 cargo build --release --locked --offline -p pivot-worker --target x86_64-unknown-linux-musl
sh scripts/pack-image.sh amd64 target/x86_64-unknown-linux-musl/release/pivot-worker prepared-image
```

生成した1件の JSON を検証済みの [許可リスト](images.lock) と照合する。このリストは受入試験に使ったイメージを記録している。ローカルのビルド環境によって worker とイメージのハッシュは変わり得る。手元でビルドする場合、信頼できる準備環境で生成した worker と tar を検査し、その JSON を `{"version":1,"images":[…]}` の配列要素として手元の `lab/images.lock` に登録してから CLI をビルドする。GitHub のソース配布にはバイナリを同梱しない。

ワーカーは単独でビルドし、ホスト用の Cargo feature を入れない。パッケージングは [Dockerfile](Dockerfile) と同じ内容の scratch イメージを、デーモンなしで組み立てる。生成したイメージと再ビルドした CLI は組み合わせて扱い、閉域ゲストで `doctor` を確認してから `run` を行う。

```sh
rustup run 1.100.1 cargo build --release --locked --offline -p veil-pivot --target x86_64-unknown-linux-musl
```

閉域の実行環境に CLI と検証済みの `pivot-image.tar` を移す。作業ディレクトリから `lab/dist/pivot-image.tar` になる位置に置き、ハッシュを照合してから専用デーモンに読み込む。

```sh
docker --host unix:///run/docker.sock image load --input lab/dist/pivot-image.tar
veil-pivot doctor
veil-pivot run --out study-01
veil-pivot verify --out study-01
```

`doctor` と `run` は、搬入 tar と読み込み済みイメージの両方を照合する。実行時の pull、build、イメージの再登録は行わない。結果は作業ディレクトリの `out/<id>` に作成する。検証は同じビルドの CLI で行う。中断した結果はそのまま保存し、新しい ID で実行する。

## 異常時

CLI に SIGINT または SIGTERM を送ると、その実行で所有を確認したコンテナに限って停止と回収を試みる。デーモンが応答せず回収を確認できなければその旨を表示し、同じ形式のラボが残っている間は次の起動を拒否する。ID、Compose ラベル、登録イメージ、状態を管理者が確認してから該当個体を回収する。[停止と回収](../docs/isolation.md#6-時限停止回収完了)
