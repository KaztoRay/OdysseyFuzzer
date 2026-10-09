# OdysseyFuzzer

[English](README.md) · [한국어](README.ko.md) · **日本語**

OdysseyFuzzer は、macOS の XNU カーネルにつながる IOKit ユーザークライアント、公開 IOSurface API、kqueue イベント、Mach VM 呼び出し、Mach ポートメッセージ、AF_UNIX ソケット操作をファジングします。汎用ファザーはサービスとオープンタイプを選び、`IOConnectCallMethod` の入力を変異させます。IOSurface ファザーはサーフェスの作成に加え、ロック、プレーンへのアクセス、検索、単一・一括プロパティのシリアライズ、Mach ポートによる共有、使用回数、破棄可能状態の遷移を試します。kqueue ファザーは範囲を制限したイベント登録と発生の順序を変異させます。Mach VM ファザーは自分のタスクのメモリマッピング操作を変異させます。実験段階の Mach ポートファザーは、自分のタスクで作成したポートのメッセージと権限を変異させます。UNIX ソケットファザーはファイルディスクリプターの受け渡しを含むローカルのソケットペア操作を変異させます。別の ImageIO ファザーはユーザー空間の画像デコードを対象にします。コードカバレッジではなく、戻り値と観測できる動作をブラックボックスのフィードバックとして使います。

[BOUNTY.md](BOUNTY.md) に Apple Security Bounty の分類と提出に必要な証拠との関係を、[RESULTS.md](RESULTS.md) に専用テスト Mac での測定結果を記載しています。公開済みの問題の回帰テストと重複処理は [known/README.ja.md](known/README.ja.md) を参照してください。

## ビルドと確認

macOS と Xcode Command Line Tools が必要です。ビルド、検査、再実行、ファジングはローカル PC ではなく、専用テスト Mac に SSH で接続して実行してください。その Mac（macOS 27.0.1、ビルド `26A434`）で 11 個の実行対象すべてがビルドとセルフテストに合格し、Python の単体テスト 81 件も通過しました。

```sh
make test
./build/odyssey-fuzz list --class IOHIDSystem
./build/odyssey-fuzz scan --class IOHIDSystem --type-max 4
```

`list` は一致するレジストリサービスを表示します。`scan` はタイプ 0 から指定した最大値まで、実際に開ける組み合わせを `クラス<TAB>オープンタイプ<TAB>レジストリ名` の形式で表示します。スキャン自体もユーザークライアントを開くため、テスト用 Mac で実行してください。

## ファジング

`scan` で見つかった組み合わせから始めます。例:

```sh
./build/odyssey-fuzz fuzz \
  --class IOHIDSystem --name IOHIDSystem --type 1 \
  --duration 3600 --workers 2 \
  --selector-max 256 --max-bytes 1024 --max-scalars 8 \
  --workdir runs/IOHIDSystem-1
```

既定の実行時間は 60 秒、ワーカー数は 1 です。`--iterations` で呼び出し回数も制限できます。セレクターや入力の上限を増やすと探索範囲が広がりますが、無効な呼び出しも増えます。まず短時間実行し、得られたフィードバックを見て調整してください。

入力は `workdir/corpus/*.case` に保存され、次回の実行時に読み込まれます。各ケースには発見時の戻りコードと応答サイズも保存されます。旧形式のコーパスも読み込めます。各ワーカーの直前の入力は `pending-N.case` に記録されます。既定の `--checkpoint-every 1` は呼び出しごとにファイルを同期し、カーネルパニック直前の入力を残せる可能性を高めます。64 や 256 にすると処理量は増えますが、パニック時に最後の入力が失われる場合があります。保存した入力の再実行例:

```sh
./build/odyssey-fuzz replay --class IOHIDSystem --type 1 \
  --case runs/IOHIDSystem-1/pending-0.case
```

`pending-N.case` は正常終了後も残ります。このファイルだけではパニックの証拠になりません。パニックレポート、発生時刻、繰り返し再現した結果と照合してください。

IOSurface の構造化された API 経路は次のように試します。明示的な割り当てサイズと、保守的に計算した行・プレーン・オフセットのサイズは、入力ごとにそれぞれ 1 MiB 以下に制限します。実際の IOSurface 割り当てにはシステムのアラインメントや内部メタデータが加わる場合があります。

```sh
./build/odyssey-surface fuzz --duration 3600 --workdir runs/IOSurface-structured
./build/odyssey-surface replay --case runs/IOSurface-structured/pending-surface-0.case
```

複数プロセスで実行するには `python3 scripts/surface-campaign.py --workers 2 --duration 300` を使用します。ワーカーは直前の入力を別々に保持し、コーパスのディレクトリを共有します。起動時には、現在のサイズ制限を満たす旧 IOSurface ケースを一度再実行して作成の成否を記録します。成功したケースは変異元としてより頻繁に選ばれます。新しい制限を超える旧ケースは削除せず、読み飛ばします。

保存した入力には実行前に 1 回、2 回、または 4 回の構造的な変異を加えます。並行実行を有効にした場合は、保存済みの実行モードも一部再利用します。IOSurface のベースアドレスに書き込む前に、そのアドレスが書き込み可能なプロセスメモリに属するか確認します。以前ファザー自体を終了させた入力は `seeds/iosurface-unmapped-base.case` に保存しました。キャンペーンごとに新しい作業ディレクトリを指定してください。実行器は開始と終了をディスクに記録し、使用済みディレクトリを拒否して以前の直前入力とレポートの時間範囲を守ります。直前入力の書き込みに失敗した場合はエラーで終了し、コーパスが 50,000 件に達した場合は新しい観測を黙って捨てずにステータス 2 で終了します。

`odyssey-surface fuzz` と `surface-campaign.py` はどちらも `--race-percent 0-100` を受け付け、キャンペーン実行器は各ワーカーに値を渡します。既定値の `0` では並行操作を行いません。`25` を指定すると、生成したケースの約 4 分の 1 で、作成に成功した同じサーフェスを 2 スレッドが同時に操作します。3 つのモードは、プロパティの設定・コピー・削除、使用回数の増加・状態確認・減少、Mach ポートの作成・サーフェスの検索・ポートの解放です。選択されたモードはケースに保存され、`replay` で再実行できますが、スレッドの実行順序は変わる場合があります。サーフェスを作成できなければ、指定された並行操作も完了しません。

```sh
python3 scripts/surface-campaign.py --workers 2 --duration 300 \
  --race-percent 25 --workdir runs/IOSurface-race
./build/odyssey-surface replay --case runs/IOSurface-race/pending-surface-0.case
```

IOSurface のファジングを続ける際は、最新の `seeds/iosurface-race-safe-2026-10-08.tar.gz` スナップショットを使ってください。並行操作の入力を含む 17,410 件のケースが構造検証に合格しました。読み取り専用の検査では、ゼロ以外のフィードバックキーの重複とファイル名の衝突はそれぞれ 0 件でした。これはコーパスの品質に関する結果であり、脆弱性の発見を意味しません。以前の 13,298 件の並行実行スナップショットと 3,696 件の基準資料も残しています。取り込みツールはバージョン付きアーカイブを SHA-256 マニフェストと照合し、アーカイブ内の重複名を拒否し、同一の既存ファイルは読み飛ばして衝突するファイルは上書きしません。

```sh
python3 scripts/import-corpus.py --archive seeds/iosurface-race-safe-2026-10-08.tar.gz \
  --workdir runs/IOSurface-structured
```

`scripts/audit-corpus.py` は、ケースを変更せずにコーパスのディレクトリやスナップショットを検査します。無効なケース、重複したフィードバックキー、同一のファイル、保存された並行操作モードを集計します。この件数だけでは脆弱性は確認できません。

```sh
python3 scripts/audit-corpus.py runs/IOSurface-structured/corpus \
  --archive seeds/iosurface-race-safe-2026-10-08.tar.gz
```

別の kqueue ファザーは、専用のソケットペア、一時ファイル、ユーザーイベントを使い、イベントの登録、変更、発生、配送の順序を探索します。ケースで必要なときだけソケットペアや一時ファイルを作ります。各順序は最大 24 ステップで、待機せずに結果を取得します。観測可能な新しい動作の特徴だけを保存します。実行ごとに新しい作業ディレクトリが必要です。スナップショットを取り込むか、以前の `corpus/` をコピーすれば保存した入力を再利用できます。`pending-kqueue-<PID>.case` は `./build/odyssey-kqueue replay --case PATH --workdir DIR` で再実行できます。再実行結果は `match=yes|no|unavailable` と表示され、不一致の場合はステータス 3 で終了します。イベントやエラーの戻り値だけでは脆弱性とは判断しません。

```sh
./build/odyssey-kqueue fuzz --duration 60 --workdir runs/kqueue-first
```

最新の保存済み kqueue スナップショットには、専用 Mac で 300 秒実行した後の異なるフィードバックのケースが 6,213 件あります。その後、必要な資源だけを作る版で 120 秒実行し、2 件が加わって作業中のコーパスは 6,215 件になりました。下記のスナップショットはこの後続コーパスではありません。以前の 5,929 件と 4,267 件のスナップショットも残しています。取り込みツールは書き込み前にアーカイブのハッシュ、ケース形式、ファイル名、重複フィードバックを検査し、同じケースの再取り込みは読み飛ばします。次の実行には新しい作業ディレクトリを使ってください。

```sh
python3 scripts/kqueue-corpus.py import --archive seeds/kqueue-long-2026-10-08.tar.gz \
  --expected-sha256 b75cc5897e577bef474f2f750df981536fb06e5cfe1605ed10eac75c9c5578b0 \
  --workdir runs/kqueue-next
./build/odyssey-kqueue fuzz --duration 60 --workdir runs/kqueue-next
```

AF_UNIX ソケットファザーは、範囲を制限したノンブロッキングのストリーム・データグラムのソケットペアを使います。`SCM_RIGHTS` によるファイルディスクリプターの受け渡しを含む `sendmsg`/`recvmsg`、ソケットオプション、シャットダウンとクローズ、ペアの再作成、待機時間ゼロの `poll` を組み合わせます。ケースは 256 バイト、最大 24 ステップです。ソケットのパスやネットワーク上の相手にはバインドしません。実行前に直前の入力を `pending-unixsock-<PID>.case` に保存し、観測できる新しい特徴を持つケースを保持します。ファジング実行ごとに新しい作業ディレクトリを使ってください。再実行では保存したフィードバックの有効性と現在の結果との一致を表示します。不一致はステータス 3 で終了し、フィードバック未記録の直前の入力は `unavailable` と表示します。通常ファイル以外のケースやシンボリックリンクは拒否します。

新しい v2 ケースが `SCM_RIGHTS` を送る場合、既定では `/dev/null` のファイルディスクリプターを渡します。`--socket-rights` を指定すると、生成したケース全体で有効なソケット端点を最大 1 つ `SCM_RIGHTS` で渡せます。この選択はケースに保存され、再実行でも適用されます。既存の v1 ケースは従来の再実行動作を維持します。FD の後始末を修正する前の既定 v2 実行は 669 件目で `EMFILE` により停止しました。保存された直前の入力は正常に再実行されました。修正後、同じシードで既定モード 1,000 件を毎秒 2,652.5 件、`--socket-rights` モード 1,000 件を毎秒 2,638.5 件処理しました。両方とも `fd_recovered_total=400` と `fd_recovery_cases=256` を記録し、新しいパニックレポートはありませんでした。

新しい `--socket-rights` ケースは v2 の reserved モード 3 を使います。`sendmsg` が失敗した場合はソケット端点を送る機会を残し、有効な端点権を `sendmsg` が受け付けた場合は別のフィードバックビットを記録します。このビットだけで受信まで確認されたことにはなりません。既存の v2 reserved モード 1 ケースの再実行動作、入力ハッシュ、フィードバックは維持されます。コーパスの取り込みは両方のモードを受け付けます。上記の処理速度はモード 3 導入前の測定値です。

```sh
./build/odyssey-unixsock fuzz --duration 60 --workdir runs/unixsock-first
./build/odyssey-unixsock fuzz --duration 60 --socket-rights --workdir runs/unixsock-rights
./build/odyssey-unixsock replay --case PATH --workdir runs/unixsock-replay
```

保存した UNIX ソケットのコーパスアーカイブから再開するには `scripts/unixsock-corpus.py` を使います。取り込み前に 256 バイトのケース、ファイル名、フィードバック、既存ファイルとの競合を検査します。`--expected-sha256` で既知のアーカイブのハッシュも確認できます。[モード 3 のスモークコーパス](seeds/unixsock-mode3-gate-smoke-2026-10-08.tar.gz)には、専用 Mac での 32 ケース実行から得た 28 ケースが入っています。SHA-256 は `dd10056be8af345c47c5418e6e55d86a3abaa6643ee2ef8bbcdabbe052b0c362` で、重複フィードバックによる除外は 0 件でした。専用 Mac の新しい作業ディレクトリへの取り込みでは 28 件すべてを受け入れました。次の実行にも新しい作業ディレクトリを使ってください。これは再利用できる観測コーパスであり、ケースの安全性や脆弱性を示す証拠ではありません。

```sh
python3 scripts/unixsock-corpus.py import \
  --archive seeds/unixsock-mode3-gate-smoke-2026-10-08.tar.gz \
  --workdir runs/unixsock-next \
  --expected-sha256 dd10056be8af345c47c5418e6e55d86a3abaa6643ee2ef8bbcdabbe052b0c362
```

以前に計画した 1,000 ケースの UNIX ソケット試行中または直後に Mac が応答しなくなり、完了したかどうかは不明です。元の入力は残っていないため、後で確認した過去のパニックレポートを特定のケースに結び付けたり、再現済みの脆弱性と判断したりできません。

3 件のレポートで、2026-10-08 の 13:24:19、19:06:53、19:13:55 KST に `odyssey-unixsock` タスクのカーネルパニックを確認しました。後の 2 件は、シード `20261008195959`、上限 20,000 ケースで開始した別々の `--socket-rights` 実行中に発生し、どちらも完了件数は確認できていません。3 件ともカーネル UUID と `lock_mtx.c:165` の mutex パニック文が同じです。カーネルスライドを除いた完全な LR フレーム 22 個は、1 件目と 3 件目で 22 個、2 件目で 21 個が一致します。調査上は 1 つのパニック経路としてまとめ、原本はそれぞれ保持します。作業ディレクトリを同期した再実行を含め、最初の 3 件の正確な入力は再起動後に残りませんでした。その後のゲート実行と単一ケースの再実行結果は以下に記載します。公開 CVE との一致も確認されていません。公開された `CVE-2024-27815` の再現手順は `bind()` と長さ 0 の書き込みを使いますが、このファザーはその経路を使いません。詳細は [RESULTS.md](RESULTS.md) を参照してください。

パニックの調査では、任意のケースゲートを使い、テスト用 Mac で実行する前に各入力を Mac の外に保存できます。事前に認証済みの SSH 多重化接続を用意してください。次の受信器はローカル PC で動きますが、ファジングを行うのは SSH 経由で起動する専用 Mac 上のファザーだけです。ローカル証拠ディレクトリとリモート作業ディレクトリは、実行ごとに新しく指定します。ローカルの追記専用ジャーナルには 256 バイトの入力と完了マーカーを記録します。既定では各入力レコードに `os.fsync` を呼び出してから実行を承認し、承認と完了のレコードは次の入力または終了時に同期します。ゲートモードでは Mac 側の直前入力ファイルを更新しますが、ケースごとの同期は省略し、実行前にローカルジャーナルを同期します。macOS で `--full-sync` を指定すると、各入力の承認前に `F_FULLFSYNC` でストレージキャッシュのフラッシュを要求します。既定ではリモートのフレームが 120 秒間届かないと受信器は待機を中止します。`--idle-timeout` で変更できます。各ケースには SSH の往復通信とローカルディスクの同期が必要です。

```sh
SSH_CONTROL_SOCKET=/path/to/established-ssh-control.sock
python3 scripts/remote-case-gate.py run \
  --host USER@TEST_MAC --ssh-control-socket "$SSH_CONTROL_SOCKET" \
  --workdir runs/unixsock-gated-001 --seed 20261008195959 \
  --iterations 20000 --socket-rights \
  --evidence-dir runs/local-unixsock-gated-001
python3 scripts/remote-case-gate.py inspect \
  --evidence-dir runs/local-unixsock-gated-001 --recent 10
python3 scripts/remote-case-gate.py extract \
  --evidence-dir runs/local-unixsock-gated-001 --recent 10 \
  --output-dir runs/local-unixsock-candidates-001
```

最初のリモートゲートのスモークテストでは、シード `20261008195959` で `--socket-rights` の 32 ケースを完了しました。ローカルジャーナルには入力 32 件と完了 32 件がすべて記録され、リモートのファザーは新しいフィードバックケース 28 件を報告しました。初期実装はケースごとに `F_FULLFSYNC` を 3 回呼び出し、17,797 ms、約 1.8 ケース/秒を要しました。現在の既定の同期方式で正常に完了した実行の処理量はまだ測定していません。フィードバックケースだけでは脆弱性は確認できません。

同じシードと `--socket-rights` で上限 100 ケースを開始した後続のゲート実行では、20:20:20 KST に 4 件目のパニックが起きました。ローカルジャーナルには入力と承認のレコードがそれぞれ 97 件、完了レコードが 96 件残りました。97 番目のケースには完了マーカーがなく、リモートの `pending` ファイルはゲートを通過していないとみられる別の次のケースを保持していました。保存した正確な 97 番目の入力と専用 Mac にコピーしたファイルは、どちらも SHA-256 が `900270ff9cddd3f156eac0d961963bf1a01c2295cba174ce97adf03035018cdc` でした。この入力を専用 Mac の別々の新しい作業ディレクトリで単独再実行したところ、20:25:14.653 と 20:29:31.822 KST に同じ mutex パニックが起きました。6 件目のレポートの SHA-256 は `1f0414e87674a3f85666e797378667f43a2ccb9bc18f3467116d570cf3dec88d` で、2 件の再実行レポートで比較したカーネルスライド除去後のフレーム 19 個はすべて一致しました。正確な入力による再現は 2 回ですが、標本が少なく再現率は確定できません。ゲート実行の約 53.2 秒で記録された 97 件・96 件は途中経過であり、正常に完了した実行の処理量ではありません。

縮小した 3 つの入力も専用 Mac で個別に再実行すると同じパニックが発生しました。元の先頭 8 ステップを残した[8 ステップのケース](reproducers/unixsock-mutex-panic-20261008/prefix-8-steps.case)（SHA-256 `7c035cbab3483097445eade7706608cda5f2a13261b75bb668e1d168286e8b06`）は 20:50:07.835 KST にパニックを起こしました。元のステップ番号 0、2、5、6、7 を残した[5 ステップのケース](reproducers/unixsock-mutex-panic-20261008/minimized-5-steps.case)（SHA-256 `c1b38a4546063478772329b2d2316b41ff5ade6762ff7f86ce55c0a8db079f25`）は 20:54:14.306 KST にパニックを起こしました。2 件のレポートはカーネル UUID が同じで、比較したカーネルスライド除去後の LR フレーム 22 個がすべて一致しました。

元のステップ番号 0、2、6、7 を残した[4 ステップのケース](reproducers/unixsock-mutex-panic-20261008/minimized-4-steps.case)（SHA-256 `b44cf751864f30b8731ca013d9b653ffb6ad065b0dcbe40d0a3392613d595ce1`）は 20:59:38.340 と 21:04:14.372999 KST に同じパニックを起こしました。2 回目はクリーンブート後、その起動で別の候補を実行する前に再実行しました。2 回目のレポートの SHA-256 は `9bd5a187b89c2d6b648b792175887a97d1130f35f396707391b7318914bbacb5` です。カーネル UUID とパニック文は同じで、最初の 4 ステップのレポートと比較したスライド除去後の LR フレーム 22 個がすべて一致します。元のステップ番号 0 と 2 だけを残したケースは 1 回正常に返り、フィードバックは `723e2606cee132f4` でしたが、別の実行でもパニックが起きないことを証明する結果ではありません。4 ステップのケースは 2 回の単独再実行でいずれもパニックを起こしましたが、標本が少なく再現率は確定できません。

元のステップ番号 0、2、6 を残した[3 ステップのケース](reproducers/unixsock-mutex-panic-20261008/minimized-3-steps.case)（SHA-256 `49884c66db67524e4468bf9f25c85f3c11df88356592314fdf43689b985a6a39`）は 21:09:10.760355 KST に同じパニックを起こしました。このレポートの SHA-256 は `79ec74920a6c1389222d775a843d4e395583c465ad05224978f416ee15ee085a` で、カーネルスライドを除去した LR フレーム 22 個は先の 19:06:53 KST のレポートとすべて一致します。これまで基準にした 9 件のレポートのスタックとは 1 フレームで `0x68` の差があります。クリーンブート後、その起動で別の候補を実行する前に同じ入力を再実行したところ、21:18:31.467596 KST にもう一度パニックが起きました。21:39:10 KST に生成された 2 回目のレポートの SHA-256 は `45c820e281af5219768c4f3e573856f47cf0093493d3d7363dd2ee041f5b0aec` です。カーネルスライドを除去した最初の LR フレーム 22 個は基準の 10 件目とすべて一致し、最初の 3 ステップのレポートとは 1 フレームで `0x68` の差があります。元のステップ番号 0、2、7 を残したケースは 1 回正常に返り、フィードバックは `8448f611af1e7b0e` でしたが、この 1 回の結果でパニックの可能性は排除できません。3 ステップのケースは 2 回の単独再実行でいずれもパニックを起こしましたが、標本が少なく再現率は確定できません。

ファザーのフレームワークから独立した[単体 C 再現プログラム](reproducers/unixsock-mutex-panic-20261008/standalone-shutdown.c)でも、専用 Mac で 21:56:08.772408 KST に同じパニックが起きました。ソースの SHA-256 は `0258026d30753c4d42b236c6a3d6697e6cfb0c71b6a42f62bc5a2c1029c60bfa`、試験した実行ファイルの SHA-256 は `10ed5c1131b779ed66e5042933bbd44f9704ae391ac299d6d56d37352647dfa1` です。レポートの SHA-256 は `85395aa20c2ea31b76c34f2572f58df4356cfada42071cca432afe1f8bd3384f` で、カーネル UUID とパニック文は同じです。12 件目のレポートと比較したスライド除去後の LR フレーム 22 個もすべて一致します。パニックのため終了ステータスは得られず、stdout/stderr ファイルも再起動後に残りませんでした。この時点までに確認した 13 件のレポートは内部で 1 つの重複グループとして扱い、13 件の脆弱性とは数えません。当時は非管理者アカウントからの到達性とセキュリティへの影響が未確認でした。詳しくは[再現入力の記録](reproducers/unixsock-mutex-panic-20261008/README.md)を参照してください。

同じ単体実行ファイルを専用 Mac 上で非管理者の `nobody` アカウントとして起動した別の試験でも、**22:21:00.417981 KST** に同じカーネルパニックが発生し、マシンが再起動しました。試験対象は macOS 27.0.1 ビルド `26A434` で、事前検査では SIP が有効でした。新しいレポート（SHA-256 `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb`）の `processByPid` は、パニック時のプロセス PID 1626 の UID/GID を `4294967294`（`nobody`）、親プロセスを `sudo` と記録しています。`sudo` は管理者アカウントから試験プロセスを起動するために使われ、パニック時のプロセス自体は非管理者の UID/GID で実行されました。スライド除去後の LR フレーム 22 個は先の単体実行レポートとすべて一致します。これにより、**このビルドで非管理者プロセスからローカルにシステム全体のサービス拒否を引き起こせる**ことを確認しました。検討済みの 15 件のレポートは内部で 1 つの重複グループであり、15 件の脆弱性ではありません。公開済み問題との重複、他のビルドへの影響、サービス拒否以外の悪用可能性、バウンティ対象かどうか、新規性は未確定です。原本は専用 Mac の `evidence/unixsock-nobody-2026-10-08-xle2x433/` に保存し、詳しい評価は[非公開のセキュリティ評価草案](reports/af-unix-local-dos-2026-10-08.md)に記録しました。

別の AF_UNIX `recvmsg` 可用性の欠陥を、専用 Mac の macOS 27.0.1（`26A434`）で再現しました。元の 21 ステップのケース、[縮小した 3 ステップのケース](reproducers/unixsock-recvmsg-spin-20261008/README.md)、非管理者 `nobody`（UID/GID `-2`）で実行した独立の[C 再現プログラム](reproducers/unixsock-recvmsg-spin-20261008/standalone-candidate.c)は、いずれも CPU コア 1 個をほぼ 100% 使用しました。最初の `nobody` 実行では root の終了試行後もプロセスが残りましたが、命令の戻り値は保存されませんでした。範囲を制限した 2 回目の実行では、root の `os.kill(SIGKILL)` が成功した後も同じプロセスが 10 秒後に 99.8%、30 秒後に 100.0% の CPU を使い続けました。別の root の `/usr/bin/true` プローブは事前の 20 回と実行中の 60 回をすべてタイムアウトせずに完了し、測定可能な遅延の増加はありませんでした。入力そのものによるシステム全体の停止は実証されていません。watchdog パニックは意図的な復旧再起動中に発生したもので、入力が直接起こしたパニックや先の mutex パニック群とは別です。3 ステップのケースの SHA-256 は `24ccf6d0d8a80d73680b507d2fb2571f3f19e0198bd87931c6ffeba09c7d3f74`、試験した C ソースと実行ファイルの SHA-256 はそれぞれ `1422dd77751914d30bd2a054b3d90aae956d35d3e702c90d784274751767037d` と `77ae24ad0b9da8335c8bc47461ad2d84a14371d76d3bea8ac1bb06d10da32576` です。正確な XNU の原因、公開済み問題との重複、新規性、報奨金の対象となるかは未確認です。詳しくは[非公開の調査記録](reports/af-unix-recvmsg-spin-candidate-2026-10-08.md)を参照してください。

後続の AF_UNIX ファジングでは、任意の `--skip-known-spin` により、内部で確認した一つの入力形状をコーパスの再実行と新規ケースの実行前に除外できます。v2 のファイル権限モードで、制御メッセージを含むゼロバイト送信、相手ソケットでの PEEK なしのゼロバイト受信、同じ相手ソケットでの正の長さの PEEK 受信という順序です。除外したコーパスと新規ケースの合計は `skipped_known_spin` に記録します。`--iterations` は従来どおり実行したケース数を数え、`attempts` は除外分を含む生成候補数です。生成候補が 4,096 件連続で除外されるとステータス 2 で停止します。形状の一致だけでは根本原因の重複を証明できず、別の入力で停止する可能性もあります。単一ケースの `replay` は引き続き利用できます。`remote-case-gate.py run` に `--skip-known-spin` を追加するとリモートファザーへ渡します。上の例の `--socket-rights` モードは、除外対象のファイル権限モードとは異なります。

任意の `--skip-known-panic` は、AF_UNIX ミューテックスパニックに関連する入力で観測された順序を、コーパスの再実行と新規ケースの実行前に除外します。v2 のストリームソケットケースが、送信側自身のエンドポイントを含む `SCM_RIGHTS` の送信を試み、送信側を閉じ、ペアを再作成せずに生きている相手側で任意の方向の `shutdown` を呼ぶ形です。送信ペイロードがゼロバイトでも対象です。確認済みの 3 ステップ再現入力は空でない送信と `SHUT_RDWR` を使用しました。同じ内部パニック群に関連する後続の 19 ステップのゲート入力には、ゼロバイトでの自身のソケットディスクリプター送信、送信側のクローズ、相手側の `SHUT_RD` が含まれますが、正確な原因ステップは証明されていません。保存済みのソケット権限モードと新規生成モードの両方を調べます。除外件数は `skipped_known_panic` に別記し、`--iterations` は実行件数を数えます。二つの除外オプションを併用すると、生成候補 4,096 件連続除外の上限を共有します。静的な形状判定なので、実際にはパニックしないケースも除外し得ますし、別のパニック形状は見逃し得ます。単一ケースの `replay` には適用されません。`remote-case-gate.py run --skip-known-panic` はテスト Mac へこのオプションを渡します。

パニックで SSH 接続が切れたら、再接続後にジャーナルを確認してください。承認済みの入力も原因と確定したわけではありません。操作が返った後にパニックが遅れて起こる場合があるため、未完了ケースとその直前に完了したケースを調べます。抽出したケースの再実行は、専用 Mac の新しい作業ディレクトリでのみ行ってください。任意の `--remote-binary-sha256` と `--remote-commit` は操作者が指定するマニフェストのメタデータであり、受信器がリモート実行ファイルや Git の状態を独立に検証するものではありません。

実験段階の Mach ポートファザーは、自分のタスクに割り当てた受信権と送信権を使って状態遷移を試します。権限の割り当て、挿入、解放、破棄、再作成、サイズを制限したインラインデータ、領域外（OOL）メモリ、ポート記述子メッセージの送受信、キュー上限の設定、参照数の照会を組み合わせます。ファジング時に `--ool-ports` を付けると、自分のタスクで作成した最大 2 個のポート名を含む OOL ポート配列メッセージも生成します。このモードのセルフテストは `selftest --ool-ports` で別に実行し、対象側が配列を拒否した場合は送受信経路が未検証であると表示します。再実行はケースに保存されたモードに従います。ポートスロットは最大 8 個で、ケースは 256 バイト、最大 24 ステップです。送受信の待機時間はゼロで、ケースごとにポートを片付けます。他のタスクのポートは対象にしません。専用 Mac でビルドとセルフテストに合格し、既定モード 1,000 件と OOL ポートモード 1,000 件を新しいパニックレポートなしで完了しました。

実行ごとに新しい作業ディレクトリを使ってください。ファザーは各ケースの実行前に `pending-machport-<PID>.case` を書き込み、観測できる新しい特徴を持つケースを `workdir/corpus/` に保存します。既定の `--checkpoint-every 1` は毎回そのファイルをディスクに同期します。64 や 256 など大きな値にすると処理量が増える可能性がありますが、パニックで中断された場合に最後の入力が失われることがあります。再実行時には保存済みのフィードバックと新しい結果を比較し、一致したかどうかを表示します。フィードバック未記録の直前の入力は `match=unavailable` と表示します。

Mach ポートのコーパス選択では、結果全体のビットマスクをハッシュする代わりに、個々の結果ビットと同時に現れた一部のビット対を追跡します。これにより、既知の結果の組み合わせだけによるフィードバックの増加を抑えます。シードコーパスは読み取り専用として扱い、代表ケースをメモリへ読み込み、新しいケースは新しい作業ディレクトリへ保存します。これらの特徴はユーザー空間で観測した結果であり、カーネルのコードカバレッジや別個の脆弱性を意味しません。

```sh
./build/odyssey-machport fuzz --duration 60 --workdir runs/machport-first
./build/odyssey-machport fuzz --duration 60 --checkpoint-every 64 \
  --seed-corpus runs/machport-first/corpus --workdir runs/machport-next
./build/odyssey-machport fuzz --duration 60 --ool-ports \
  --workdir runs/machport-ool-ports
./build/odyssey-machport replay --case PATH --workdir runs/machport-replay
```

保存済みのスナップショットから再開するには、`scripts/machport-corpus.py` を使って新しい作業ディレクトリに取り込み、その `corpus/` を次の実行で読み取り専用の `--seed-corpus` に指定します。取り込みツールは旧 v1 と新 v2 の 256 バイトのケース、ファイル名、フィードバック、ファイルの競合を検証し、`--expected-sha256` で既知のアーカイブのハッシュも確認できます。既存の v1 ケースの再実行時の動作とハッシュは維持します。新しいスナップショットは `python3 scripts/machport-corpus.py export --corpus DIR --output ARCHIVE.tar.gz` で作成できます。Mach ポートのスナップショットはまだ提供していません。

```sh
python3 scripts/machport-corpus.py import --archive ARCHIVE.tar.gz \
  --workdir runs/machport-seeds
./build/odyssey-machport fuzz --duration 60 \
  --seed-corpus runs/machport-seeds/corpus --workdir runs/machport-from-archive
```

Mach VM ファザーは、自分のタスクの匿名メモリで `mach_vm_allocate`、`mach_vm_protect`、`mach_vm_inherit`、`mach_vm_remap`、`mach_vm_region`、`mach_vm_deallocate` の状態遷移を探索します。1 件の入力は最大 24 ステップ、8 個のマッピングスロット、使用中のマッピング全体で 256 ページに制限します。毎回の実行前に直前の入力をディスクへ保存します。ファジングの実行ごとに新しい作業ディレクトリが必要です。保存された `pending-machvm-<PID>.case` やコーパスのケースは、別の作業ディレクトリで再実行してください。保存された動作フィードバックだけでは脆弱性を証明できません。

```sh
./build/odyssey-machvm fuzz --duration 60 --workdir runs/machvm-first
./build/odyssey-machvm replay --case PATH --workdir DIR
```

以前の Mach VM ケースを活用するには `scripts/machvm-corpus.py` を使います。このツールは v1・v2 のケース（各 256 バイト）の形式、ファイル名、重複フィードバックを検証し、決定的な取り込みと書き出しを提供します。保存済みの v1 スナップショットを取り込み、`--seed-corpus` で v2 の読み取り専用の変異元に指定します。v2 は 32,768 個のファイルを検査しますが、メモリには新しい観測上の特徴を代表するケースだけをシードとして保持し、新しい結果は別の作業ディレクトリに保存します。別のスナップショットは `python3 scripts/machvm-corpus.py export --corpus DIR --output FILE` で作成できます。

```sh
python3 scripts/machvm-corpus.py import \
  --archive seeds/machvm-v1-limit-2026-10-08.tar.gz \
  --expected-sha256 f309c5e1a74b47bc70a3cc1e48a416c9c9e45ede3e85ef6c2555c5bea59229ef \
  --workdir runs/machvm-v1-seeds
./build/odyssey-machvm fuzz --duration 60 \
  --seed-corpus runs/machvm-v1-seeds/corpus --workdir runs/machvm-next
```

v2 の実行で得た異なる動作のケース 527 件は `seeds/machvm-v2-seeded-2026-10-08.tar.gz` に保存しました。探索を続けるには、この小さなスナップショットを新しい作業ディレクトリに取り込み、v1 コーパスは別の読み取り専用 `--seed-corpus` ディレクトリに置きます。ローダーは重なる観測上の特徴を除くため、v1 の 32,768 ファイルすべてをメモリに保持する必要はありません。このテストではカーネルパニックも検証済みの脆弱性もありませんでした。

```sh
python3 scripts/machvm-corpus.py import \
  --archive seeds/machvm-v2-seeded-2026-10-08.tar.gz \
  --expected-sha256 c12161829499a32b3355f4291857beae74050f1b5452df25503a5f4b9515b8b7 \
  --workdir runs/machvm-followup
./build/odyssey-machvm fuzz --duration 60 \
  --seed-corpus runs/machvm-v1-seeds/corpus --workdir runs/machvm-followup
```

複数のクライアントを巡回するにはキャンペーン実行器を使います。対象ごとの `corpus/` を共有し、各サイクルの開始記録、直前の入力、ログを新しい `runs/cycle-*` ディレクトリに保存します。IOKit バイナリを直接使う場合も `--corpus-dir` で共有コーパスを指定できます。`--cycles 0` は停止するまで繰り返します。既定の対象ファイルには、専用テスト Mac で確認した Apple IOKit の入口だけを含めています。

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv --per-target-seconds 60 \
  --workers 2 --cycles 1
```

`AppleM2ScalerCSCDriver` は、この Mac でセレクター 11 に空の入力を渡した呼び出しが成功を返した後で、既定の対象に追加しました。この結果は脆弱性や実行されたカーネル内の経路を証明するものではありません。

汎用 IOKit ファザーも `--success-bias 0-100` を受け付け、既定値は `0` です。コーパスから変異元を選ぶ際、値を指定すると、現在の入力制限を満たし、実行時に `KERN_SUCCESS` を返した保存済みケースをその割合で優先します。該当するケースがなければ通常のコーパス選択を使います。観測済みの成功入力を再探索するための任意の機能であり、成功またはエラーの戻り値だけでは脆弱性を証明できません。

```sh
./build/odyssey-fuzz fuzz \
  --class AppleM2ScalerCSCDriver --name AppleM2ScalerCSCDriver --type 0 \
  --selector-max 64 --selector-file targets/scaler-selectors.txt \
  --success-bias 50 --duration 300 --workdir runs/AppleM2ScalerCSCDriver-0
```

### 出力内容のフィードバック

汎用 IOKit ファザーでは、`--output-feedback-selector N` で 1 つのセレクター、または `--output-feedback-all` で設定範囲内のすべてのセレクターについて、出力内容のフィードバックを有効にできます。両方を同時には指定できず、`N` は `--selector-max` より小さくする必要があります。出力を伴う成功呼び出しについて、初期化済みのスカラー値と返されたバイト出力の先頭 `--output-feedback-bytes` バイトまで（既定値 1024）をハッシュ化します。新しい出力は同じ入力を新しいユーザークライアント接続 2 つで再実行して確認し、別の `corpus/c<hash>.case` に保存します。`--output-feedback-limit` は全体の新しい出力ケース数（既定値 512）、`--output-feedback-probes` は全体の確認試行回数（既定値 4096）を制限します。これらの調整オプションにはどちらかの出力モードが必要です。全セレクターモードでは、セレクターごとに確認 128 回、保存ケース 32 件の上限も設けます。保存件数には読み込んだ既存コーパスも含みます。再確認の呼び出しにより、実行速度が下がる場合があります。

```sh
./build/odyssey-fuzz fuzz \
  --class AppleM2ScalerCSCDriver --name AppleM2ScalerCSCDriver --type 0 \
  --selector-max 64 --output-feedback-selector 11 \
  --output-feedback-bytes 1024 --output-feedback-limit 512 \
  --output-feedback-probes 4096 --duration 60 \
  --workdir runs/AppleM2ScalerCSCDriver-output
```

専用 Mac でビルドとセルフテストに合格し、保存した出力ケース 1 件を再実行してフィードバックの一致を確認しました。異なる出力や再確認された出力だけでは脆弱性を証明できません。

キャンペーン全体で出力フィードバックを使うには、`scripts/campaign.py` に `--output-feedback-all` を渡します。各対象に転送され、特定のセレクターを強制的に優先しません。集計には `output_mode=all`、確認を試みたセレクター数、出力コーパスに含まれるセレクター数、セレクターごとの上限が表示されます。

### 適応的なセレクター選択

汎用 IOKit ファザーに `--adaptive-selectors` を指定すると、成功呼び出しや新しいステータス、確認済みの出力フィードバックを生んだセレクターに、より多くの呼び出しを割り当てます。開始時に既存コーパスの結果を読み込み、実行中はセレクターごとの統計を上限付きで更新します。各ワーカーの最終入力 5 件につき 1 件は設定されたセレクター範囲全体から一様に選び、セレクターファイル外も探索します。フラグを指定しない場合の既定の選択動作は維持されます。`scripts/campaign.py` も同じフラグを各対象の実行に渡します。専用 Mac でビルドとセルフテストに合格しましたが、条件をそろえた性能比較はまだ行っていません。

`--adaptive-selectors` を無効にした場合、ワーカーごとに 64 枠の完全一致ステータスフィードバックキーのキャッシュも使います。共有コーパスに既に記録したキーがキャッシュにあれば共有ロックを省き、その回数を集計の `status_cache_hits` に表示します。この変更による処理量の向上はまだ測定していません。

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv \
  --per-target-seconds 60 --workers 2 --cycles 1 --adaptive-selectors
```

キャンペーンの別オプション `--adaptive-targets` は、対象ごとに直近の正常終了した最大 4 回の実行から、1 秒当たりの新しいフィードバックを使って次の実行順を決めます。対象が 5 件以上あり、有用な履歴がある場合は、各サイクルの枠の少なくとも 4 分の 1 を巡回順の探索に使い、残りは最近のフィードバックを優先します。履歴がなければ全対象を 1 回ずつ実行します。選択理由は各実行の `selection.json` に残ります。この指標はカーネルのコードカバレッジではなく、処理量や脆弱性発見率の向上もまだ測定していません。

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv \
  --per-target-seconds 60 --cycles 2 --adaptive-targets --output-feedback-all
```

適応的な選択を無効にした場合、`--selector-file` にセレクター番号を 1 行ずつ指定すると、呼び出しの 90% をその番号に集中し、残りで全範囲を探索します。入力サイズは一般的な構造体の長さを優先します。`profile --class CLASS --type N --selector-max 64` は 1 つのサービスに対する空入力の結果を記録し、各呼び出しの直前にセレクターを表示します。戻りコードの違いだけでセキュリティ上の問題とは判断しません。

停止し得るセレクターを切り分けるには、各呼び出しを別プロセスで実行します。タイムアウトしたプロセスを終了できない場合、実行器は停止し、そのセレクターと PID を記録します。

```sh
python3 scripts/profile-sweep.py --class IOHIDSystem --name IOHIDSystem \
  --type 1 --start 0 --end 64 --timeout 2 --output runs/iohid-profile.tsv
```

[macOS 26A434 のプロファイルスナップショット](profiles/macos-26A434/README.md)には、専用 Mac でセレクターを個別に実行した結果を保存しています。`scripts/summarize-profiles.py` は TSV ファイルから、未対応、引数エラー、異なる戻り値、判定不能の結果を分類し、人による確認を助けます。この要約でセレクターの有効性やセキュリティ上の問題が確定するわけではありません。

```sh
python3 scripts/summarize-profiles.py profiles/macos-26A434/profile-*.tsv
```

### ImageIO のユーザー空間デコード

`odyssey-imageio` は画像データを変異させ、ファザープロセス内で ImageIO ソースの作成、プロパティの読み取り、サムネイル生成、サイズを制限した描画を行います。モード 3 は宣言された幅と高さがそれぞれ 256 ピクセル以下、合計が 65,536 ピクセル以下の場合に元画像を直接作成して描画します。描画前には返された画像の寸法も再確認します。内蔵形式と外部シードファイルのそれぞれに、サムネイル用と元画像用のシードを作ります。PNG、TIFF、GIF、JPEG のシードを内蔵し、ホストでエンコードできる場合は HEIC も試します。追加する 1～16,384 バイトの通常の画像ファイルは、`--seed-file FILE` を繰り返して指定できます。モード 3 は既存のケース形式を使い、保存済みのモード 0～2 のフィードバックと再実行動作は維持されます。ユーザー空間プロセスのクラッシュはカーネルパニックとは別です。

```sh
./build/odyssey-imageio fuzz --duration 60 --workdir runs/imageio-001
./build/odyssey-imageio replay \
  --case runs/imageio-001/pending-imageio-PID.case \
  --workdir runs/imageio-replay-001
python3 scripts/collect-userland-crashes.py runs/imageio-001
python3 scripts/triage-userland.py runs --list
```

`PID` は実行ディレクトリに記録された実際のファイル名に置き換えます。ケースには画像データそのものが入るため、再実行時に元のシードファイルは不要です。コーパスのケースを再実行すると `expected_feedback` と `match=yes|no` を表示し、フィードバックを記録していない直前の入力では `match=not_recorded` と表示します。ファジングと再実行には毎回新しい作業ディレクトリを使い、再実行時に指定しなければ一意のディレクトリを作ります。以前のコーパスから続ける場合は新しいファジング用ディレクトリへコピーします。起動時には保存した画像ケースを現在の OS で再度デコードしてからフィードバックを利用します。変異用のメモリ内コーパスを最大 2,048 件に保ちながらファジングを続け、要約には追跡したフィードバック数とテーブルの飽和状態を表示します。各デコード前に直前の入力を書き出し、既定の `--checkpoint-every 1` は毎回ディスクへ同期します。間隔を延ばすと処理量が増える可能性がありますが、クラッシュ直前の入力を失う場合もあります。収集器は実行の時間範囲にある `odyssey-imageio` の `.crash` または `.ips` レポートと直前の入力をそれぞれ `userland-crashes/reports/` と `userland-crashes/inputs/` にコピーし、変更しないマニフェストを `userland-crashes/collections/` に保存します。トリアージは例外と安定した 3 つのスタックフレームがあればそれで分類し、なければレポートの完全一致だけをまとめ、実行ごとの観測は別に残します。収集が不完全な場合はコピー済みレポートを保持したまま、トリアージが失敗状態で終了します。同じ時間範囲にある入力とクラッシュレポートだけでは因果関係を証明できません。

## パニックレポートの収集

再起動した場合は、次のファジングを始める前にテスト Mac で収集します。

```sh
python3 scripts/collect-panics.py runs/IOHIDSystem-1
```

収集器は、その実行の `.panic`、カーネルを示す名前の一部の `.ips`、各ワーカーの直前の入力を `panics/` にコピーします。収集ごとに `panics/collections/` の下へ変更しないマニフェストを保存し、旧ツール向けに `panics/manifest.json` には最新結果の写しを置きます。開始と終了の記録があれば、その間のレポートだけを結び付けます。終了記録がなければ実行との関連は不確実と示します。完全に同じ原本は SHA-256 で識別し、どの実行で観察したかも別に記録します。収集が完全で、パニックレポートがない場合に限り状態は `no_panic_report` です。収集エラーがあれば `incomplete_collection` と記録し、収集器と分類ツールは失敗状態を返します。コピー済みの証拠は保持します。macOS が別形式を使う場合は原本も保存してください。

`python3 scripts/triage-findings.py runs --list` でグループ化された結果を表示できます。`--list` を省くと初めて見つかったグループだけを表示します。処理済みレポートは再度発見件数に含めません。十分な根拠がないレポートは、別の原因を誤って統合しないよう、原本が完全に同じ場合だけまとめます。

## 公開済みの問題の回帰テスト

`known/known_issues.json` には、公開済みの問題の経路を 4 件登録しています。IOSurface の並行呼び出し (`CVE-2024-44285`)、AF_UNIX データグラム (`CVE-2024-27815`)、AppleKeyStore の接続寿命の競合 (`CVE-2026-20637`)、AIO/kqueue に保存されたデータの情報漏えい経路 (`CVE-2026-84530`) です。[Apple は最後の問題を macOS Tahoe 26.7 のセキュリティアップデートに記載しています](https://support.apple.com/en-us/149042)。`build/known-84530` は最大 5 秒間動作し、機密性のある元の値ではなく `candidate|not_observed|unavailable` の観測結果を表示します。候補は未検証です。いずれも時間と呼び出し回数を制限した検査であり、既知の脆弱性を網羅するものではありません。現在の実行ファイルは専用 Mac でビルドとセルフテストに合格しました。macOS 27.0.1 で範囲を制限したバッチを実行し、IOSurface の公開経路だけを呼び出しました。他の 3 経路は、文書化された検証環境の範囲外または範囲が記載されていないため、読み飛ばしました。

`runs/validation-known-batch.k7Q2C0` の回数を制限したバッチでは、公開済みの `CVE-2024-44285` 経路を 271 ms で 200,000 回呼び出しました。すべて成功を返しましたが、新しいパニックレポートは 0 件で、状態は `not_reproduced_in_this_run` です。他の 3 経路は `skipped_outside_verified_environment` でした。成功の戻り値は脆弱性の再現を意味しません。

```sh
make test
python3 scripts/known-regression.py list
python3 scripts/known-regression.py run-all --duration 5 \
  --workdir runs/known/batch-001
python3 scripts/known-regression.py run --id CVE-2024-44285 \
  --duration 5 --iterations 5000000
```

バッチが中断した場合は、同じオプションで続行します。

```sh
python3 scripts/known-regression.py run-all --duration 5 \
  --workdir runs/known/batch-001 --resume
```

`run-all` は各ケースに公開再現で検証されたアーキテクチャと OS 範囲がある場合に調べ、範囲外のケースをスキップします。バッチの `summary.json` と、実行したケースごとの証拠ディレクトリおよび `result.json` を保存します。続行時に、実行中だったケースは再実行せず、未検証の証拠として保存します。AF_UNIX の公開再現が検証された環境は x86_64 Sonoma 14.2–14.4、AppleKeyStore の公開試験範囲は arm64 macOS 26.1–26.2 です。arm64 macOS 27.0.1 の Mac では、今回のバッチで両方ともスキップされました。[AIO/kqueue の公開 macOS 用コード](https://github.com/vschko/CaseStudies/blob/main/CVE-2026-84530/poc-macos.c) は検証済みの Mac ビルドやアーキテクチャを示していないため、この伏せ字で結果を出す検査はバッチではスキップします。このケースを意図的に単独実行するには `--allow-outside-verified-environment` が必要です。

`not_reproduced_in_this_run` は、その実行でパニックレポートを観測しなかったという意味です。レポートがあれば `unverified_panic_candidate` と記録します。AIO/kqueue の検査では、パニックレポートがなければ `candidate`、`unavailable`、`not_observed` はそれぞれ `unverified_disclosure_candidate`、`oracle_unavailable`、`not_reproduced_in_this_run` と記録されます。この結果だけでは CVE の一致を判断できません。分類器が公開済み CVE を結び付けるのは、実行時間の範囲が確定し、カタログで検証したパニック文が完全一致した場合だけです。現在、そのような検証済みシグネチャはありません。一般的な障害は原本が完全に同じ場合だけ重複処理し、異なるレポートをまとめるには特徴的なパニック文とカーネル拡張情報の一致が必要です。脆弱性を主張する前に、レポート全体、OS バージョン、再現経路を確認してください。専用 Mac でバッチを完了しましたが、AF_UNIX・AppleKeyStore・AIO/kqueue 検査はその Mac で読み飛ばされ、実際の呼び出しは行っていません。

## リモートの簡易テスト

このスクリプトはソース、スクリプト、テスト、公開済み脆弱性の一覧、ターゲット、シードをテスト用 Mac にコピーします。全ターゲットをビルドし、C のセルフテストと Python の単体テスト、一覧の読み込み確認、IOKit サービスのスキャン、時間と回数を制限した IOKit・ImageIO のファジングを実行します。各ファジング実行には新しい証拠ディレクトリを使います。SSH パスワード認証の場合、最初の接続で入力したパスワードを使い、残りの手順ではその接続を再利用します。

```sh
./scripts/remote-smoke.sh USER@TEST_MAC IOHIDSystem 1
```

テスト Mac の `~/OdysseyFuzzer` を使用します。パスワードや秘密鍵をチャットに貼り付けないでください。

## 現在の対象範囲

対象は IOKit ユーザークライアントの同期メソッド呼び出し、公開 IOSurface API、一部の kqueue イベントフィルター、自分のタスクに限定した Mach VM 呼び出しと Mach ポートメッセージ、範囲を制限した AF_UNIX ソケットペア操作です。任意の Mach メッセージや他のタスクのポート、その他の BSD システムコール、全ドライバーの有効な状態遷移、カーネル内部のカバレッジ計測は含みません。発見数やカバレッジは保証されず、フィードバックの増加だけでは脆弱性を示しません。パニックが発生した場合は再現入力とレポートを保存し、原因を別途分析してください。
