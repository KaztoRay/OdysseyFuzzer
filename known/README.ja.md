# 公開済みの問題の回帰入力

[English](README.md) · [한국어](README.ko.md) · **日本語**

`known_issues.json` には、公開済みの脆弱性の一部の経路を新しい問題の候補と分けて記録します。カタログへの登録は検査経路があるという意味であり、その CVE の再現を意味しません。公開情報、実行上限を設けられる再現方法、適切な試験環境が必要なため、既知の問題を網羅していません。

- `CVE-2024-44285`: [Apple の macOS Sequoia 15.1 セキュリティ情報](https://support.apple.com/en-us/121564) は IOSurface の解放後使用を説明しています。[研究者の公開再現資料](https://github.com/tomitokics/IOSurface_poc18) は `IOSurfaceRoot` セレクター 57 への並行呼び出しを使用します。`build/known-44285` は時間と呼び出し回数を制限してこの経路を試します。専用 Mac の macOS 27.0.1 で以前行った短い実行では、パニックレポートはありませんでした。詳しくは [RESULTS.md](../RESULTS.md) を参照してください。
- `CVE-2024-27815`: [Apple の macOS Sonoma 14.5 セキュリティ情報](https://support.apple.com/en-us/120903) は XNU の範囲外書き込みを説明しています。[研究者の再現コード](https://github.com/jprx/CVE-2024-27815/blob/main/TURPENTINE.c) と[分析](https://jprx.io/cve-2024-27815/)は、長すぎる AF_UNIX データグラムの bind アドレスと、その後のゼロバイト書き込みを説明しており、x86_64 Sonoma 14.2–14.4 で検証されています。`build/known-27815` は公開されたオフセット 224 の 31 バイトの印と少ない反復回数の上限を用います。専用 Mac がオフラインのため、動作はまだ確認していません。実行器は公開再現の対象外となるアーキテクチャや OS バージョンではこのケースをスキップします。
- `CVE-2026-20637`: [Apple の macOS Tahoe 26.3 セキュリティ情報](https://support.apple.com/en-us/126348) は AppleKeyStore の解放後使用を説明しています。[公開した研究者の再現コード](https://github.com/0xjohnnydev/CVE-2026-20637-AppleSEPKeyStore-UAF) はユーザークライアントのメソッド呼び出しと接続のクローズを競合させ、arm64 macOS 26.1–26.2 で試したと報告しています。`build/known-20637` は AppleKeyStore タイプ 0 のオープン・呼び出し・クローズを上限付きで試します。専用 Mac がオフラインのため、動作はまだ確認していません。この公開資料は、以前調査した M2 macOS 27.0.1 の対象で再現する根拠にはなりません。
- `CVE-2026-84530`: [Apple の macOS Tahoe 26.7 セキュリティ情報](https://support.apple.com/en-us/149042) はカーネルの情報漏えいを説明しています。[研究者が公開した macOS 用コード](https://github.com/vschko/CaseStudies/blob/main/CVE-2026-84530/poc-macos.c) は AIO/kqueue に保存されたイベントデータの経路を使いますが、検証した Mac のビルドやアーキテクチャは示していません。`build/known-84530` は最大 5 秒の上限付き観測を行い、機密性のある元の値を出さず、集計値と `oracle=candidate|not_observed|unavailable` だけを表示します。`candidate` は未検証の兆候であり、CVE の一致判定ではありません。専用 Mac がオフラインのため、実行結果はまだありません。

専用 Mac で SSH 経由のビルドと検査を終えた後、`python3 scripts/known-regression.py run-all --duration 5 --workdir runs/known/batch-001` で該当するケースを順に実行できます。バッチには `summary.json` を、実行した各ケースには個別の `result.json`、直前の入力、収集したレポートの証拠を残します。中断後は同じオプションに `--resume` を付けて続けてください。実行中だったケースは自動再実行せず、未検証の証拠として残します。単一ケースは `run --id CVE-ID` で選びます。公開再現の対象環境外で明示的に試すには、さらに `--allow-outside-verified-environment` が必要です。`CVE-2026-84530` の公開 macOS 用コードには検証済みの Mac ビルド・アーキテクチャの範囲がないため、バッチは環境による絞り込みを行わず、専用 Mac で試す場合があります。実行するだけでは適用可能性は証明されません。

`not_reproduced_in_this_run` は、その実行でパニックレポートを観測しなかったという意味です。レポートがあれば、実行器は `unverified_panic_candidate` と表示します。分類器が CVE を結び付けるのは、実行時間の範囲が確定したレポートのパニック文が、カタログで検証された完全一致のシグネチャと一致した場合だけです。現在、カタログにそのようなシグネチャはありません。関連コンポーネント名や直前の入力は文脈情報であり、原因の同定ではありません。一般的な障害は原本が完全に同じ場合だけ重複処理し、異なるレポートをまとめるには特徴的なパニック文とカーネル拡張情報の一致が必要です。レポート全体、影響を受ける OS バージョン、呼び出し経路は人が確認する必要があります。

`CVE-2026-84530` でパニックレポートがなければ、実行器は `oracle=candidate` を `unverified_disclosure_candidate`、`oracle=unavailable` を `oracle_unavailable`、`oracle=not_observed` を `not_reproduced_in_this_run` と記録します。これらの状態だけで、特定の OS ビルドに公開済みの問題が存在するかどうかは確定しません。
