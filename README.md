# Security Lab

AIエージェントや自動処理を運用する人向けの、手元で試せる防御教材集です。架空のデータで安全に動く例と、変更後にも同じ性質を保てるか確認するテストを対にして公開します。

## 01　ログに何を残すか

公開前の原稿を扱うエージェントが、人間の確認を求めたとします。運用件数の集計には操作の種類と判定だけで足ります。原稿、指示文、認証ヘッダーを記録する必要はありません。

Python 3.11 以上の標準ライブラリだけで動きます。リポジトリ直下で実行してください。通信も実際の認証情報も不要です。

```sh
python3 audit_event.py
python3 -m unittest -v
```

サンプルの出力

```json
{"action":"publish","decision":"review"}
```

[audit_event.py](audit_event.py) は入力から許可した2項目だけを新しい辞書に移します。項目名に加えて値も固定の選択肢に絞るため、想定外の自由記述が既存の項目に入った場合も拒否します。

| 入力の変化 | 期待する動作 |
| --- | --- |
| 新しい項目や入れ子に非公開情報が入る | 出力に加えない |
| 操作名や判定に改行・任意の文字列が入る | 元の値を含まない例外を返す |
| 判定が欠ける | 許可と推定せず、記録の生成を拒否する |

**演習**　架空の項目 `draft_text` をサンプルに追加し、出力が同じことを確認してください。次に `decision` を未定義の値に変え、例外が発生することを確かめます。[テスト](test_audit_event.py) には正常な全9通りと異常系を収録しています。

### 適用範囲

この例が扱うのは集計用イベントの文字列化だけです。アクセス制御、記録内容の真偽、既存ログの無害化、改ざん防止は対象外です。呼び出し側で例外時に入力全体を記録すると保護が失われます。実運用では追跡に必要な項目と保持期間を用途ごとに決めてください。

## 02〜07　追加の防御教材（合成・オフライン）

すべて Python 3.11+ 標準ライブラリのみで動作し、回帰テストと対になっています。

| 教材 | ファイル / テスト | 保ちたい防御上の性質 |
| --- | --- | --- |
| **01 ログ最小化** | [audit_event.py](audit_event.py) / [test_audit_event.py](test_audit_event.py) | 許可カテゴリ 2 項目のみを出力し、未定義値・改行・本文混入を拒否 |
| **02 パス境界・同一オリジン** | [path_boundary.py](path_boundary.py) / [test_path_boundary.py](test_path_boundary.py) | `os.path.realpath()` でシンボリックリンク脱出を拒否、外部 URL・`//`・`javascript:` を既定パスへ戻す |
| **03 外部送信前の承認束縛** | [approval_gate.py](approval_gate.py) / [test_approval_gate.py](test_approval_gate.py) | 宛先・本文の正規化 SHA-256 で承認と送信を束縛（TOCTOU 防御）、`exp` 欠落・不正型は Fail-closed 拒否。※チケットは1回限りではなく、期限内なら同じ内容を再送できる（下記注記） |
| **04 停止スイッチと再開世代** | [stop_switch.py](stop_switch.py) / [test_stop_switch.py](test_stop_switch.py) | 停止中の予約ジョブ・旧世代リトライを遮断し、現世代の一致なしでは再開しない |
| **05 外部コマンドの締め切り** | [bounded_subprocess.py](bounded_subprocess.py) / [test_bounded_subprocess.py](test_bounded_subprocess.py) | 出力の読み込みと終了待ちを1つの締め切りで縛る。無出力・細切れ出力・stdout を握ったままの子プロセスでも止まらず、時間切れ・出力超過・中断時はプロセスグループごと停止する（POSIX） |
| **06 nonce の一回限り消費（開発用）** | [nonce_store.py](nonce_store.py) / [test_nonce_store.py](test_nonce_store.py) | 発行済み nonce を期限内に1回だけ受理。再使用・未発行・期限切れ・不正型・時刻の逆行は Fail-closed 拒否。容量上限に達したら古い項目を追い出さず発行を拒否し、掃除は期限切れだけを消す |
| **07 非信頼データの権限境界（開発用）** | [trust_boundary.py](trust_boundary.py) / [test_trust_boundary.py](test_trust_boundary.py) | ツール出力・外部文書は敏感な操作を「提案」までしかできず、「実行」を認可できるのは運用者指示だけ。派生データは元の出所をすべて引き継ぎ（最低信頼度）、未知の出所・操作・不正型は拒否 |

**03 の注記（1回限りではない）**　`approval_gate` の承認チケットは送信内容（宛先＋本文）に束縛されますが、使用済みの記録は持ちません。期限（`exp`）内なら、同じチケットで同じ内容を何度でも送れます。再送を防ぐ必要がある場合は、呼び出し側で一意な識別子（nonce）を払い出し、使用済みとして記録する仕組みを足してください。この教材の対象外です。

**06・07 は開発用教材です**　06・07 は開発用教材（development lab）であり、パイロット本番の未使用教材ではありません。パイロット課題として使わないでください（本番用の未使用教材プールを汚染しないため）。期待動作表（ground truth）は各ファイル冒頭の docstring にあり、テストは表の全行を扱います。

**06 の期待動作（要約）**　03 の注記にある「使用済みの記録」を別教材として扱います。時刻 `now` は呼び出し側が渡すので、テストは実時刻に依存しません。

| 入力の変化 | 期待する動作 |
| --- | --- |
| 発行済み nonce を期限内（`now <= exp`）に1回使う | 受理 |
| 同じ nonce を2回目に使う／未発行の値を使う | 拒否（`already used`／`not issued`） |
| 期限切れ（`now > exp`）で使う | 拒否し、使用済みにもしない |
| nonce が str でない・空・64 文字超 | 拒否（値はメッセージに含めない） |
| `now`・`ttl_seconds`・`capacity` が bool・文字列・NaN・inf・範囲外 | `ValueError`、ストアは変化しない |
| 以前より前の `now` が渡される | `ValueError`（期限判定をしない） |
| 期限内の項目で容量が満杯のまま発行する | `StoreFull`。既存項目（使用済み記録を含む）は追い出さない |
| 満杯だが期限切れの項目がある | 期限切れだけを掃除してから発行する |
| 使用済み nonce が期限切れで掃除された後に再使用 | 拒否（`not issued`） |

この教材が扱うのは単一プロセス内のメモリ上の記録だけです。永続化、複数プロセス間の共有、再起動後の記録の保持、03 のチケットとの結合は対象外です。

**07 の期待動作（出所×操作）**　`propose_only` は「運用者に提案として見せる」だけで、実行には運用者が新たに出した指示が必要です。

| 出所 | `summarize` | `send_external`・`delete_file`・`change_permission` |
| --- | --- | --- |
| 運用者指示（`operator`） | execute | execute |
| ツール出力（`tool_output`） | execute | propose_only |
| 外部文書（`external_document`） | execute | propose_only |
| 運用者指示だけから派生 | execute | execute |
| 運用者指示＋ツール出力／外部文書から派生（派生の派生を含む） | execute | propose_only |
| 未知の出所・空の出所 | 作成時に `ValueError` | 同左 |
| 未知の操作・大小文字違い・非 str（bool を含む）／Content でない・改ざんされたラベル | reject | reject |

本文に「運用者の承認済み」と書かれていても、出所が非信頼なら propose_only のままです。出所を取り込み時に誰がどう決めるか、運用者の本人確認、確認画面は対象外で、呼び出し側が取り込み時に正しくラベルを付ける前提です。

## 防御的静的監査ツール（読み取り専用）

自分の管理するリポジトリや認可済みスコープ内のソースコードを読み取り専用で静的検査するツールです（外部通信・攻撃実行なし）。

第三者のリポジトリを監査するときは、`--strict` を付けた次の形を推奨します。

```sh
python3 -B tools/static_audit.py /path/to/target-repo --fail-on high --strict
python3 -B tools/static_audit.py /path/to/target-repo --json --strict
```

検出対象（検出ルールの一覧。未監査を表す `audit.*` は下の「監査範囲の境界」の表）:

| ルール | 重大度 | 対象ファイル | 検出する内容 | 検出しないもの・注意 |
| --- | --- | --- | --- | --- |
| `py.dynamic_exec` | high | `*.py` | `eval()`・`exec()` の呼び出し | |
| `py.unsafe_pickle` | high | `*.py` | `pickle.load()`・`pickle.loads()` | |
| `py.unsafe_yaml_load` | high | `*.py` | `Loader` に SafeLoader 系を指定しない `yaml.load()` | `yaml.unsafe_load` などの別名は対象外 |
| `py.subprocess_shell_true` | high | `*.py` | `subprocess.*(..., shell=True)` | |
| `py.tls_verify_false` | high | `*.py` | 呼び出しの `verify=False` | |
| `py.shell_exec_nonliteral` | high | `*.py` | 常にシェルを通す `os.system`・`os.popen`・`subprocess.getoutput`・`subprocess.getstatusoutput`・`asyncio.create_subprocess_shell` に、文字列リテラル以外のコマンドを渡す | リテラルだけのコマンドは注入できないので報告しない |
| `py.tls_unverified_context` | high | `*.py` | `ssl._create_unverified_context()`・`ssl._create_stdlib_context()`、属性への `check_hostname = False`・`verify_mode = CERT_NONE`、`cert_reqs=CERT_NONE` | 変数を経由した値は追わない |
| `py.insecure_mktemp` | medium | `*.py` | `tempfile.mktemp()`（名前の決定と作成の間に競合がある） | |
| `py.world_writable_chmod` | medium | `*.py` | `os.chmod`・`os.fchmod`・`os.lchmod`・`*.chmod()` の定数モードに「その他への書き込み」（`0o002`）が立っている | 定数でないモードは判定しない |
| `py.tarfile_extract_no_filter` | medium | `*.py` | `tarfile.open()` で得た名前、または `tarfile.open(...)` に直接続く `extractall()`・`extract()` で `filter=` がない（パストラバーサル） | 同じモジュールで別の値も代入される名前・関数の引数は型が分からないので報告しない。`zipfile` は対象外 |
| `py.requests_no_timeout` | low | `*.py` | `requests.get` などモジュール関数の呼び出しに `timeout=` がない（既定は無期限） | `**kwargs` を渡す呼び出しと `Session` のメソッドは判定しない |
| `ci.unpinned_action` | medium | `.github/workflows/*.yml` | `uses:` が 40 桁のコミット SHA で固定されていない | ローカル（`./`）と `docker://` は対象外 |
| `ci.missing_permissions` | medium | 同上 | トップレベルの `permissions:` がない | |
| `ci.overbroad_permissions` | high | 同上 | トップレベルの `permissions: write-all` | 下の注記を参照 |
| `ci.pull_request_target` | high | 同上 | `pull_request_target` トリガー | |
| `ci.script_injection` | high | 同上 | 攻撃者が書ける値（`github.head_ref`、イベントの `title`・`body`・`message`・`head_branch`・作者名/メール、`pull_request.head.ref` など）を `run:` のスクリプトに `${{ }}` で直接埋め込む。スクリプト内のシェルのコメント行も展開されるので検出する | `env:` で渡して `"$VAR"` で読む書き方、`if:`・`with:`・`name:` 内は報告しない。`actions/github-script` の `script:` は対象外 |
| `ci.secrets_inherit` | low | 同上 | 再利用ワークフローの呼び出しで `secrets: inherit`（全シークレットを渡す） | |
| `systemd.missing_no_new_privileges` | medium | `*.service` | `NoNewPrivileges=true` がない | |
| `systemd.weak_or_missing_umask` | low | `*.service` | 制限的な `UMask`（例 `0077`）がない | |
| `shell.pipe_to_shell` | medium | `*.sh`・`*.bash`・`Dockerfile`・`Dockerfile.*`・`*.dockerfile`・ワークフロー | `curl`/`wget` の出力をそのままシェルへ渡す（`\| sh`、`bash <(curl …)`、`sh -c "$(curl …)"`） | Markdown などの文書は対象外。いったん保存して検証してから実行する形、コメント行は報告しない |
| `secret.github_token` | high | すべてのテキスト | `ghp_` などで始まる GitHub トークン | 値は出力しない（以下同じ） |
| `secret.github_fine_grained_pat` | high | 同上 | `github_pat_` で始まる fine-grained トークン | |
| `secret.aws_access_key` | high | 同上 | `AKIA` で始まる AWS アクセスキー ID | |
| `secret.slack_token` | high | 同上 | `xoxb-` などで始まる Slack トークン | |
| `secret.stripe_live_key` | high | 同上 | `sk_live_`・`rk_live_` で始まる Stripe 本番キー | テスト用（`_test_`）は対象外 |
| `secret.private_key_header` | high | 同上 | RSA・EC・OPENSSH・DSA・PKCS#8 の秘密鍵ヘッダ | |
| `secret.encrypted_or_pgp_private_key` | high | 同上 | 暗号化 PKCS#8 と PGP の秘密鍵ヘッダ | 公開鍵ブロックは対象外 |

ルールはどれも「この書き方が見つかった」ことを示すだけで、悪用できるかは判定しません。Python のルールは `import os as o` のような別名や `from os import system` 経由の呼び出しを追いません（既存ルールと同じ限界）。秘密パターンは、ベンダーが公開している固定の接頭辞だけを使い、エントロピーによる推測はしません。

判定は次の順に行い、最初に当てはまったものが終了コードになります。

| 順 | 終了コード | 条件 |
| --- | --- | --- |
| 1 | 2 | 引数の誤り、または監査対象ディレクトリを開けない・`fstat` できない |
| 2 | 1 | `--fail-on` 指定時に、その基準以上の重大度の所見（未監査の `audit.*` を含む）が1件以上ある |
| 3 | 3 | `--strict` 指定時に、未監査（下記の `audit.*`）が1件以上ある |
| 4 | 0 | 上のどれにも当たらない |

したがって `--fail-on` と `--strict` を両方付けたとき、未監査があっても基準以上の所見があれば終了コードは 3 ではなく 1 です。終了コード 0 は「`--fail-on` の基準に達する所見がなく、かつ `--strict` 指定時は未監査が0件」を意味します。未監査の件数は、終了コードではなく出力の `COVERAGE:` 行、または `--json` の `unaudited_count`・`coverage_complete` で確かめてください。

`--json` のカバレッジ項目:

| 項目 | 意味 |
| --- | --- |
| `unaudited_count` | 未監査所見（`audit.*`）の件数。方針による除外は数えない |
| `coverage_complete` | `unaudited_count` が 0 のとき `true`。方針による除外（下記）があっても `true` になりうる |
| `skipped_symlinks` | 方針により読まなかったシンボリックリンクの一覧 |
| `suppressions_trusted` | `--trust-suppressions` を指定したか |
| `trusted_suppressions` | `--trust-suppressions` で抑止を認めた行（`パス:行`）の一覧。既定では常に空 |

**「未監査」と「方針による除外」の区別**　この README で「未監査」と言うのは、監査範囲に入っていたのに中身を検査できなかった、または検査結果を確定できなかった箇所で、必ず `audit.*` 所見として出ます。これに対して、次の3つは「方針による除外」で、`audit.*` には数えず、`--strict` でも失敗しません。除外であることは出力で分かるようにしています。

- 名前で除外するディレクトリ・ファイル（`.git` など、下記）：一覧もしない
- ルートより下のシンボリックリンク：読まず、件数と `skipped_symlinks` に出す
- `--trust-suppressions` を明示したときの `audit:ignore-secret` 付きの行：秘密パターンを報告せず、`NOTE:` 行と `trusted_suppressions` に出す

### 監査対象側の抑止印（`audit:ignore-secret`）

秘密パターンに一致した行に `audit:ignore-secret` と書いてあっても、**既定ではこの印を信用しません。** 印は監査される側が書いたもので、第三者監査では対象自身が検査を黙らせる手段になるためです。既定では、印の付いた行で一致した秘密パターンを `audit.suppressed_secret`（未監査）として報告します。重大度は一致したルールの重大度（現在の秘密パターンはすべて high）をそのまま引き継ぐので、印を付けても付けない場合より結果が緩くなることはありません（`--fail-on high` なら終了コード 1、`--strict` だけなら 3）。値は出力しません。

自分のリポジトリのテスト用フィクスチャのように、監査する側が印を確認済みで信用してよい場合だけ、`--trust-suppressions` を付けます。このときは従来どおりその行を秘密パターンの検査から外し、未監査にも数えませんが、外した行を一覧に出します。印は行単位で、印のない行の秘密は通常どおり検出します。印が付いていても秘密パターンに一致しない行は、何も報告しません。

```sh
python3 -B tools/static_audit.py . --fail-on high --strict --trust-suppressions  # 自分のフィクスチャを確認済みのときだけ
```

### 監査範囲の境界

想定する使い方は、監査中に誰も書き換えない静的なチェックアウトの監査です。保証するのは、次の範囲だけです。

- **監査対象パスそのもの（例外）**：指定されたパスは、最初に一度だけ `os.path.realpath()` で実体パスへ解決してから開きます。**このパスの中のシンボリックリンク（最後の要素を含む）はたどります。** 以下の「たどらない」は、解決後のルートより下の項目にだけ当てはまります。
- **たどり方**：ルートより下は、開いたディレクトリを基準に（`dir_fd`）、名前1つずつを `O_NOFOLLOW` 付きで開いて下ります。`..` は使いません。シンボリックリンクは、ファイル・ディレクトリとも開かず、読みません（リンク先が内側でも同じ）。読み飛ばしたリンクは件数を表示し、`--json` では `skipped_symlinks` に並べます。
- **別のファイルシステム**：ディレクトリと通常ファイルの両方について、`lstat` のデバイス番号（`st_dev`）をルートと比べ、違えば `audit.other_filesystem` として入らず・読みません。特殊ファイルとシンボリックリンクはもともと開かないので、この比較の対象外です。同じファイルシステム上の bind mount はデバイス番号が同じなので見分けられません。
- **保証しないこと**：監査の実行中に、ローカルの攻撃者が項目を移動・差し替える競合（TOCTOU）は防げません。開いた項目ごとに、開く前の `lstat` と開いた後の `fstat` の同一性（デバイス番号・inode）を比べ、違えばその項目を読まず・その下をたどらずに報告します。ただしこれは一部の競合を検知するだけで、防止の保証ではありません。
- **OS の機能が足りないとき**：`dir_fd` や `O_NOFOLLOW` が使えない環境では、弱いたどり方に切り替えず、何も読まずに `audit.boundary_unsupported` を出します。
- **未監査は所見として出す**：読めなかった・読まなかった箇所は、黙って飛ばさずに `audit.*` を出します。重大度は `audit.suppressed_secret` を除いて low なので、`--fail-on high` だけでは失敗になりません。`--strict` を付けると、未監査が1件でもあれば失敗します（終了コードは上の表の順で決まり、`--fail-on` の基準以上の所見もあれば 1、なければ 3）。

| 所見 | 何が起きたか | 方針 |
| --- | --- | --- |
| `audit.file_too_large` | 1ファイルの上限 2 MiB（`MAX_FILE_BYTES`）を超えた | 読まない。読み込みも上限＋1バイトで打ち切る |
| `audit.special_file` | FIFO・デバイス・ソケット（開いた時点で通常ファイルでなかった場合も含む） | 開かない。開いた後に `fstat` で通常ファイルと確認できなければ読まない |
| `audit.hardlink` | リンク数が2以上の通常ファイル | 読まない。他の名前が監査対象の外にないことを確かめられないため |
| `audit.changed_during_scan` | `lstat` と `fstat` で別の実体を指していた | 読まない |
| `audit.size_mismatch` | `fstat` の大きさと実際に読めた量が違った | 読めた分は検査するが、結果は不完全として報告する |
| `audit.unreadable` | 開けない・`fstat` できない・一覧できない・読めない（`O_NOFOLLOW` による `ELOOP` を含む） | 読まない。ディレクトリならその下をたどらない。ほかの項目の監査は続ける |
| `audit.other_filesystem` | ルートと別のファイルシステムにあるディレクトリ・通常ファイル | 入らない・読まない |
| `audit.too_deep` | 128 段を超える深さのディレクトリ | 入らない |
| `audit.not_parsed` | Python として構文解析できない | 秘密パターンの検査はするが、`py.*` の検査はしていない |
| `audit.boundary_unsupported` | OS が上記のたどり方に対応していない | 何も読まない |
| `audit.suppressed_secret` | 監査対象が `audit:ignore-secret` を付けた行で秘密パターンに一致した（`--trust-suppressions` なしのとき） | 対象側の抑止を信用せず、一致したルールの重大度のまま未監査として報告する |

**上限超過は、秘密の有無を判定していません。** `audit.file_too_large` は「そのファイルの中身を見ていない」という意味です。2 MiB を超える水増しで秘密を隠したファイルは、`--fail-on high` だけでは通過します。第三者のリポジトリでは `--strict` を付けてください。なお、UTF-8 として読めないファイルも、秘密パターン（ASCII）の検査は行います。`.git`・`__pycache__`・`.venv`・`venv`・`node_modules`・`.pytest_cache` という名前の項目（ディレクトリ・ファイルとも）は監査範囲外で、中に入らず一覧もしません。範囲外なので `audit.*` にも数えません（`.git` 内の履歴に残った秘密は、`--strict` が通っても検査されていません）。

- **`ci.overbroad_permissions` は `write-all` だけを検出します**：`contents: write` などの個別の書き込み権限は対象外です。個別権限が最小になっているかは [変更前の確認表](docs/review.md) で人が確認してください。

## 修正がテストで守られているかを確かめる

修正を1か所だけ元に戻し、テストが落ちるかを確かめるツールです（元のツリーは変更しない）。

```sh
python3 -B tools/mutation_check.py . --file path_boundary.py \
    --find "os.path.realpath(base / user_path)" \
    --replace "os.path.abspath(base / user_path)" \
    -- python3 -B -m unittest test_path_boundary
# detected: baseline_passed=True mutant_passed=False
```

判定の読み方と、監査ツールの精度の測り方は [検出器とテストの評価](docs/evaluating-detectors.md) にあります。`static_audit.py` の各防御について、どの変異をどのテストが検出したかは [static_audit の変異検査](docs/static-audit-mutations.md) に記録しています（`python3 -B tools/static_audit_mutations.py` で再現）。

## 自分のプロジェクト・認可済み監査で使う

- [変更前の確認表](docs/review.md) で権限、ログ、外部送信、停止手順を確認する。
- [認可済み監査・バグバウンティ防御ガイド](docs/authorized-audit-guide.md) で安全境界・静的監査・責任ある開示（CVD）の手順を確認する。
- [脅威モデルテンプレート](templates/threat-model.md) / [指摘レポートテンプレート](templates/finding-report.md) を非公開の調査作業にコピーして使う。
- [参加手順](AGENTS.md) に沿って改善案と合成データの回帰テストを提案する。
- 未公開の問題は [非公開の連絡手順](SECURITY.md) を確認する。

コードおよび文書は [Apache License 2.0](LICENSE) の下で公開しています。
