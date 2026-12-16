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

## 02〜04　追加の防御教材（合成・オフライン）

すべて Python 3.11+ 標準ライブラリのみで動作し、回帰テストと対になっています。

| 教材 | ファイル / テスト | 保ちたい防御上の性質 |
| --- | --- | --- |
| **01 ログ最小化** | [audit_event.py](audit_event.py) / [test_audit_event.py](test_audit_event.py) | 許可カテゴリ 2 項目のみを出力し、未定義値・改行・本文混入を拒否 |
| **02 パス境界・同一オリジン** | [path_boundary.py](path_boundary.py) / [test_path_boundary.py](test_path_boundary.py) | `os.path.realpath()` でシンボリックリンク脱出を拒否、外部 URL・`//`・`javascript:` を既定パスへ戻す |
| **03 外部送信前の承認束縛** | [approval_gate.py](approval_gate.py) / [test_approval_gate.py](test_approval_gate.py) | 宛先・本文の正規化 SHA-256 で承認と送信を束縛（TOCTOU 防御）、`exp` 欠落・不正型は Fail-closed 拒否。※チケットは1回限りではなく、期限内なら同じ内容を再送できる（下記注記） |
| **04 停止スイッチと再開世代** | [stop_switch.py](stop_switch.py) / [test_stop_switch.py](test_stop_switch.py) | 停止中の予約ジョブ・旧世代リトライを遮断し、現世代の一致なしでは再開しない |
| **05 外部コマンドの締め切り** | [bounded_subprocess.py](bounded_subprocess.py) / [test_bounded_subprocess.py](test_bounded_subprocess.py) | 出力の読み込みと終了待ちを1つの締め切りで縛る。無出力・細切れ出力・stdout を握ったままの子プロセスでも止まらず、時間切れ・出力超過・中断時はプロセスグループごと停止する（POSIX） |

**03 の注記（1回限りではない）**　`approval_gate` の承認チケットは送信内容（宛先＋本文）に束縛されますが、使用済みの記録は持ちません。期限（`exp`）内なら、同じチケットで同じ内容を何度でも送れます。再送を防ぐ必要がある場合は、呼び出し側で一意な識別子（nonce）を払い出し、使用済みとして記録する仕組みを足してください。この教材の対象外です。

## 防御的静的監査ツール（読み取り専用）

自分の管理するリポジトリや認可済みスコープ内のソースコードを読み取り専用で静的検査するツールです（外部通信・攻撃実行なし）。

```sh
python3 -B tools/static_audit.py . --fail-on high
python3 -B tools/static_audit.py /path/to/target-repo --json
```

検出対象: Python AST 上の危険呼び出し（`eval`/`exec`・`shell=True`・`pickle`・安全でない `yaml.load`・`verify=False`）、GitHub Actions の未 SHA ピン留め・過剰 `permissions`・`pull_request_target`、systemd ユニットの `NoNewPrivileges`/`UMask` 欠如、シークレットパターン（値は出力せず秘匿）。

### 監査範囲の境界

- **シンボリックリンクは読まない**：ファイル・ディレクトリとも、シンボリックリンクはたどらず読みません（リンク先が監査対象の内側でも同じ）。加えて、実体パス（`realpath`）が監査対象ディレクトリの外にあるファイルは読みません。細工したリポジトリから対象外のファイルを読ませる経路を塞ぐためです。対象ディレクトリ自体をリンクで渡した場合は、最初に一度だけ実体へ解決します。
- **1ファイルの上限は 2 MiB**（`MAX_FILE_BYTES`）：上限を超えるファイルは読まずに、`audit.file_too_large`（low）を所見として出します。黙ってスキップすると、水増しで秘密を隠したファイルを見落としても気づけないためです。読み込み自体も上限＋1バイトで打ち切るので、検査中にファイルが伸びてもメモリを使い切りません。`--fail-on low` で上限超過も失敗扱いにできます。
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

判定の読み方と、監査ツールの精度の測り方は [検出器とテストの評価](docs/evaluating-detectors.md) にあります。

## 自分のプロジェクト・認可済み監査で使う

- [変更前の確認表](docs/review.md) で権限、ログ、外部送信、停止手順を確認する。
- [認可済み監査・バグバウンティ防御ガイド](docs/authorized-audit-guide.md) で安全境界・静的監査・責任ある開示（CVD）の手順を確認する。
- [脅威モデルテンプレート](templates/threat-model.md) / [指摘レポートテンプレート](templates/finding-report.md) を非公開の調査作業にコピーして使う。
- [参加手順](AGENTS.md) に沿って改善案と合成データの回帰テストを提案する。
- 未公開の問題は [非公開の連絡手順](SECURITY.md) を確認する。

コードおよび文書は [Apache License 2.0](LICENSE) の下で公開しています。
