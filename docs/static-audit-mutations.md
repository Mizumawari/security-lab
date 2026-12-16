# static_audit の変異検査（根拠の記録）

[tools/static_audit.py](../tools/static_audit.py) の各防御が、テストで守られているかの記録です。変異の正本は [tools/static_audit_mutations.py](../tools/static_audit_mutations.py) の `MUTATIONS` で、この表はその写しです（食い違ったらコード側が正）。

## 再現方法

```sh
python3 -B tools/static_audit_mutations.py        # 全件
python3 -B tools/static_audit_mutations.py M07    # 1件だけ
```

存在しない ID を指定すると、何も実行せずに終了コード 2 で止まります（打ち間違いで「0/0 detected・終了コード 0」にならないように）。

各変異は [tools/mutation_check.py](../tools/mutation_check.py) で一時コピーに1か所だけ適用し、**表に書いた1つのテストだけ**を実行します。`detected` は「元のコードでそのテストが合格し、変異後に不合格」という意味です。全件 `detected` のときだけ終了コード 0 です。元のツリーは変更しません。

変異の文字列が `static_audit.py` にちょうど1回あること、対応テストが実在することは、[tools/test_static_audit_mutations.py](../tools/test_static_audit_mutations.py) が通常のテストの中で毎回確かめます（変異の実行そのものは通常のテストでは行いません）。

## 結果（2026-12-16、Linux・Python 3.12.3、M24〜M27 を追加したコミットのツリーで実測）

**27/27 detected**

| ID | 守っている性質 | 変異（find → replace） | 検出したテスト（`tools.test_static_audit.`） | 判定 |
| --- | --- | --- | --- | --- |
| M01 | O_NOFOLLOW when opening files | `return os.O_RDONLY \| os.O_NOFOLLOW \| os.O_NONBLOCK` → `return os.O_RDONLY \| os.O_NONBLOCK` | `TestAuditTreeBoundary.test_o_nofollow_blocks_file_symlink_swapped_in_after_lstat` | detected |
| M02 | O_NOFOLLOW when opening directories | `os.O_RDONLY \| os.O_DIRECTORY \| os.O_NOFOLLOW \|` → `os.O_RDONLY \| os.O_DIRECTORY \|` | `TestAuditTreeBoundary.test_o_nofollow_blocks_dir_symlink_swapped_in_after_lstat` | detected |
| M03 | symlinks skipped by lstat classification | `if stat.S_ISLNK(mode):` → `if False:` | `TestAuditTreeBoundary.test_symlink_targets_are_never_opened_or_read` | detected |
| M04 | read bounded to cap+1 bytes | `data = _read_bounded(fd, self.cap + 1)` → `data = _read_bounded(fd, 1 << 40)` | `TestAuditTreeBoundary.test_read_is_bounded_even_if_fstat_size_is_stale` | detected |
| M05 | post-open S_ISREG check on the fd | `if not stat.S_ISREG(st.st_mode):` → `if False:` | `TestAuditTreeBoundary.test_regular_file_check_after_open_catches_non_regular` | detected |
| M06 | file identity lstat vs fstat | `if (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):` → `if False:` | `TestAuditTreeBoundary.test_file_replaced_between_lstat_and_open_is_not_read` | detected |
| M07 | directory identity lstat vs fstat | `if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino)…` → `if not stat.S_ISDIR(st.st_mode):` | `TestAuditTreeBoundary.test_directory_inode_mismatch_is_unaudited_and_not_traversed` | detected |
| M08 | directory fstat failure reported as audit.unreadable | `except OSError as e:⏎                self.gap("audit.unre…` → `except ZeroDivisionError as e:⏎                self.gap("…` | `TestAuditTreeBoundary.test_directory_fstat_failure_is_reported_and_siblings_still_audited` | detected |
| M09 | SKIP_DIRS pruned before any stat/open | `if name in SKIP_DIRS:` → `if False:` | `TestAuditTreeBoundary.test_skip_dirs_are_never_entered` | detected |
| M10 | hard-linked files not read | `if st.st_nlink > 1:` → `if False:` | `TestAuditTreeBoundary.test_hardlinked_file_is_reported_unaudited_and_not_read` | detected |
| M11 | files over the cap (by fstat) not read | `if st.st_size > self.cap:` → `if False:` | `TestAuditTreeBoundary.test_oversize_is_reported_not_scanned` | detected |
| M12 | growth past the cap while reading reported | `if len(data) > self.cap:` → `if False:` | `TestAuditTreeBoundary.test_read_is_bounded_even_if_fstat_size_is_stale` | detected |
| M13 | fstat size vs bytes read mismatch reported | `if len(data) != st.st_size:` → `if False:` | `TestAuditTreeBoundary.test_size_mismatch_between_fstat_and_read_is_reported` | detected |
| M14 | no weaker fallback without OS support | `if not _boundary_supported():` → `if False:` | `TestAuditTreeBoundary.test_missing_os_support_reads_nothing_and_reports_gap` | detected |
| M15 | other filesystem (dirs and regular files) not entered/read | `and lst.st_dev != dev:` → `and False:` | `TestAuditTreeBoundary.test_other_filesystem_dir_and_file_are_not_entered_or_read` | detected |
| M16 | nesting depth limit | `if len(parts) > MAX_DEPTH:` → `if False:` | `TestAuditTreeBoundary.test_too_deep_directory_is_unaudited_and_not_entered` | detected |
| M17 | recursion uses the child fd (wrong parent fd) | `self.walk(fd, parts, dev)` → `self.walk(dir_fd, parts, dev)` | `TestAuditTreeBoundary.test_every_subdirectory_is_listed_exactly_once` | detected |
| M18 | recursion into subdirectories (deleted) | `self.walk(fd, parts, dev)` → `pass` | `TestAuditTreeBoundary.test_multilevel_traversal_positive_control` | detected |
| M19 | lstat one name relative to parent fd (not a path) | `lst = _lstat_at(name, dir_fd)` → `lst = _lstat_at(rel, dir_fd)` | `TestAuditTreeBoundary.test_every_lstat_and_open_uses_the_real_parent_dir_fd` | detected |
| M20 | open file by one name relative to parent fd (not a path) | `fd = _open_at(name, _file_flags(), dir_fd)` → `fd = _open_at("/".join(parts), _file_flags(), dir_fd)` | `TestAuditTreeBoundary.test_every_lstat_and_open_uses_the_real_parent_dir_fd` | detected |
| M21 | --strict exits non-zero on gaps | `if args.strict and gaps:` → `if False:` | `TestCliExitCodes.test_oversize_secret_passes_severity_gate_but_fails_strict` | detected |
| M22 | --strict exit code is the documented 3 | `EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_UNAUDITED = 0, 1…` → `EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_UNAUDITED = 0, 1…` | `TestCliExitCodes.test_oversize_secret_passes_severity_gate_but_fails_strict` | detected |
| M23 | non-UTF-8 bytes still scanned for secrets | `data.decode("utf-8", errors="replace")` → `data.decode("utf-8", errors="ignore")[:0]` | `TestAuditTreeBoundary.test_secret_in_non_utf8_file_is_still_detected` | detected |
| M24 | target-side audit:ignore-secret not trusted by default | `if trust_suppressions:` → `if True:`（抑止印を既定で信用する） | `TestTargetSuppression.test_default_does_not_trust_marker_and_reports_gap` | detected |
| M25 | suppressed match keeps the matched rule's severity | `sev = max((s for _r, s in matched), key=SEVERITY_RANK.__getitem__)` → `sev = "low"` | `TestTargetSuppression.test_marking_never_weakens_severity_gate` | detected |
| M26 | audit.suppressed_secret counted as a coverage gap | `GAP_RULES` の `"audit.suppressed_secret",` → `"audit.unused_placeholder",` | `TestTargetSuppression.test_strict_fails_on_suppressed_secret` | detected |
| M27 | opt-in suppressions are listed, not dropped | `trusted.append(f"{rel_path}:{idx}")` → `pass` | `TestTargetSuppression.test_opt_in_honors_marker_and_lists_it` | detected |

## この記録で言えること・言えないこと

- 言えること：上の表の各変異について、対応するテストがその変異を見分ける。
- 言えないこと：表にない改変（別の書き方での後退、複数箇所の同時変更）も検出できるとは限らない。変異は「その防御を外す最も素直な1か所の書き換え」を人が選んだもので、網羅ではない。
- 環境依存：シンボリックリンク・FIFO・ハードリンクが使えない環境では一部のテストが skip になり、その変異は検出できない。`/proc/self/io` がない環境では、読み取り量の上限テスト（M04）はカーネル側の計数を省き、Spy（`os.read` 系の置き換え）の計数だけで判定する。
- 過去の主張：コミット 296ac29 のメッセージにある「14/14 mutations detected」は、どの変異を使ったかの記録が残っておらず、再現できません。その主張は取り下げ、この表で置き換えます。

## 読み取り量の観測方法（M04・M11 の根拠）

テストの Spy は、`static_audit` の内部の補助関数ではなく、`os.read`・`os.pread`・`os.readv`・`os.preadv` そのものを置き換えて読み取り量を数えます。`open()`・`io.open`・`io.FileIO`・`os.fdopen`・`mmap.mmap` は監査中に呼ばれると例外にするので、「数えられない経路で読んだのに計測ゼロで合格」にはなりません。加えて、Linux では `/proc/self/io` の `rchar`（カーネルが数えた読み取りバイト数）を前後で比べ、Spy と独立に上限を確かめます。上限テストは「読んだ量が 0 ではない（ちょうど上限＋1バイト）」も確かめるので、計数が働いていないときは不合格になります。
