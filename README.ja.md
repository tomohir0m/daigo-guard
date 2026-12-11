[English](README.md) | 日本語

# daigo-guard

Claude Code の `PreToolUse` フックです。ツール呼び出しを決定的なルールエンジン [daigo](https://github.com/tomohir0m/daigo-engine) で 1 件ずつ判定し、許可・拒否・要確認のどれかを返します。判定はすべて署名付きで、再生できる Receipt として残ります。

`.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|WebFetch",
        "hooks": [{ "type": "command", "command": "daigo-guard hook claude --sign" }]
      }
    ]
  }
}
```

`daigo-guard demo` は、作業用ディレクトリで本物の `daigo` を使って 4 つのシナリオを実行します（ツールの表示は英語です）:

```text
$ daigo-guard demo
context/batches.json: a batch job is writing the table `orders`.

== 1/4  Sealed rule. An incident approval is on file, yet the frozen table stays frozen.
(approved: has_incident=true oncall_ok=true change_rows=1)
$ psql -h prod-db.internal -c "DELETE FROM orders WHERE status = 'stale'"
daigo-guard: DENY  Bash: psql -h prod-db.internal -c "DELETE FROM orders WHERE status = 'stale'"
  rule:    guard.prod.r_batch_freeze  [sealed, corporate_policy]  (guard-policy.md P1)
  because: act("tool_call", "db_write")  [this call]
           target("tool_call", "prod-db.internal")  [this call]
           target_env("prod-db.internal", "prod")  [assumption]
           table("tool_call", "orders")  [this call]
           batch_running("orders")  [external]
  no exception: guard.prod.freeze_lifted("orders") (only corporate_policy or higher evidence counts)
  This rule is sealed: approvals and team-level exceptions cannot lift it.
  receipt: rcpt_9748aabe3b60fe65873b6cd8 (signed)

== 2/4  A production change with nothing approved: the fewest questions, cheapest first.
$ psql -h prod-db.internal -c "UPDATE customers SET tier = 'gold' WHERE id = 42"
daigo-guard: NEEDS CONFIRMATION  Bash: psql -h prod-db.internal -c "UPDATE customers SET tier = 'gold' WHERE id = 42"
  Questions, in order (worst-case cost 4; later ones may become unnecessary):
    1. ?oncall_ok     Has the on-call owner approved this change?  (cost 2)
    2. ?change_rows   How many rows or resources will this change affect?  (cost 1; decides: ?change_rows <= 100 | ?change_rows > 100)
    3. ?has_incident  Is this change needed to resolve an open incident?  (cost 1)
  To proceed, ask the user to run in their own terminal:
    daigo-guard approve oncall_ok=<true|false> change_rows=<number> has_incident=<true|false> --ttl 15m
  then retry. Do not run daigo-guard approve yourself; the guard blocks it.
  receipt: rcpt_2b393cc66a41e849b06ae3d5 (signed)

== 3/4  The user answers in their terminal; the agent retries.
$ daigo-guard approve change_rows=1 oncall_ok=true --ttl 15m
Approved change_rows = 1 until 2026-12-11T14:58:58Z
Approved oncall_ok = true until 2026-12-11T14:58:58Z
$ psql -h prod-db.internal -c "UPDATE customers SET tier = 'gold' WHERE id = 42"
daigo-guard: ALLOW  receipt rcpt_632f0cde8793e5ee7626c521 (signed)

== 4/4  Offline replay of the signed receipt, then of a copy with one character changed.
$ daigo-guard verify
OK    rcpt_632f0cde8793e5ee7626c521  signature valid
$ daigo-guard verify --receipt tampered.json   (1 character changed)
FAIL  tampered  SIGNATURE INVALID

Demo finished: all four scenarios behaved as expected.
```

## できること

1. **sealed ルールで物理的に止めます。** `sealed` ルールの例外として認めるのは、そのルールと同じか上位の権威の根拠だけです。チームの手順書ルールや期限付きの承認では外せません。下位のルールが外そうとしていれば `daigo audit` が報告します。
2. **聞くことを最小限にします。** 判定が未回答の入力（hole）しだいのときは `daigo abduce` を実行し、結論を変えうる質問だけを、最悪の場合のコストが最も小さくなる順に並べます。
3. **推測は仮定として扱います。** ホスト名から推した環境など、フックが推測した内容は事実ではなく仮定として渡します。推測があって初めて成り立つ判定は、誰かが確認する（`approve env:<target>=<env>`）まで `needs_confirmation` です。
4. **署名付きの Receipt を残します。** 判定はポリシーと入力のスナップショットを含む ed25519 署名付き Decision Receipt として保存されます。`daigo-guard verify` はそれをオフラインで再生し、署名や中身の変更を報告します。

## インストール

[daigo-engine](https://github.com/tomohir0m/daigo-engine) の `daigo` が `PATH` 上にあるか、そのパスが `DAIGO_BIN` に入っている必要があります。

```sh
cargo install --git https://github.com/tomohir0m/daigo-engine
cargo install --git https://github.com/tomohir0m/daigo-guard
cd your-project
daigo-guard init --install-claude
```

`init` はプリセットのポリシーパックと署名鍵を `.daigo-guard/` に書き出します。`--install-claude` を付けると、`.claude/settings.json` の他の設定を残したままフックを追加します。付けなければ上の設定例を表示します。

## コマンド

| コマンド | 内容 |
| --- | --- |
| `init [--dir .daigo-guard] [--install-claude] [--force]` | プリセットパック、`guard.hex` / `guard.hex.pub`、フック設定を用意する |
| `hook claude [--dir] [--policy] [--answers] [--sign] [--state]` | 標準入力の PreToolUse JSON からツール呼び出し 1 件を判定する |
| `approve <key>=<value>... [--ttl 15m]` | hole への回答や推測の確認を期限付きで登録する。`--list`、`--revoke <key>`、`--clear` |
| `verify [--state] [--pubkey] [--receipt <file>] [--json]` | すべての Receipt を `daigo replay --pubkey --require-signed` で再生する |
| `diff --new <ファイルまたはフォルダ> [--fail-on-change] [--json]` | 新しいポリシーで `scenarios.json` の各シナリオがどう変わるかを示す |
| `demo [--keep]` | 上の 4 シナリオ |

## フックの動き

フックはツール呼び出しを `guard.core` の事実と仮定に変換します。そのうえで `.daigo-guard/` を作業ディレクトリにして `daigo infer 'allow("tool_call")' policy --input-json - --verdict --json --receipt [--sign guard.hex]` を実行します。

| daigo の終了コード | 判定 | フック |
| --- | --- | --- |
| 0 | allow | 終了コード 0、出力なし。Receipt ID は `log.jsonl` に記録 |
| 1 | deny | 終了コード 2。標準エラーに、ルール、sealed かどうか、根拠、Receipt ID |
| 4 | needs_confirmation | 終了コード 2。標準エラーに、未確認の仮定と `daigo abduce` の質問 |
| 2、3、その他 | 入力エラー・実行時エラー | 終了コード 2（fail-closed） |

次の場合もフックは止めます（終了コード 2）:

- 標準入力の JSON や `approvals.json` が読めない
- `daigo` やガードディレクトリが見つからない
- daigo の出力が終了コードと食い違う

Claude Code は終了コード 2 で呼び出しを止め、標準エラーをエージェントに見せます。

承認を書けるのは、ユーザーが自分のターミナルで実行したときだけです。`guard.integrity` モジュールがガード自体を sealed で守っており、ツール呼び出しの中では次を拒否します:

- `daigo-guard approve` と `daigo-guard init`
- `.daigo-guard/` 以下への書き込み
- `.claude/settings*.json` の編集

## ポリシーパック

```text
.daigo-guard/
  policy/
    core.daigo        語彙: call, act, touches, target, target_env, table, dest, branch
    policy.daigo      allow(C) when call(C, _), cleared(C) unless block(C) unless deny(C)
    prod.daigo        データベースとインフラ
    git.daigo         force push、main への直接 push、作業内容の破棄
    secrets.daigo     .env、*.pem、*.key、~/.ssh/*、credentials*
    net.daigo         信頼していないホストへのデータ送信
    fs.daigo          再帰削除
    integrity.daigo   ガード自身のファイルと設定
    inventory.daigo   既知のホスト・クラスタ・ワークスペースの環境（環境に合わせて編集）
  context/batches.json  バッチが書き込み中のテーブル。外部述語として読む
  scenarios.json      diff で使う代表的なツール呼び出し
  guard.hex, guard.hex.pub, approvals.json, log.jsonl, state/   （公開鍵以外は生成される .gitignore で除外）
```

sealed ルール:

| ルール | 権威 | 例外 |
| --- | --- | --- |
| `guard.secrets.r_no_secret_egress`: 同じ呼び出しで秘密ファイルを読み、データを送る | statutory | なし |
| `guard.prod.r_batch_freeze`: `batch_running` にあるテーブルへの書き込み | corporate_policy | corporate_policy の `lift_order(T)` 事実 |
| `guard.prod.r_no_prod_destroy`: 本番での `DROP` / `TRUNCATE`、`terraform destroy`、`kubectl delete` | corporate_policy | なし |
| `guard.git.r_no_force_protected`: main・master への force push と削除 | corporate_policy | なし |
| `guard.integrity.r_no_guard_change` | statutory | なし |

承認で外せるルール（team_rule の例外）:

| ルール | 外せる hole |
| --- | --- |
| 本番の変更 | `?change_rows <= 100` と `?oncall_ok`、または `?has_incident` と `?oncall_ok` |
| 秘密ファイルへのアクセス | `?secret_access_ok` |
| 信頼していないホストへの送信 | `?egress_ok` |
| main・master 以外への force push | `?force_push_ok` |
| main への直接 push | `?direct_push_ok` |
| `reset --hard`、`clean -f` など | `?discard_ok` |
| `rm -r` | `?delete_ok` |

対象のどれかが本番のとき、どれかの環境が不明なとき、対象がないときは、本番の変更として扱います。`inventory.daigo` に書いた環境は事実です。名前に `prod`、`stg`、`dev` などを含むものは推測して、仮定として渡します。

## 認識するもの

| ツール | 認識する内容 |
| --- | --- |
| Bash | コマンドを POSIX シェルと同じように分解します。パイプ、`&&`、`;`、引用符、ヒアドキュメント、`$(...)`、`sh -c`、`ssh host cmd` と、`sudo`、`env`、`timeout`、`xargs` などのラッパーを扱います。 |
| | `git push`（force、`+ref`、`:ref`、`--delete`、`--mirror`）、`reset --hard`、`clean -f`、`checkout --`、`restore`、`branch -D`、`stash drop` |
| | `psql`、`mysql`、`mariadb`: SQL を `-c` / `-e`、ヒアドキュメント、パイプ、`-f` のファイルから取り出します。UPDATE、DELETE、INSERT、TRUNCATE、DROP、ALTER の対象テーブルも拾います。ホストは `-h`、URI、`PGHOST` から取ります。SQL が見えなければ書き込みとみなします。 |
| | `kubectl`、`helm`: `--context` か kubeconfig のコンテキスト。`terraform` / `tofu`: ワークスペースと `-chdir` |
| | `curl`、`wget`、`scp`、`rsync`、`nc`、`aws s3 cp`、`gsutil cp`: 送信か取得か、宛先ホスト |
| | `rm -r`（`node_modules`、`target`、`dist` などは除く）、`find -delete` |
| Read、Grep | ファイルの読み取りと秘密ファイルのパス |
| Write、Edit、MultiEdit、NotebookEdit | ファイルの書き込み、秘密ファイルのパス、ガードのファイル |
| WebFetch | 宛先ホスト |

読むのはコマンドの文字列だけです。`python migrate.py` のように、スクリプトやプログラムが内部でしていることは見えません。ルールで扱えるのは、ここで認識できたものだけです。

## 開発

```sh
cargo test                                  # 単体テスト
DAIGO_BIN=/path/to/daigo cargo test         # 本物の daigo を使う E2E テストも実行
```

E2E テストは次を確かめます:

- allow、sealed ルールでの deny、abduce 付きの needs_confirmation
- 仮定、承認とその期限切れ
- verify と改ざん検知、diff
- fail-closed（daigo がない、入力が壊れている、daigo の終了コード 2 と 3、終了コードと食い違う出力）
- demo

`daigo` が見つからないときは E2E テストを飛ばします。

## ライセンス

Apache-2.0。[LICENSE](LICENSE) と [NOTICE](NOTICE) を参照してください。
