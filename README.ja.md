[English](README.md) | 日本語

# daigo-guard

[![CI](https://github.com/tomohir0m/daigo-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/tomohir0m/daigo-guard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[daigo-engine](https://github.com/tomohir0m/daigo-engine) をバックエンドに使う、Claude Code 向けの `PreToolUse` フックです。

正規表現のブラックリストや単純な許可／拒否ではなく、`.daigo` で書いたルールに基づいて各ツール呼び出しを判定します。結果は `allow`・`deny`・`needs_confirmation` のいずれかになり、根拠となったルールや不足している確認項目、ed25519 署名つきの Receipt を残します。

## セットアップ

`PATH` 上に [daigo-engine](https://github.com/tomohir0m/daigo-engine) の `daigo` コマンドが必要です（別の場所にある場合は `DAIGO_BIN` で指定します）。

```sh
cargo install --git https://github.com/tomohir0m/daigo-engine
cargo install --git https://github.com/tomohir0m/daigo-guard

cd your-project
daigo-guard init --install-claude
```

`init` を実行すると、`.daigo-guard/` にプリセットのルールパックと署名用の鍵が作られます。`--install-claude` を付けると、既存の設定を残したまま `.claude/settings.json` にフックを追記します。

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

## デモ

`daigo-guard demo` で、一時ディレクトリ上に本物の `daigo` を動かして 4 つのシナリオを確認できます（出力は英語です）。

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

## 仕組み

フックは標準入力の PreToolUse JSON から `guard.core` の事実と仮定を抽出し、次のコマンドで判定します。

```sh
daigo infer 'allow("tool_call")' policy --input-json - --verdict --json --receipt [--sign guard.hex]
```

単純な許可／拒否フックとの違いは次の点です。

- `sealed` による上位権限の保護: `sealed` の付いたルールは、同格以上の権限の根拠がない限り解除できません。チーム側の例外ルールや期限つきの承認では上書きできず、下位から解除しようとしたルールは `daigo audit` でもエラーになります。
- 不足情報の最小質問（`abduce`）: 未回答の項目（hole）で判定が決まらない場合、`daigo abduce` を呼んで結論に関わる質問だけを最悪コスト最小の順で返します。
- 推測を事実と混ぜない: ホスト名から環境を推定したような項目は、事実ではなく未確認の仮定（assumption）として渡します。推測に依存して初めて許可になるケースは、人間が `approve env:<target>=<env>` で確定するまで `needs_confirmation` になります。
- 署名つき Receipt とオフライン検証: 判定ごとにルールと入力のスナップショットを含む ed25519 署名つき Receipt を保存します。`daigo-guard verify` で後からオフライン再生と改ざん検知ができます。
- ガード自身の保護: `guard.integrity` により、エージェント側からの `daigo-guard approve` / `init` 実行、`.daigo-guard/` への書き込み、`.claude/settings*.json` の編集は `sealed` で禁止されています。承認は人間のターミナルからしか登録できません。

### 終了コードとフェイルクローズ

Claude Code はフックが終了コード `2` を返すとツール実行を止め、標準エラーの内容をエージェントに渡します。

| `daigo` 終了コード | 判定 | フック終了コード | 挙動 |
| --- | --- | --- | --- |
| `0` | `allow` | `0` | 出力なし（`log.jsonl` に Receipt ID を記録） |
| `1` | `deny` | `2` | 根拠ルール・理由・Receipt ID を stderr へ出力 |
| `4` | `needs_confirmation` | `2` | 未確認の仮定と `abduce` の質問を stderr へ出力 |
| `2` / `3` / その他 | エラー | `2` | 安全側でブロック（fail-closed） |

標準入力や `approvals.json` の読み込み失敗、`daigo` や `.daigo-guard/` の欠落、終了コードと JSON 判定の不一致が起きた場合もすべて終了コード `2` で止めます。

## コマンド一覧

| コマンド | 用途 |
| --- | --- |
| `init [--dir .daigo-guard] [--install-claude] [--force]` | ルールパック・署名鍵・フック設定の生成 |
| `hook claude [--dir] [--policy] [--answers] [--sign] [--state]` | 標準入力の PreToolUse JSON を 1 件判定 |
| `approve <key>=<value>... [--ttl 15m]` | hole 回答や推測の確認を期限つき登録（`--list`, `--revoke`, `--clear`） |
| `verify [--state] [--pubkey] [--receipt <file>] [--json]` | 保存済み Receipt を署名検証つきでオフライン再生 |
| `diff --new <path> [--fail-on-change] [--json]` | ルール改定前後の `scenarios.json` の判定差分を表示 |
| `demo [--keep]` | 4 シナリオの動作確認デモを実行 |

## 同梱のポリシーパック

```text
.daigo-guard/
  policy/
    core.daigo        語彙: call, act, touches, target, target_env, table, dest, branch
    policy.daigo      allow(C) when call(C, _), cleared(C) unless block(C) unless deny(C)
    prod.daigo        DB・インフラ変更
    git.daigo         force push、main への直接 push、作業破棄
    secrets.daigo     .env、*.pem、*.key、~/.ssh/*、credentials*
    net.daigo         未信頼ホストへのデータ送信
    fs.daigo          再帰削除
    integrity.daigo   ガード本体・設定の改ざん防止
    inventory.daigo   既知のホスト・クラスタ・ワークスペース定義（環境に合わせて編集）
  context/batches.json  バッチ書き込み中テーブル（外部述語として参照）
  scenarios.json        diff 用の代表シナリオ集
  guard.hex, guard.hex.pub, approvals.json, log.jsonl, state/
```

`.daigo-guard/` 内に生成される `.gitignore` は秘密鍵や実行時ログを除外し、ルールと公開鍵だけを管理対象に残します。

### `sealed` ルール（承認で解除不可）

| ルール | 権限レベル | 例外 |
| --- | --- | --- |
| `guard.secrets.r_no_secret_egress` | `statutory` | なし |
| `guard.integrity.r_no_guard_change` | `statutory` | なし |
| `guard.prod.r_batch_freeze` | `corporate_policy` | `corporate_policy` 以上の `lift_order(T)` |
| `guard.prod.r_no_prod_destroy` | `corporate_policy` | なし |
| `guard.git.r_no_force_protected` | `corporate_policy` | なし |

`r_no_secret_egress` は秘密ファイルの読み取りと外部送信を同一コマンドで行う操作を止めます。`r_no_prod_destroy` は本番での `DROP` / `TRUNCATE`、`terraform destroy`、`kubectl delete` を対象とし、`r_no_force_protected` は `main` / `master` への force push やブランチ削除を止めます。

### 承認で解除できるルール（`team_rule`）

| 対象 | 必要な hole |
| --- | --- |
| 本番変更 | `(?change_rows <= 100` または `?has_incident)` かつ `?oncall_ok` |
| 秘密ファイルアクセス | `?secret_access_ok` |
| 未信頼ホストへの送信 | `?egress_ok` |
| 通常ブランチへの force push | `?force_push_ok` |
| `main` への直接 push | `?direct_push_ok` |
| `git reset --hard` / `clean -f` | `?discard_ok` |
| `rm -r` | `?delete_ok` |

対象のいずれかが本番の場合、環境が不明な場合、対象が明示されていない場合はいずれも本番変更として扱います。`inventory.daigo` に書いたホストは事実扱い、名前（`prod` / `stg` / `dev` 等）からの推定は仮定扱いになります。

## 解析対象と制約

- `Bash`: POSIX シェル準拠でトークン分解（パイプ、`&&`、`;`、引用符、ヒアドキュメント、`$(...)`、`sh -c`、`ssh host cmd`、`sudo` / `env` / `timeout` / `xargs` ラッパー）。
  - `git`: `push`（`--force`, `+ref`, `:ref`, `--delete`, `--mirror`）、`reset --hard`、`clean -f`、`checkout --`、`restore`、`branch -D`、`stash drop`
  - `psql` / `mysql` / `mariadb`: `-c` / `-e`・ヒアドキュメント・パイプ・`-f` から SQL を抽出し、`UPDATE` / `DELETE` / `INSERT` / `TRUNCATE` / `DROP` / `ALTER` の対象テーブルとホスト（`-h` / URI / `PGHOST`）を取得。SQL が読み取れない場合は書き込み扱い
  - `kubectl` / `helm`: `--context` または kubeconfig のコンテキスト。`terraform` / `tofu`: ワークスペースと `-chdir`
  - `curl` / `wget` / `scp` / `rsync` / `nc` / `aws s3 cp` / `gsutil cp`: 送信／取得の区別と宛先ホスト
  - `rm -r`（`node_modules` / `target` / `dist` 等は除外）、`find -delete`
- `Read` / `Grep`: ファイル読み取りと秘密パスの検出
- `Write` / `Edit` / `MultiEdit` / `NotebookEdit`: ファイル書き込み、秘密パス、ガード設定ファイルの検出
- `WebFetch`: 宛先ホストの抽出

解析はあくまでツール引数（コマンド文字列やパス）に対する静的な構文解析です。`python migrate.py` のようにスクリプト内部で行われる処理までは追えないため、ツール呼び出しの境界で見える範囲がルールの対象になります。

## テスト

```sh
cargo test                                  # 単体テスト（27 件）
DAIGO_BIN=/path/to/daigo cargo test         # 本物の daigo を使う E2E テスト込み（+9 件）
```

`daigo` が見つからない場合、E2E テストは自動スキップされます。E2E では `allow` / `deny` / `abduce` つき `needs_confirmation`、仮定と承認の TTL、`verify` と改ざん検知、`diff`、各種 fail-closed、および `demo` を検証しています。

## ライセンス

Apache-2.0。詳細は [LICENSE](LICENSE) および [NOTICE](NOTICE) を参照してください。
