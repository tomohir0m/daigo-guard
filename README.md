English | [日本語](README.ja.md)

# daigo-guard

A Claude Code `PreToolUse` hook that decides each tool call with [daigo](https://github.com/tomohir0m/daigo-engine), a deterministic rule engine. It allows, denies, or asks for confirmation, and records each decision as a signed, replayable receipt.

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

`daigo-guard demo` runs four scenarios against the real `daigo` in a scratch directory:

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

## What it does

1. **Sealed rules are hard stops.** A `sealed` rule only accepts exceptions backed by evidence at its own authority level or higher. Team runbook rules and time-limited approvals cannot lift it. `daigo audit` reports a lower rule that tries to.
2. **Minimal questions.** When the decision depends on unanswered inputs (holes), the hook runs `daigo abduce` and lists only the questions that can change the outcome, in the order with the lowest worst-case cost.
3. **Guesses stay assumptions.** What the hook guesses, such as a host's environment from its name, is sent as an assumption, not a fact. A decision that holds only because of a guess becomes `needs_confirmation` until someone confirms it (`approve env:<target>=<env>`).
4. **Signed receipts.** Every decision is stored as an ed25519-signed Decision Receipt with a snapshot of the policy and input. `daigo-guard verify` replays them offline and reports any signature or content change.

## Install

Requires `daigo` from [daigo-engine](https://github.com/tomohir0m/daigo-engine) on `PATH`, or its path in `DAIGO_BIN`.

```sh
cargo install --git https://github.com/tomohir0m/daigo-engine
cargo install --git https://github.com/tomohir0m/daigo-guard
cd your-project
daigo-guard init --install-claude
```

`init` writes the preset pack and a signing key to `.daigo-guard/`. With `--install-claude` it adds the hook to `.claude/settings.json` and keeps the rest of that file. Without it, it prints the snippet above.

## Commands

| Command | Purpose |
| --- | --- |
| `init [--dir .daigo-guard] [--install-claude] [--force]` | Write the preset pack, `guard.hex` / `guard.hex.pub`, and the hook settings |
| `hook claude [--dir] [--policy] [--answers] [--sign] [--state]` | Decide one tool call from the PreToolUse JSON on stdin |
| `approve <key>=<value>... [--ttl 15m]` | Answer holes or confirm guesses for a limited time; `--list`, `--revoke <key>`, `--clear` |
| `verify [--state] [--pubkey] [--receipt <file>] [--json]` | Replay every receipt with `daigo replay --pubkey --require-signed` |
| `diff --new <file or folder> [--fail-on-change] [--json]` | Show how the scenarios in `scenarios.json` change under a new policy |
| `demo [--keep]` | The four scenarios above |

## Hook behavior

The hook turns the tool call into `guard.core` facts and assumptions. It then runs `daigo infer 'allow("tool_call")' policy --input-json - --verdict --json --receipt [--sign guard.hex]` with `.daigo-guard/` as the working directory.

| daigo exit | Verdict | Hook |
| --- | --- | --- |
| 0 | allow | exit 0, no output; the receipt ID goes to `log.jsonl` |
| 1 | deny | exit 2; stderr names the rule, whether it is sealed, the evidence, and the receipt ID |
| 4 | needs_confirmation | exit 2; stderr lists unconfirmed assumptions and the questions from `daigo abduce` |
| 2, 3, other | input or runtime error | exit 2 (fail-closed) |

The hook also blocks (exit 2) when:

- the stdin JSON or `approvals.json` cannot be read;
- `daigo` or the guard directory is missing;
- daigo's output does not match its exit code.

Claude Code blocks the call on exit 2 and shows stderr to the agent.

Approvals are written only from the user's terminal. The `guard.integrity` module seals the guard itself. Inside a tool call, these are denied:

- `daigo-guard approve` and `daigo-guard init`;
- writes under `.daigo-guard/`;
- edits to `.claude/settings*.json`.

## Policy pack

```text
.daigo-guard/
  policy/
    core.daigo        vocabulary: call, act, touches, target, target_env, table, dest, branch
    policy.daigo      allow(C) when call(C, _), cleared(C) unless block(C) unless deny(C)
    prod.daigo        databases and infrastructure
    git.daigo         force push, direct push to main, discarding work
    secrets.daigo     .env, *.pem, *.key, ~/.ssh/*, credentials*
    net.daigo         outbound data to untrusted hosts
    fs.daigo          recursive deletion
    integrity.daigo   the guard's own files and settings
    inventory.daigo   environment of known hosts, clusters and workspaces (edit this)
  context/batches.json  tables a batch job is writing, read through an external predicate
  scenarios.json      representative tool calls for `diff`
  guard.hex, guard.hex.pub, approvals.json, log.jsonl, state/   (ignored by the generated .gitignore, except the public key)
```

Sealed rules:

| Rule | Authority | Exception |
| --- | --- | --- |
| `guard.secrets.r_no_secret_egress`: a secret file read and data sent in the same call | statutory | none |
| `guard.prod.r_batch_freeze`: write to a table listed in `batch_running` | corporate_policy | `lift_order(T)` facts at corporate_policy |
| `guard.prod.r_no_prod_destroy`: `DROP` / `TRUNCATE`, `terraform destroy`, `kubectl delete` in production | corporate_policy | none |
| `guard.git.r_no_force_protected`: force push or delete of main or master | corporate_policy | none |
| `guard.integrity.r_no_guard_change` | statutory | none |

Rules that approvals can lift (team_rule exceptions):

| Rule | Holes that can lift it |
| --- | --- |
| Production change | `?change_rows <= 100` and `?oncall_ok`, or `?has_incident` and `?oncall_ok` |
| Secret file access | `?secret_access_ok` |
| Data to an untrusted host | `?egress_ok` |
| Force push of other branches | `?force_push_ok` |
| Direct push to main | `?direct_push_ok` |
| `reset --hard`, `clean -f` and the like | `?discard_ok` |
| `rm -r` | `?delete_ok` |

A change counts as production when any target is production, when any target's environment is unknown, or when there is no target. `inventory.daigo` states environments as facts. Names that contain `prod`, `stg`, `dev` and the like are guessed and sent as assumptions.

## What the hook recognizes

| Tool | Recognized |
| --- | --- |
| Bash | The command is tokenized like a POSIX shell: pipes, `&&`, `;`, quotes, heredocs, `$(...)`, `sh -c`, `ssh host cmd`, and wrappers such as `sudo`, `env`, `timeout` and `xargs`. |
| | `git push` (force, `+ref`, `:ref`, `--delete`, `--mirror`), `reset --hard`, `clean -f`, `checkout --`, `restore`, `branch -D`, `stash drop` |
| | `psql`, `mysql`, `mariadb`: SQL from `-c` / `-e`, heredocs, pipes and `-f` files. Tables of UPDATE, DELETE, INSERT, TRUNCATE, DROP and ALTER. Host from `-h`, URIs, `PGHOST`. No visible SQL counts as a write. |
| | `kubectl`, `helm`: context from `--context` or the kubeconfig. `terraform` / `tofu`: workspace and `-chdir`. |
| | `curl`, `wget`, `scp`, `rsync`, `nc`, `aws s3 cp`, `gsutil cp`: sending vs fetching, and the destination host |
| | `rm -r` (except `node_modules`, `target`, `dist` and similar), `find -delete` |
| Read, Grep | file reads and secret paths |
| Write, Edit, MultiEdit, NotebookEdit | file writes, secret paths, guard files |
| WebFetch | destination host |

The extractor reads command text. It does not see what a script or program does internally, such as `python migrate.py`. Policy rules cover only what it recognizes.

## Development

```sh
cargo test                                  # unit tests
DAIGO_BIN=/path/to/daigo cargo test         # plus end-to-end tests with the real daigo
```

The end-to-end tests cover:

- allow, deny with sealed rules, and needs_confirmation with abduce;
- assumptions, approvals and their expiry;
- verify and tamper detection, and diff;
- fail-closed cases (missing daigo, bad input, daigo exit 2 and 3, output that contradicts the exit code);
- the demo.

They are skipped when `daigo` cannot be found.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
