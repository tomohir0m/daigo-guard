English | [日本語](README.ja.md)

# daigo-guard

[![CI](https://github.com/tomohir0m/daigo-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/tomohir0m/daigo-guard/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Pre-execution guard for AI agents, shell scripts, and CI pipelines, backed by [daigo-engine](https://github.com/tomohir0m/daigo-engine).

Instead of regex blocklists or binary allow/deny rules, each command, file access, or URL fetch is evaluated against a `.daigo` policy. Decisions come back as `allow`, `deny`, or `needs_confirmation`, along with the decisive rule, the minimal set of questions needed to proceed, and an ed25519-signed receipt.

Call it directly from any agent or script (`daigo-guard check`), pipe JSON from any tool harness (`daigo-guard hook generic`), or wire it into Claude Code (`daigo-guard hook claude`).

## Quick start

Prebuilt bundles on [GitHub Releases](https://github.com/tomohir0m/daigo-guard/releases) include `daigo-guard`, `daigo`, `clingo`, and `z3` for Linux (`x86_64`), macOS (`arm64` / `x86_64`), and Windows (`x86_64`). No separate solver or Rust toolchain installation is needed.

Linux / macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/tomohir0m/daigo-guard/main/scripts/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/tomohir0m/daigo-guard/main/scripts/install.ps1 | iex
```

Or build from source (requires Rust, `clingo`, `z3`; `daigo` is resolved from `DAIGO_BIN`, next to `daigo-guard`, or `PATH`):

```sh
cargo install --git https://github.com/tomohir0m/daigo-engine --no-default-features
cargo install --git https://github.com/tomohir0m/daigo-guard
```

Try the self-contained demo or initialize a project:

```sh
daigo-guard demo

cd your-project
daigo-guard init
```

`init` copies the default policy pack and generates a signing key under `.daigo-guard/`.

### From any agent, script, or CI

```sh
# Direct CLI check (exit 0=allow, 1=deny, 4=needs_confirmation, 2=error)
daigo-guard check --cmd 'psql -h prod-db.internal -c "UPDATE customers SET tier = '\''gold'\''"' --sign
daigo-guard check --read .env --json
daigo-guard check --write .daigo-guard/approvals.json

# Generic JSON hook over stdin (works with any agent wrapper)
echo '{"command": "git push --force origin main"}' | daigo-guard hook generic --sign --json
echo '{"tool": "read", "path": ".env"}' | daigo-guard hook generic --json
```

### Claude Code integration

Pass `--install-claude` to `init` to merge the built-in `PreToolUse` hook into `.claude/settings.json` without touching existing settings:

```sh
daigo-guard init --install-claude
```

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

## Demo

`daigo-guard demo` runs four scenarios against `daigo` in a temporary directory:

```text
$ daigo-guard demo
context/batches.json: a batch job is writing the table `orders`.

== 1/4  Sealed rule. An incident approval is on file, yet the frozen table stays frozen.
(standing approvals for every call: has_incident=true oncall_ok=true change_rows=1)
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
  receipt: rcpt_31ae067bce478088f33ff997 (signed)

== 2/4  A production change with nothing approved: the fewest questions, cheapest first.
$ psql -h prod-db.internal -c "UPDATE customers SET tier = 'gold' WHERE id = 42"
daigo-guard: NEEDS CONFIRMATION  Bash: psql -h prod-db.internal -c "UPDATE customers SET tier = 'gold' WHERE id = 42"
  call:    3a85b8d1b713
  Questions, in order (worst-case cost 4; later ones may become unnecessary):
    1. ?oncall_ok     Has the on-call owner approved this change?  (cost 2)
    2. ?change_rows   How many rows or resources will this change affect?  (cost 1; decides: ?change_rows <= 100 | ?change_rows > 100)
    3. ?has_incident  Is this change needed to resolve an open incident?  (cost 1)
  To proceed, ask the user to run in their own terminal:
    daigo-guard approve --for 3a85b8d1b713 oncall_ok=<true|false> change_rows=<number> has_incident=<true|false> --ttl 15m
  then retry. Do not run daigo-guard approve yourself; the guard blocks it.
  The answers apply to this exact call only and are used up when it is allowed.
  receipt: rcpt_b4b381c71288026baf8f0038 (signed)

== 3/4  The user answers in their terminal; the agent retries.
$ daigo-guard approve --for 3a85b8d1b713 change_rows=1 oncall_ok=true --ttl 15m
Approved change_rows = 1 for call 3a85b8d1b713 (one use) until 2026-12-11T18:26:45Z
Approved oncall_ok = true for call 3a85b8d1b713 (one use) until 2026-12-11T18:26:45Z
$ psql -h prod-db.internal -c "UPDATE customers SET tier = 'gold' WHERE id = 42"
daigo-guard: ALLOW  receipt rcpt_4fde5aba2c5239e41f7d2505 (signed)

== 4/4  Offline replay of the signed receipt, then of a copy with one character changed.
$ daigo-guard verify
OK    rcpt_4fde5aba2c5239e41f7d2505  signature valid
$ daigo-guard verify --receipt tampered.json   (1 character changed)
FAIL  tampered  SIGNATURE INVALID

Demo finished: all four scenarios behaved as expected.
```

## How it works

The hook parses the incoming PreToolUse JSON into `guard.core` facts and assumptions, then invokes:

```sh
daigo infer 'allow("tool_call")' policy --input-json - --verdict --json --receipt [--sign guard.hex]
```

What differs from a plain allow/deny hook:

- Sealed rules: a `sealed` rule ignores exceptions from lower authority levels (`team_rule` or temporary approvals). Lower-level overrides are also flagged by `daigo audit`.
- Minimal questions: when a call returns `needs_confirmation` because of unanswered holes, the hook calls `daigo abduce` and prints only the questions that affect the outcome, ordered for lowest worst-case cost.
- Explicit guesses: heuristics (such as guessing a host's environment from its name) are sent as unconfirmed assumptions rather than facts. If an `allow` depends on a guess, it turns into `needs_confirmation` until confirmed via `approve env:<target>=<env>`.
- Signed audit trail: each decision produces an ed25519-signed Decision Receipt with policy and input snapshots, verified offline with `daigo-guard verify`.
- Approvals bound to one call: `NEEDS CONFIRMATION` prints a call hash (SHA-256 of the tool, its input and the working directory). `approve --for <hash>` answers for that exact call only, and the answers are used up when it is allowed, so an approval for one table cannot be reused for another. `--reusable` keeps them until the TTL (for that call with `--for`, for every call without). Confirmed guesses (`env:<target>=<env>`) are facts about a target and always apply to every call.
- Session history for secrets: once a session has read a secret file (an allowed `Read` of `.env` and the like), sending data in that session, or fetching from an untrusted host, needs `?send_after_secret_ok`. This tracks the session's history (`state/taint.json`), not the bytes; it is not DLP.
- Tools and scripts the guard cannot see into: a tool with no extractor (an MCP tool, for example) needs `?tool_ok` unless `tools.daigo` lists it as safe. Scripts (`python foo.py`, `bash x.sh`, `./run.sh`, `node -e ...`) are recorded as `opaque_script`; with `--strict` (or `fact strict_mode(true)` in `tools.daigo`) they need `?script_ok`.
- Self-protection: `guard.integrity` blocks tool calls from running `daigo-guard approve` or `init`, writing under `.daigo-guard/`, or editing `.claude/settings*.json`, also through symbolic links (paths are resolved to their real location) and glob patterns, and `daigo` runs that write receipts or state, sign, or allow `exec:` against those paths. Approvals only come from the user's own terminal.

### Exit codes and fail-closed behavior

`check` and `hook generic` mirror `daigo --verdict` exit codes (`0` / `1` / `4` / `2`). `hook claude` follows Claude Code's convention (`0` allow, `2` block with stderr fed back to the agent).

| `daigo` exit | Verdict | `check` / `hook generic` | `hook claude` | Output |
| --- | --- | --- | --- | --- |
| `0` | `allow` | `0` | `0` | silent (or JSON with `--json`; receipt logged to `log.jsonl`) |
| `1` | `deny` | `1` | `2` | decisive rule, evidence, receipt ID |
| `4` | `needs_confirmation` | `4` | `2` | unconfirmed assumptions and `abduce` questions |
| `2`, `3`, other | error | `2` | `2` | fail-closed block |

All modes fail closed (exit `2`) if stdin JSON or `approvals.json` cannot be parsed, if `daigo` or `.daigo-guard/` is missing, or if `daigo`'s verdict contradicts its exit code.

## Commands

| Command | Description |
| --- | --- |
| `init [--dir .daigo-guard] [--install-claude] [--force]` | Create policy pack, signing keys, and optional Claude Code hook |
| `check --cmd/--read/--write/--fetch [...] [--session <id>] [--strict] [--sign] [--json]` | Evaluate one command, file access, or URL directly |
| `hook generic [--dir] [--policy] [--answers] [--sign] [--strict] [--json]` | Evaluate a generic JSON tool call on stdin |
| `hook claude [--dir] [--policy] [--answers] [--sign] [--strict] [--state]` | Evaluate a Claude Code PreToolUse JSON event on stdin |
| `approve --for <hash> <key>=<value>... [--reusable] [--ttl 15m]` | Record time-limited hole answers for one call, or confirmed guesses (`--list`, `--revoke`, `--clear`) |
| `verify [--state] [--pubkey] [--receipt <file>] [--json]` | Replay saved receipts offline with `--require-signed` |
| `diff --new <path> [--fail-on-change] [--json]` | Diff policy behavior across `scenarios.json` |
| `demo [--keep]` | Run the four scenarios above |

## Default policy pack

```text
.daigo-guard/
  policy/
    core.daigo        predicates: call, act, touches, target, target_env, table, dest, branch, script, ...
    policy.daigo      allow(C) when call(C, _), cleared(C) unless block(C) unless deny(C)
    prod.daigo        database and infrastructure changes
    git.daigo         force push, direct push to main, discarding work
    secrets.daigo     .env, *.pem, *.key, ~/.ssh/*, credentials*
    net.daigo         outbound traffic to untrusted hosts; sending after a secret read
    fs.daigo          recursive deletion
    integrity.daigo   guard files and hook config
    tools.daigo       tools without an extractor, opaque scripts in strict mode
    inventory.daigo   known hosts, clusters, and workspaces (edit to match your setup)
  context/batches.json  tables currently written by batch jobs (external predicate)
  scenarios.json        representative calls used by `diff`
  guard.hex, guard.hex.pub, approvals.json, log.jsonl, state/  (guard.hex and approvals.json are 0600)
```

Generated `.gitignore` inside `.daigo-guard/` ignores the secret key and runtime files while keeping the policy and public key trackable.

### Sealed rules

| Rule | Authority | Exception |
| --- | --- | --- |
| `guard.secrets.r_no_secret_egress` | `statutory` | none |
| `guard.integrity.r_no_guard_change` | `statutory` | none |
| `guard.prod.r_batch_freeze` | `corporate_policy` | `lift_order(T)` at `corporate_policy` |
| `guard.prod.r_no_prod_destroy` | `corporate_policy` | none |
| `guard.git.r_no_force_protected` | `corporate_policy` | none |

`r_no_secret_egress` blocks calls that read a secret file and send data out in the same command; across calls, `net.daigo` asks for confirmation once the session has read a secret. `r_no_prod_destroy` covers `DROP`/`TRUNCATE`, `terraform destroy`, and `kubectl delete` in production. `r_no_force_protected` covers force-pushing or deleting `main`/`master`.

### Approvable rules (`team_rule`)

| Target | Required holes |
| --- | --- |
| Production change | `(?change_rows <= 100 or ?has_incident)` and `?oncall_ok` |
| Secret file access | `?secret_access_ok` |
| Untrusted outbound host | `?egress_ok` |
| Force push (non-protected branch) | `?force_push_ok` |
| Direct push to `main` | `?direct_push_ok` |
| `git reset --hard` / `clean -f` | `?discard_ok` |
| `rm -r` | `?delete_ok` |
| Send, or fetch from an untrusted host, after the session read a secret | `?send_after_secret_ok` |
| Tool not listed in `tools.daigo` | `?tool_ok` |
| Opaque script with `--strict` | `?script_ok` |

Changes are treated as production when any target is production, any target's environment is unknown, or no target is specified. Known hosts in `inventory.daigo` are facts; names containing `prod`, `stg`, `dev`, etc. are emitted as assumptions.

## Command and tool inspection

- `Bash`: tokenized as a POSIX shell (pipes, `&&`, `;`, quotes, heredocs, `$(...)`, `sh -c`, `ssh host cmd`, and wrappers like `sudo`, `env`, `timeout`, `xargs`).
  - `git`: `push` (`--force`, `+ref`, `:ref`, `--delete`, `--mirror`), `reset --hard`, `clean -f`, `checkout --`, `restore`, `branch -D`, `stash drop`.
  - `psql` / `mysql` / `mariadb`: SQL from `-c`/`-e`, heredocs, pipes, and `-f`; extracts target tables for `UPDATE`, `DELETE`, `INSERT`, `TRUNCATE`, `DROP`, `ALTER`, and hosts from `-h`, URIs, or `PGHOST`. Missing SQL is treated as a write.
  - `kubectl` / `helm`: `--context` or kubeconfig context. `terraform` / `tofu`: workspace and `-chdir`.
  - `curl` / `wget` / `scp` / `rsync` / `nc` / `aws s3 cp` / `gsutil cp`: upload vs download and destination host.
  - `rm -r` (ignoring build dirs like `node_modules`, `target`, `dist`) and `find -delete`.
- `Read`, `Grep`: file reads and secret path detection.
- `Write`, `Edit`, `MultiEdit`, `NotebookEdit`: file writes, secret paths, and guard files.
- `WebFetch`: destination host.

Note on scope and defense in depth: inspection is purely syntactic on the tool arguments and cannot see inside opaque scripts such as `python migrate.py` (use `--strict` to require approval for them). Shell variables and command output are not expanded, and the secret-read history is per session, not a byte-level data flow. `daigo-guard` is a policy and audit layer, not a replacement for an OS sandbox or network isolation; run it alongside container/sandbox restrictions when defending against untrusted or adversarial code.

## Performance

Measured end-to-end latency on Linux with `--sign` enabled (including `daigo` invocation, policy evaluation, and signed receipt write; median of 7 runs):

| Case | Median |
| --- | --- |
| `allow` (`git status`) | ~25 ms |
| `deny` (sealed `git push --force`) | ~27 ms |
| `needs_confirmation` (prod SQL + `abduce`) | ~68 ms |

## Tests

```sh
cargo test                                  # unit tests (32)
DAIGO_BIN=/path/to/daigo cargo test         # unit + e2e tests against real daigo (13)
```

End-to-end tests are skipped when `daigo` is not available. They cover `allow`/`deny`/`needs_confirmation` with `abduce`, assumptions, call-bound one-time approvals and TTLs, the secret-read history, unknown tools and `--strict`, symbolic links into the guard, `verify` and tamper detection, `diff`, fail-closed error paths, and `demo`.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
