mod cmds;
mod demo;
mod extract;
mod guard;
mod hook;
mod shell;

use clap::{Parser, Subcommand, ValueEnum};
use guard::Guard;
use std::io::Read;
use std::path::PathBuf;

/// Guards AI agent tool calls with daigo: sealed rules, minimal questions, signed receipts.
#[derive(Parser)]
#[command(name = "daigo-guard", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Agent {
    Claude,
    Generic,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write the preset policy pack and a signing key, and print integration settings
    Init {
        #[arg(long, default_value = guard::DIR_NAME)]
        dir: PathBuf,
        /// Merge the hook into .claude/settings.json next to the guard directory
        #[arg(long)]
        install_claude: bool,
        /// Overwrite preset files that already exist (the key is kept)
        #[arg(long)]
        force: bool,
    },
    /// Evaluate a single shell command, file access, or URL directly from any agent or script
    Check {
        /// Shell command to evaluate
        #[arg(long, conflicts_with_all = ["read", "write", "fetch"])]
        cmd: Option<String>,
        /// File path being read
        #[arg(long, conflicts_with_all = ["cmd", "write", "fetch"])]
        read: Option<PathBuf>,
        /// File path being written
        #[arg(long, conflicts_with_all = ["cmd", "read", "fetch"])]
        write: Option<PathBuf>,
        /// URL being fetched
        #[arg(long, conflicts_with_all = ["cmd", "read", "write"])]
        fetch: Option<String>,
        /// Working directory for path resolution (default: current directory)
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Source label recorded in receipts (default: cli)
        #[arg(long, default_value = "cli")]
        source: String,
        /// Session id: a session that has read a secret file needs confirmation to send data out
        #[arg(long, default_value = "")]
        session: String,
        /// Treat opaque scripts (python foo.py, bash x.sh, ./run.sh) as needing confirmation
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Policy file or folder instead of <dir>/policy
        #[arg(long)]
        policy: Option<PathBuf>,
        /// JSON object of hole answers
        #[arg(long)]
        answers: Option<PathBuf>,
        /// Sign receipts with <dir>/guard.hex
        #[arg(long)]
        sign: bool,
        #[arg(long)]
        state: Option<PathBuf>,
        /// Print decision as JSON to stdout
        #[arg(long)]
        json: bool,
    },
    /// Decide one tool call (reads the hook JSON on stdin)
    Hook {
        agent: Agent,
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Policy file or folder instead of <dir>/policy
        #[arg(long)]
        policy: Option<PathBuf>,
        /// JSON object of hole answers
        #[arg(long)]
        answers: Option<PathBuf>,
        /// Sign receipts with <dir>/guard.hex
        #[arg(long)]
        sign: bool,
        #[arg(long)]
        state: Option<PathBuf>,
        /// Print decision as JSON to stdout (generic agent only)
        #[arg(long)]
        json: bool,
        /// Treat opaque scripts (python foo.py, bash x.sh, ./run.sh) as needing confirmation
        #[arg(long)]
        strict: bool,
    },
    /// Approve hole answers (oncall_ok=true) for one call, or confirm guesses (env:db7=dev)
    Approve {
        pairs: Vec<String>,
        /// Call hash shown by NEEDS CONFIRMATION: the answers apply to that call only and are
        /// consumed when it is allowed
        #[arg(long = "for", value_name = "HASH")]
        call: Option<String>,
        /// Keep the answers until they expire (with --for: for that call; without: for every call)
        #[arg(long)]
        reusable: bool,
        #[arg(long, default_value = "15m")]
        ttl: String,
        #[arg(long)]
        list: bool,
        #[arg(long)]
        revoke: Vec<String>,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Replay every receipt offline and check its signature
    Verify {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Verify these receipt files only
        #[arg(long)]
        receipt: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show how the representative scenarios change under a new policy
    Diff {
        /// New policy file (replaces the module of the same name) or folder (replaces the policy)
        #[arg(long)]
        new: PathBuf,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        fail_on_change: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run four scenarios against the real daigo in a scratch directory
    Demo {
        #[arg(long)]
        keep: bool,
    },
}

fn emit_generic(d: &hook::Decision, as_json: bool) -> i32 {
    let code = d.exit_generic();
    if as_json {
        let out = serde_json::json!({
            "verdict": d.verdict,
            "exit_code": code,
            "receipt_id": d.receipt_id,
            "receipt_path": d.receipt_path,
            "call_hash": d.call_hash,
            "message": d.message,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else if !d.message.is_empty() {
        eprint!("{}", d.message);
    }
    code
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Check { cmd, read, write, fetch, cwd, source, session, strict, dir, policy, answers, sign, state, json } => {
            let cwd = cwd.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let call = if let Some(c) = cmd {
                Some(hook::Call { tool: "Bash".into(), tool_input: serde_json::json!({ "command": c }), cwd, source, session: session.clone() })
            } else if let Some(p) = read {
                Some(hook::Call { tool: "Read".into(), tool_input: serde_json::json!({ "file_path": p }), cwd, source, session: session.clone() })
            } else if let Some(p) = write {
                Some(hook::Call { tool: "Write".into(), tool_input: serde_json::json!({ "file_path": p }), cwd, source, session: session.clone() })
            } else if let Some(u) = fetch {
                Some(hook::Call { tool: "WebFetch".into(), tool_input: serde_json::json!({ "url": u }), cwd, source, session: session.clone() })
            } else {
                None
            };
            match call {
                Some(call) => {
                    let opts = hook::Opts { dir, policy, answers, sign, state, strict };
                    let d = hook::check(&opts, &call);
                    emit_generic(&d, json)
                }
                None => {
                    let d = hook::Decision {
                        verdict: "error".into(),
                        message: "daigo-guard: pass one of --cmd, --read, --write, or --fetch\n".into(),
                        receipt_id: None,
                        receipt_path: None,
                        call_hash: None,
                    };
                    emit_generic(&d, json)
                }
            }
        }
        Cmd::Hook { agent: Agent::Claude, dir, policy, answers, sign, state, strict, .. } => {
            let mut input = String::new();
            let opts = hook::Opts { dir, policy, answers, sign, state, strict };
            let d = match std::io::stdin().read_to_string(&mut input) {
                Ok(_) => hook::claude(&opts, &input),
                Err(e) => hook::claude(&opts, &format!("unreadable stdin: {e}")),
            };
            eprint!("{}", d.message);
            d.exit_claude()
        }
        Cmd::Hook { agent: Agent::Generic, dir, policy, answers, sign, state, json, strict } => {
            let mut input = String::new();
            let opts = hook::Opts { dir, policy, answers, sign, state, strict };
            let d = match std::io::stdin().read_to_string(&mut input) {
                Ok(_) => hook::generic(&opts, &input),
                Err(e) => hook::generic(&opts, &format!("unreadable stdin: {e}")),
            };
            emit_generic(&d, json)
        }
        cmd => run(cmd).unwrap_or_else(|e| {
            eprintln!("daigo-guard: error: {e:#}");
            2
        }),
    };
    std::process::exit(code);
}

fn run(cmd: Cmd) -> anyhow::Result<i32> {
    match cmd {
        Cmd::Init { dir, install_claude, force } => cmds::init(&dir, install_claude, force),
        Cmd::Approve { pairs, call, reusable, ttl, list, revoke, clear, dir } => cmds::approve(&Guard::find(dir.as_deref(), None)?, &cmds::ApproveOpts { pairs, call, reusable, ttl, list, revoke, clear }),
        Cmd::Verify { dir, state, pubkey, receipt, json } => cmds::verify(&Guard::find(dir.as_deref(), None)?, &cmds::VerifyOpts { state, pubkey, receipts: receipt, json }),
        Cmd::Diff { new, dir, fail_on_change, json } => cmds::diff(&Guard::find(dir.as_deref(), None)?, &new, fail_on_change, json),
        Cmd::Demo { keep } => demo::run(keep),
        Cmd::Hook { .. } | Cmd::Check { .. } => unreachable!(),
    }
}
