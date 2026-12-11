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
}

#[derive(Subcommand)]
enum Cmd {
    /// Write the preset policy pack and a signing key, and print the hook settings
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
    },
    /// Approve hole answers (oncall_ok=true) or confirm guesses (env:db7=dev) for a while
    Approve {
        pairs: Vec<String>,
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

fn main() {
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Hook { agent: Agent::Claude, dir, policy, answers, sign, state } => {
            let mut input = String::new();
            let opts = hook::Opts { dir, policy, answers, sign, state };
            let d = match std::io::stdin().read_to_string(&mut input) {
                Ok(_) => hook::claude(&opts, &input),
                Err(e) => hook::claude(&opts, &format!("unreadable stdin: {e}")),
            };
            eprint!("{}", d.message);
            d.exit()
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
        Cmd::Approve { pairs, ttl, list, revoke, clear, dir } => cmds::approve(&Guard::find(dir.as_deref(), None)?, &cmds::ApproveOpts { pairs, ttl, list, revoke, clear }),
        Cmd::Verify { dir, state, pubkey, receipt, json } => cmds::verify(&Guard::find(dir.as_deref(), None)?, &cmds::VerifyOpts { state, pubkey, receipts: receipt, json }),
        Cmd::Diff { new, dir, fail_on_change, json } => cmds::diff(&Guard::find(dir.as_deref(), None)?, &new, fail_on_change, json),
        Cmd::Demo { keep } => demo::run(keep),
        Cmd::Hook { .. } => unreachable!(),
    }
}
