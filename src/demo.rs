//! `daigo-guard demo`: four scenarios against the real daigo in a scratch directory.

use crate::cmds::{self, ApproveOpts, VerifyOpts};
use crate::guard::{self, Approvals, Guard, DIR_NAME};
use crate::hook::{self, Decision};
use anyhow::{Context, Result};
use serde_json::json;
use std::io::IsTerminal;
use std::path::Path;
use std::time::Duration;

fn event(root: &Path, cmd: &str) -> String {
    json!({
        "session_id": "demo",
        "cwd": root,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": cmd },
    })
    .to_string()
}

fn show(d: &Decision) {
    if d.verdict == "allow" {
        println!("daigo-guard: ALLOW  receipt {} (signed)", d.receipt_id.as_deref().unwrap_or("-"));
    } else {
        print!("{}", d.message);
    }
}

/// Changes one digit of the approved row count, or failing that one digit of the timestamp.
pub fn tamper(text: &str) -> String {
    let mut s: Vec<char> = text.chars().collect();
    let start = text.find("change_rows").or_else(|| text.find("created_at")).map(|b| text[..b].chars().count()).unwrap_or(0);
    if let Some(i) = (start..s.len()).find(|&i| s[i].is_ascii_digit()) {
        s[i] = if s[i] == '7' { '8' } else { '7' };
    }
    s.into_iter().collect()
}

pub fn run(keep: bool) -> Result<i32> {
    let root = std::env::temp_dir().join(format!("daigo-guard-demo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)?;
    let g = Guard { dir: root.join(DIR_NAME) };
    let bin = guard::locate_daigo()?;
    cmds::write_pack(&g.dir, false)?;
    guard::write_atomic(&g.dir.join("context/batches.json"), "{\"batch_running\": [[\"orders\"]]}\n")?;
    let opts = hook::Opts { dir: Some(g.dir.clone()), sign: true, ..Default::default() };
    let pace = if std::io::stdout().is_terminal() { Duration::from_millis(3000) } else { Duration::ZERO };
    let mut ok = true;
    let step = |title: &str| {
        std::thread::sleep(pace);
        println!("\n== {title}");
    };
    let call = |cmd: &str| {
        println!("$ {cmd}");
        let d = hook::claude(&opts, &event(&root, cmd));
        show(&d);
        d
    };

    println!("daigo-guard demo   daigo: {}   scratch: {}", bin.display(), root.display());
    println!("context/batches.json: a batch job is writing the table `orders`.");

    step("1/4  Sealed rule. An incident approval is on file, yet the frozen table stays frozen.");
    let at = guard::now();
    let mut a = Approvals::default();
    for (k, v) in [("has_incident", json!(true)), ("oncall_ok", json!(true)), ("change_rows", json!(1))] {
        a.set(k, v, 900, at, None, false);
    }
    a.save(&g)?;
    println!("(standing approvals for every call: has_incident=true oncall_ok=true change_rows=1)");
    let d = call("psql -h prod-db.internal -c \"DELETE FROM orders WHERE status = 'stale'\"");
    ok &= d.verdict == "deny" && d.message.contains("sealed");
    Approvals::default().save(&g)?;

    step("2/4  A production change with nothing approved: the fewest questions, cheapest first.");
    let update = "psql -h prod-db.internal -c \"UPDATE customers SET tier = 'gold' WHERE id = 42\"";
    let d = call(update);
    ok &= d.verdict == "needs_confirmation" && d.message.contains("Questions");

    step("3/4  The user answers in their terminal; the agent retries.");
    let hash = d.call_hash.clone().context("the decision has no call hash")?;
    println!("$ daigo-guard approve --for {hash} change_rows=1 oncall_ok=true --ttl 15m");
    cmds::approve(&g, &ApproveOpts { pairs: vec!["change_rows=1".into(), "oncall_ok=true".into()], call: Some(hash), reusable: false, ttl: "15m".into(), list: false, revoke: vec![], clear: false })?;
    let d = call(update);
    ok &= d.verdict == "allow";
    let receipt = d.receipt_path.clone().context("the allow decision has no receipt")?;

    step("4/4  Offline replay of the signed receipt, then of a copy with one character changed.");
    let vo = |r: &Path| VerifyOpts { state: None, pubkey: None, receipts: vec![r.to_path_buf()], json: false };
    println!("$ daigo-guard verify");
    let good = cmds::verify_receipts(&g, &vo(&receipt))?;
    for c in &good {
        println!("{}  {}  signature {}", if c.ok { "OK  " } else { "FAIL" }, c.receipt, c.signature);
    }
    let text = std::fs::read_to_string(&receipt)?;
    let forged = root.join("tampered.json");
    std::fs::write(&forged, tamper(&text))?;
    let changed = text.chars().zip(std::fs::read_to_string(&forged)?.chars()).filter(|(a, b)| a != b).count();
    println!("$ daigo-guard verify --receipt tampered.json   ({changed} character changed)");
    let bad = cmds::verify_receipts(&g, &vo(&forged))?;
    for c in &bad {
        let sig = if c.signature == "invalid" { "SIGNATURE INVALID".to_string() } else { format!("signature {}", c.signature) };
        println!("{}  {}  {sig}", if c.ok { "OK  " } else { "FAIL" }, c.receipt);
    }
    ok &= good.iter().all(|c| c.ok) && bad.iter().all(|c| !c.ok && c.signature == "invalid");

    println!();
    if keep {
        println!("Kept {}", root.display());
    } else {
        let _ = std::fs::remove_dir_all(&root);
    }
    println!("{}", if ok { "Demo finished: all four scenarios behaved as expected." } else { "Demo finished with unexpected results." });
    Ok(if ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    #[test]
    fn tamper_changes_one_digit() {
        let t = "{\"answers\": {\"change_rows\": {\"int\": 1}}, \"created_at\": \"2026\"}";
        let f = super::tamper(t);
        assert_eq!(t.chars().zip(f.chars()).filter(|(a, b)| a != b).count(), 1);
        assert!(f.contains("\"int\": 7"));
    }
}
