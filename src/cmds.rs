//! init, approve, verify and diff.

use crate::extract::{self, Ctx};
use crate::guard::{self, Approvals, Daigo, Guard, DIR_NAME};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const PACK: &[(&str, &str)] = &[
    ("policy/core.daigo", include_str!("../packs/default/policy/core.daigo")),
    ("policy/inventory.daigo", include_str!("../packs/default/policy/inventory.daigo")),
    ("policy/git.daigo", include_str!("../packs/default/policy/git.daigo")),
    ("policy/secrets.daigo", include_str!("../packs/default/policy/secrets.daigo")),
    ("policy/prod.daigo", include_str!("../packs/default/policy/prod.daigo")),
    ("policy/net.daigo", include_str!("../packs/default/policy/net.daigo")),
    ("policy/fs.daigo", include_str!("../packs/default/policy/fs.daigo")),
    ("policy/integrity.daigo", include_str!("../packs/default/policy/integrity.daigo")),
    ("policy/tools.daigo", include_str!("../packs/default/policy/tools.daigo")),
    ("policy/policy.daigo", include_str!("../packs/default/policy/policy.daigo")),
    ("context/batches.json", include_str!("../packs/default/context/batches.json")),
    ("scenarios.json", include_str!("../packs/default/scenarios.json")),
];

const GITIGNORE: &str = "*.hex\nstate/\napprovals.json\nlog.jsonl\n";
pub const MATCHER: &str = "Bash|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|WebFetch";

pub fn hook_command(dir: &Path, default: bool) -> String {
    if default {
        "daigo-guard hook claude --sign".into()
    } else {
        format!("daigo-guard hook claude --sign --dir \"{}\"", dir.display())
    }
}

pub fn snippet(command: &str) -> Value {
    json!({ "hooks": { "PreToolUse": [ { "matcher": MATCHER, "hooks": [ { "type": "command", "command": command } ] } ] } })
}

/// Writes the preset pack (keeping files that exist unless `force`) and a signing key.
pub fn write_pack(dir: &Path, force: bool) -> Result<Vec<String>> {
    let mut written = vec![];
    for (rel, text) in PACK.iter().copied().chain([(".gitignore", GITIGNORE)]) {
        let p = dir.join(rel);
        if p.exists() && !force {
            continue;
        }
        guard::write_atomic(&p, text)?;
        written.push(rel.to_string());
    }
    let g = Guard { dir: dir.to_path_buf() };
    if !g.key().exists() {
        Daigo::new(dir)?.json(&["keygen", "guard.hex", "--json"], None, &[0])?;
        written.push("guard.hex, guard.hex.pub".into());
    }
    Ok(written)
}

pub fn init(dir: &Path, install_claude: bool, force: bool) -> Result<i32> {
    let dir = guard::absolute(dir);
    std::fs::create_dir_all(&dir)?;
    let written = write_pack(&dir, force)?;
    println!("Guard directory: {}", dir.display());
    if written.is_empty() {
        println!("  nothing to write (use --force to overwrite the preset files)");
    }
    for w in &written {
        println!("  wrote {w}");
    }
    let default = dir.file_name().map_or(false, |n| n == DIR_NAME);
    let command = hook_command(&dir, default);
    if install_claude {
        let project = dir.parent().unwrap_or(&dir).to_path_buf();
        let path = project.join(".claude").join("settings.json");
        match install(&path, &command)? {
            true => println!("Added the PreToolUse hook to {}", path.display()),
            false => println!("{} already runs daigo-guard; left unchanged", path.display()),
        }
    } else {
        println!("\nAdd this to .claude/settings.json (or run init --install-claude):\n");
        println!("{}", serde_json::to_string_pretty(&snippet(&command))?);
    }
    Ok(0)
}

/// Merges the hook into a Claude Code settings file, keeping everything else. Returns false
/// when a daigo-guard hook is already there.
pub fn install(path: &Path, command: &str) -> Result<bool> {
    let mut root: Value = match std::fs::read_to_string(path) {
        Ok(t) if t.trim().is_empty() => json!({}),
        Ok(t) => serde_json::from_str(&t).with_context(|| format!("{} is not valid JSON; not changed", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let Some(obj) = root.as_object_mut() else { bail!("{} is not a JSON object; not changed", path.display()) };
    let hooks = obj.entry("hooks").or_insert_with(|| json!({}));
    let Some(hooks) = hooks.as_object_mut() else { bail!("\"hooks\" in {} is not an object; not changed", path.display()) };
    let pre = hooks.entry("PreToolUse").or_insert_with(|| json!([]));
    let Some(pre) = pre.as_array_mut() else { bail!("\"hooks.PreToolUse\" in {} is not an array; not changed", path.display()) };
    let present = pre.iter().any(|m| {
        m.get("hooks").and_then(|h| h.as_array()).map_or(false, |hs| hs.iter().any(|h| h.get("command").and_then(|c| c.as_str()).map_or(false, |c| c.contains("daigo-guard hook"))))
    });
    if present {
        return Ok(false);
    }
    pre.push(json!({ "matcher": MATCHER, "hooks": [ { "type": "command", "command": command } ] }));
    guard::write_atomic(path, &(serde_json::to_string_pretty(&root)? + "\n"))?;
    Ok(true)
}

pub struct ApproveOpts {
    pub pairs: Vec<String>,
    /// Call hash shown by NEEDS CONFIRMATION; hole answers then apply to that call only.
    pub call: Option<String>,
    /// Keep the answers until the TTL instead of consuming them on the first allowed call.
    pub reusable: bool,
    pub ttl: String,
    pub list: bool,
    pub revoke: Vec<String>,
    pub clear: bool,
}

pub fn approve(g: &Guard, o: &ApproveOpts) -> Result<i32> {
    let at = guard::now();
    let mut store = Approvals::load(g)?;
    if o.clear {
        store.approvals.clear();
        store.save(g)?;
        println!("Cleared all approvals.");
        return Ok(0);
    }
    for k in &o.revoke {
        let before = store.approvals.len();
        store.approvals.retain(|a| &a.key != k);
        println!("{} {k}", if store.approvals.len() < before { "Revoked" } else { "No approval for" });
    }
    if let Some(h) = &o.call {
        if h.len() != crate::hook::HASH_LEN || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("--for takes the {}-character call hash shown by NEEDS CONFIRMATION, got {h:?}", crate::hook::HASH_LEN);
        }
    }
    if !o.pairs.is_empty() {
        let ttl = guard::parse_ttl(&o.ttl)?;
        let holes = guard::declared_holes(&g.policy());
        let mut parsed = vec![];
        for p in &o.pairs {
            let Some((k, v)) = p.split_once('=') else { bail!("expected key=value, got {p:?}") };
            let k = k.trim().trim_start_matches('?');
            if let Some(target) = k.strip_prefix("env:") {
                if target.is_empty() || !matches!(v, "dev" | "staging" | "prod") {
                    bail!("{p:?}: env:<target> takes dev, staging or prod");
                }
                parsed.push((k.to_string(), Value::String(v.into())));
            } else {
                if !holes.iter().any(|h| h == k || h.rsplit('.').next() == Some(k)) {
                    bail!("{k:?} is not a hole in {} (holes: {})", g.policy().display(), holes.join(", "));
                }
                parsed.push((k.to_string(), guard::parse_value(v)));
            }
        }
        let holes_given = parsed.iter().any(|(k, _)| !k.contains(':'));
        if holes_given && o.call.is_none() && !o.reusable {
            bail!("hole answers need --for <call hash> (shown by NEEDS CONFIRMATION), or --reusable for an answer that applies to every call until it expires");
        }
        for (k, v) in parsed {
            // a confirmed guess states a fact about a target, so it is never limited to one call
            let (call, once) = if k.contains(':') { (None, false) } else { (o.call.as_deref(), !o.reusable) };
            let scope = match (call, once) {
                (Some(h), true) => format!(" for call {h} (one use)"),
                (Some(h), false) => format!(" for call {h}"),
                (None, _) => String::new(),
            };
            println!("Approved {k} = {v}{scope} until {}", guard::rfc3339(at + ttl));
            store.set(&k, v, ttl, at, call, once);
        }
    }
    store.approvals.retain(|a| a.expires > at);
    if !o.pairs.is_empty() || !o.revoke.is_empty() {
        store.save(g)?;
    }
    if o.list || (o.pairs.is_empty() && o.revoke.is_empty()) {
        if store.approvals.is_empty() {
            println!("No active approvals.");
        }
        for a in &store.approvals {
            let scope = match (&a.call, a.once) {
                (Some(h), true) => format!("call {h}, one use"),
                (Some(h), false) => format!("call {h}"),
                (None, _) => "any call".into(),
            };
            println!("{} = {}  [{scope}]  (expires {}, in {}s)", a.key, a.value, guard::rfc3339(a.expires), a.expires - at);
        }
    }
    Ok(0)
}

pub struct VerifyOpts {
    pub state: Option<PathBuf>,
    pub pubkey: Option<PathBuf>,
    pub receipts: Vec<PathBuf>,
    pub json: bool,
}

#[derive(Debug, serde::Serialize)]
pub struct Checked {
    pub receipt: String,
    pub ok: bool,
    pub signature: String,
    pub detail: String,
}

pub fn verify_receipts(g: &Guard, o: &VerifyOpts) -> Result<Vec<Checked>> {
    let state = o.state.as_deref().map(guard::absolute).unwrap_or_else(|| g.state());
    let pubkey = o.pubkey.as_deref().map(guard::absolute).unwrap_or_else(|| g.pubkey());
    if !pubkey.is_file() {
        bail!("public key {} not found", pubkey.display());
    }
    let mut files: Vec<PathBuf> = o.receipts.iter().map(|r| guard::absolute(r)).collect();
    if files.is_empty() {
        files = std::fs::read_dir(state.join("receipts")).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.extension().map_or(false, |e| e == "json")).collect()).unwrap_or_default();
        files.sort_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    }
    let d = Daigo::new(&g.dir)?;
    let mut out = vec![];
    for f in files {
        let name = f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let args = vec!["replay".to_string(), f.to_string_lossy().into_owned(), "--state".into(), state.to_string_lossy().into_owned(), "--pubkey".into(), pubkey.to_string_lossy().into_owned(), "--require-signed".into(), "--json".into()];
        let o = d.run(&args, None)?;
        let c = match o.result() {
            Some(r) => {
                let ok = r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                let signature = r.get("signature").and_then(|v| v.as_str()).unwrap_or("?").to_string();
                let mut bad = vec![];
                for (k, what) in [("snapshot_ok", "policy snapshot changed"), ("result_match", "result differs"), ("proof_match", "proof differs")] {
                    if r.get(k).and_then(|v| v.as_bool()) == Some(false) {
                        bad.push(what.to_string());
                    }
                }
                if let Some(reason) = r.get("reason").and_then(|v| v.as_str()) {
                    bad.push(reason.to_string());
                }
                Checked { receipt: name, ok, signature, detail: bad.join("; ") }
            }
            None => Checked { receipt: name, ok: false, signature: "?".into(), detail: o.error() },
        };
        out.push(c);
    }
    Ok(out)
}

pub fn verify(g: &Guard, o: &VerifyOpts) -> Result<i32> {
    let checked = verify_receipts(g, o)?;
    let failed = checked.iter().filter(|c| !c.ok).count();
    if o.json {
        println!("{}", serde_json::to_string_pretty(&json!({ "receipts": checked, "failed": failed }))?);
    } else {
        for c in &checked {
            let status = if c.ok { "OK  " } else { "FAIL" };
            let sig = if c.signature == "invalid" { "SIGNATURE INVALID".to_string() } else { format!("signature {}", c.signature) };
            let detail = if c.detail.is_empty() { String::new() } else { format!("  ({})", c.detail) };
            println!("{status}  {}  {sig}{detail}", c.receipt);
        }
        println!("{} receipts: {} ok, {failed} failed", checked.len(), checked.len() - failed);
    }
    Ok(if failed > 0 { 1 } else { 0 })
}

fn quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            _ => o.push(c),
        }
    }
    o.push('"');
    o
}

/// The scenarios as a module of guard.core facts, one call id per scenario.
pub fn scenario_module(g: &Guard) -> Result<(String, Vec<String>)> {
    let path = g.dir.join("scenarios.json");
    let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    let v: Value = serde_json::from_str(&text).with_context(|| format!("{} is not valid JSON", path.display()))?;
    let project = g.dir.parent().unwrap_or(&g.dir).to_path_buf();
    let mut m = String::from("module guard.scenarios @version(\"1.0.0\")\nimport guard.core as core\n");
    let mut names = vec![];
    for s in v.get("scenarios").and_then(|s| s.as_array()).context("scenarios.json has no \"scenarios\" array")? {
        let name = s.get("name").and_then(|n| n.as_str()).context("a scenario has no name")?;
        let tool = s.get("tool").and_then(|n| n.as_str()).context("a scenario has no tool")?;
        let mut ctx = Ctx::new(name, project.clone());
        ctx.guard_dir = Some(g.dir.clone());
        let x = extract::extract(tool, s.get("input").unwrap_or(&json!({})), &ctx);
        m.push_str(&format!("# {}\n", x.summary.replace('\n', " ")));
        for a in x.facts.iter().chain(x.assumptions.iter().map(|g| &g.atom)) {
            let pred = a.pred.rsplit('.').next().unwrap_or(&a.pred);
            let args: Vec<String> = a.args.iter().map(|v| quote(v.as_str().unwrap_or(&v.to_string()))).collect();
            m.push_str(&format!("fact core.{pred}({})\n", args.join(", ")));
        }
        names.push(name.to_string());
    }
    Ok((m, names))
}

fn verdict_word(t: &str) -> &str {
    match t {
        "true" => "allow",
        "false" => "deny",
        "unknown" => "needs_confirmation",
        "absent" | "" => "-",
        x => x,
    }
}

pub fn diff(g: &Guard, new: &Path, fail_on_change: bool, json_out: bool) -> Result<i32> {
    let new = guard::absolute(new);
    if !new.exists() {
        bail!("{} does not exist", new.display());
    }
    let (module, names) = scenario_module(g)?;
    let tmp = std::env::temp_dir().join(format!("daigo-guard-scenarios-{}.daigo", std::process::id()));
    std::fs::write(&tmp, module)?;
    let tmp_s = tmp.to_string_lossy().into_owned();
    let new_s = new.to_string_lossy().into_owned();
    let mut args = vec!["diff".to_string()];
    if new.is_dir() {
        args.extend([tmp_s, "--old".into(), "policy".into(), "--new".into(), new_s]);
    } else {
        args.extend(["policy".into(), tmp_s, "--new".into(), new_s]);
    }
    args.extend(["--goal".into(), "allow(C)".into(), "--json".into()]);
    let o = Daigo::new(&g.dir)?.json(&args, None, &[0, 1]);
    let _ = std::fs::remove_file(&tmp);
    let o = o?;
    let r = o.result().cloned().unwrap_or_default();
    let changes: Vec<Value> = r.get("changes").and_then(|c| c.as_array()).cloned().unwrap_or_default();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        println!("Scenarios: {} ({} of them change)", names.len(), changes.len());
        for c in &changes {
            let inst = c.get("instance").and_then(|v| v.as_str()).unwrap_or("");
            let name = inst.split_once("(\"").map(|(_, r)| r.trim_end_matches("\")")).unwrap_or(inst);
            let old = verdict_word(c.get("old").and_then(|v| v.as_str()).unwrap_or(""));
            let newv = verdict_word(c.get("new").and_then(|v| v.as_str()).unwrap_or(""));
            println!("  {name:<24} {old} -> {newv}");
        }
        for (k, sign) in [("added", "+"), ("removed", "-")] {
            for s in r.pointer(&format!("/statements/{k}")).and_then(|v| v.as_array()).into_iter().flatten().filter_map(|s| s.as_str()) {
                let first: String = s.lines().next().unwrap_or("").chars().take(110).collect();
                println!("  {sign} {first}");
            }
        }
        if let Some(h) = r.get("unanswered_holes").and_then(|v| v.as_array()).filter(|h| !h.is_empty()) {
            let hs: Vec<&str> = h.iter().filter_map(|x| x.as_str()).collect();
            println!("  (unanswered holes count as needs_confirmation: {})", hs.join(", "));
        }
    }
    Ok(if fail_on_change && !changes.is_empty() { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_merges_and_is_idempotent() {
        let d = std::env::temp_dir().join(format!("dg-install-{}", std::process::id()));
        let p = d.join(".claude/settings.json");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, r#"{"model":"x","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"other"}]}],"Stop":[]},"z":1}"#).unwrap();
        assert!(install(&p, "daigo-guard hook claude --sign").unwrap());
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v["model"], "x");
        assert_eq!(v["z"], 1);
        assert_eq!(v["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        assert!(v["hooks"]["Stop"].is_array());
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys, vec!["model", "hooks", "z"]);
        assert!(!install(&p, "daigo-guard hook claude --sign").unwrap());
        std::fs::write(&p, "{ not json").unwrap();
        assert!(install(&p, "x").is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{ not json");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
    }
}
