//! `daigo-guard hook claude`, `daigo-guard hook generic`, and `daigo-guard check`.
//!
//! `hook claude` follows Claude Code's PreToolUse convention: allow -> exit 0 with no output;
//! deny, needs_confirmation, or any error -> exit 2 with the reason on stderr.
//! `check` and `hook generic` return 0 (allow), 1 (deny), 4 (needs_confirmation), or 2 (error).

use crate::extract::{self, Ctx, Extraction};
use crate::guard::{self, Approvals, Daigo, Guard, GOAL};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

pub const CALL: &str = "tool_call";
/// Hex characters of the call hash shown to the user and given to `approve --for`.
pub const HASH_LEN: usize = 12;

#[derive(Default, Clone)]
pub struct Opts {
    pub dir: Option<PathBuf>,
    pub policy: Option<PathBuf>,
    pub answers: Option<PathBuf>,
    pub sign: bool,
    pub state: Option<PathBuf>,
    pub strict: bool,
}

#[derive(Debug, Clone)]
pub struct Call {
    pub tool: String,
    pub tool_input: Value,
    pub cwd: PathBuf,
    pub source: String,
    pub session: String,
}

#[derive(Debug, Serialize)]
pub struct Decision {
    /// allow, deny, needs_confirmation or error
    pub verdict: String,
    /// Human-readable details (empty on allow).
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_path: Option<PathBuf>,
    /// What `approve --for` takes to answer for this call only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_hash: Option<String>,
}

impl Decision {
    /// Claude Code PreToolUse exit code: 0 allow, 2 block.
    pub fn exit_claude(&self) -> i32 {
        if self.verdict == "allow" {
            0
        } else {
            2
        }
    }

    /// Generic CLI exit code matching `daigo --verdict`: 0 allow, 1 deny, 4 needs_confirmation, 2 error.
    pub fn exit_generic(&self) -> i32 {
        match self.verdict.as_str() {
            "allow" => 0,
            "deny" => 1,
            "needs_confirmation" => 4,
            _ => 2,
        }
    }
}

fn fail_closed(e: anyhow::Error) -> Decision {
    Decision {
        verdict: "error".into(),
        message: format!("daigo-guard: BLOCKED (fail-closed): {e:#}\n"),
        receipt_id: None,
        receipt_path: None,
        call_hash: None,
    }
}

/// Keys sorted at every level, so the hash does not depend on the order the agent wrote them in.
fn canonical(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            Value::Object(keys.into_iter().map(|k| (k.clone(), canonical(&m[k]))).collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

/// Fingerprint of what a call does: tool, input (without cosmetic fields) and working directory.
pub fn call_hash(call: &Call) -> String {
    use sha2::{Digest, Sha256};
    let mut input = canonical(&call.tool_input);
    if let Some(m) = input.as_object_mut() {
        for k in ["description", "timeout"] {
            m.remove(k);
        }
    }
    let mut h = Sha256::new();
    h.update(call.tool.as_bytes());
    h.update([0]);
    h.update(input.to_string().as_bytes());
    h.update([0]);
    h.update(call.cwd.to_string_lossy().as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()[..HASH_LEN].to_string()
}

pub fn claude(opts: &Opts, stdin: &str) -> Decision {
    parse_claude(stdin).and_then(|call| decide_call(opts, &call)).unwrap_or_else(fail_closed)
}

pub fn generic(opts: &Opts, stdin: &str) -> Decision {
    parse_generic(stdin).and_then(|call| decide_call(opts, &call)).unwrap_or_else(fail_closed)
}

pub fn check(opts: &Opts, call: &Call) -> Decision {
    decide_call(opts, call).unwrap_or_else(fail_closed)
}

fn normalize_tool_name(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "bash" | "shell" | "sh" | "cmd" | "exec" | "run_command" => "Bash".into(),
        "read" | "read_file" => "Read".into(),
        "write" | "write_file" => "Write".into(),
        "edit" | "edit_file" => "Edit".into(),
        "multiedit" | "multi_edit" => "MultiEdit".into(),
        "notebookedit" | "notebook_edit" => "NotebookEdit".into(),
        "grep" | "search" => "Grep".into(),
        "glob" => "Glob".into(),
        "ls" | "list_dir" | "list_directory" => "LS".into(),
        "webfetch" | "web_fetch" | "fetch" | "http" => "WebFetch".into(),
        _ => name.to_string(),
    }
}

fn parse_claude(stdin: &str) -> Result<Call> {
    let ev: Value = serde_json::from_str(stdin).context("hook input is not JSON")?;
    let tool = ev.get("tool_name").and_then(|v| v.as_str()).context("hook input has no tool_name")?.to_string();
    let tool_input = ev.get("tool_input").cloned().unwrap_or_else(|| json!({}));
    let cwd = ev.get("cwd").and_then(|v| v.as_str()).map(PathBuf::from).unwrap_or(std::env::current_dir()?);
    let session = ev.get("session_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let source = if session.is_empty() { "claude-hook".into() } else { format!("claude:{session}") };
    Ok(Call { tool, tool_input, cwd, source, session })
}

fn parse_generic(stdin: &str) -> Result<Call> {
    let ev: Value = serde_json::from_str(stdin).context("hook input is not JSON")?;
    let cwd = ev.get("cwd").and_then(|v| v.as_str()).map(PathBuf::from).unwrap_or(std::env::current_dir()?);
    let session = ev.get("session_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let source = ev
        .get("source")
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| if session.is_empty() { "generic-hook".into() } else { format!("hook:{session}") });

    if let Some(raw_tool) = ev.get("tool_name").or_else(|| ev.get("tool")).and_then(|v| v.as_str()) {
        let tool = normalize_tool_name(raw_tool);
        let tool_input = ev
            .get("tool_input")
            .or_else(|| ev.get("input"))
            .cloned()
            .unwrap_or_else(|| {
                let mut obj = serde_json::Map::new();
                if let Some(c) = ev.get("command").or_else(|| ev.get("cmd")) {
                    obj.insert("command".into(), c.clone());
                }
                if let Some(p) = ev.get("file_path").or_else(|| ev.get("path")) {
                    obj.insert("file_path".into(), p.clone());
                }
                if let Some(u) = ev.get("url") {
                    obj.insert("url".into(), u.clone());
                }
                Value::Object(obj)
            });
        return Ok(Call { tool, tool_input, cwd, source, session });
    }
    if let Some(cmd) = ev.get("command").or_else(|| ev.get("cmd")).and_then(|v| v.as_str()) {
        return Ok(Call { tool: "Bash".into(), tool_input: json!({ "command": cmd }), cwd, source, session });
    }
    if let Some(u) = ev.get("url").and_then(|v| v.as_str()) {
        return Ok(Call { tool: "WebFetch".into(), tool_input: json!({ "url": u }), cwd, source, session });
    }
    bail!("hook input needs \"tool\" / \"tool_name\", \"command\", or \"url\"")
}

struct Run<'a> {
    d: Daigo,
    policy: String,
    input: String,
    source: String,
    x: &'a Extraction,
}

fn decide_call(opts: &Opts, call: &Call) -> Result<Decision> {
    let g = Guard::find(opts.dir.as_deref(), Some(&call.cwd))?;

    let at = guard::now();
    let hash = call_hash(call);
    let mut store = Approvals::load(&g)?;
    let (mut answers, confirmed) = store.split(at, &hash);
    if let Some(f) = &opts.answers {
        let text = std::fs::read_to_string(f).with_context(|| format!("cannot read {}", f.display()))?;
        let extra: BTreeMap<String, Value> = serde_json::from_str(&text).with_context(|| format!("{} is not a JSON object", f.display()))?;
        for (k, v) in extra {
            answers.entry(k).or_insert(v);
        }
    }

    let mut ctx = Ctx::new(CALL, call.cwd.clone());
    ctx.home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
    for k in ["PGHOST", "MYSQL_HOST", "KUBECONFIG", "TF_WORKSPACE"] {
        if let Ok(v) = std::env::var(k) {
            ctx.env.insert(k.into(), v);
        }
    }
    ctx.confirmed = confirmed;
    ctx.guard_dir = Some(g.dir.clone());
    ctx.tainted = guard::tainted(&g, &call.session);
    ctx.strict = opts.strict;
    let x = extract::extract(&call.tool, &call.tool_input, &ctx);

    let input = json!({
        "facts": x.facts,
        "assumptions": x.assumptions.iter().map(|a| &a.atom).collect::<Vec<_>>(),
        "answers": answers,
        "source": call.source,
    });
    let policy = match &opts.policy {
        Some(p) => guard::absolute(p),
        None => g.policy(),
    };
    let state = opts.state.as_deref().map(guard::absolute).unwrap_or_else(|| g.state());
    let r = Run {
        d: Daigo::new(&g.dir)?,
        policy: policy.to_string_lossy().into_owned(),
        input: input.to_string(),
        source: call.source.clone(),
        x: &x,
    };

    let mut args: Vec<String> = vec!["infer".into(), GOAL.into(), r.policy.clone(), "--input-json".into(), "-".into(), "--verdict".into(), "--json".into(), "--receipt".into(), "--state".into(), state.to_string_lossy().into_owned()];
    if opts.sign {
        if !g.key().is_file() {
            bail!("signing key {} not found (run daigo-guard init)", g.key().display());
        }
        args.extend(["--sign".into(), g.key().to_string_lossy().into_owned()]);
    }
    let out = r.d.json(&args, Some(&r.input), &[0, 1, 4])?;
    let res = out.result().cloned().unwrap_or_default();
    let verdict = res.get("verdict").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let expected = match verdict.as_str() {
        "allow" => 0,
        "deny" => 1,
        "needs_confirmation" => 4,
        _ => bail!("daigo returned no verdict"),
    };
    if expected != out.code {
        bail!("daigo verdict {verdict} does not match its exit code {}", out.code);
    }
    let receipt_id = out.json.as_ref().and_then(|j| j.pointer("/receipt/receipt_id")).and_then(|v| v.as_str()).map(String::from);
    let receipt_path = out.json.as_ref().and_then(|j| j.get("receipt_path")).and_then(|v| v.as_str()).map(|p| g.dir.join(p));

    if verdict == "allow" {
        if store.consume(&hash) > 0 {
            store.save(&g)?;
        }
        let secrets: Vec<String> = x.facts.iter().filter(|f| f.pred.ends_with(".touches") && f.args.get(1).and_then(|v| v.as_str()) == Some("secret")).filter_map(|f| f.args.get(2).and_then(|v| v.as_str()).map(String::from)).collect();
        if !secrets.is_empty() {
            guard::taint(&g, &call.session, &secrets, at)?;
        }
    }

    let mut msg = String::new();
    let mut rule = None;
    match verdict.as_str() {
        "allow" => {}
        "deny" => {
            let _ = writeln!(msg, "daigo-guard: DENY  {}", x.summary);
            rule = explain_deny(&r, &res, &mut msg);
        }
        _ => {
            let _ = writeln!(msg, "daigo-guard: NEEDS CONFIRMATION  {}", x.summary);
            let _ = writeln!(msg, "  call:    {hash}");
            explain_confirmation(&r, &res, &hash, &mut msg)?;
        }
    }
    if verdict != "allow" {
        if let Some(id) = &receipt_id {
            let _ = writeln!(msg, "  receipt: {id}{}", if opts.sign { " (signed)" } else { "" });
        }
    }
    log(&g, json!({
        "time": guard::rfc3339(at),
        "session": call.session,
        "tool": call.tool,
        "call_hash": hash,
        "summary": x.summary,
        "verdict": verdict,
        "rule": rule,
        "receipt_id": receipt_id,
    }));
    Ok(Decision { verdict, message: msg, receipt_id, receipt_path, call_hash: Some(hash) })
}

fn log(g: &Guard, entry: Value) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(g.log()) {
        let _ = writeln!(f, "{entry}");
    }
}

/// The module of the goal, e.g. `guard.policy` from `guard.policy.allow("tool_call")`.
fn entry_module(res: &Value) -> Option<String> {
    let goal = res.get("goal")?.as_str()?;
    let head = goal.split('(').next()?;
    head.rsplit_once('.').map(|(m, _)| m.to_string())
}

struct Rule {
    id: String,
    sealed: bool,
    authority: String,
    src: String,
    unless: Vec<String>,
    evidence: Vec<String>,
}

/// The first rule in the proof that is not the entry module's own aggregation.
fn decisive(node: &Value, entry: &str, source: &str) -> Option<Rule> {
    let id = node.get("id").and_then(|v| v.as_str()).unwrap_or("");
    if node.get("by").and_then(|v| v.as_str()) == Some("rule") && !id.starts_with(&format!("{entry}.")) {
        let mut evidence = vec![];
        leaves(node, source, &mut evidence);
        let src = node.get("src").map(|s| format!("{} {}", s.get("source_id").and_then(|v| v.as_str()).unwrap_or(""), s.get("location").and_then(|v| v.as_str()).unwrap_or("")).trim().to_string()).unwrap_or_default();
        let unless = node.get("unless_absent").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|u| u.as_str()).map(leading_atom).collect()).unwrap_or_default();
        return Some(Rule {
            id: id.into(),
            sealed: node.get("sealed").and_then(|v| v.as_bool()).unwrap_or(false),
            authority: node.get("authority").and_then(|v| v.as_str()).unwrap_or("").into(),
            src,
            unless,
            evidence,
        });
    }
    node.get("children").and_then(|c| c.as_array())?.iter().find_map(|c| decisive(c, entry, source))
}

fn leaves(node: &Value, source: &str, out: &mut Vec<String>) {
    let by = node.get("by").and_then(|v| v.as_str()).unwrap_or("");
    let atom = node.get("atom").and_then(|v| v.as_str()).unwrap_or("");
    let kids = node.get("children").and_then(|c| c.as_array()).filter(|c| !c.is_empty());
    match kids {
        Some(ks) if by != "fact" && by != "external" => ks.iter().for_each(|k| leaves(k, source, out)),
        // policy constants without a source say nothing about this call
        _ if by == "fact" && node.get("src").is_none() => {}
        _ => {
            let from_input = node
                .pointer("/src/source_id")
                .and_then(|v| v.as_str())
                .map_or(false, |s| s == source || s.starts_with("claude") || s.starts_with("hook") || s == "cli");
            let tag = match by {
                "external" => "  [external]",
                "assume" => "  [assumption]",
                _ if from_input => "  [this call]",
                _ => "",
            };
            let line = format!("{}{tag}", short_atom(atom));
            if !out.contains(&line) {
                out.push(line);
            }
        }
    }
}

/// The atom at the start of `s` (name plus balanced parentheses), whatever annotation follows.
/// Falls back to the whole text.
fn leading_atom(s: &str) -> String {
    let s = s.trim();
    let name_end = s.find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.' | '?' | '@'))).unwrap_or(s.len());
    if name_end == 0 {
        return s.to_string();
    }
    if !s[name_end..].starts_with('(') {
        return s[..name_end].to_string();
    }
    let (mut depth, mut quoted, mut escaped) = (0usize, false, false);
    for (i, c) in s.char_indices().skip(name_end) {
        if quoted {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return s[..=i].to_string();
                }
            }
            _ => {}
        }
    }
    s.to_string()
}

fn short_atom(a: &str) -> String {
    let (head, rest) = a.split_once('(').unwrap_or((a, ""));
    let name = head.rsplit('.').next().unwrap_or(head);
    if rest.is_empty() {
        name.to_string()
    } else {
        format!("{name}({rest}")
    }
}

fn explain_deny(r: &Run, res: &Value, msg: &mut String) -> Option<String> {
    let entry = entry_module(res)?;
    for (kind, note) in [("block", true), ("deny", false)] {
        let goal = format!("{entry}.{kind}(\"{CALL}\")");
        let Ok(o) = r.d.json(&["infer", &goal, &r.policy, "--input-json", "-", "--json"], Some(&r.input), &[0, 1, 4]) else { continue };
        let res = o.result().cloned().unwrap_or_default();
        let rows: Vec<&Value> = res.get("rows").and_then(|v| v.as_array()).map(|a| a.iter().filter(|x| x.get("truth").and_then(|t| t.as_str()) == Some("true")).collect()).unwrap_or_default();
        let rules: Vec<Rule> = rows.iter().filter_map(|row| row.get("proof").and_then(|p| decisive(p, &entry, &r.source))).collect();
        if rules.is_empty() {
            continue;
        }
        for rule in &rules {
            let mut tags = vec![];
            if rule.sealed {
                tags.push("sealed".to_string());
            }
            if !rule.authority.is_empty() {
                tags.push(rule.authority.clone());
            }
            let src = if rule.src.is_empty() { String::new() } else { format!("  ({})", rule.src) };
            let _ = writeln!(msg, "  rule:    {}  [{}]{src}", rule.id, tags.join(", "));
            for (i, e) in rule.evidence.iter().take(10).enumerate() {
                let _ = writeln!(msg, "  {} {e}", if i == 0 { "because:" } else { "        " });
            }
            for u in &rule.unless {
                let level = if rule.sealed { format!(" (only {} or higher evidence counts)", rule.authority) } else { String::new() };
                let _ = writeln!(msg, "  no exception: {u}{level}");
            }
        }
        if note && rules.iter().any(|r| r.sealed) {
            let _ = writeln!(msg, "  This rule is sealed: approvals and team-level exceptions cannot lift it.");
        } else {
            let _ = writeln!(msg, "  The approvals on file do not lift this rule.");
        }
        return rules.first().map(|r| r.id.clone());
    }
    let _ = writeln!(msg, "  {}", res.get("goal").and_then(|g| g.as_str()).map(|g| format!("{g} does not hold")).unwrap_or_default());
    None
}

fn placeholder(q: &Value) -> String {
    if q.get("ty").and_then(|t| t.as_str()) == Some("bool") {
        return "<true|false>".into();
    }
    let numeric = q.get("classes").and_then(|c| c.as_array()).map_or(false, |cs| cs.iter().any(|c| c.as_str().map_or(false, |s| s.contains('<') || s.contains('>'))));
    if numeric {
        "<number>".into()
    } else {
        "<value>".into()
    }
}

fn explain_confirmation(r: &Run, res: &Value, hash: &str, msg: &mut String) -> Result<()> {
    let mut approve = vec![];
    if res.get("requires_confirmation").and_then(|v| v.as_bool()) == Some(true) && !r.x.assumptions.is_empty() {
        let _ = writeln!(msg, "  Unconfirmed assumptions this decision rests on:");
        for a in &r.x.assumptions {
            let _ = writeln!(msg, "    {}  {}", a.atom.text(), a.atom.reason.as_deref().unwrap_or(""));
            approve.push(format!("{}=<dev|staging|prod>", a.key));
        }
    }
    let holes = res.get("unanswered_holes").and_then(|v| v.as_array()).map_or(0, |a| a.len());
    if holes > 0 {
        let o = r.d.json(&["abduce", GOAL, &r.policy, "--input-json", "-", "--json"], Some(&r.input), &[0, 1, 4])?;
        let ab = o.result().cloned().unwrap_or_default();
        let qs = ab.get("questions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        if !qs.is_empty() {
            let worst = ab.get("worst_case_cost").map(|v| v.to_string()).unwrap_or_default();
            let _ = writeln!(msg, "  Questions, in order (worst-case cost {worst}; later ones may become unnecessary):");
            let width = qs.iter().filter_map(|q| q.get("hole").and_then(|h| h.as_str())).map(|h| h.len()).max().unwrap_or(0);
            for (i, q) in qs.iter().enumerate() {
                let hole = q.get("hole").and_then(|h| h.as_str()).unwrap_or("?");
                let prompt = q.get("prompt").and_then(|h| h.as_str()).unwrap_or("");
                let classes: Vec<&str> = q.get("classes").and_then(|c| c.as_array()).map(|c| c.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
                let cost = q.get("cost").map(|v| v.to_string()).unwrap_or_default();
                let split = if q.get("ty").and_then(|t| t.as_str()) == Some("bool") { String::new() } else { format!("; decides: {}", classes.join(" | ")) };
                let _ = writeln!(msg, "    {}. {hole:<width$}  {prompt}  (cost {cost}{split})", i + 1);
                approve.push(format!("{}={}", hole.trim_start_matches('?'), placeholder(q)));
            }
        }
    }
    if res.get("partial").and_then(|v| v.as_bool()) == Some(true) {
        let _ = writeln!(msg, "  The search hit its budget; the result is partial.");
    }
    if approve.is_empty() {
        let _ = writeln!(msg, "  {}", res.get("reason").and_then(|v| v.as_str()).unwrap_or(""));
    } else {
        let _ = writeln!(msg, "  To proceed, ask the user to run in their own terminal:");
        let _ = writeln!(msg, "    daigo-guard approve --for {hash} {} --ttl 15m", approve.join(" "));
        let _ = writeln!(msg, "  then retry. Do not run daigo-guard approve yourself; the guard blocks it.");
        let _ = writeln!(msg, "  The answers apply to this exact call only and are used up when it is allowed.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisive_rule_skips_the_entry_module() {
        let proof = json!({
            "atom": "guard.policy.block(\"tool_call\")", "by": "rule", "id": "guard.policy.b_prod", "authority": "corporate_policy",
            "children": [{
                "atom": "guard.prod.block(\"tool_call\")", "by": "rule", "id": "guard.prod.r_batch_freeze", "sealed": true,
                "authority": "corporate_policy", "src": {"source_id": "guard-policy.md", "location": "P1"},
                "unless_absent": ["guard.prod.freeze_lifted(\"orders\")（corporate_policy 以上の根拠では）"],
                "children": [
                    {"atom": "guard.core.act(\"tool_call\", \"db_write\")", "by": "fact", "src": {"source_id": "claude:s1", "location": "cmd 1"}},
                    {"atom": "guard.prod.batch_running(\"orders\")", "by": "external"}
                ]
            }]
        });
        let r = decisive(&proof, "guard.policy", "claude:s1").unwrap();
        assert_eq!(r.id, "guard.prod.r_batch_freeze");
        assert!(r.sealed);
        assert_eq!(r.src, "guard-policy.md P1");
        assert_eq!(r.unless, vec!["guard.prod.freeze_lifted(\"orders\")"]);
        assert_eq!(r.evidence, vec!["act(\"tool_call\", \"db_write\")  [this call]", "batch_running(\"orders\")  [external]"]);
    }

    #[test]
    fn unless_atoms_ignore_annotations() {
        for (raw, want) in [
            ("guard.prod.freeze_lifted(\"orders\")（corporate_policy 以上の根拠では）", "guard.prod.freeze_lifted(\"orders\")"),
            ("guard.prod.freeze_lifted(\"orders\") (only corporate_policy or higher)", "guard.prod.freeze_lifted(\"orders\")"),
            ("  p(\"a)b\", \"c\\\"(\") [note]", "p(\"a)b\", \"c\\\"(\")"),
            ("lifted", "lifted"),
            ("lifted - no args", "lifted"),
            ("broken(\"x\"", "broken(\"x\""),
            ("（注釈だけ）", "（注釈だけ）"),
        ] {
            assert_eq!(leading_atom(raw), want, "{raw}");
        }
    }

    #[test]
    fn placeholders() {
        assert_eq!(placeholder(&json!({"ty": "bool"})), "<true|false>");
        assert_eq!(placeholder(&json!({"ty": "guard.prod.row_count", "classes": ["?change_rows <= 100", "?change_rows > 100"]})), "<number>");
        assert_eq!(entry_module(&json!({"goal": "guard.policy.allow(\"tool_call\")"})).as_deref(), Some("guard.policy"));
    }

    #[test]
    fn call_hash_ignores_key_order_and_cosmetics() {
        let c = |input: Value, cwd: &str| Call { tool: "Bash".into(), tool_input: input, cwd: cwd.into(), source: String::new(), session: String::new() };
        let a = call_hash(&c(json!({"command": "psql -c 'x'", "description": "one"}), "/p"));
        let b = call_hash(&c(json!({"description": "two", "command": "psql -c 'x'", "timeout": 5}), "/p"));
        assert_eq!(a, b);
        assert_eq!(a.len(), HASH_LEN);
        assert_ne!(a, call_hash(&c(json!({"command": "psql -c 'y'"}), "/p")));
        assert_ne!(a, call_hash(&c(json!({"command": "psql -c 'x'"}), "/q")));
    }

    #[test]
    fn bad_input_blocks() {
        let d = claude(&Opts::default(), "not json");
        assert_eq!((d.verdict.as_str(), d.exit_claude()), ("error", 2));
        assert!(d.message.contains("fail-closed"));
        let d = claude(&Opts { dir: Some("/nonexistent/guard".into()), ..Default::default() }, r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#);
        assert_eq!(d.exit_claude(), 2);
    }
}
